"""Escrita JSONL resistente a injeção, symlinks e crescimento ilimitado."""

from __future__ import annotations

import json
import os
import stat
import threading
from pathlib import Path
from typing import Any

from ssh_honeypot.sanitize import sanitize_untrusted


class SecureLogError(RuntimeError):
    """Falha fechada ao preparar ou gravar o log."""


def _defang(value: Any, depth: int = 0) -> Any:
    """Sanitização recursiva como segunda camada antes da serialização JSON."""

    if depth > 8:
        return "<max-depth>"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        # Eventos de rede já escaparam barras para manter a representação
        # reversível. Aqui repetimos a filtragem de controles, mas não
        # duplicamos essas barras seguras.
        return sanitize_untrusted(value, 8192, escape_backslash=False).value
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in list(value.items())[:128]:
            safe_key = sanitize_untrusted(key, 128).value
            result[safe_key] = _defang(item, depth + 1)
        return result
    if isinstance(value, (list, tuple)):
        return [_defang(item, depth + 1) for item in value[:128]]
    return sanitize_untrusted(value, 1024).value


class SecureJsonlWriter:
    """Gravador thread-safe com um evento JSON por linha."""

    def __init__(
        self,
        path: Path,
        *,
        max_bytes: int = 10 * 1024 * 1024,
        backup_count: int = 5,
    ) -> None:
        self.path = path.absolute()
        self.max_bytes = max_bytes
        self.backup_count = backup_count
        self._lock = threading.Lock()
        self._prepare_parent()

    def _prepare_parent(self) -> None:
        parent = self.path.parent
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            if parent.is_symlink() or not parent.is_dir():
                raise SecureLogError("diretório de log inválido")
            os.chmod(parent, 0o700)
        except OSError as exc:
            raise SecureLogError(
                "não foi possível proteger o diretório de log"
            ) from exc

        if self.path.exists() or self.path.is_symlink():
            info = self.path.lstat()
            if not stat.S_ISREG(info.st_mode):
                raise SecureLogError("o caminho de log deve ser um arquivo regular")

    def _flags(self) -> int:
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
        flags |= getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0)
        return flags

    def _secure_open(self) -> int:
        try:
            descriptor = os.open(self.path, self._flags(), 0o600)
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                os.close(descriptor)
                raise SecureLogError("o log aberto não é um arquivo regular")
            os.fchmod(descriptor, 0o600)
            return descriptor
        except OSError as exc:
            raise SecureLogError("não foi possível abrir o log com segurança") from exc

    def _regular_file_size(self, path: Path) -> int:
        try:
            info = path.lstat()
        except FileNotFoundError:
            return 0
        if not stat.S_ISREG(info.st_mode):
            raise SecureLogError(f"arquivo de rotação inválido: {path.name}")
        return info.st_size

    def _rotate_if_needed(self, incoming_size: int) -> None:
        current_size = self._regular_file_size(self.path)
        if current_size == 0 or current_size + incoming_size <= self.max_bytes:
            return

        oldest = self.path.with_name(f"{self.path.name}.{self.backup_count}")
        if oldest.exists() or oldest.is_symlink():
            if not stat.S_ISREG(oldest.lstat().st_mode):
                raise SecureLogError("backup de log inválido")
            oldest.unlink()

        for index in range(self.backup_count - 1, 0, -1):
            source = self.path.with_name(f"{self.path.name}.{index}")
            target = self.path.with_name(f"{self.path.name}.{index + 1}")
            if source.exists() or source.is_symlink():
                if not stat.S_ISREG(source.lstat().st_mode):
                    raise SecureLogError("backup de log inválido")
                os.replace(source, target)

        if self.path.exists():
            os.replace(self.path, self.path.with_name(f"{self.path.name}.1"))

    def write(self, event: dict[str, Any]) -> None:
        safe_event = _defang(event)
        payload = (
            json.dumps(
                safe_event,
                ensure_ascii=True,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            )
            + "\n"
        ).encode("utf-8")

        if len(payload) > 64 * 1024:
            raise SecureLogError("evento excede o limite interno de 64 KiB")

        with self._lock:
            self._rotate_if_needed(len(payload))
            descriptor = self._secure_open()
            try:
                view = memoryview(payload)
                while view:
                    written = os.write(descriptor, view)
                    if written <= 0:
                        raise SecureLogError("escrita incompleta no log")
                    view = view[written:]
            except OSError as exc:
                raise SecureLogError("falha ao gravar o log") from exc
            finally:
                os.close(descriptor)
