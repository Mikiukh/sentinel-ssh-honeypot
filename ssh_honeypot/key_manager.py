"""Criação e carregamento seguro da chave de host do honeypot."""

from __future__ import annotations

import os
import stat
import tempfile
from pathlib import Path

import paramiko


class HostKeyError(RuntimeError):
    """A chave de host não pôde ser usada com segurança."""


def _secure_parent(path: Path) -> None:
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        if parent.is_symlink() or not parent.is_dir():
            raise HostKeyError("diretório da chave de host inválido")
        os.chmod(parent, 0o700)
    except OSError as exc:
        raise HostKeyError("não foi possível proteger o diretório da chave") from exc


def _load_existing(path: Path) -> paramiko.RSAKey:
    try:
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise HostKeyError("a chave de host deve ser um arquivo regular")
        os.chmod(path, 0o600)
        return paramiko.RSAKey.from_private_key_file(str(path))
    except (OSError, paramiko.SSHException) as exc:
        if isinstance(exc, HostKeyError):
            raise
        raise HostKeyError("a chave de host existente é inválida") from exc


def load_or_create_host_key(path: Path, bits: int = 3072) -> paramiko.RSAKey:
    """Gera a chave sem sobrescrever silenciosamente uma chave concorrente."""

    key_path = path.absolute()
    _secure_parent(key_path)

    if key_path.exists() or key_path.is_symlink():
        return _load_existing(key_path)

    key = paramiko.RSAKey.generate(bits=bits)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{key_path.name}.",
        dir=key_path.parent,
    )
    os.close(descriptor)
    temporary_path = Path(temporary_name)

    try:
        key.write_private_key_file(str(temporary_path))
        os.chmod(temporary_path, 0o600)
        try:
            os.link(temporary_path, key_path, follow_symlinks=False)
        except FileExistsError:
            return _load_existing(key_path)
        return key
    except (OSError, paramiko.SSHException) as exc:
        raise HostKeyError("não foi possível criar a chave de host") from exc
    finally:
        try:
            temporary_path.unlink(missing_ok=True)
        except OSError:
            pass
