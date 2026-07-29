"""Configuração validada, carregada exclusivamente de variáveis de ambiente."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit


class ConfigError(ValueError):
    """Configuração insegura ou inconsistente."""


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} deve ser um número inteiro") from exc


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} deve ser numérico") from exc


def _bounded(name: str, value: float, minimum: float, maximum: float) -> None:
    if not minimum <= value <= maximum:
        raise ConfigError(f"{name} deve estar entre {minimum} e {maximum}")


def _path_from_env(name: str, default: str, base_dir: Path) -> Path:
    raw = os.getenv(name, default).strip()
    if not raw:
        raise ConfigError(f"{name} não pode ficar vazio")
    path = Path(raw).expanduser()
    if not path.is_absolute():
        path = base_dir / path
    return path.absolute()


@dataclass(frozen=True, slots=True)
class Settings:
    bind_host: str
    port: int
    host_key_path: Path
    host_key_bits: int
    log_path: Path
    log_max_bytes: int
    log_backups: int
    backlog: int
    max_workers: int
    max_connections_per_ip: int
    connections_per_minute: int
    max_tracked_ips: int
    socket_timeout: float
    handshake_timeout: float
    auth_timeout: float
    auth_failure_grace: float
    alert_queue_size: int
    alert_workers: int
    http_timeout: float
    http_retries: int
    username_max_chars: int
    password_max_chars: int
    client_version_max_chars: int
    ssh_identification: str
    discord_webhook_url: str
    telegram_bot_token: str
    telegram_chat_id: str

    @classmethod
    def from_env(cls, base_dir: Path | None = None) -> Settings:
        base = (base_dir or Path.cwd()).absolute()
        settings = cls(
            # Escuta externa é intencional em um honeypot; a porta permanece
            # alta e o processo recusa privilégios administrativos.
            bind_host=os.getenv(
                "HONEY_BIND_HOST",
                "0.0.0.0",  # nosec B104
            ).strip(),
            port=_env_int("HONEY_PORT", 2222),
            host_key_path=_path_from_env(
                "HONEY_HOST_KEY_PATH", "./data/ssh_host_rsa_key", base
            ),
            host_key_bits=_env_int("HONEY_HOST_KEY_BITS", 3072),
            log_path=_path_from_env("HONEY_LOG_PATH", "./logs/events.jsonl", base),
            log_max_bytes=_env_int("HONEY_LOG_MAX_BYTES", 10 * 1024 * 1024),
            log_backups=_env_int("HONEY_LOG_BACKUPS", 5),
            backlog=_env_int("HONEY_BACKLOG", 128),
            max_workers=_env_int("HONEY_MAX_WORKERS", 32),
            max_connections_per_ip=_env_int("HONEY_MAX_CONNECTIONS_PER_IP", 4),
            connections_per_minute=_env_int("HONEY_CONNECTIONS_PER_MINUTE", 30),
            max_tracked_ips=_env_int("HONEY_MAX_TRACKED_IPS", 4096),
            socket_timeout=_env_float("HONEY_SOCKET_TIMEOUT", 15.0),
            handshake_timeout=_env_float("HONEY_HANDSHAKE_TIMEOUT", 10.0),
            auth_timeout=_env_float("HONEY_AUTH_TIMEOUT", 12.0),
            auth_failure_grace=_env_float("HONEY_AUTH_FAILURE_GRACE", 0.35),
            alert_queue_size=_env_int("HONEY_ALERT_QUEUE_SIZE", 1000),
            alert_workers=_env_int("HONEY_ALERT_WORKERS", 2),
            http_timeout=_env_float("HONEY_HTTP_TIMEOUT", 5.0),
            http_retries=_env_int("HONEY_HTTP_RETRIES", 3),
            username_max_chars=_env_int("HONEY_USERNAME_MAX_CHARS", 256),
            password_max_chars=_env_int("HONEY_PASSWORD_MAX_CHARS", 1024),
            client_version_max_chars=_env_int("HONEY_CLIENT_VERSION_MAX_CHARS", 255),
            ssh_identification=os.getenv(
                "HONEY_SSH_IDENTIFICATION", "SSH-2.0-OpenSSH_9.6"
            ).strip(),
            discord_webhook_url=os.getenv("DISCORD_WEBHOOK_URL", "").strip(),
            telegram_bot_token=os.getenv("TELEGRAM_BOT_TOKEN", "").strip(),
            telegram_chat_id=os.getenv("TELEGRAM_CHAT_ID", "").strip(),
        )
        settings.validate()
        return settings

    def validate(self) -> None:
        if not self.bind_host or any(c in self.bind_host for c in "\r\n\x00"):
            raise ConfigError("HONEY_BIND_HOST é inválido")

        _bounded("HONEY_PORT", self.port, 1024, 65535)
        _bounded("HONEY_HOST_KEY_BITS", self.host_key_bits, 2048, 8192)
        _bounded("HONEY_LOG_MAX_BYTES", self.log_max_bytes, 64 * 1024, 1024**3)
        _bounded("HONEY_LOG_BACKUPS", self.log_backups, 1, 50)
        _bounded("HONEY_BACKLOG", self.backlog, 1, 4096)
        _bounded("HONEY_MAX_WORKERS", self.max_workers, 1, 256)
        _bounded(
            "HONEY_MAX_CONNECTIONS_PER_IP",
            self.max_connections_per_ip,
            1,
            self.max_workers,
        )
        _bounded("HONEY_CONNECTIONS_PER_MINUTE", self.connections_per_minute, 1, 10000)
        _bounded("HONEY_MAX_TRACKED_IPS", self.max_tracked_ips, 128, 100000)
        _bounded("HONEY_SOCKET_TIMEOUT", self.socket_timeout, 1.0, 120.0)
        _bounded("HONEY_HANDSHAKE_TIMEOUT", self.handshake_timeout, 1.0, 120.0)
        _bounded("HONEY_AUTH_TIMEOUT", self.auth_timeout, 1.0, 120.0)
        _bounded("HONEY_AUTH_FAILURE_GRACE", self.auth_failure_grace, 0.05, 2.0)
        _bounded("HONEY_ALERT_QUEUE_SIZE", self.alert_queue_size, 1, 100000)
        _bounded("HONEY_ALERT_WORKERS", self.alert_workers, 1, 16)
        _bounded("HONEY_HTTP_TIMEOUT", self.http_timeout, 1.0, 30.0)
        _bounded("HONEY_HTTP_RETRIES", self.http_retries, 1, 5)
        _bounded("HONEY_USERNAME_MAX_CHARS", self.username_max_chars, 32, 4096)
        _bounded("HONEY_PASSWORD_MAX_CHARS", self.password_max_chars, 64, 8192)
        _bounded(
            "HONEY_CLIENT_VERSION_MAX_CHARS",
            self.client_version_max_chars,
            64,
            1024,
        )

        if not re.fullmatch(r"SSH-2\.0-[\x21-\x7e]{1,100}", self.ssh_identification):
            raise ConfigError(
                "HONEY_SSH_IDENTIFICATION deve começar com SSH-2.0- e não pode conter espaços ou controles"
            )

        if self.discord_webhook_url:
            parts = urlsplit(self.discord_webhook_url)
            if parts.scheme != "https" or not parts.hostname:
                raise ConfigError("DISCORD_WEBHOOK_URL deve usar HTTPS")

        telegram_fields = (bool(self.telegram_bot_token), bool(self.telegram_chat_id))
        if telegram_fields[0] != telegram_fields[1]:
            raise ConfigError(
                "TELEGRAM_BOT_TOKEN e TELEGRAM_CHAT_ID devem ser configurados juntos"
            )
