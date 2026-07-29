"""Modelos de eventos, sempre construídos a partir de dados sanitizados."""

from __future__ import annotations

import ipaddress
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from ssh_honeypot.sanitize import sanitize_untrusted


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def normalize_ip(value: str) -> str:
    """Aceita somente um endereço IP reconhecido pela biblioteca padrão."""

    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return sanitize_untrusted(value, 64).value


@dataclass(frozen=True, slots=True)
class AuthAttemptEvent:
    event_type: str
    event_id: str
    timestamp_utc: str
    source_ip: str
    source_port: int
    protocol: str
    auth_method: str
    username: str
    username_original_length: int
    username_truncated: bool
    password: str
    password_original_length: int
    password_truncated: bool
    client_version: str
    outcome: str

    @classmethod
    def create(
        cls,
        *,
        source_ip: str,
        source_port: int,
        username: object,
        password: object,
        client_version: object,
        username_max_chars: int,
        password_max_chars: int,
        client_version_max_chars: int,
    ) -> AuthAttemptEvent:
        safe_username = sanitize_untrusted(username, username_max_chars)
        safe_password = sanitize_untrusted(password, password_max_chars)
        safe_client = sanitize_untrusted(client_version, client_version_max_chars)
        safe_port = source_port if 0 <= source_port <= 65535 else 0
        return cls(
            event_type="ssh_auth_attempt",
            event_id=str(uuid4()),
            timestamp_utc=utc_now(),
            source_ip=normalize_ip(source_ip),
            source_port=safe_port,
            protocol="ssh",
            auth_method="password",
            username=safe_username.value,
            username_original_length=safe_username.original_length,
            username_truncated=safe_username.truncated,
            password=safe_password.value,
            password_original_length=safe_password.original_length,
            password_truncated=safe_password.truncated,
            client_version=safe_client.value,
            outcome="rejected",
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def system_event(
    event_type: str,
    *,
    source_ip: str | None = None,
    source_port: int | None = None,
    reason: str | None = None,
    error: BaseException | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Cria telemetria operacional sem confiar em mensagens de exceção."""

    event: dict[str, Any] = {
        "event_type": sanitize_untrusted(event_type, 64).value,
        "event_id": str(uuid4()),
        "timestamp_utc": utc_now(),
    }
    if source_ip is not None:
        event["source_ip"] = normalize_ip(source_ip)
    if source_port is not None:
        event["source_port"] = source_port if 0 <= source_port <= 65535 else 0
    if reason is not None:
        event["reason"] = sanitize_untrusted(reason, 256).value
    if error is not None:
        event["error_type"] = type(error).__name__
        event["error_message"] = sanitize_untrusted(str(error), 512).value
    if extra:
        event.update(extra)
    return event
