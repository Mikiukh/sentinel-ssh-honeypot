"""Ponto de entrada do SentinelSSH."""

from __future__ import annotations

import argparse
import logging
import os
import signal
import sys
from typing import Any

from ssh_honeypot import __version__
from ssh_honeypot.alerts import (
    AlertDispatcher,
    DiscordSink,
    HttpJsonClient,
    TelegramSink,
)
from ssh_honeypot.config import ConfigError, Settings
from ssh_honeypot.events import system_event
from ssh_honeypot.key_manager import HostKeyError, load_or_create_host_key
from ssh_honeypot.secure_log import SecureJsonlWriter, SecureLogError
from ssh_honeypot.server import HoneypotServer


def _refuse_privileged_execution() -> None:
    if os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() == 0:
        raise PermissionError(
            "execução como root foi recusada; use uma conta comum e a porta 2222"
        )


def _quiet_paramiko() -> None:
    """Evita que banners remotos apareçam em logs de terminal não sanitizados."""

    logger = logging.getLogger("paramiko")
    logger.handlers.clear()
    logger.addHandler(logging.NullHandler())
    logger.propagate = False
    logger.setLevel(logging.CRITICAL)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel-ssh",
        description="Honeypot SSH de baixa interatividade e sem root.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="valida a configuração e a chave, mas não abre a porta",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"SentinelSSH {__version__}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    _quiet_paramiko()

    try:
        _refuse_privileged_execution()
        settings = Settings.from_env()
        writer = SecureJsonlWriter(
            settings.log_path,
            max_bytes=settings.log_max_bytes,
            backup_count=settings.log_backups,
        )
        host_key = load_or_create_host_key(
            settings.host_key_path,
            bits=settings.host_key_bits,
        )
    except (
        PermissionError,
        ConfigError,
        SecureLogError,
        HostKeyError,
        ValueError,
    ) as exc:
        print(f"Erro de configuração: {exc}", file=sys.stderr)
        return 2

    if args.check:
        print("Configuração válida.")
        print(f"Porta: {settings.port} (sem privilégios)")
        print(f"Log: {settings.log_path}")
        print(f"Chave: {settings.host_key_path}")
        return 0

    http_client = HttpJsonClient(settings.http_timeout, settings.http_retries)
    sinks = []
    try:
        if settings.discord_webhook_url:
            sinks.append(DiscordSink(settings.discord_webhook_url, http_client))
        if settings.telegram_bot_token:
            sinks.append(
                TelegramSink(
                    settings.telegram_bot_token,
                    settings.telegram_chat_id,
                    http_client,
                )
            )
    except ValueError as exc:
        print(f"Erro de configuração dos alertas: {exc}", file=sys.stderr)
        return 2

    def write_system(event: dict[str, Any]) -> None:
        writer.write(event)

    def alert_error(provider: str, error: BaseException) -> None:
        try:
            writer.write(
                system_event(
                    "alert_delivery_error",
                    reason=provider,
                    error=error,
                )
            )
        except SecureLogError:
            pass

    dispatcher = AlertDispatcher(
        sinks,
        queue_size=settings.alert_queue_size,
        worker_count=settings.alert_workers,
        error_callback=alert_error,
    )

    def record_auth(event: dict[str, Any]) -> None:
        # O log é a fonte primária; alertas são cópias assíncronas.
        writer.write(event)
        if not dispatcher.submit(event):
            writer.write(system_event("alert_queue_full"))

    server = HoneypotServer(
        settings,
        host_key,
        auth_event_callback=record_auth,
        system_event_callback=write_system,
    )

    def request_stop(signum: int, frame: object) -> None:
        server.stop()

    for signal_name in ("SIGINT", "SIGTERM"):
        if hasattr(signal, signal_name):
            signal.signal(getattr(signal, signal_name), request_stop)

    dispatcher.start()
    try:
        writer.write(
            system_event(
                "server_start",
                extra={
                    "bind_host": settings.bind_host,
                    "port": settings.port,
                    "max_workers": settings.max_workers,
                    "alerts_enabled": [sink.name for sink in sinks],
                },
            )
        )
        print(
            f"SentinelSSH ativo em {settings.bind_host}:{settings.port}. "
            "Pressione Ctrl+C para encerrar."
        )
        server.serve_forever()
        return 0
    except KeyboardInterrupt:
        server.stop()
        return 0
    except (OSError, SecureLogError) as exc:
        print(f"Falha ao iniciar o serviço: {type(exc).__name__}", file=sys.stderr)
        return 1
    finally:
        server.stop()
        dispatcher.stop()
        try:
            writer.write(system_event("server_stop"))
        except SecureLogError:
            pass
