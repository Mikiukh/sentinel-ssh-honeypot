"""Alertas assíncronos para Discord e Telegram com HTTPS validado."""

from __future__ import annotations

import json
import queue
import re
import ssl
import threading
import time
from collections.abc import Callable
from typing import Any, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    HTTPSHandler,
    Request,
    build_opener,
)

from ssh_honeypot.sanitize import escape_discord_markdown, neutralize_mentions


class AlertDeliveryError(RuntimeError):
    """Erro de entrega sem incluir tokens ou URLs secretas na mensagem."""


class AlertSink(Protocol):
    name: str

    def send(self, event: dict[str, Any]) -> None: ...


class _NoRedirectHandler(HTTPRedirectHandler):
    """Alertas não seguem redirecionamentos para outro destino."""

    def redirect_request(
        self,
        request: Request,
        file_pointer: Any,
        code: int,
        message: str,
        headers: Any,
        new_url: str,
    ) -> None:
        return None


def validate_discord_webhook(url: str) -> None:
    parts = urlsplit(url)
    allowed_hosts = {
        "discord.com",
        "ptb.discord.com",
        "canary.discord.com",
        "discordapp.com",
    }
    if (
        parts.scheme != "https"
        or parts.hostname not in allowed_hosts
        or parts.username is not None
        or parts.password is not None
        or parts.port not in (None, 443)
        or not re.fullmatch(
            r"/api(?:/v\d+)?/webhooks/\d+/[A-Za-z0-9._-]+/?",
            parts.path,
        )
    ):
        raise ValueError("webhook do Discord inválido ou fora do domínio oficial")


def validate_telegram(token: str, chat_id: str) -> None:
    if not re.fullmatch(r"\d{5,15}:[A-Za-z0-9_-]{20,}", token):
        raise ValueError("formato de TELEGRAM_BOT_TOKEN inválido")
    if not re.fullmatch(r"(?:-?\d{1,20}|@[A-Za-z0-9_]{5,32})", chat_id):
        raise ValueError("formato de TELEGRAM_CHAT_ID inválido")


class HttpJsonClient:
    """Cliente mínimo: certificado validado, timeout e retries limitados."""

    def __init__(self, timeout: float, retries: int) -> None:
        self.timeout = timeout
        self.retries = retries
        self.ssl_context = ssl.create_default_context()
        self._opener = build_opener(
            HTTPSHandler(context=self.ssl_context),
            _NoRedirectHandler(),
        )

    def post_json(self, url: str, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode(
            "utf-8"
        )
        self._request(
            url,
            body,
            content_type="application/json",
        )

    def post_form(self, url: str, payload: dict[str, str]) -> None:
        body = urlencode(payload).encode("utf-8")
        self._request(
            url,
            body,
            content_type="application/x-www-form-urlencoded",
        )

    def _request(self, url: str, body: bytes, *, content_type: str) -> None:
        parts = urlsplit(url)
        if (
            parts.scheme != "https"
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or parts.port not in (None, 443)
        ):
            raise AlertDeliveryError("o destino de alerta deve ser HTTPS na porta 443")

        last_error: BaseException | None = None

        for attempt in range(self.retries):
            request = Request(
                url,
                data=body,
                method="POST",
                headers={
                    "Content-Type": content_type,
                    "User-Agent": "SentinelSSH/1.0",
                    "Accept": "application/json",
                },
            )
            try:
                # O opener valida TLS e recusa qualquer redirecionamento.
                with self._opener.open(
                    request,
                    timeout=self.timeout,
                ) as response:
                    response.read(4096)
                    status = response.status
                    if 200 <= status < 300:
                        return
                    if status != 429 and status < 500:
                        raise AlertDeliveryError(f"HTTP não recuperável: {status}")
                    last_error = AlertDeliveryError(f"HTTP temporário: {status}")
            except HTTPError as exc:
                exc.read(4096)
                if exc.code != 429 and exc.code < 500:
                    raise AlertDeliveryError(
                        f"HTTP não recuperável: {exc.code}"
                    ) from exc
                last_error = exc
            except (URLError, TimeoutError, ssl.SSLError, OSError) as exc:
                last_error = exc

            if attempt + 1 < self.retries:
                time.sleep(min(0.5 * (2**attempt), 2.0))

        raise AlertDeliveryError(
            f"entrega falhou após {self.retries} tentativa(s): "
            f"{type(last_error).__name__ if last_error else 'erro desconhecido'}"
        ) from last_error


def _discord_field(value: object, max_chars: int = 1000) -> str:
    safe = escape_discord_markdown(neutralize_mentions(str(value)))
    if len(safe) > max_chars:
        return f"{safe[:max_chars]}… [truncado]"
    return safe


def _telegram_field(value: object, max_chars: int) -> str:
    safe = neutralize_mentions(str(value))
    if len(safe) > max_chars:
        return f"{safe[:max_chars]}… [truncado]"
    return safe


def build_discord_payload(event: dict[str, Any]) -> dict[str, Any]:
    username = _discord_field(event["username"])
    password = _discord_field(event["password"])
    source = _discord_field(f"{event['source_ip']}:{event['source_port']}", 128)
    client = _discord_field(event.get("client_version", "desconhecido"))
    return {
        "username": "SentinelSSH",
        "allowed_mentions": {"parse": [], "users": [], "roles": []},
        "embeds": [
            {
                "title": "Tentativa de autenticação SSH bloqueada",
                "color": 15158332,
                "timestamp": event["timestamp_utc"],
                "fields": [
                    {"name": "Origem", "value": source, "inline": False},
                    {
                        "name": "Usuário",
                        "value": username or "<vazio>",
                        "inline": False,
                    },
                    {"name": "Senha", "value": password or "<vazia>", "inline": False},
                    {"name": "Cliente", "value": client or "<vazio>", "inline": False},
                    {"name": "Resultado", "value": "AUTH_FAILED", "inline": False},
                ],
                "footer": {"text": f"Evento {event['event_id']}"},
            }
        ],
    }


def build_telegram_payload(event: dict[str, Any], chat_id: str) -> dict[str, str]:
    username = _telegram_field(event["username"], 512)
    password = _telegram_field(event["password"], 2048)
    client = _telegram_field(event.get("client_version", "desconhecido"), 512)
    text = (
        "SentinelSSH — tentativa bloqueada\n"
        f"Origem: {event['source_ip']}:{event['source_port']}\n"
        f"Usuário: {username or '<vazio>'}\n"
        f"Senha: {password or '<vazia>'}\n"
        f"Cliente: {client or '<vazio>'}\n"
        "Resultado: AUTH_FAILED\n"
        f"Evento: {event['event_id']}"
    )
    return {
        "chat_id": chat_id,
        "text": text[:4096],
        "disable_web_page_preview": "true",
    }


class DiscordSink:
    name = "discord"

    def __init__(self, webhook_url: str, client: HttpJsonClient) -> None:
        validate_discord_webhook(webhook_url)
        self._webhook_url = webhook_url
        self._client = client

    def send(self, event: dict[str, Any]) -> None:
        self._client.post_json(self._webhook_url, build_discord_payload(event))


class TelegramSink:
    name = "telegram"

    def __init__(
        self,
        bot_token: str,
        chat_id: str,
        client: HttpJsonClient,
    ) -> None:
        validate_telegram(bot_token, chat_id)
        self._url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
        self._chat_id = chat_id
        self._client = client

    def send(self, event: dict[str, Any]) -> None:
        self._client.post_form(
            self._url,
            build_telegram_payload(event, self._chat_id),
        )


class AlertDispatcher:
    """Fila limitada para que integrações lentas nunca bloqueiem o SSH."""

    _SENTINEL = object()

    def __init__(
        self,
        sinks: list[AlertSink],
        *,
        queue_size: int,
        worker_count: int,
        error_callback: Callable[[str, BaseException], None] | None = None,
    ) -> None:
        self._sinks = sinks
        self._queue: queue.Queue[dict[str, Any] | object] = queue.Queue(
            maxsize=queue_size
        )
        self._worker_count = worker_count
        self._error_callback = error_callback
        self._threads: list[threading.Thread] = []
        self._started = False

    @property
    def enabled(self) -> bool:
        return bool(self._sinks)

    def start(self) -> None:
        if self._started or not self._sinks:
            return
        self._started = True
        for index in range(self._worker_count):
            thread = threading.Thread(
                target=self._worker,
                name=f"alert-worker-{index + 1}",
                daemon=True,
            )
            thread.start()
            self._threads.append(thread)

    def submit(self, event: dict[str, Any]) -> bool:
        if not self._sinks:
            return True
        try:
            self._queue.put_nowait(dict(event))
            return True
        except queue.Full:
            return False

    def _worker(self) -> None:
        while True:
            item = self._queue.get()
            try:
                if item is self._SENTINEL:
                    return
                if not isinstance(item, dict):
                    continue
                for sink in self._sinks:
                    try:
                        sink.send(item)
                    # Sinks implementam integrações externas e podem levantar
                    # exceções de bibliotecas diferentes. Esta é a barreira da
                    # Thread; o erro é convertido em telemetria abaixo.
                    except Exception as exc:  # noqa: BLE001
                        if self._error_callback is not None:
                            try:
                                self._error_callback(sink.name, exc)
                            except Exception as callback_error:  # noqa: BLE001
                                # A própria telemetria de erro é best-effort.
                                _ = callback_error
            finally:
                self._queue.task_done()

    def stop(self, timeout: float = 5.0) -> None:
        if not self._started:
            return
        deadline = time.monotonic() + timeout
        for _ in self._threads:
            remaining = max(0.0, deadline - time.monotonic())
            try:
                self._queue.put(self._SENTINEL, timeout=remaining)
            except queue.Full:
                break
        for thread in self._threads:
            thread.join(timeout=max(0.0, deadline - time.monotonic()))
        self._started = False
