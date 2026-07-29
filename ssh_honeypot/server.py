"""Servidor SSH de baixa interatividade com falha fechada."""

from __future__ import annotations

import socket
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import paramiko

from ssh_honeypot.config import Settings
from ssh_honeypot.events import AuthAttemptEvent, normalize_ip, system_event
from ssh_honeypot.rate_limit import PerIpConnectionLimiter

EventCallback = Callable[[dict[str, Any]], None]


class CaptureAndRejectServer(paramiko.ServerInterface):
    """Captura uma senha, devolve AUTH_FAILED e jamais concede um canal."""

    def __init__(
        self,
        *,
        source_ip: str,
        source_port: int,
        settings: Settings,
        transport: paramiko.Transport,
        event_callback: EventCallback,
        attempt_event: threading.Event,
    ) -> None:
        self.source_ip = source_ip
        self.source_port = source_port
        self.settings = settings
        self.transport = transport
        self.event_callback = event_callback
        self.attempt_event = attempt_event
        self._capture_lock = threading.Lock()
        self._captured = False

    def get_allowed_auths(self, username: str) -> str:
        return "password"

    def check_auth_none(self, username: str) -> int:
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username: str, key: paramiko.PKey) -> int:
        return paramiko.AUTH_FAILED

    def check_auth_password(self, username: str, password: str) -> int:
        """O callback nunca aceita credenciais, mesmo se o registro falhar."""

        try:
            with self._capture_lock:
                if not self._captured:
                    self._captured = True
                    event = AuthAttemptEvent.create(
                        source_ip=self.source_ip,
                        source_port=self.source_port,
                        username=username,
                        password=password,
                        client_version=self.transport.remote_version or "",
                        username_max_chars=self.settings.username_max_chars,
                        password_max_chars=self.settings.password_max_chars,
                        client_version_max_chars=self.settings.client_version_max_chars,
                    )
                    try:
                        self.event_callback(event.to_dict())
                    except Exception:  # noqa: BLE001
                        # Uma falha de disco/telemetria não muda a decisão de
                        # autenticação nem escapa para a Thread do Paramiko.
                        return paramiko.AUTH_FAILED
        finally:
            self.attempt_event.set()

        # Regra central do honeypot: nenhuma credencial autentica.
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind: str, chanid: int) -> int:
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_shell_request(self, channel: paramiko.Channel) -> bool:
        return False

    def check_channel_exec_request(
        self, channel: paramiko.Channel, command: bytes
    ) -> bool:
        return False

    def check_channel_subsystem_request(
        self, channel: paramiko.Channel, name: str
    ) -> bool:
        return False

    def check_channel_direct_tcpip_request(
        self,
        chanid: int,
        origin: tuple[str, int],
        destination: tuple[str, int],
    ) -> int:
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_port_forward_request(self, address: str, port: int) -> bool:
        return False


class HoneypotServer:
    """Aceitador TCP limitado, com cada peer isolado em um worker."""

    def __init__(
        self,
        settings: Settings,
        host_key: paramiko.PKey,
        *,
        auth_event_callback: EventCallback,
        system_event_callback: EventCallback,
    ) -> None:
        self.settings = settings
        self.host_key = host_key
        self.auth_event_callback = auth_event_callback
        self.system_event_callback = system_event_callback
        self.stop_event = threading.Event()
        self.ready_event = threading.Event()
        self.bound_port: int | None = None
        self._listener: socket.socket | None = None
        self._global_slots = threading.BoundedSemaphore(settings.max_workers)
        self._per_ip = PerIpConnectionLimiter(
            max_concurrent=settings.max_connections_per_ip,
            per_minute=settings.connections_per_minute,
            max_tracked_ips=settings.max_tracked_ips,
        )
        self._clients: set[socket.socket] = set()
        self._clients_lock = threading.Lock()

    def _open_listener(self) -> socket.socket:
        family = socket.AF_INET6 if ":" in self.settings.bind_host else socket.AF_INET
        listener = socket.socket(family, socket.SOCK_STREAM)
        try:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                try:
                    listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                except OSError:
                    pass
            listener.settimeout(1.0)
            listener.bind((self.settings.bind_host, self.settings.port))
            listener.listen(self.settings.backlog)
            self.bound_port = int(listener.getsockname()[1])
            return listener
        except Exception:
            listener.close()
            raise

    @staticmethod
    def _peer(address: tuple[Any, ...]) -> tuple[str, int]:
        raw_ip = str(address[0]) if address else "unknown"
        raw_port = int(address[1]) if len(address) > 1 else 0
        return normalize_ip(raw_ip), raw_port if 0 <= raw_port <= 65535 else 0

    @staticmethod
    def _close_socket(client: socket.socket) -> None:
        try:
            client.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            client.close()
        except OSError:
            pass

    def _register_client(self, client: socket.socket) -> None:
        with self._clients_lock:
            self._clients.add(client)

    def _unregister_client(self, client: socket.socket) -> None:
        with self._clients_lock:
            self._clients.discard(client)

    def _record_system(
        self,
        event_type: str,
        *,
        source_ip: str | None = None,
        source_port: int | None = None,
        reason: str | None = None,
        error: BaseException | None = None,
    ) -> None:
        try:
            self.system_event_callback(
                system_event(
                    event_type,
                    source_ip=source_ip,
                    source_port=source_port,
                    reason=reason,
                    error=error,
                )
            )
        except Exception:  # noqa: BLE001
            # Telemetria nunca pode derrubar o serviço de rede.
            return

    def serve_forever(self) -> None:
        executor = ThreadPoolExecutor(
            max_workers=self.settings.max_workers,
            thread_name_prefix="ssh-peer",
        )
        try:
            self._listener = self._open_listener()
            self.ready_event.set()

            while not self.stop_event.is_set():
                try:
                    client, address = self._listener.accept()
                except TimeoutError:
                    continue
                except OSError as exc:
                    if not self.stop_event.is_set():
                        self._record_system("accept_error", error=exc)
                    continue

                source_ip, source_port = self._peer(address)
                try:
                    client.settimeout(self.settings.socket_timeout)
                except OSError as exc:
                    self._record_system(
                        "socket_setup_error",
                        source_ip=source_ip,
                        source_port=source_port,
                        error=exc,
                    )
                    self._close_socket(client)
                    continue

                if not self._global_slots.acquire(blocking=False):
                    self._record_system(
                        "connection_rejected",
                        source_ip=source_ip,
                        source_port=source_port,
                        reason="global_connection_limit",
                    )
                    self._close_socket(client)
                    continue

                allowed, reason = self._per_ip.try_acquire(source_ip)
                if not allowed:
                    self._global_slots.release()
                    self._record_system(
                        "connection_rejected",
                        source_ip=source_ip,
                        source_port=source_port,
                        reason=reason,
                    )
                    self._close_socket(client)
                    continue

                self._register_client(client)
                try:
                    executor.submit(
                        self._handle_client,
                        client,
                        source_ip,
                        source_port,
                    )
                except RuntimeError as exc:
                    self._unregister_client(client)
                    self._per_ip.release(source_ip)
                    self._global_slots.release()
                    self._close_socket(client)
                    self._record_system(
                        "worker_submit_error",
                        source_ip=source_ip,
                        source_port=source_port,
                        error=exc,
                    )
        finally:
            self.ready_event.set()
            if self._listener is not None:
                self._close_socket(self._listener)
                self._listener = None
            self._close_all_clients()
            executor.shutdown(wait=True, cancel_futures=True)

    def _handle_client(
        self,
        client: socket.socket,
        source_ip: str,
        source_port: int,
    ) -> None:
        transport: paramiko.Transport | None = None
        try:
            attempt_event = threading.Event()
            negotiation_event = threading.Event()
            transport = paramiko.Transport(
                client,
                strict_kex=True,
                default_window_size=256 * 1024,
                default_max_packet_size=32 * 1024,
                disabled_algorithms={
                    "ciphers": [
                        "aes128-cbc",
                        "aes192-cbc",
                        "aes256-cbc",
                        "3des-cbc",
                    ],
                    "macs": [
                        "hmac-sha1",
                        "hmac-md5",
                        "hmac-sha1-96",
                        "hmac-md5-96",
                    ],
                },
            )
            transport.local_version = self.settings.ssh_identification
            transport.add_server_key(self.host_key)
            interface = CaptureAndRejectServer(
                source_ip=source_ip,
                source_port=source_port,
                settings=self.settings,
                transport=transport,
                event_callback=self.auth_event_callback,
                attempt_event=attempt_event,
            )

            transport.start_server(event=negotiation_event, server=interface)
            if not negotiation_event.wait(self.settings.handshake_timeout):
                self._record_system(
                    "ssh_handshake_timeout",
                    source_ip=source_ip,
                    source_port=source_port,
                )
                return
            if not transport.is_active():
                error = transport.get_exception()
                self._record_system(
                    "ssh_handshake_failed",
                    source_ip=source_ip,
                    source_port=source_port,
                    error=error if isinstance(error, BaseException) else None,
                )
                return

            if not attempt_event.wait(self.settings.auth_timeout):
                self._record_system(
                    "ssh_auth_timeout",
                    source_ip=source_ip,
                    source_port=source_port,
                )
                return

            # Dá à Thread interna do Paramiko tempo curto para transmitir o
            # pacote USERAUTH_FAILURE originado pelo retorno AUTH_FAILED.
            time.sleep(self.settings.auth_failure_grace)
        except (paramiko.SSHException, EOFError, OSError) as exc:
            self._record_system(
                "ssh_connection_error",
                source_ip=source_ip,
                source_port=source_port,
                error=exc,
            )
        except Exception as exc:  # noqa: BLE001
            # Última barreira: um peer nunca pode matar o aceitador principal.
            self._record_system(
                "ssh_worker_error",
                source_ip=source_ip,
                source_port=source_port,
                error=exc,
            )
        finally:
            if transport is not None:
                try:
                    transport.close()
                except Exception as exc:  # noqa: BLE001
                    self._record_system(
                        "ssh_transport_close_error",
                        source_ip=source_ip,
                        source_port=source_port,
                        error=exc,
                    )
            self._unregister_client(client)
            self._close_socket(client)
            self._per_ip.release(source_ip)
            self._global_slots.release()

    def _close_all_clients(self) -> None:
        with self._clients_lock:
            clients = list(self._clients)
        for client in clients:
            self._close_socket(client)

    def stop(self) -> None:
        self.stop_event.set()
        listener = self._listener
        if listener is not None:
            self._close_socket(listener)
        self._close_all_clients()
