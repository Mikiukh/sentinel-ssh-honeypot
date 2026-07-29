"""Limites globais e por IP para reduzir DoS de conexão simples."""

from __future__ import annotations

import threading
import time
from collections import deque


class PerIpConnectionLimiter:
    def __init__(
        self,
        *,
        max_concurrent: int,
        per_minute: int,
        max_tracked_ips: int,
    ) -> None:
        self.max_concurrent = max_concurrent
        self.per_minute = per_minute
        self.max_tracked_ips = max_tracked_ips
        self._active: dict[str, int] = {}
        self._history: dict[str, deque[float]] = {}
        self._last_seen: dict[str, float] = {}
        self._lock = threading.Lock()
        self._operations = 0

    def try_acquire(self, ip: str) -> tuple[bool, str]:
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            self._operations += 1
            history = self._history.setdefault(ip, deque())
            while history and history[0] < cutoff:
                history.popleft()

            if self._active.get(ip, 0) >= self.max_concurrent:
                return False, "per_ip_concurrent_limit"
            if len(history) >= self.per_minute:
                return False, "per_ip_rate_limit"

            history.append(now)
            self._active[ip] = self._active.get(ip, 0) + 1
            self._last_seen[ip] = now

            if self._operations % 128 == 0:
                self._prune(cutoff)
            return True, "accepted"

    def release(self, ip: str) -> None:
        with self._lock:
            active = self._active.get(ip, 0)
            if active <= 1:
                self._active.pop(ip, None)
            else:
                self._active[ip] = active - 1

    def _prune(self, cutoff: float) -> None:
        for ip, history in list(self._history.items()):
            while history and history[0] < cutoff:
                history.popleft()
            if not history and self._active.get(ip, 0) == 0:
                self._history.pop(ip, None)
                self._last_seen.pop(ip, None)

        excess = len(self._history) - self.max_tracked_ips
        if excess <= 0:
            return
        candidates = sorted(
            (
                (last_seen, ip)
                for ip, last_seen in self._last_seen.items()
                if self._active.get(ip, 0) == 0
            )
        )
        for _, ip in candidates[:excess]:
            self._history.pop(ip, None)
            self._last_seen.pop(ip, None)
