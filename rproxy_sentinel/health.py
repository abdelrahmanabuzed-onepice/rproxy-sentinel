"""Active background TCP health-check prober."""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Optional, Sequence

from .config import HealthCheckConfig
from .metrics import BackendState
from .redaction import format_host, redact_text

logger = logging.getLogger("rproxy_sentinel.health")


class HealthChecker:
    """Periodically verifies upstream TCP reachability for all backends."""

    def __init__(
        self,
        backends: Sequence[BackendState],
        config: HealthCheckConfig,
        redact_public_ips: bool = True,
    ) -> None:
        self._backends = list(backends)
        self._config = config
        self._redact_public_ips = redact_public_ips
        self._stop_event = asyncio.Event()
        self._task: Optional[asyncio.Task[None]] = None

    def start(self) -> None:
        if not self._config.enabled:
            return
        if self._task is not None and not self._task.done():
            return
        self._stop_event.clear()
        self._task = asyncio.create_task(self._run_loop(), name="rproxy-health-checker")

    async def stop(self) -> None:
        self._stop_event.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    async def probe_once(self) -> None:
        """Probe all configured backends once concurrently."""
        await asyncio.gather(
            *(self._probe_backend(backend) for backend in self._backends),
            return_exceptions=True,
        )

    async def _probe_backend(self, backend: BackendState) -> None:
        host_label = format_host(backend.host, redact=self._redact_public_ips)
        writer: Optional[asyncio.StreamWriter] = None
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(backend.host, backend.port),
                timeout=self._config.timeout_seconds,
            )
            backend.last_checked_at = time.time()
            backend.consecutive_health_failures = 0
            backend.consecutive_health_successes += 1

            if not backend.healthy and backend.consecutive_health_successes >= self._config.healthy_threshold:
                backend.healthy = True
                logger.info(
                    "Backend %s (%s:%d) recovered and marked healthy",
                    backend.display_label(self._redact_public_ips),
                    host_label,
                    backend.port,
                )
        except asyncio.CancelledError:
            raise
        except (OSError, asyncio.TimeoutError) as exc:
            backend.last_checked_at = time.time()
            backend.consecutive_health_successes = 0
            backend.consecutive_health_failures += 1
            err_msg = redact_text(str(exc) or exc.__class__.__name__, redact=self._redact_public_ips)
            backend.last_error = err_msg

            if backend.healthy and backend.consecutive_health_failures >= self._config.unhealthy_threshold:
                backend.healthy = False
                logger.warning(
                    "Backend %s (%s:%d) marked unhealthy after %d failed probes: %s",
                    backend.display_label(self._redact_public_ips),
                    host_label,
                    backend.port,
                    backend.consecutive_health_failures,
                    err_msg,
                )
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

    async def _run_loop(self) -> None:
        try:
            while not self._stop_event.is_set():
                await self.probe_once()
                try:
                    await asyncio.wait_for(
                        self._stop_event.wait(),
                        timeout=self._config.interval_seconds,
                    )
                except asyncio.TimeoutError:
                    continue
        except asyncio.CancelledError:
            raise
