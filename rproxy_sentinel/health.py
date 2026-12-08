"""Active background TCP health-check prober."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import random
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
        self._stop_event: Optional[asyncio.Event] = None
        self._task: Optional[asyncio.Task[None]] = None

    def start(self) -> None:
        if not self._config.enabled:
            return
        if self._task is not None and not self._task.done():
            return
        self._stop_event = asyncio.Event()
        self._task = asyncio.create_task(self._run_loop(), name="rproxy-health-checker")

    async def stop(self) -> None:
        if self._stop_event is not None:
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
        started = time.perf_counter()
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(backend.host, backend.port),
                timeout=self._config.timeout_seconds,
            )
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            now_mono = time.monotonic()
            backend.record_connect_latency(elapsed_ms)
            backend.last_checked_at = time.time()
            backend.last_checked_monotonic = now_mono
            backend.last_success_monotonic = now_mono
            backend.consecutive_health_failures = 0
            backend.consecutive_health_successes += 1

            if backend.consecutive_health_successes >= self._config.healthy_threshold:
                backend.last_error = None
                if not backend.healthy:
                    backend.healthy = True
                    logger.info(
                        "Backend %s (%s:%d) recovered and marked healthy (%.2f ms)",
                        backend.display_label(self._redact_public_ips),
                        host_label,
                        backend.port,
                        elapsed_ms,
                    )
        except asyncio.CancelledError:
            raise
        except (OSError, asyncio.TimeoutError) as exc:
            backend.last_checked_at = time.time()
            backend.last_checked_monotonic = time.monotonic()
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
                except Exception as close_exc:
                    logger.debug(
                        "Health probe writer close ignored: %s",
                        redact_text(str(close_exc), redact=self._redact_public_ips),
                    )

    def _jittered_interval(self) -> float:
        """Apply bounded deterministic-seeded jitter when interval >= 0.5s to prevent thundering herds."""
        base = float(self._config.interval_seconds)
        if base < 0.5:
            return base
        return max(0.25, base * (0.9 + 0.2 * random.random()))

    def _startup_stagger_offset(self) -> float:
        """Compute small deterministic startup delay derived from backend identities."""
        base = float(self._config.interval_seconds)
        if base < 0.5 or not self._backends:
            return 0.0
        identity = "|".join(f"{b.host}:{b.port}" for b in self._backends).encode("utf-8")
        digest = hashlib.sha256(identity).digest()
        ratio = int.from_bytes(digest[:2], "big") / 65535.0
        return round(min(1.5, base * 0.25) * ratio, 3)

    async def _run_loop(self) -> None:
        if self._stop_event is None:
            self._stop_event = asyncio.Event()
        try:
            stagger = self._startup_stagger_offset()
            if stagger > 0:
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=stagger)
                    return
                except asyncio.TimeoutError:
                    pass
            while not self._stop_event.is_set():
                await self.probe_once()
                try:
                    await asyncio.wait_for(
                        self._stop_event.wait(),
                        timeout=self._jittered_interval(),
                    )
                except asyncio.TimeoutError:
                    continue
        except asyncio.CancelledError:
            raise
