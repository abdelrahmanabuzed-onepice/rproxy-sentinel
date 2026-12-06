"""Unit tests for LoadBalancer strategies."""

from __future__ import annotations

import time
from typing import List

from rproxy_sentinel.balancer import LoadBalancer
from rproxy_sentinel.circuit_breaker import CircuitBreaker, CircuitState
from rproxy_sentinel.config import BackendConfig, CircuitBreakerConfig, HealthCheckConfig
from rproxy_sentinel.health import HealthChecker
from rproxy_sentinel.metrics import BackendState, FixedWindowRateTracker


def _make_backends(count: int, failure_threshold: int = 2) -> List[BackendState]:
    cb_cfg = CircuitBreakerConfig(failure_threshold=failure_threshold, recovery_timeout=10.0)
    return [
        BackendState(
            index=i,
            config=BackendConfig(host="127.0.0.1", port=9001 + i, name=f"b-{i}"),
            circuit_breaker=CircuitBreaker(cb_cfg),
        )
        for i in range(count)
    ]


def test_round_robin_skips_unhealthy_and_excluded() -> None:
    backends = _make_backends(3)
    lb = LoadBalancer(backends, strategy="round_robin")

    picks = [lb.select()[0].index for _ in range(6)]
    assert picks == [0, 1, 2, 0, 1, 2]

    # Mark backend 1 unhealthy
    backends[1].healthy = False
    picks_unhealthy = [lb.select()[0].index for _ in range(4)]
    assert picks_unhealthy == [0, 2, 0, 2]

    # Exclude backend 0 during failover
    sel = lb.select(exclude={0})
    assert sel is not None
    assert sel[0].index == 2

    # All excluded -> None
    assert lb.select(exclude={0, 1, 2}) is None


def test_least_connections_routes_to_lowest_active() -> None:
    backends = _make_backends(3)
    lb = LoadBalancer(backends, strategy="least_connections")

    backends[0].active_connections = 5
    backends[1].active_connections = 1
    backends[2].active_connections = 3

    sel = lb.select()
    assert sel is not None
    assert sel[0].index == 1

    # Tie breaking uses total_connections then index
    backends[1].active_connections = 2
    backends[1].total_connections = 10
    backends[2].active_connections = 2
    backends[2].total_connections = 3
    sel2 = lb.select()
    assert sel2 is not None
    assert sel2[0].index == 2

    # Open circuit on backend 2 -> falls back to backend 1
    for _ in range(2):
        st = backends[2].circuit_breaker.try_acquire()
        backends[2].circuit_breaker.record_failure(st)
    assert backends[2].circuit_breaker.state is CircuitState.OPEN

    sel3 = lb.select()
    assert sel3 is not None
    assert sel3[0].index == 1


def test_stale_backends_deprioritized_without_starvation_and_rate_buckets() -> None:
    backends = _make_backends(2)
    now = time.monotonic()
    for b in backends:
        b.health_check_interval_seconds = 1.0
    backends[0].last_checked_monotonic = now - 60.0  # stale (threshold >= 15s)
    backends[1].last_checked_monotonic = now         # fresh

    lb_lc = LoadBalancer(backends, strategy="least_connections")
    backends[1].active_connections = 5
    backends[0].active_connections = 0
    # Fresh backend must win over stale zero-connection backend
    sel_fresh = lb_lc.select()
    assert sel_fresh is not None and sel_fresh[0].index == 1
    backends[1].circuit_breaker.release(sel_fresh[1])

    # Fallback still selects stale healthy node if fresh target is excluded
    sel_fallback = lb_lc.select(exclude={1})
    assert sel_fallback is not None and sel_fallback[0].index == 0
    backends[0].circuit_breaker.release(sel_fallback[1])

    # O(1) monotonic sliding-window tracker counts and expires buckets accurately
    tracker = FixedWindowRateTracker(bucket_seconds=5.0, bucket_count=12)
    tracker.record_rejected(now=100.0)
    tracker.record_rejected(now=102.0)
    tracker.record_error(now=103.0)
    st1 = tracker.stats(now=110.0)
    assert st1["recent_rejected"] == 2
    assert st1["recent_errors"] == 1
    st_expired = tracker.stats(now=170.0)
    assert st_expired["recent_rejected"] == 0
    assert st_expired["recent_errors"] == 0

    hc = HealthChecker(backends, HealthCheckConfig(enabled=True, interval_seconds=5.0))
    assert 0.0 <= hc._startup_stagger_offset() <= 1.5
    assert 4.4 <= hc._jittered_interval() <= 6.1
