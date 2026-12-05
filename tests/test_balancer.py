"""Unit tests for LoadBalancer strategies."""

from __future__ import annotations

from typing import List

from rproxy_sentinel.balancer import LoadBalancer
from rproxy_sentinel.circuit_breaker import CircuitBreaker, CircuitState
from rproxy_sentinel.config import BackendConfig, CircuitBreakerConfig
from rproxy_sentinel.metrics import BackendState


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
