"""Unit tests for the 3-state Circuit Breaker."""

from __future__ import annotations

from rproxy_sentinel.circuit_breaker import CircuitBreaker, CircuitState
from rproxy_sentinel.config import CircuitBreakerConfig


class FakeClock:
    def __init__(self, initial: float = 100.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def test_circuit_breaker_closed_to_open_to_half_open_to_closed() -> None:
    clock = FakeClock()
    cb = CircuitBreaker(
        config=CircuitBreakerConfig(
            failure_threshold=3,
            recovery_timeout=5.0,
            half_open_max_calls=1,
            success_threshold=2,
        ),
        clock=clock,
    )

    assert cb.state is CircuitState.CLOSED

    # 2 failures -> still CLOSED; then 1 success resets consecutive failures
    s1 = cb.try_acquire()
    assert s1 is CircuitState.CLOSED
    cb.record_failure(s1)
    assert cb.state is CircuitState.CLOSED

    s2 = cb.try_acquire()
    cb.record_failure(s2)
    assert cb.consecutive_failures == 2
    assert cb.state is CircuitState.CLOSED

    s_ok = cb.try_acquire()
    cb.record_success(s_ok)
    assert cb.consecutive_failures == 0
    assert cb.state is CircuitState.CLOSED

    # 3 consecutive failures -> trips to OPEN
    for _ in range(3):
        st = cb.try_acquire()
        assert st is CircuitState.CLOSED
        cb.record_failure(st)

    assert cb.state is CircuitState.OPEN
    assert cb.try_acquire() is None

    # Before cooldown completes, remains OPEN
    clock.advance(4.9)
    assert cb.state is CircuitState.OPEN
    assert cb.try_acquire() is None

    # After cooldown decays -> HALF_OPEN
    clock.advance(0.2)
    assert cb.state is CircuitState.HALF_OPEN

    # Bounded concurrency in HALF_OPEN
    probe1 = cb.try_acquire()
    assert probe1 is CircuitState.HALF_OPEN
    assert cb.try_acquire() is None  # max_calls=1 reached

    # First success keeps it HALF_OPEN because success_threshold=2
    cb.record_success(probe1)
    assert cb.state is CircuitState.HALF_OPEN

    probe2 = cb.try_acquire()
    assert probe2 is CircuitState.HALF_OPEN
    cb.record_success(probe2)
    assert cb.state is CircuitState.CLOSED
    assert cb.consecutive_failures == 0


def test_circuit_breaker_half_open_failure_reopens_and_release() -> None:
    clock = FakeClock()
    cb = CircuitBreaker(
        config=CircuitBreakerConfig(
            failure_threshold=1,
            recovery_timeout=2.0,
            half_open_max_calls=1,
            success_threshold=1,
        ),
        clock=clock,
    )

    st = cb.try_acquire()
    cb.record_failure(st)
    assert cb.state is CircuitState.OPEN

    clock.advance(2.0)
    assert cb.state is CircuitState.HALF_OPEN

    # Cancellation via release() should free the probe slot without tripping OPEN
    probe = cb.try_acquire()
    assert probe is CircuitState.HALF_OPEN
    assert cb.try_acquire() is None
    cb.release(probe)
    assert cb.state is CircuitState.HALF_OPEN
    assert cb.half_open_in_flight == 0

    # Failure in HALF_OPEN immediately trips back to OPEN
    probe2 = cb.try_acquire()
    assert probe2 is CircuitState.HALF_OPEN
    cb.record_failure(probe2)
    assert cb.state is CircuitState.OPEN
    assert cb.try_acquire() is None

    clock.advance(2.0)
    assert cb.state is CircuitState.HALF_OPEN
    probe3 = cb.try_acquire()
    cb.record_success(probe3)
    assert cb.state is CircuitState.CLOSED
