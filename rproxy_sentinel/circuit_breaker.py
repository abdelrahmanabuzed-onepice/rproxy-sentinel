"""3-state Circuit Breaker implementation (CLOSED -> OPEN -> HALF_OPEN)."""

from __future__ import annotations

import time
from enum import Enum
from typing import Callable, Optional

from .config import CircuitBreakerConfig


class CircuitState(str, Enum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


class CircuitBreaker:
    """Tracks consecutive upstream failures and enforces cooldown recovery."""

    def __init__(
        self,
        config: Optional[CircuitBreakerConfig] = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.config = config or CircuitBreakerConfig()
        self._clock = clock
        self._state: CircuitState = CircuitState.CLOSED
        self._consecutive_failures: int = 0
        self._consecutive_successes: int = 0
        self._opened_at: Optional[float] = None
        self._half_open_in_flight: int = 0

    def _maybe_decay_to_half_open(self) -> None:
        if self._state is CircuitState.OPEN and self._opened_at is not None:
            elapsed = self._clock() - self._opened_at
            if elapsed >= self.config.recovery_timeout:
                self._state = CircuitState.HALF_OPEN
                self._consecutive_successes = 0
                self._half_open_in_flight = 0

    @property
    def state(self) -> CircuitState:
        """Current circuit breaker state after evaluating cooldown decay."""
        self._maybe_decay_to_half_open()
        return self._state

    @property
    def consecutive_failures(self) -> int:
        return self._consecutive_failures

    @property
    def consecutive_successes(self) -> int:
        return self._consecutive_successes

    @property
    def half_open_in_flight(self) -> int:
        return self._half_open_in_flight

    def try_acquire(self) -> Optional[CircuitState]:
        """Attempt to acquire permission to route a request through this circuit.

        Returns the state under which the call was admitted (CLOSED or HALF_OPEN),
        or None if the circuit is OPEN or HALF_OPEN probe capacity is exhausted.
        """
        current = self.state
        if current is CircuitState.CLOSED:
            return CircuitState.CLOSED
        if current is CircuitState.OPEN:
            return None
        # HALF_OPEN
        if self._half_open_in_flight < self.config.half_open_max_calls:
            self._half_open_in_flight += 1
            return CircuitState.HALF_OPEN
        return None

    def release(self, acquired_state: Optional[CircuitState]) -> None:
        """Release an acquired HALF_OPEN slot without recording success or failure (e.g. cancellation)."""
        if acquired_state is CircuitState.HALF_OPEN and self._half_open_in_flight > 0:
            self._half_open_in_flight -= 1

    def record_success(self, acquired_state: Optional[CircuitState] = None) -> CircuitState:
        """Record a successful upstream interaction and update state."""
        if acquired_state is CircuitState.HALF_OPEN and self._half_open_in_flight > 0:
            self._half_open_in_flight -= 1

        current = self.state
        if current is CircuitState.HALF_OPEN:
            self._consecutive_successes += 1
            if self._consecutive_successes >= self.config.success_threshold:
                self._state = CircuitState.CLOSED
                self._consecutive_failures = 0
                self._consecutive_successes = 0
                self._opened_at = None
        elif current is CircuitState.CLOSED:
            self._consecutive_failures = 0

        return self._state

    def record_failure(self, acquired_state: Optional[CircuitState] = None) -> CircuitState:
        """Record a failed upstream interaction and trip to OPEN if threshold reached."""
        if acquired_state is CircuitState.HALF_OPEN and self._half_open_in_flight > 0:
            self._half_open_in_flight -= 1

        current = self.state
        self._consecutive_failures += 1

        if current is CircuitState.HALF_OPEN:
            self._state = CircuitState.OPEN
            self._opened_at = self._clock()
            self._consecutive_successes = 0
        elif current is CircuitState.CLOSED:
            if self._consecutive_failures >= self.config.failure_threshold:
                self._state = CircuitState.OPEN
                self._opened_at = self._clock()
                self._consecutive_successes = 0

        return self._state
