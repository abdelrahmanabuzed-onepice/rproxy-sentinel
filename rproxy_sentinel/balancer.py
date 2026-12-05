"""Load balancing strategies (round_robin, least_connections) with circuit-breaker awareness."""

from __future__ import annotations

from typing import Optional, Sequence, Set, Tuple

from .circuit_breaker import CircuitState
from .config import VALID_STRATEGIES
from .metrics import BackendState


class LoadBalancer:
    """Selects healthy, circuit-admitted upstream backends."""

    def __init__(self, backends: Sequence[BackendState], strategy: str = "round_robin") -> None:
        if strategy not in VALID_STRATEGIES:
            raise ValueError(f"Unsupported strategy {strategy!r}; expected one of {VALID_STRATEGIES}")
        if not backends:
            raise ValueError("LoadBalancer requires at least one backend")
        self._backends = list(backends)
        self._strategy = strategy
        self._rr_cursor = 0

    @property
    def strategy(self) -> str:
        return self._strategy

    def select(
        self,
        exclude: Optional[Set[int]] = None,
    ) -> Optional[Tuple[BackendState, CircuitState]]:
        """Select the next eligible backend and acquire a circuit-breaker slot.

        Returns (backend, acquired_circuit_state) or None if no backend is available.
        """
        excluded = exclude or set()
        total = len(self._backends)

        if self._strategy == "round_robin":
            for offset in range(total):
                idx = (self._rr_cursor + offset) % total
                if idx in excluded:
                    continue
                backend = self._backends[idx]
                if not backend.healthy:
                    continue
                acquired = backend.circuit_breaker.try_acquire()
                if acquired is not None:
                    self._rr_cursor = (idx + 1) % total
                    return backend, acquired
            return None

        # least_connections
        candidates = [
            b
            for b in self._backends
            if b.index not in excluded and b.healthy
        ]
        candidates.sort(key=lambda b: (b.active_connections, b.total_connections, b.index))
        for backend in candidates:
            acquired = backend.circuit_breaker.try_acquire()
            if acquired is not None:
                return backend, acquired
        return None
