"""Provider circuit breaker shared by tool execution and LLM routing."""

import time
from collections.abc import Callable
from dataclasses import dataclass
from threading import Lock


@dataclass
class _Circuit:
    failures: int = 0
    open_until: float | None = None
    probing: bool = False
    generation: int = 0


@dataclass(frozen=True)
class CircuitPermit:
    """Admission to run a provider operation in one circuit generation."""

    provider: str
    generation: int
    probe: bool


class ProviderCircuitBreaker:
    """Count terminal failures and admit one half-open probe after cooldown."""

    def __init__(
        self,
        *,
        failure_threshold: int,
        cooldown_s: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if failure_threshold < 1 or cooldown_s < 0:
            raise ValueError("Invalid circuit breaker limits")
        self._threshold = failure_threshold
        self._cooldown = cooldown_s
        self._clock = clock
        self._circuits: dict[str, _Circuit] = {}
        self._lock = Lock()

    def acquire(self, provider: str) -> CircuitPermit | None:
        """Admit a closed operation or one half-open probe."""
        with self._lock:
            circuit = self._circuits.setdefault(provider, _Circuit())
            probe = circuit.open_until is not None
            if circuit.open_until is not None:
                if self._clock() < circuit.open_until or circuit.probing:
                    return None
                circuit.probing = True
            return CircuitPermit(provider, circuit.generation, probe)

    def finish(self, permit: CircuitPermit, *, failed: bool) -> bool:
        """Record an outcome and return whether it opened or reopened the circuit."""
        with self._lock:
            circuit = self._circuits[permit.provider]
            if circuit.generation != permit.generation:
                return False
            circuit.probing = False
            if not failed:
                circuit.failures = 0
                circuit.open_until = None
                return False
            circuit.failures += 1
            if permit.probe or circuit.failures >= self._threshold:
                circuit.open_until = self._clock() + self._cooldown
                circuit.generation += 1
                return True
            return False

    def release(self, permit: CircuitPermit) -> None:
        """Release a cancelled or inconclusive probe without changing provider health."""
        if permit.probe:
            with self._lock:
                circuit = self._circuits[permit.provider]
                if circuit.generation == permit.generation:
                    circuit.probing = False
