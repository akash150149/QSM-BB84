"""Eve Intercept-Resend attack simulation using Qiskit."""

from __future__ import annotations

import secrets
from typing import Any

from qiskit import QuantumCircuit
from qiskit_aer import AerSimulator


class EveAttack:
    """Simulates Eve's intercept-resend attack on a BB84 quantum channel."""

    def __init__(self, intercept_rate: float = 1.0) -> None:
        if not (0.0 <= intercept_rate <= 1.0):
            raise ValueError("intercept_rate must be between 0.0 and 1.0.")
        self.intercept_rate = intercept_rate
        self.reset()

    def reset(self) -> None:
        self.last_bits: list[int | None] = []
        self.last_bases: list[int | None] = []
        self.total_seen: int = 0
        self.intercepted_count: int = 0
        self.disturbed_count: int = 0
        self.last_detection_rate: float = 0.0

    def intercept_resend(
        self,
        bit: int,
        alice_basis: int,
        simulator: AerSimulator,
        rng: secrets.SystemRandom,
    ) -> tuple[int, int, int | None, int | None]:
        """Optionally intercept a qubit, measure in a random basis, and resend.

        Returns:
            (forwarded_bit, forwarded_basis, eve_basis, eve_bit)
        """
        self.total_seen += 1

        if rng.random() >= self.intercept_rate:
            self.last_bits.append(None)
            self.last_bases.append(None)
            self._update_rate()
            return bit, alice_basis, None, None

        eve_basis = rng.randint(0, 1)
        eve_qc = QuantumCircuit(1, 1)
        if bit == 1:
            eve_qc.x(0)
        if alice_basis == 1:
            eve_qc.h(0)
        if eve_basis == 1:
            eve_qc.h(0)
        eve_qc.measure(0, 0)

        counts = simulator.run(eve_qc, shots=1).result().get_counts()
        eve_bit = int(next(iter(counts)))

        self.intercepted_count += 1
        if eve_bit != bit:
            self.disturbed_count += 1

        self.last_bits.append(eve_bit)
        self.last_bases.append(eve_basis)
        self._update_rate()

        return eve_bit, eve_basis, eve_basis, eve_bit

    def _update_rate(self) -> None:
        if self.total_seen == 0:
            self.last_detection_rate = 0.0
        else:
            self.last_detection_rate = (
                self.disturbed_count / self.total_seen
            ) * 100.0

    def attack_summary(self) -> str:
        if self.last_detection_rate < 5.0:
            return "No significant attack detected."
        if self.last_detection_rate < 15.0:
            return "Suspicious activity detected."
        return "High probability of eavesdropping."

    def get_statistics(self) -> dict[str, Any]:
        return {
            "Intercept Rate": round(self.intercept_rate * 100.0, 2),
            "Intercepted Qubits": self.intercepted_count,
            "Disturbed Qubits": self.disturbed_count,
            "Detection Rate": round(self.last_detection_rate, 2),
            "Attack Status": self.attack_summary(),
        }
