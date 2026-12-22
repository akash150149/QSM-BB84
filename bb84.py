"""BB84 Quantum Key Distribution (QKD) simulation using Qiskit."""

from __future__ import annotations

import math
import secrets
from typing import Any

from qiskit import QuantumCircuit
from qiskit_aer import AerSimulator

from config import (
    BASIS_LABELS,
    DEFAULT_SAMPLE_FRACTION,
    LINE,
    MIN_SAMPLE_BITS,
    NUM_BITS,
    QBER_THRESHOLD,
)
from eve import EveAttack

# Shared simulator instance (creating AerSimulator repeatedly adds overhead).
_SIMULATOR = AerSimulator()


def _simulate_single_qubit(
    bit: int,
    alice_basis: int,
    bob_basis: int,
    eve: EveAttack | None,
    rng: secrets.SystemRandom,
) -> tuple[int, int | None, int | None]:
    """Prepare, optionally intercept via Eve, and measure a single BB84 qubit.

    Returns:
        (bob_bit, eve_basis, eve_bit)
    """
    if eve is not None:
        fwd_bit, fwd_basis, eve_basis, eve_bit = eve.intercept_resend(
            bit=bit,
            alice_basis=alice_basis,
            simulator=_SIMULATOR,
            rng=rng,
        )
    else:
        fwd_bit, fwd_basis, eve_basis, eve_bit = bit, alice_basis, None, None

    bob_qc = QuantumCircuit(1, 1)
    if fwd_bit == 1:
        bob_qc.x(0)
    if fwd_basis == 1:
        bob_qc.h(0)
    if bob_basis == 1:
        bob_qc.h(0)
    bob_qc.measure(0, 0)

    bob_counts = _SIMULATOR.run(bob_qc, shots=1).result().get_counts()
    bob_bit = int(next(iter(bob_counts)))
    return bob_bit, eve_basis, eve_bit


class BB84Protocol:
    """Object-oriented BB84 QKD protocol backed by Qiskit AerSimulator."""

    def __init__(
        self,
        num_key_bits: int = NUM_BITS,
        qber_threshold: float = QBER_THRESHOLD / 100.0,
        sample_fraction: float = DEFAULT_SAMPLE_FRACTION,
        min_sample_bits: int = MIN_SAMPLE_BITS,
    ) -> None:
        if num_key_bits < 1:
            raise ValueError("num_key_bits must be at least 1.")
        if not (0.0 < sample_fraction < 1.0):
            raise ValueError("sample_fraction must be between 0 and 1.")

        self.num_key_bits = num_key_bits
        self.qber_threshold = qber_threshold
        self.sample_fraction = sample_fraction
        self.min_sample_bits = min_sample_bits
        self.reset()

    def reset(self) -> None:
        self.alice_bits: list[int] = []
        self.alice_bases: list[int] = []
        self.bob_bits: list[int] = []
        self.bob_bases: list[int] = []
        self.matching: list[bool] = []
        self.alice_sifted: list[int] = []
        self.bob_sifted: list[int] = []
        self.alice_key: list[int] = []
        self.bob_key: list[int] = []
        self.trace: list[dict[str, Any]] = []
        self.raw_qubits_sent: int = 0
        self.sifted_count: int = 0
        self.sample_size: int = 0
        self.mismatches: int = 0
        self.qber: float = 0.0
        self.accuracy: float = 100.0
        self.eve_present: bool = False
        self.eve_detected: bool = False
        self.eve_detection_rate: float = 0.0
        self.eve_attack_status: str = "No eavesdropper active."
        self.eve_stats: dict[str, Any] = {}

    def is_secure(self) -> bool:
        return self.qber <= self.qber_threshold

    def security_message(self) -> str:
        if self.is_secure():
            return "Secure Communication"
        return "Possible Eavesdropping Detected"

    def run_protocol(self, eve: EveAttack | None = None) -> dict[str, Any]:
        """Run the full BB84 protocol with optional Eve intercept-resend."""
        self.reset()
        self.eve_present = eve is not None
        if eve is not None:
            eve.reset()

        rng = secrets.SystemRandom()

        # We need num_key_bits after sifting (~50%) and sacrificing sample bits.
        target_sifted = max(
            math.ceil(self.num_key_bits / (1.0 - self.sample_fraction)),
            self.num_key_bits + self.min_sample_bits,
        )

        while len(self.alice_sifted) < target_sifted:
            self.raw_qubits_sent += 1
            a_bit = rng.randint(0, 1)
            a_basis = rng.randint(0, 1)
            b_basis = rng.randint(0, 1)

            b_bit, e_basis, e_bit = _simulate_single_qubit(
                bit=a_bit,
                alice_basis=a_basis,
                bob_basis=b_basis,
                eve=eve,
                rng=rng,
            )

            self.alice_bits.append(a_bit)
            self.alice_bases.append(a_basis)
            self.bob_bases.append(b_basis)
            self.bob_bits.append(b_bit)

            basis_match = a_basis == b_basis
            self.matching.append(basis_match)
            if basis_match:
                self.alice_sifted.append(a_bit)
                self.bob_sifted.append(b_bit)

            if len(self.trace) < 16:
                self.trace.append(
                    {
                        "Qubit": self.raw_qubits_sent,
                        "Alice Bit": a_bit,
                        "Alice Basis": BASIS_LABELS[a_basis],
                        "Eve Basis": (
                            BASIS_LABELS[e_basis] if e_basis is not None else "—"
                        ),
                        "Eve Bit": e_bit if e_bit is not None else "—",
                        "Bob Basis": BASIS_LABELS[b_basis],
                        "Bob Bit": b_bit,
                        "Basis Match": "Yes" if basis_match else "No",
                        "Error": (
                            "YES"
                            if basis_match and a_bit != b_bit
                            else ("No" if basis_match else "—")
                        ),
                    }
                )

        # Publicly compare a random sample of sifted bits to estimate QBER.
        self.sifted_count = len(self.alice_sifted)
        sample_size = max(
            self.min_sample_bits,
            math.ceil(self.sifted_count * self.sample_fraction),
        )
        self.sample_size = min(sample_size, self.sifted_count - self.num_key_bits)

        indices = list(range(self.sifted_count))
        sample_indices = set(rng.sample(indices, self.sample_size))

        self.mismatches = sum(
            1 for i in sample_indices if self.alice_sifted[i] != self.bob_sifted[i]
        )
        self.qber = (
            self.mismatches / self.sample_size if self.sample_size > 0 else 0.0
        )
        self.accuracy = max(0.0, 100.0 - self.qber * 100.0)
        self.eve_detected = not self.is_secure()

        if eve is not None:
            self.eve_stats = eve.get_statistics()
            self.eve_detection_rate = float(eve.last_detection_rate)
            self.eve_attack_status = eve.attack_summary()

        if self.eve_detected:
            self.alice_key = []
            self.bob_key = []
        else:
            # Discard revealed sample bits and keep the remaining secret bits.
            self.alice_key = [
                self.alice_sifted[i] for i in indices if i not in sample_indices
            ][: self.num_key_bits]
            self.bob_key = [
                self.bob_sifted[i] for i in indices if i not in sample_indices
            ][: self.num_key_bits]

        return self.to_result_dict()

    def get_statistics(self) -> dict[str, Any]:
        return {
            "Raw Qubits Sent": self.raw_qubits_sent,
            "Matching Bases": self.sifted_count,
            "Sample Bits Checked": self.sample_size,
            "Secret Key Length": len(self.alice_key),
            "QBER": round(self.qber * 100.0, 2),
            "Accuracy": round(self.accuracy, 2),
            "Security": self.security_message(),
        }

    def to_result_dict(self) -> dict[str, Any]:
        """Return a flat dictionary compatible with the Streamlit app & tests."""
        return {
            "eve_present": self.eve_present,
            "eve_detected": self.eve_detected,
            "qber": self.qber,
            "qber_threshold": self.qber_threshold,
            "accuracy": self.accuracy,
            "raw_qubits_sent": self.raw_qubits_sent,
            "sifted_bits": self.sifted_count,
            "sample_bits_checked": self.sample_size,
            "sample_mismatches": self.mismatches,
            "final_key_bits": len(self.alice_key),
            "alice_key": self.alice_key,
            "bob_key": self.bob_key,
            "eve_detection_rate": self.eve_detection_rate,
            "eve_attack_status": self.eve_attack_status,
            "eve_stats": self.eve_stats,
            "trace": self.trace,
        }

    def display_data(self, limit: int = 24) -> None:
        print("\n" + LINE)
        print("BB84 QUANTUM KEY DISTRIBUTION".center(70))
        print(LINE)
        print(f"\nFirst {min(limit, len(self.alice_bits))} qubits:")
        print(f"Alice Bits  : {self.alice_bits[:limit]}")
        print(f"Alice Bases : {[BASIS_LABELS[b][0] for b in self.alice_bases[:limit]]}")
        print(f"Bob Bases   : {[BASIS_LABELS[b][0] for b in self.bob_bases[:limit]]}")
        print(f"Bob Bits    : {self.bob_bits[:limit]}")
        print(f"Match       : {['Y' if m else '.' for m in self.matching[:limit]]}")

    def print_report(self) -> None:
        stats = self.get_statistics()
        print("\n" + LINE)
        print("FINAL REPORT".center(70))
        print(LINE)
        print(f"Raw Qubits Sent        : {stats['Raw Qubits Sent']}")
        print(f"Matching Bases         : {stats['Matching Bases']}")
        print(f"Sample Bits Checked    : {stats['Sample Bits Checked']}")
        print(f"Secret Key Length      : {stats['Secret Key Length']}")
        print(f"Measurement Accuracy   : {stats['Accuracy']} %")
        print(f"Quantum Bit Error Rate : {stats['QBER']} %")
        print(f"Security Status        : {stats['Security']}")
        print(LINE)

    def __str__(self) -> str:
        return (
            f"BB84Protocol("
            f"key_bits={self.num_key_bits}, "
            f"QBER={self.qber * 100:.2f}%, "
            f"Accuracy={self.accuracy:.2f}%)"
        )


def run_bb84(
    num_key_bits: int,
    eve_present: bool = False,
    qber_threshold: float = QBER_THRESHOLD / 100.0,
    sample_fraction: float = DEFAULT_SAMPLE_FRACTION,
    min_sample_bits: int = MIN_SAMPLE_BITS,
    intercept_rate: float = 1.0,
) -> dict[str, Any]:
    """Run the BB84 QKD protocol to generate a shared secret key."""
    eve = EveAttack(intercept_rate=intercept_rate) if eve_present else None
    protocol = BB84Protocol(
        num_key_bits=num_key_bits,
        qber_threshold=qber_threshold,
        sample_fraction=sample_fraction,
        min_sample_bits=min_sample_bits,
    )
    return protocol.run_protocol(eve=eve)
