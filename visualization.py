"""Matplotlib visualization helpers for BB84 security analysis."""

from __future__ import annotations

import os
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from config import (
    ACCURACY_FILE,
    ATTACK_FILE,
    KEY_FILE,
    OUTPUT_FOLDER,
    QBER_FILE,
    QBER_THRESHOLD,
)


class Visualizer:
    """Generates and saves BB84 analysis graphs into the output folder."""

    def __init__(self, output_dir: str = OUTPUT_FOLDER) -> None:
        self.output_dir = output_dir
        os.makedirs(self.output_dir, exist_ok=True)

    def plot_accuracy(self, accuracy: float) -> str:
        path = os.path.join(self.output_dir, ACCURACY_FILE)
        fig, ax = plt.subplots(figsize=(7, 4.5))
        ax.bar(
            ["Correct", "Incorrect"],
            [accuracy, max(0.0, 100.0 - accuracy)],
            color=["#2e9e5b", "#d64545"],
        )
        ax.set_ylim(0, 100)
        ax.set_ylabel("Percentage (%)")
        ax.set_title("Measurement Accuracy (Checked Sample)")
        fig.tight_layout()
        fig.savefig(path, dpi=120)
        plt.close(fig)
        return path

    def plot_qber(
        self,
        qber_pct: float,
        threshold_pct: float = QBER_THRESHOLD,
    ) -> str:
        path = os.path.join(self.output_dir, QBER_FILE)
        fig, ax = plt.subplots(figsize=(7, 4.5))
        measured_color = "#d64545" if qber_pct > threshold_pct else "#2e9e5b"
        ax.bar(
            ["Measured QBER", "Security Threshold"],
            [qber_pct, threshold_pct],
            color=[measured_color, "#3b82f6"],
        )
        ax.set_ylim(0, max(35.0, qber_pct * 1.25, threshold_pct * 1.4))
        ax.set_ylabel("Percentage (%)")
        ax.set_title("Quantum Bit Error Rate (QBER)")
        fig.tight_layout()
        fig.savefig(path, dpi=120)
        plt.close(fig)
        return path

    def plot_secret_key(
        self,
        raw_qubits: int,
        sifted_bits: int,
        final_key_length: int,
    ) -> str:
        path = os.path.join(self.output_dir, KEY_FILE)
        checked_or_discarded_sifted = max(0, sifted_bits - final_key_length)
        basis_mismatch = max(0, raw_qubits - sifted_bits)

        values = [final_key_length, checked_or_discarded_sifted, basis_mismatch]
        labels = ["Final Secret Key", "Checked / Discarded", "Basis Mismatch"]
        colors = ["#2e9e5b", "#f59e0b", "#94a3b8"]

        # Avoid plotting zero-value slices with cluttered labels.
        filtered = [
            (v, l, c) for v, l, c in zip(values, labels, colors) if v > 0
        ]
        if not filtered:
            filtered = [(1, "No Data", "#94a3b8")]

        fig, ax = plt.subplots(figsize=(6, 5.5))
        ax.pie(
            [v for v, _, _ in filtered],
            labels=[l for _, l, _ in filtered],
            colors=[c for _, _, c in filtered],
            autopct="%1.1f%%",
            startangle=90,
        )
        ax.set_title("Qubit & Key Distribution")
        fig.tight_layout()
        fig.savefig(path, dpi=120)
        plt.close(fig)
        return path

    def plot_attack(self, detection_rate: float) -> str:
        path = os.path.join(self.output_dir, ATTACK_FILE)
        fig, ax = plt.subplots(figsize=(7, 4.5))
        ax.bar(
            ["Eve Disturbance", "Undisturbed"],
            [detection_rate, max(0.0, 100.0 - detection_rate)],
            color=["crimson", "#2e9e5b"],
        )
        ax.set_ylim(0, 100)
        ax.set_ylabel("Percentage (%)")
        ax.set_title("Eve Attack Analysis")
        fig.tight_layout()
        fig.savefig(path, dpi=120)
        plt.close(fig)
        return path

    def generate_all_graphs(
        self,
        bb84_data: Any,
        eve: Any = None,
    ) -> dict[str, str]:
        """Generate all 4 analysis PNGs from a BB84Protocol or result dict."""
        if isinstance(bb84_data, dict):
            accuracy = float(bb84_data.get("accuracy", 0.0))
            qber_pct = float(bb84_data.get("qber", 0.0)) * 100.0
            threshold_pct = float(
                bb84_data.get("qber_threshold", QBER_THRESHOLD / 100.0)
            ) * 100.0
            raw_qubits = int(bb84_data.get("raw_qubits_sent", 0))
            sifted_bits = int(bb84_data.get("sifted_bits", 0))
            final_key_len = int(bb84_data.get("final_key_bits", 0))
            detection_rate = float(bb84_data.get("eve_detection_rate", 0.0))
        else:
            accuracy = float(bb84_data.accuracy)
            qber_pct = float(bb84_data.qber) * 100.0
            threshold_pct = float(bb84_data.qber_threshold) * 100.0
            raw_qubits = int(bb84_data.raw_qubits_sent)
            sifted_bits = int(bb84_data.sifted_count)
            final_key_len = len(bb84_data.alice_key)
            detection_rate = (
                float(eve.last_detection_rate)
                if eve is not None
                else float(bb84_data.eve_detection_rate)
            )

        return {
            "accuracy": self.plot_accuracy(accuracy),
            "qber": self.plot_qber(qber_pct, threshold_pct),
            "key_distribution": self.plot_secret_key(
                raw_qubits, sifted_bits, final_key_len
            ),
            "attack_analysis": self.plot_attack(detection_rate),
        }
