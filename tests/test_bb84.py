"""Automated tests for BB84 QKD toolkit, EveAttack, crypto, and visualization."""

from __future__ import annotations

from pathlib import Path

import pytest

from bb84 import BB84Protocol, run_bb84
from crypto import bits_to_text, text_to_bits, xor_decrypt, xor_encrypt
from eve import EveAttack


def test_crypto_round_trip_ascii_and_unicode() -> None:
    for msg in ["Hello, Bob!", "CATS", "Quantum 🔐 key 123!"]:
        bits = text_to_bits(msg)
        key = [1 if i % 2 == 0 else 0 for i in range(len(bits))]
        cipher = xor_encrypt(bits, key)
        plain_bits = xor_decrypt(cipher, key)
        assert bits_to_text(plain_bits) == msg


def test_bits_to_text_replace_mode_handles_invalid_utf8() -> None:
    bits = text_to_bits("Hello")
    bits[24] ^= 1  # Flip MSB of 'l' to create an invalid UTF-8 byte
    decoded = bits_to_text(bits, errors="replace")
    assert "\ufffd" in decoded


def test_xor_encrypt_rejects_short_key() -> None:
    with pytest.raises(ValueError, match="Key too short"):
        xor_encrypt([0, 1, 0, 1], [1, 0])


def test_eve_attack_validates_intercept_rate() -> None:
    with pytest.raises(ValueError, match="intercept_rate"):
        EveAttack(intercept_rate=1.5)


def test_bb84_eve_off_produces_matching_clean_key() -> None:
    msg = "Secret!"
    msg_bits = text_to_bits(msg)
    result = run_bb84(num_key_bits=len(msg_bits), eve_present=False)

    assert result["eve_detected"] is False
    assert result["qber"] == 0.0
    assert result["accuracy"] == 100.0
    assert len(result["alice_key"]) == len(msg_bits)
    assert result["alice_key"] == result["bob_key"]

    cipher = xor_encrypt(msg_bits, result["alice_key"])
    assert bits_to_text(xor_decrypt(cipher, result["bob_key"])) == msg


def test_bb84_protocol_eve_on_detects_eavesdropper() -> None:
    eve = EveAttack(intercept_rate=1.0)
    proto = BB84Protocol(
        num_key_bits=128,
        qber_threshold=0.11,
        sample_fraction=0.30,
        min_sample_bits=40,
    )
    result = proto.run_protocol(eve=eve)

    assert proto.is_secure() is False
    assert result["eve_present"] is True
    assert result["eve_detected"] is True
    assert result["qber"] > 0.11
    assert result["alice_key"] == []
    assert result["bob_key"] == []
    assert eve.intercepted_count == proto.raw_qubits_sent


def test_visualizer_generates_four_pngs(tmp_path: Path) -> None:
    matplotlib = pytest.importorskip("matplotlib")
    assert matplotlib is not None

    from visualization import Visualizer

    result = {
        "accuracy": 75.0,
        "qber": 0.25,
        "qber_threshold": 0.11,
        "raw_qubits_sent": 200,
        "sifted_bits": 100,
        "final_key_bits": 0,
        "eve_detection_rate": 24.5,
    }
    paths = Visualizer(output_dir=str(tmp_path)).generate_all_graphs(result)
    assert set(paths.keys()) == {
        "accuracy",
        "qber",
        "key_distribution",
        "attack_analysis",
    }
    for file_path in paths.values():
        p = Path(file_path)
        assert p.exists()
        assert p.stat().st_size > 0
