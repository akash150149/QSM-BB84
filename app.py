"""Streamlit UI for the Quantum Secret Messenger (BB84 QKD)."""

from __future__ import annotations

import streamlit as st

from bb84 import run_bb84
from config import DEFAULT_SAMPLE_FRACTION, PROJECT_NAME, QBER_THRESHOLD
from crypto import (
    bits_to_hex,
    bits_to_str,
    bits_to_text,
    text_to_bits,
    xor_decrypt,
    xor_encrypt,
)

st.set_page_config(
    page_title=PROJECT_NAME,
    page_icon="🔐",
    layout="centered",
)

st.title("Quantum Secret Messenger")
st.caption("Encrypted with live BB84 Quantum Key Distribution keys simulated in Qiskit")

if "messages" not in st.session_state:
    st.session_state.messages = []

with st.sidebar:
    st.header("Quantum Channel Controls")
    eve_present = st.toggle(
        "Eve (Eavesdropper)",
        value=False,
        help="When ON, Eve intercepts qubits in a random basis and resends them.",
    )
    if eve_present:
        st.warning("Eve is actively eavesdropping on the quantum channel!")
        intercept_rate_pct = st.slider(
            "Eve Intercept Rate (%)",
            min_value=10,
            max_value=100,
            value=100,
            step=10,
            help="Percentage of transmitted qubits Eve intercepts.",
        )
    else:
        st.success("Quantum channel is clear (no eavesdropper).")
        intercept_rate_pct = 0

    qber_threshold_pct = st.slider(
        "QBER Security Threshold (%)",
        min_value=1,
        max_value=30,
        value=int(QBER_THRESHOLD),
        help="Classic BB84 Shor-Preskill security limit is 11%.",
    )
    sample_fraction_pct = st.slider(
        "Sample Check Fraction (%)",
        min_value=10,
        max_value=50,
        value=int(DEFAULT_SAMPLE_FRACTION * 100),
        help="Percentage of sifted bits sacrificed to detect eavesdropping.",
    )

    sender = st.radio("Send message as:", options=["Alice", "Bob"], horizontal=True)
    if st.button("Clear Chat History", width="stretch"):
        st.session_state.messages = []
        st.rerun()

# Render chat history
for entry in st.session_state.messages:
    avatar = "👩" if entry["sender"] == "Alice" else "👨"
    with st.chat_message(entry["sender"], avatar=avatar):
        if entry["blocked"]:
            st.error(
                f"**Eavesdropper detected — key discarded!**  \n"
                f"Message from **{entry['sender']}** to **{entry['receiver']}** was refused.  \n"
                f"Measured QBER: **{entry['qber']*100:.1f}%** "
                f"(threshold: {entry['threshold']*100:.0f}%)."
            )
        else:
            st.markdown(f"**{entry['sender']} → {entry['receiver']}:** {entry['plaintext']}")
            if entry.get("key_mismatches", 0) > 0:
                st.warning(
                    f"Sample QBER passed the threshold, but **{entry['key_mismatches']}** "
                    f"bit error(s) remained in the key—message decrypted with corruption "
                    f"(use a lower QBER threshold or larger sample check)."
                )
            st.caption(
                f"QBER: `{entry['qber']*100:.1f}%` · "
                f"Accuracy: `{entry['accuracy']:.1f}%` · "
                f"Key: `{entry['final_key_bits']} bits` · "
                f"Ciphertext (hex): `{entry['cipher_hex']}`"
            )

        with st.expander("Quantum Channel Details"):
            c1, c2, c3, c4 = st.columns(4)
            c1.metric("Raw Qubits", entry["raw_qubits_sent"])
            c2.metric("Sifted Bits", entry["sifted_bits"])
            c3.metric("Checked Bits", entry["sample_bits_checked"])
            c4.metric("QBER", f"{entry['qber']*100:.1f}%")

            m1, m2 = st.columns(2)
            m1.metric("Sample Accuracy", f"{entry['accuracy']:.1f}%")
            m2.metric("Eve Disturbance Rate", f"{entry['eve_detection_rate']:.1f}%")
            if entry.get("eve_present"):
                st.caption(f"Eve Attack Status: **{entry['eve_attack_status']}**")

            if not entry["blocked"]:
                st.markdown(f"**Key Preview:** `{entry['key_preview']}`")
                st.markdown(f"**Ciphertext (hex):** `{entry['cipher_hex']}`")
            st.dataframe(entry["trace"], width="stretch", hide_index=True)

# Security analysis graphs for the most recent exchange
if st.session_state.messages:
    latest = st.session_state.messages[-1]
    with st.expander("Security Analysis Graphs (Latest Exchange)", expanded=False):
        try:
            from visualization import Visualizer

            graph_paths = Visualizer().generate_all_graphs(latest)
            g1, g2 = st.columns(2)
            g1.image(graph_paths["accuracy"], caption="Measurement Accuracy", width="stretch")
            g2.image(graph_paths["qber"], caption="QBER vs Threshold", width="stretch")
            g3, g4 = st.columns(2)
            g3.image(graph_paths["key_distribution"], caption="Qubit & Key Distribution", width="stretch")
            g4.image(graph_paths["attack_analysis"], caption="Eve Attack Analysis", width="stretch")
        except ImportError:
            st.info(
                "Install `matplotlib` (`pip install -r requirements.txt`) "
                "to render the 4 security analysis graphs."
            )

# Handle new message
prompt = st.chat_input(f"Type a secret message as {sender}...")
if prompt:
    receiver = "Bob" if sender == "Alice" else "Alice"
    msg_bits = text_to_bits(prompt)

    with st.spinner("Exchanging qubits via BB84 (Qiskit AerSimulator)..."):
        bb84 = run_bb84(
            num_key_bits=len(msg_bits),
            eve_present=eve_present,
            qber_threshold=qber_threshold_pct / 100.0,
            sample_fraction=sample_fraction_pct / 100.0,
            intercept_rate=intercept_rate_pct / 100.0,
        )

    common_entry = {
        "sender": sender,
        "receiver": receiver,
        "eve_present": bb84["eve_present"],
        "qber": bb84["qber"],
        "threshold": bb84["qber_threshold"],
        "accuracy": bb84["accuracy"],
        "raw_qubits_sent": bb84["raw_qubits_sent"],
        "sifted_bits": bb84["sifted_bits"],
        "sample_bits_checked": bb84["sample_bits_checked"],
        "eve_detection_rate": bb84["eve_detection_rate"],
        "eve_attack_status": bb84["eve_attack_status"],
        "trace": bb84["trace"],
    }

    if bb84["eve_detected"]:
        st.session_state.messages.append(
            {
                **common_entry,
                "blocked": True,
                "final_key_bits": 0,
            }
        )
    else:
        cipher_bits = xor_encrypt(msg_bits, bb84["alice_key"])
        decrypted_bits = xor_decrypt(cipher_bits, bb84["bob_key"])
        key_mismatches = sum(
            a != b for a, b in zip(bb84["alice_key"], bb84["bob_key"])
        )
        plaintext = bits_to_text(decrypted_bits, errors="replace")

        st.session_state.messages.append(
            {
                **common_entry,
                "blocked": False,
                "plaintext": plaintext,
                "key_mismatches": key_mismatches,
                "final_key_bits": bb84["final_key_bits"],
                "key_preview": bits_to_str(bb84["alice_key"]),
                "cipher_hex": bits_to_hex(cipher_bits),
            }
        )
    st.rerun()
