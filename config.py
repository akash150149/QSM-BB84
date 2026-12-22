"""Centralized configuration for Quantum Secret Messenger & BB84 Toolkit."""

# -------------------------
# Simulation Settings
# -------------------------

NUM_BITS = 100
QBER_THRESHOLD = 11.0  # Percent (Shor-Preskill bound for BB84)
DEFAULT_SAMPLE_FRACTION = 0.25
MIN_SAMPLE_BITS = 24

# -------------------------
# Quantum Bases
# -------------------------

RECTILINEAR = "+ (Z)"
DIAGONAL = "× (X)"

BASES = [0, 1]
BASIS_LABELS = {
    0: RECTILINEAR,
    1: DIAGONAL,
}

# -------------------------
# Output Folder & Graphs
# -------------------------

OUTPUT_FOLDER = "outputs"

ACCURACY_FILE = "accuracy.png"
QBER_FILE = "qber.png"
KEY_FILE = "key_distribution.png"
ATTACK_FILE = "attack_analysis.png"

# -------------------------
# Project Info
# -------------------------

PROJECT_NAME = "Quantum Secret Messenger (BB84 Toolkit)"
VERSION = "2.0"
LINE = "=" * 70
