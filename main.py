"""CLI runner combining BB84Protocol, EveAttack, and Matplotlib graphs."""

from __future__ import annotations

import argparse

from bb84 import BB84Protocol
from config import LINE, NUM_BITS, PROJECT_NAME, QBER_THRESHOLD
from eve import EveAttack


def main() -> None:
    parser = argparse.ArgumentParser(description=PROJECT_NAME)
    parser.add_argument(
        "--bits",
        type=int,
        default=NUM_BITS,
        help=f"Target final secret key length in bits (default: {NUM_BITS}).",
    )
    parser.add_argument(
        "--no-eve",
        action="store_true",
        help="Disable Eve's intercept-resend attack.",
    )
    parser.add_argument(
        "--intercept-rate",
        type=float,
        default=1.0,
        help="Fraction of qubits Eve intercepts when active (0.0 to 1.0).",
    )
    parser.add_argument(
        "--threshold",
        type=float,
        default=QBER_THRESHOLD,
        help=f"QBER security threshold in percent (default: {QBER_THRESHOLD}).",
    )
    parser.add_argument(
        "--no-graphs",
        action="store_true",
        help="Skip generating Matplotlib PNG charts in outputs/.",
    )
    args = parser.parse_args()

    print(LINE)
    print(PROJECT_NAME.center(70))
    print(LINE)

    eve = None if args.no_eve else EveAttack(intercept_rate=args.intercept_rate)
    bb84 = BB84Protocol(
        num_key_bits=args.bits,
        qber_threshold=args.threshold / 100.0,
    )
    bb84.run_protocol(eve=eve)

    bb84.display_data()
    bb84.print_report()

    if eve is not None:
        eve_stats = eve.get_statistics()
        print("\n" + LINE)
        print("EVE ATTACK REPORT".center(70))
        print(LINE)
        print(f"Intercept Rate     : {eve_stats['Intercept Rate']} %")
        print(f"Intercepted Qubits : {eve_stats['Intercepted Qubits']}")
        print(f"Disturbed Qubits   : {eve_stats['Disturbed Qubits']}")
        print(f"Detection Rate     : {eve_stats['Detection Rate']} %")
        print(f"Attack Status      : {eve_stats['Attack Status']}")
        print(LINE)

    if not args.no_graphs:
        from visualization import Visualizer

        visualizer = Visualizer()
        paths = visualizer.generate_all_graphs(bb84, eve)
        print("\nGraphs saved:")
        for name, path in paths.items():
            print(f"  - {name}: {path}")

    print("\n" + LINE)
    print("SIMULATION COMPLETED SUCCESSFULLY".center(70))
    print(LINE)


if __name__ == "__main__":
    main()
