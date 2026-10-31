"""Regenerate the terminal screenshots and sample QR codes used in the README.

    python scripts/make_screenshots.py

Uses throwaway in-memory keys, so nothing secret is written to docs/.
"""

from __future__ import annotations

from pathlib import Path

from rich.console import Console

from sttix import cli, keystore, qr
from sttix.ticket import Product, SigAlg

OUT = Path(__file__).resolve().parent.parent / "docs" / "images"


def capture(name: str, title: str, argv: list[str]) -> None:
    cli.console = Console(record=True, width=118, force_terminal=True)
    cli.main(argv)
    cli.console.save_svg(str(OUT / f"{name}.svg"), title=title)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    capture("demo", "sttix demo --alg ecdsa", ["demo", "--alg", "ecdsa"])
    capture("attack-suite", "sttix attack --alg ecdsa", ["attack", "--alg", "ecdsa"])
    capture("compare", "sttix compare", ["compare"])
    for label, alg in (("rsa", SigAlg.RSA_PSS_3072_SHA256), ("ecdsa", SigAlg.ECDSA_P256_SHA256)):
        iss = keystore.new_network(alg).issuers["METRO1"]
        _, text = iss.issue(Product.SINGLE, "Z1", "Z3", 4000, payment_ref="UPI-DEMO-001")
        qr.save_png(text, OUT / f"sample-ticket-{label}.png")
    print(f"wrote images to {OUT}")


if __name__ == "__main__":
    main()
