"""QR code rendering and size comparison."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import qrcode
from qrcode.constants import ERROR_CORRECT_M


def build(text: str) -> qrcode.QRCode:
    # Medium error correction (~15%) copes with scratched paper and cracked screens.
    qr = qrcode.QRCode(error_correction=ERROR_CORRECT_M, box_size=6, border=4)
    qr.add_data(text)
    qr.make(fit=True)
    return qr


def save_png(text: str, path: str | Path) -> int:
    """Write the QR to a PNG file and return its QR version (1–40)."""
    qr = build(text)
    qr.make_image(fill_color="black", back_color="white").save(str(path))
    return int(qr.version)


@dataclass(frozen=True)
class SizeReport:
    label: str
    signature_bytes: int
    payload_chars: int
    qr_version: int

    @property
    def modules(self) -> int:
        """Width of the QR in modules (the small squares)."""
        return 17 + 4 * self.qr_version


def size_report(label: str, text: str, signature_bytes: int) -> SizeReport:
    return SizeReport(label, signature_bytes, len(text), int(build(text).version))
