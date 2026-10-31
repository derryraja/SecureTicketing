"""Command-line interface: ``sttix <command>``.

sttix init      create a demo root CA, operator keys and certificates
sttix issue     issue a ticket and save it as a QR image + text
sttix scan      present a ticket to a gate
sttix revoke    revoke a ticket or an operator certificate
sttix attack    run the attack suite
sttix demo      guided end-to-end walkthrough
sttix compare   RSA-3072 vs ECDSA P-256 ticket and QR sizes
"""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from . import __version__, attacks, keystore, qr
from .gate import Decision, Direction, Gate, JourneyStore
from .ticket import Envelope, Product, SigAlg

console = Console()
ALGS = {"rsa": SigAlg.RSA_PSS_3072_SHA256, "ecdsa": SigAlg.ECDSA_P256_SHA256}
PRODUCTS = {"single": Product.SINGLE, "return": Product.RETURN, "day": Product.DAY_PASS}


def _show_decision(d: Decision, gate: str) -> None:
    colour = "green" if d.accepted else "red"
    body = f"[bold {colour}]{d.action}[/]   reason: [bold]{d.reason.value}[/]"
    if d.detail:
        body += f"\n{d.detail}"
    if d.ticket:
        t = d.ticket
        body += (
            f"\nticket {t.ticket_id_hex[:12]}…  {t.product.name}  {t.origin_zone} → {t.dest_zone}"
            f"  fare {t.fare_minor / 100:.2f}"
        )
    console.print(Panel(body, title=f"Gate {gate}", border_style=colour, expand=False))


# --- commands --------------------------------------------------------------
def cmd_init(a: argparse.Namespace) -> int:
    root = Path(a.dir)
    if (root / "root_cert.pem").exists() and not a.force:
        console.print(f"[yellow]Key store already exists in {root}. Use --force to replace it.[/]")
        return 1
    if root.exists() and a.force:
        shutil.rmtree(root)
    with console.status("Generating keys…"):
        net = keystore.new_network(ALGS[a.alg], tuple(a.operator))
        keystore.save(net, root)
    console.print(f"[green]Created demo key store in {root}/[/] ({ALGS[a.alg].name})")
    for op, iss in net.issuers.items():
        console.print(f"  operator [bold]{op}[/]  cert kid {iss.sig_kid.hex()}")
    console.print("[dim]Private keys are git-ignored and owner-readable only. Never commit them.[/]")
    return 0


def cmd_issue(a: argparse.Namespace) -> int:
    net = keystore.load(Path(a.dir))
    iss = net.issuers[a.operator]
    ticket, text = iss.issue(
        PRODUCTS[a.product], a.origin, a.dest, round(a.fare * 100), int(a.hours * 3600), payment_ref=a.payment_ref
    )
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.with_suffix(".txt").write_text(text + "\n")
    version = qr.save_png(text, out.with_suffix(".png"))
    console.print(
        f"[green]Issued[/] {ticket.product.name} {ticket.origin_zone} → {ticket.dest_zone}, id {ticket.ticket_id_hex}"
    )
    console.print(f"  QR image: {out.with_suffix('.png')}  (version {version}, {len(text)} chars)")
    console.print(f"  QR text : {out.with_suffix('.txt')}")
    return 0


def cmd_scan(a: argparse.Namespace) -> int:
    root = Path(a.dir)
    net = keystore.load(root)
    text = Path(a.file).read_text().strip() if a.file else a.payload
    if not text:
        console.print("[red]Give a payload or --file[/]")
        return 2
    gate = Gate(
        a.gate,
        a.zone,
        Direction(a.direction),
        net.trust,
        net.master_secrets,
        JourneyStore(root / "journeys.sqlite"),
        audit_path=root / "audit.log",
    )
    d = gate.scan(text)
    _show_decision(d, a.gate)
    return 0 if d.accepted else 3


def cmd_revoke(a: argparse.Namespace) -> int:
    root = Path(a.dir)
    net = keystore.load(root)
    if a.ticket:
        net.trust.revocations.ticket_ids.add(bytes.fromhex(a.ticket))
        console.print(f"Revoked ticket {a.ticket}")
    if a.operator:
        net.trust.revocations.cert_kids.add(net.issuers[a.operator].sig_kid)
        console.print(f"Revoked certificate of operator {a.operator}")
    keystore.save_revocations(net.trust.revocations, root)
    return 0


def cmd_attack(a: argparse.Namespace) -> int:
    alg = ALGS[a.alg]
    with console.status(f"Running attack suite ({alg.name})…"):
        results = attacks.run_all(alg, a.only)
    table = Table(title=f"Attack suite – {alg.name}", show_lines=False)
    for col in ("Result", "Attack", "Attacker", "STRIDE", "Expected", "Gate said"):
        table.add_column(col)
    for r in results:
        ok = "[green]BLOCKED[/]" if r.passed else "[red]FAILED[/]"
        table.add_row(
            ok,
            r.attack.description,
            r.attack.attacker,
            r.attack.stride,
            r.attack.expected.value,
            r.decision.reason.value,
        )
    console.print(table)
    passed = sum(r.passed for r in results)
    colour = "green" if passed == len(results) else "red"
    console.print(f"[bold {colour}]{passed}/{len(results)} attacks blocked by the expected control[/]")
    return 0 if passed == len(results) else 1


def cmd_demo(a: argparse.Namespace) -> int:
    alg = ALGS[a.alg]
    console.rule(f"[bold]sttix demo – {alg.name}")
    with console.status("Setting up root CA and operator METRO1…"):
        net = keystore.new_network(alg)
    iss = net.issuers["METRO1"]
    store = JourneyStore()
    entry = Gate("ENTRY-Z1", "Z1", Direction.ENTRY, net.trust, net.master_secrets, store)
    entry2 = Gate("ENTRY-Z1b", "Z1", Direction.ENTRY, net.trust, net.master_secrets, store)
    exit_ = Gate("EXIT-Z3", "Z3", Direction.EXIT, net.trust, net.master_secrets, store)

    ticket, text = iss.issue(Product.SINGLE, "Z1", "Z3", 4000, payment_ref="UPI-DEMO-001")
    console.print(f"1. Passenger buys a single ticket Z1 → Z3 (₹40.00). QR payload: {len(text)} characters.")
    _show_decision(entry.scan(text), entry.gate_id)
    console.print("2. A friend tries the same screenshot at the next gate:")
    _show_decision(entry2.scan(text), entry2.gate_id)
    console.print("3. Someone edits the fare inside the QR to ₹0.01:")
    env = Envelope.from_qr_text(text)
    env.header[8] = 1
    _show_decision(entry2.scan(env.to_qr_text()), entry2.gate_id)
    console.print("4. The passenger exits at their destination:")
    _show_decision(exit_.scan(text), exit_.gate_id)
    console.print("5. And tries to reuse the ticket:")
    _show_decision(entry.scan(text), entry.gate_id)
    console.print("[dim]Run `sttix attack` for the full attack suite.[/]")
    return 0


def cmd_compare(_: argparse.Namespace) -> int:
    table = Table(title="Signature algorithm vs QR size")
    for col in ("Algorithm", "Signature", "QR text", "QR version", "QR grid"):
        table.add_column(col, justify="right")
    with console.status("Generating keys…"):
        for label, alg in (("RSA-PSS 3072", SigAlg.RSA_PSS_3072_SHA256), ("ECDSA P-256", SigAlg.ECDSA_P256_SHA256)):
            iss = keystore.new_network(alg).issuers["METRO1"]
            env = iss.seal(iss.new_ticket(Product.SINGLE, "Z1", "Z3", 4000, payment_ref="UPI-DEMO-001"))
            r = qr.size_report(label, env.to_qr_text(), len(env.signature))
            table.add_row(
                label,
                f"{r.signature_bytes} B",
                f"{r.payload_chars} chars",
                str(r.qr_version),
                f"{r.modules}×{r.modules}",
            )
    console.print(table)
    console.print("[dim]Smaller QR grids scan faster and more reliably from phone screens.[/]")
    return 0


# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sttix", description="Secure transit QR ticketing demo")
    p.add_argument("--version", action="version", version=f"sttix {__version__}")
    p.add_argument("--dir", default=str(keystore.DEFAULT_DIR), help="key store folder (default .sttix)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="create demo keys and certificates")
    s.add_argument("--alg", choices=ALGS, default="rsa")
    s.add_argument("--operator", action="append", default=None, help="operator ID (repeatable)")
    s.add_argument("--force", action="store_true")
    s.set_defaults(func=cmd_init)

    s = sub.add_parser("issue", help="issue a ticket")
    s.add_argument("--operator", default="METRO1")
    s.add_argument("--product", choices=PRODUCTS, default="single")
    s.add_argument("--from", dest="origin", default="Z1")
    s.add_argument("--to", dest="dest", default="Z3")
    s.add_argument("--fare", type=float, default=40.0, help="fare in major units, e.g. 40.00")
    s.add_argument("--hours", type=float, default=2.0, help="validity in hours")
    s.add_argument("--payment-ref", default="", help="private field, stored encrypted")
    s.add_argument("--out", default="tickets/ticket", help="output path without extension")
    s.set_defaults(func=cmd_issue)

    s = sub.add_parser("scan", help="present a ticket to a gate")
    s.add_argument("payload", nargs="?", help="QR text (or use --file)")
    s.add_argument("--file")
    s.add_argument("--gate", default="G1")
    s.add_argument("--zone", default="Z1")
    s.add_argument("--direction", choices=[d.value for d in Direction], default="entry")
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser("revoke", help="revoke a ticket or operator certificate")
    s.add_argument("--ticket", help="ticket ID (hex)")
    s.add_argument("--operator", help="operator whose certificate to revoke")
    s.set_defaults(func=cmd_revoke)

    s = sub.add_parser("attack", help="run the attack suite")
    s.add_argument("--alg", choices=ALGS, default="rsa")
    s.add_argument("--only", help="run a single attack by name")
    s.set_defaults(func=cmd_attack)

    s = sub.add_parser("demo", help="guided walkthrough")
    s.add_argument("--alg", choices=ALGS, default="rsa")
    s.set_defaults(func=cmd_demo)

    s = sub.add_parser("compare", help="RSA vs ECDSA QR size comparison")
    s.set_defaults(func=cmd_compare)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if getattr(args, "operator", None) is None and args.cmd == "init":
        args.operator = ["METRO1"]
    try:
        return int(args.func(args))
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/]")
        return 2
    except KeyError as exc:
        console.print(f"[red]Unknown name: {exc}[/]")
        return 2


if __name__ == "__main__":
    sys.exit(main())
