# Secure Transit Ticketing (`sttix`)

**A cryptographically protected QR ticketing system for automatic fare collection (AFC): an issuer, an offline gate validator, and an attack suite that tries to break them.**

![tests](https://img.shields.io/badge/tests-96%20passing-brightgreen) ![attacks](https://img.shields.io/badge/attack%20suite-24%2F24%20blocked-brightgreen) ![python](https://img.shields.io/badge/python-3.10%2B-blue) ![license](https://img.shields.io/badge/license-MIT-lightgrey)

Metro and bus networks increasingly sell tickets as QR codes on paper or phones. A QR code is just data, so anyone can copy, screenshot or edit it. This project shows how to make such tickets **unforgeable, tamper-evident, confidential and single-use**, even when gates work offline and an attacker has managed to pull keys out of a gate.

It implements the controls typically required of transit QR ticketing specifications, using public standards only:

| Control | Implementation | Standard |
|---|---|---|
| Integrity | HMAC-SHA-256 | RFC 2104, RFC 6234, ISO/IEC 9797-2 |
| Confidentiality | AES-256-GCM | FIPS 197, NIST SP 800-38D |
| Authenticity / non-repudiation | RSA-PSS 3072 **or** ECDSA P-256 | RFC 8017, FIPS 186-5 |
| Trust | X.509 certificates from a root CA | RFC 5280 |
| Key management | HKDF-derived, versioned keys; revocation | RFC 5869, NIST SP 800-57 |

![demo](docs/images/demo.svg)

---

## Quick start

```bash
git clone https://github.com/derryraja/SecureTicketing.git
cd SecureTicketing
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

sttix demo                 # guided walkthrough with throwaway keys
sttix attack               # run all 24 attacks (add --alg ecdsa for ECDSA)
sttix compare              # RSA-3072 vs ECDSA P-256 QR sizes
```

Work with persistent keys, like a real operator:

```bash
sttix init --alg ecdsa                                   # root CA + operator METRO1 in .sttix/ (git-ignored)
sttix issue --product single --from Z1 --to Z3 --fare 40 --payment-ref UPI-123
#   → tickets/ticket.png (scannable QR) and tickets/ticket.txt

sttix scan --file tickets/ticket.txt --gate G1 --zone Z1            # OPEN
sttix scan --file tickets/ticket.txt --gate G2 --zone Z1            # REJECT: PASSBACK
sttix scan --file tickets/ticket.txt --zone Z3 --direction exit     # OPEN
sttix revoke --operator METRO1                                      # simulate key compromise
```

Every gate decision is appended to `.sttix/audit.log` as JSON, with no private ticket data.

---

## How it works

```mermaid
flowchart LR
    subgraph KM[Key management]
        CA[Root CA] -->|signs| OC[Operator certificate]
        MS[Master secret] -->|HKDF, versioned| SK[AES key + HMAC key]
    end
    subgraph ISS[Issuer]
        T[Ticket fields] --> E[1 Encrypt private fields<br/>AES-256-GCM]
        E --> M[2 HMAC-SHA-256]
        M --> S[3 Sign<br/>RSA-PSS / ECDSA]
    end
    S -->|CBOR → Base45 → QR| Q[[QR ticket]]
    Q --> G
    subgraph G[Gate validator - offline]
        direction TB
        P[parse + version + alg policy] --> H[HMAC, constant time] --> C[certificate chain + revocation]
        C --> V[signature] --> D[decrypt] --> R[rules: validity, zone,<br/>passback, journeys]
    end
    R -->|OPEN / REJECT + reason| L[(audit log)]
    OC -.provisioned.-> G
    SK -.provisioned.-> G
```

### The ticket

| Part | Contents | Protected by |
|---|---|---|
| Public header | ticket ID (128-bit random), operator, product, origin/destination zone, validity window, fare, issue time | HMAC + signature; also bound into AES-GCM as associated data |
| Encrypted part | payment reference, concession type | AES-256-GCM |
| MAC | HMAC-SHA-256 over all of the above | operator's symmetric key |
| Signature | RSA-PSS or ECDSA over everything, including the MAC | operator's private key |

The envelope is canonical CBOR, encoded as Base45 (as used by the EU Digital COVID Certificate) so it fits QR alphanumeric mode efficiently.

### Why both an HMAC and a signature?

They protect against different attackers.

- **HMAC** is fast and rejects junk before any expensive public-key work. But every gate holds the HMAC key, and gates are physically exposed. Assume one will eventually be opened and its key extracted.
- **The signature** uses a private key that never leaves the issuer. An insider with stolen gate keys can recompute the HMAC, but still cannot produce a valid signature. The attack suite proves this (`insider-tamper-fare`, `insider-forge`).

### RSA-3072 or ECDSA P-256?

Both are supported. RSA matches specifications that name it explicitly; ECDSA gives much smaller codes.

![compare](docs/images/compare.svg)

| RSA-PSS 3072 | ECDSA P-256 |
|:---:|:---:|
| <img src="docs/images/sample-ticket-rsa.png" width="260"> | <img src="docs/images/sample-ticket-ecdsa.png" width="260"> |

The full reasoning is in [docs/DESIGN.md](docs/DESIGN.md#adr-2-signature-algorithm-rsa-pss-3072-and-ecdsa-p-256).

---

## Attack suite

`sttix attack` runs 24 attacks. Each one declares which control *should* stop it; it only passes if the gate rejects with exactly that reason, which proves the right layer did the work.

| Category | Attacks | Stopped by |
|---|---|---|
| Tampering | edit fare, edit zone, flip ciphertext bit | HMAC |
| Insider tampering / forgery | recompute HMAC with stolen key; forge with own signing key | Signature |
| Rogue PKI | certificate from attacker's own CA; operator B impersonating A | Certificate chain, operator binding |
| Reuse | replay, screenshot at second gate, reuse after exit, exit without entry | Shared journey store (passback) |
| Fare evasion | travel beyond paid zone, expired, not yet valid, refunded ticket | Business rules, revocation |
| Key lifecycle | revoked certificate, rotated-out key generation | Revocation list, key versioning |
| Protocol abuse | version downgrade, algorithm confusion, algorithm not allowed | Version and algorithm policy |
| Denial of service | truncated, oversized, 500 random mutations | Strict parser, size limit, fail-closed |

![attack suite](docs/images/attack-suite.svg)

**What the attack suite caught during development:** an early fuzzer run reported a "mutated" ticket being accepted. On investigation, the mutation had replaced a byte with the same value, so the ticket was genuine. That was a test-harness bug, now fixed. It did prompt a real hardening step, though: the parser now **rejects any non-canonical CBOR encoding**, so a ticket has exactly one valid byte representation and cannot be re-encoded into look-alike variants.

---

## Project layout

```
src/sttix/
  ticket.py     data model, canonical CBOR envelope, Base45 QR text
  crypto.py     AES-256-GCM, HMAC-SHA-256, HKDF, RSA-PSS / ECDSA (cryptography library only)
  pki.py        root CA, operator certificates, trust store, revocation
  issuer.py     encrypt → MAC → sign
  gate.py       10-step validation pipeline, journey store, audit log
  attacks.py    24 attacks with expected outcomes
  keystore.py   demo key storage (.sttix/, owner-only permissions)
  qr.py         QR rendering and size comparison
  cli.py        command-line interface
tests/          96 tests incl. Hypothesis property-based fuzzing
docs/           design decisions, threat model, standards mapping
```

## Documentation

- [Design decisions](docs/DESIGN.md): architecture and the reasoning behind each choice
- [Threat model](docs/THREAT_MODEL.md): assets, trust boundaries, STRIDE analysis, residual risks
- [Standards mapping](docs/SPEC_MAPPING.md): each requirement → where it is implemented and tested
- [Security policy](SECURITY.md)

## Development

```bash
pytest --cov            # tests + coverage
ruff check . && ruff format --check .
mypy src
bandit -r src && pip-audit
python scripts/make_screenshots.py   # regenerate README images
```

CI runs all of the above on every push (Python 3.10–3.13).

## Roadmap

This is the first stage of a larger AFC security portfolio.

- [x] **v0.1** Ticket format, crypto, PKI, issuer, offline gate, CLI
- [x] **v0.2** Attack suite (24 attacks), property-based fuzzing, threat model
- [ ] **v0.4** Web demo: phone displays a rotating QR, laptop webcam acts as the gate
- [ ] **v1.0** Acquiring API for bank-card / open-loop payments with tokenisation (PCI DSS v4.0.1-aligned)
- [ ] **v1.1** Signed revocation lists distributed to gates; key rotation and certificate renewal
- [ ] **v1.2** Card-number (PAN) discovery scanner for PCI scoping
- [ ] **v2.0** Containerised AFC lab: gates, station server, back office, network segmentation and centralised logging

## Disclaimer

This is an educational reference implementation. It has not been independently audited and should not be used to protect real revenue without review. Production systems should keep keys in HSMs or secure elements and use FIPS 140-3 validated cryptographic modules.

## Licence

MIT © Dhinakar Rajarathinam
