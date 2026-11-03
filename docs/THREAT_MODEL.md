# Threat model

## System overview

```
 Passenger phone / paper ──QR──► Gate (offline validator) ──► Station journey store
        ▲                              │                              │
        │                              ▼                              ▼
     Issuer (ticket office,      Audit log                     Back office
     vending machine, app)
        ▲
   Operator signing key, master secret        Root CA (offline)
```

## Assets

| Asset | Why it matters |
|---|---|
| Operator signing private key | Whoever holds it can mint unlimited valid tickets |
| Operator master secret (AES/HMAC) | Reads private ticket fields; passes the HMAC check |
| Root CA private key | Can create new trusted operators |
| Journey store | Prevents ticket sharing and reuse |
| Fare revenue | The ultimate thing being protected |
| Passenger data (payment reference, concession) | Privacy |
| Gate availability | A jammed gate line is a safety and service problem |

## Trust boundaries

1. **QR code ↔ gate.** Everything in the QR is attacker-controlled until proven otherwise.
2. **Gate hardware ↔ outside world.** Gates sit in public spaces; assume an attacker can eventually extract the symmetric keys stored in one.
3. **Issuer ↔ everything else.** The signing key should only exist here (ideally in an HSM).
4. **Root CA.** Offline; used only to issue operator certificates.

## Attacker profiles

| Profile | Capabilities | Covered by |
|---|---|---|
| Casual fraudster | Copies or screenshots tickets, edits bytes | `tamper-*`, `replay-*`, `clone-*` |
| Skilled outsider | Crafts arbitrary payloads, fuzzes, downgrades formats | `forge-random`, `downgrade-version`, `fuzz-500`, `oversized` |
| Gate insider | Has extracted the master secret from a gate | `insider-tamper-fare`, `insider-forge`, `alg-confusion` |
| Rogue operator | Holds a legitimate certificate for a different operator | `cross-operator` |
| Provisioning attacker | Can add certificates to a gate's trust store | `rogue-ca-cert` |

## STRIDE analysis

| Threat | Example | Mitigation | Verified by |
|---|---|---|---|
| **S**poofing | Forge a ticket; impersonate another operator; insert a fake CA | Signature with issuer-only key; certificate chain to root; operator in certificate must match ticket | `forge-random`, `insider-forge`, `cross-operator`, `rogue-ca-cert`, `revoked-cert` |
| **T**ampering | Change fare, zone, validity or ciphertext | HMAC + signature over all fields; GCM tag; canonical encoding | `tamper-*`, `insider-tamper-fare` |
| **T**ampering (protocol) | Downgrade format, switch algorithm | Version allow-list; algorithm policy; algorithm bound to certificate key type | `downgrade-version`, `alg-confusion`, `alg-policy` |
| **R**epudiation / fraud | Share screenshots; reuse a single ticket | Shared journey store; per-product journey limits; audit log | `replay-same-gate`, `clone-second-gate`, `reuse-after-exit`, `exit-without-entry` |
| **I**nformation disclosure | Read payment reference from the QR; leak data via logs or errors | AES-256-GCM; audit log excludes private fields; generic reject reasons | `test_private_fields_not_visible_in_qr`, `test_audit_log_has_no_private_data` |
| **D**enial of service | Oversized or malformed codes to crash or slow gates | Size limit; cheapest checks first; strict parser; fail closed | `truncated`, `oversized`, `fuzz-500`, Hypothesis tests |
| **E**levation of privilege | Turn an operator certificate into a CA | Operator certificates must have `CA=false`; only the root may sign | `pki.TrustStore.check_cert` |

## Residual risks and mitigations outside this code

| Risk | Notes and real-world mitigation |
|---|---|
| Signing key theft from the issuer | Keep signing keys in an HSM; issue short-lived operator certificates; revoke on suspicion |
| Symmetric key extraction from a gate | Expected (see ADR-1). Use secure elements in gates and rotate key generations regularly |
| Offline gate with no station link | Passback can only be enforced on that gate. Mitigate with short validity windows, frequent sync, and back-office reconciliation that flags tickets seen at two places |
| Revocation list freshness | Gates only know revocations they have received. v1.1 adds signed, versioned revocation lists |
| Screenshot used *before* the original | Whoever scans first wins. Dynamic or rotating QR codes (time-based) are a known mitigation, planned for v0.4 |
| Clock manipulation on a gate | Gates should take time from a trusted source; skew tolerance is deliberately small (120 s) |
| ECDSA signature malleability | An ECDSA signature can be rewritten into a second valid form. Harmless here because ticket identity is the signed `ticket_id`, never the signature bytes |
| Demo keys on disk | `.sttix/` is git-ignored and owner-readable only, but keys are unencrypted. Acceptable for a demo only |
| Side channels in the crypto library | Relies on the `cryptography` library (OpenSSL); MAC comparison is constant-time |
| Gate safety | Real gates open on fire alarm or power loss regardless of ticket state; that is a hardware concern outside this code |
