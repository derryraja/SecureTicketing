# Changelog

## 0.2.0 – 2026-10-31
- Attack suite: 24 attacks across tampering, forgery, rogue PKI, reuse, fare evasion, key lifecycle, protocol abuse and denial of service; each asserts the exact control that stops it
- Property-based fuzzing with Hypothesis
- Parser rejects non-canonical CBOR encodings
- Threat model, design decisions and standards mapping

## 0.1.0 – 2026-10-31
- Ticket format: canonical CBOR envelope, Base45 QR text
- AES-256-GCM, HMAC-SHA-256, HKDF key generations, RSA-PSS 3072 / ECDSA P-256 signatures
- Mini PKI: root CA, operator certificates, revocation
- Issuer, offline gate with 10-step validation, shared journey store, JSON audit log
- CLI: init, issue, scan, revoke, demo, compare
