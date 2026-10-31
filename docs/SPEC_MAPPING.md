# Standards and requirements mapping

How typical transit QR ticketing security requirements map to this implementation. All references are to public standards.

## Cryptographic requirements

| Requirement | Standard | Implementation | Evidence |
|---|---|---|---|
| Message integrity and authenticity with a keyed hash | RFC 2104, ISO/IEC 9797-2 | HMAC-SHA-256, full 256-bit tag, constant-time comparison (`crypto.mac`, `crypto.mac_ok`) | `test_mac_constant_time_check`, `tamper-*` attacks |
| SHA-2 family hash | FIPS 180-4, RFC 6234 | SHA-256 throughout (HMAC, HKDF, signatures, certificate fingerprints) | – |
| Symmetric encryption with AES-256 | FIPS 197 | AES-256 in GCM mode (`crypto.encrypt`) | `test_aes_gcm_round_trip_and_aad_binding` |
| Authenticated mode, unique IVs | NIST SP 800-38D | Random 96-bit nonce per ticket; header bound as associated data | `test_nonces_are_unique`, `tamper-ciphertext` |
| Asymmetric cryptography / digital signatures | RFC 8017 (PKCS #1 v2.2) | RSA-PSS with SHA-256, MGF1, 32-byte salt; 3072-bit keys | `test_sign_verify_and_alg_binding` |
| Elliptic-curve alternative | FIPS 186-5 | ECDSA P-256 with SHA-256 | same, `ecdsa` parameter |
| PKI using X.509 | RFC 5280 | Root CA, operator certificates with BasicConstraints and KeyUsage; chain verified on every scan | `rogue-ca-cert`, `revoked-cert` |
| Use standard cryptographic libraries | – | Only `cryptography` (OpenSSL backend); no custom primitives | code review: `crypto.py` |
| Rigorous testing of cryptographic functions | – | 96 tests including property-based fuzzing | `pytest` |

## Key management

| Requirement | Standard | Implementation |
|---|---|---|
| Key separation | NIST SP 800-57 | Distinct AES and HMAC keys derived with different HKDF labels; separate signing keys per operator |
| Key derivation | RFC 5869 | HKDF-SHA-256 with operator, generation and purpose in `info` |
| Key rotation | NIST SP 800-57 | Key generations (`sym_kid`); gates hold a set of accepted generations |
| Revocation | RFC 5280 (concept) | Revocation list of certificate IDs and ticket IDs |
| Minimum strengths | NIST SP 800-131A | At least 128-bit security: AES-256, RSA-3072, P-256, SHA-256 |
| Protection of keys at rest | – | Demo: owner-only file permissions, git-ignored. Production: HSM / secure element (out of scope) |

## Note on certification

FIPS 197, RFC 8017 and RFC 6234 define algorithms; they are not certification schemes on their own. In production, algorithm implementations are validated under NIST's **CAVP**, and cryptographic modules under **CMVP (FIPS 140-3)**. This project uses the `cryptography` library, which can be built against a FIPS-validated OpenSSL provider, but the project itself is not certified.

## Related payment-security controls (for later stages)

When bank cards are added (roadmap v1.0), PCI DSS v4.0.1 applies to any component that handles card data. Controls already reflected here that carry over:

| PCI DSS v4.0.1 | Theme | Here |
|---|---|---|
| 3.6, 3.7 | Cryptographic key management | ADR-4, revocation |
| 4.2.1 | Strong cryptography in transit | n/a yet (offline QR); planned for the acquiring API |
| 6.2.4 | Prevent common software attacks | Strict parser, fail-closed gate, fuzzing |
| 10.2 | Audit logs | Gate audit log (JSON lines) |
| 12.3.3 | Inventory of cryptographic suites in use | This document |
