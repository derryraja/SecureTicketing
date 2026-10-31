# Design

## Goals

1. A gate must be able to decide **offline**, in well under a second, whether a QR ticket is genuine, unaltered, valid here and now, and not already in use.
2. Copying a QR must not let more than one person travel.
3. Extracting keys from a gate (a physically exposed device) must not let an attacker mint new tickets.
4. Private data in the ticket (payment reference, concession type) must not be readable by anyone who photographs the QR.
5. Keys must be replaceable without reissuing every ticket, and compromised keys must be blockable.

## Non-goals (for now)

- Online validation against a central account (account-based ticketing): planned as a later stage.
- Hardware key storage. The code marks where an HSM or secure element would take over.
- Bank-card (EMV) acceptance: planned for v1.0 with a separate acquiring API.

## Components

| Component | Responsibility |
|---|---|
| `Issuer` | Builds tickets; encrypts, MACs and signs them |
| `Gate` | Ten-step validation pipeline, then business rules and journey state |
| `JourneyStore` | Shared record of whether each ticket is inside the paid area and how many entries it has used |
| `TrustStore` | Root certificate, operator certificates, revocation list, provisioned to every gate |
| `keystore` | Demo persistence of keys and certificates under `.sttix/` |

## Validation order

The gate checks in this order and stops at the first failure:

| # | Check | Reason codes | Why here |
|---|---|---|---|
| 1 | Parse: prefix, size limit, Base45, canonical CBOR, structure | `MALFORMED` | Cheapest; rejects junk before allocating much |
| 2 | Format version | `UNSUPPORTED_VERSION` | Blocks downgrade to older formats |
| 3 | Algorithm allowed by policy | `UNSUPPORTED_ALG` | Lets an operator retire an algorithm network-wide |
| 4 | Operator and key generation known | `UNKNOWN_KEY` | Needed to select keys |
| 5 | HMAC, constant-time | `BAD_MAC` | Cheap symmetric check before any public-key operation |
| 6 | Certificate: chains to root, in date, not revoked, not a CA, operator matches | `CERT_*`, `OPERATOR_MISMATCH` | Establishes which public key to trust |
| 7 | Signature | `BAD_SIGNATURE` | Defeats insiders who hold symmetric keys |
| 8 | AES-GCM decrypt (header bound as AAD) | `DECRYPT_FAILED` | Only after authenticity is proven |
| 9 | Strict field types | `MALFORMED` | Never trust decoded structures |
| 10 | Business rules | `EXPIRED`, `PASSBACK`, `WRONG_ZONE`, … | Only meaningful for genuine tickets |

Any unexpected exception is caught and turned into a rejection (fail closed), and logged.

## Architecture decision records

### ADR-1: Layered HMAC + signature rather than one or the other

**Context.** Transit QR specifications commonly require HMAC, AES and RSA together. On its face that looks redundant: AES-GCM already authenticates, and a signature already guarantees integrity.

**Decision.** Keep all three, each with a distinct job:

- HMAC with a key shared by an operator's gates is a fast first filter and a second integrity layer.
- The signature, with a private key held only by the issuer, provides authenticity even against someone who has extracted the gate's shared keys.
- AES-GCM provides confidentiality for private fields and binds the public header to them through associated data.

**Consequences.** Slightly larger tickets (32 bytes of MAC). In return, the attack suite shows distinct layers stopping distinct attackers: outsiders are stopped by the HMAC, insiders by the signature.

### ADR-2: Signature algorithm: RSA-PSS 3072 and ECDSA P-256

**Context.** Specifications often name RSA. RSA-2048 gives roughly 112-bit security, which NIST SP 800-57 accepts only until 2030; 3072 bits gives 128-bit security. But a 3072-bit signature is 384 bytes, which makes the QR much denser.

**Decision.** Support both, chosen per operator certificate:

| | RSA-PSS 3072 | ECDSA P-256 |
|---|---|---|
| Security level | ~128-bit | ~128-bit |
| Signature size | 384 B | ~71 B (DER) |
| QR text | ~817 chars | ~346 chars |
| QR version / grid | 19 / 93×93 | 11 / 61×61 |
| Verify speed | very fast | fast |

The certificate's key type fixes the algorithm, so the `alg` field in a ticket cannot cause a key to be used with the wrong algorithm (see the `alg-confusion` attack). RSA uses PSS padding, never PKCS#1 v1.5 or raw "textbook" RSA.

**Consequences.** ECDSA is recommended where the specification allows it: smaller codes scan faster from phone screens and survive damage better at the same error-correction level.

### ADR-3: AES-256-GCM, not another AES mode

**Decision.** GCM with a fresh random 96-bit nonce per ticket and the public header as associated data.

**Why.** It is authenticated (a modified ciphertext is detected), it is the NIST-recommended mode (SP 800-38D), and binding the header as associated data means the private fields cannot be moved onto a different header. With random nonces, NIST's limit is about 2³² encryptions per key; versioned key generations (ADR-4) let keys be rotated well before that.

### ADR-4: Versioned symmetric keys derived with HKDF

**Decision.** Each operator has one master secret. AES and HMAC keys are derived with HKDF-SHA-256 using labels that include the operator ID, a **key generation number** and the purpose. The generation number travels in the ticket (`sym_kid`). Gates hold a set of accepted generations.

**Why.** Rotating keys means bumping the generation, not redistributing new random keys. Tickets from a retired generation are rejected (`retired-key-generation` attack). Separate labels guarantee the AES and HMAC keys are independent.

### ADR-5: Shared journey store for passback and reuse

**Decision.** Gates in a station share a store recording whether each ticket is inside the paid area and how many entries it has used.

**Why.** A valid signature proves a ticket is genuine, not that it is unused. Screenshots are the main real-world abuse of QR tickets. In the demo this is SQLite; in production it would be a station-level service replicated to the back office. A truly offline gate with no station link can only enforce passback locally; this is listed as a residual risk in the threat model.

### ADR-6: Exit is allowed after expiry

**Decision.** Validity windows are enforced on entry only.

**Why.** Safety and customer experience: a passenger whose ticket expires mid-journey must not be trapped in the paid area. Over-riding beyond the paid zone is still caught (`EXCESS_FARE`) and referred to the excess fare office.

### ADR-7: Canonical CBOR + Base45

**Decision.** The envelope is canonical CBOR with small integer keys, Base45-encoded with an `STX1:` prefix. Non-canonical encodings are rejected.

**Why.** CBOR is compact and well specified (RFC 8949). Base45 (RFC 9285) maps onto QR alphanumeric mode, which stores 5.5 bits per character. Rejecting non-canonical encodings means each ticket has exactly one valid byte form. This was added after the fuzzing investigation described in the README.

### ADR-8: Certificates provisioned to gates, not embedded in the QR

**Decision.** Tickets carry only an 8-byte certificate identifier (`sig_kid`).

**Why.** An X.509 certificate is several hundred bytes. Gates are provisioned with the root and operator certificates (as validators are in practice), keeping tickets small. The gate still re-verifies the chain to the root on every scan, so a certificate injected into a gate's store without a valid root signature is refused (`rogue-ca-cert` attack).
