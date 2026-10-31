# Security policy

## Scope

`sttix` is an educational reference implementation. It has not been independently audited and must not be used to protect real fare revenue or personal data without a professional security review, hardware-backed key storage and validated cryptographic modules.

## Reporting a vulnerability

If you find a way to make a gate accept a ticket it should reject, or any other security issue, please open a GitHub issue with the label `security`, or use GitHub's private vulnerability reporting for this repository.

Helpful details:

- the attack, ideally as a new entry in `src/sttix/attacks.py` with the reason the gate *should* give
- the algorithm (`rsa` or `ecdsa`) and Python version

Accepted attacks are added to the attack suite so they stay fixed.

## Keys

Never commit anything from `.sttix/`. It is git-ignored by default and contains private keys. The images in `docs/images/` are generated from throwaway in-memory keys.
