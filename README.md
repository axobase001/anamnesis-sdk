# Anamnesis SDK

Reference implementation of the Anamnesis Protocol v2. Two layers live here:

- **`sdk-ts/`** — TypeScript SDK (Layer B). Wallet identity, encrypted chunk storage, confidential retrieval, attested inference client, audit trail.
- **`anchor/`** — Solana Anchor program (Layer A). On-chain manifest, access grants, audit log.
- **`sdk-attack-tests/`** — Non-optional adversarial tests. Nonce reuse, ciphertext tampering, impersonation, replay, etc. These are a hard gate on any crypto change.

Layer C (Skuld Core: Brain, SEC, PE, belief generation) lives in a separate private repo and is **not consumed by reference** from this SDK — we only hold a read-only snapshot shape via `skuld-anamnesis-adapter`.

## Status

Phase 1 Engineering Sprint (2026-04-19 → 2026-04-21). See `PROGRESS.md` for the day-by-day log.

## License

Apache License 2.0. See `LICENSE`.
