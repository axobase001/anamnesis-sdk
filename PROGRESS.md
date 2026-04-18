# PROGRESS

Day-by-day check-in for the Anamnesis Protocol v2 Phase 1 Engineering Sprint. Template from Wren Task Spec §11.

---

## Day 1 · 2026-04-19

### Starting context
- Three-repo scaffold under `C:\Users\PC\Desktop\_Projects\Anamnesis_v2\` (sibling of `_Projects/Skuld/`).
- Toolchain: Node 24.13.1, npm 11.8, git 2.53, gh 2.88. **Rust/cargo/solana/anchor not installed** — Day 1 was TypeScript-only.
- Skuld Brain source read at `_Projects/Skuld/mimir/brain/belief_graph_interface.py` + `dtypes.py` for schema reverse-engineering.
- LLM backend switched from Claude API to DeepSeek V3.2 reasoning per 卓冉 2026-04-19 (SPEC_ISSUES #1).

### Completed
- [x] Three-repo scaffold: `anamnesis-protocol-v2/`, `anamnesis-sdk/`, `anamnesis-reference-client/`. All git-initialised on `main`, Apache-2.0 licensed, with `.gitignore` rules that exclude `.env*`, `*.key`, `*.pem`, `wallet.json`, `node_modules/`, `target/`.
- [x] **Skuld Brain schema reverse-engineered** from `dtypes.py`. `ChunkPlaintext.node_type` is an open namespace (e.g. `"belief.fact"`, `"belief.preference"`, `"edge.dependency"`) rather than the closed `{belief,project,relation,pattern}` enum implied by the sprint spec §3.1. Documented in `SPEC_ISSUES.md` #2, mirrored in protocol-level `SPEC_ISSUES.md` #P1. Awaiting 卓冉 core-team sign-off.
- [x] **Layer 0 identity (`sdk-ts/src/identity.ts`)**: `WalletAdapter` interface, `LocalKeypairWalletAdapter` (test), canonical `derivationMessage`, `deriveMasterKey` (HKDF-SHA256), `deriveSubKeys` (three per-purpose sub-keys with domain-separated info strings), `keyFingerprint` (8-byte SHA256 prefix), BIP39 mnemonic round-trip (`masterKeyToMnemonic` / `mnemonicToMasterKey`), `wipe`.
- [x] **Layer 1 chunk encryption (`sdk-ts/src/storage.ts`)**: `ChunkPlaintext`/`ChunkCiphertext` types, `computeChunkId` (`SHA256(node_id || \0 || user_pubkey)[:16]`), `encryptChunk`/`decryptChunk` (XChaCha20-Poly1305 via `@noble/ciphers`), `serializeChunk`/`deserializeChunk` wire format, `encryptIndex`/`decryptIndex` for the inverted index, `chunkMerkleRoot` (sorted-leaves binary Merkle tree), `constantTimeEqual` (bit-OR accumulation, no early exit).
- [x] **Storage backend interface** with `LocalFsBackend` (Day 1) as drop-in replacement for `ShadowDriveBackend` / `ArweaveBackend` (Day 2). Wire shape at rest is identical, so the Day 2 switch is a backend instantiation change, not a storage format change. (See SPEC_ISSUES #3.)
- [x] **Nonce-reuse defence in depth** (`NonceGuard` + `NonceReuseError`). Public API does not expose a nonce parameter (random path is the only path); a module-scoped guard additionally throws if the same `(keyFingerprint, nonce)` pair is ever seen twice in-process.
- [x] **Attack suite §4.1 and §4.3 · 25/25 passing**:
  - test_01_nonce_reuse_detection (3 tests)
  - test_02_low_entropy_key_rejection (7 tests)
  - test_03_ciphertext_tampering_detection (3 tests)
  - test_04_wrong_key_decryption (2 tests)
  - test_05_associated_data_not_required (2 tests)
  - test_11_timing_constant_compare (6 tests)
  - test_12_no_plaintext_in_logs (2 tests)
- [x] TypeScript strict mode clean (`noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, `noImplicitAny`). `tsc --noEmit` green.

### Not done today (scheduled for Day 2)
- [ ] Shadow Drive backend implementation — waiting for 卓冉's Shadow Drive + devnet SOL (Day 2 morning).
- [ ] Arweave/bundlr fallback backend — paired with Shadow Drive work.
- [ ] Layer 1 Anchor `UserManifest` on-chain program — needs Rust toolchain install first.
- [ ] §4.2 protocol attack tests (test_06–10) — need on-chain program + access grant flow, Day 2.
- [ ] Load test on Anamnesis existing ~5M characters — runs once Shadow Drive is live.

### Blocked
- **Shadow Drive account + devnet SOL** — scheduled Day 2 morning.
- **Rust toolchain** — Day 2 morning install: `winget install --id Rustlang.Rustup`, then `solana-install init` and `cargo install --git https://github.com/coral-xyz/anchor --tag v0.30.1 anchor-cli`.
- **H100 CC / Azure-CoreWeave account** — Day 2 evening fallback gate; 卓冉 filed applications 2026-04-19, 24–48h approval.
- **Arcium devnet invite** — Day 3 Path B; 卓冉 emailed 2026-04-19.
- **Solana wallet for devnet tests** — unblocked: Day 1 test keypairs generate programmatically via `LocalKeypairWalletAdapter.generate()`, serialised to `wallets/*.json` in Solana-CLI-compatible format (gitignored).

### Decisions that override the sprint spec (see SPEC_ISSUES.md)
- **#1** · LLM backend Claude API → DeepSeek V3.2 reasoning (卓冉).
- **#2** · `node_type` becomes an open string namespace to match real Skuld Brain schema.
- **#3** · Storage backend is an interface; Day 1 ships `LocalFsBackend` only, Shadow Drive / Arweave fill Day 2. This is the right abstraction per the no-temp-patches rule — not a workaround.
- **#4** · Day 1 test wallets via `@solana/web3.js` `Keypair.generate()` serialising to `solana-keygen`-compatible JSON.

### Next (Day 2 morning)
- [ ] Install Rust + Solana CLI + Anchor CLI.
- [ ] Pick up Shadow Drive credentials from 卓冉; implement `ShadowDriveBackend`; retire the "no real upload" caveat.
- [ ] Write `anchor/programs/anamnesis/src/lib.rs` — `UserManifest`, `initialize_user`, `update_manifest`, `record_access`, `revoke_consumer` instructions.
- [ ] Write §4.2 protocol attack tests (test_06–10) against the deployed devnet program.
- [ ] 10am密码学 review gate with 卓冉: all 12 §4 tests pass + Anchor code walkthrough.

### Bug log
- (none on Day 1)

### Security self-review
- [x] New code never logs plaintext belief content to stdout, files, or network — verified by test_12.
- [x] All crypto primitives are called via `@noble/*` packages (`@noble/ciphers/chacha`, `@noble/hashes/hkdf`, `@noble/hashes/sha256`, `@noble/curves/ed25519`). No custom crypto.
- [x] Tag / signature comparisons use `constantTimeEqual` (bit-OR accumulation, no early exit).
- [x] `encryptChunk` / `encryptIndex` accept no nonce parameter at the type level — unsafe code cannot be written through the public API.
- [x] `.env*`, `wallet.json`, `*.key`, `*.pem` in `.gitignore` for all three repos.

### Known follow-ups (Phase 2, not blocking sprint)
- Real statistical timing analysis for `constantTimeEqual` (distribution of timings under varying mismatch positions, isolated-core measurement). Day 1 `test_11` only checks structural properties.
- Nonce uniqueness across processes / machines: `NonceGuard` is per-process. A production producer that runs multiple parallel SDK instances needs either a stateless-random argument (already acceptable given 24-byte nonces) or a shared coordination service. Current SDK documents this.
- Browser-side key wipe: `Uint8Array.fill(0)` in JS is not a guaranteed memory wipe under V8 / JSC. Addressing this properly requires WebCrypto's `subtle.importKey` + non-extractable `CryptoKey` handles; a Phase 2 migration.
