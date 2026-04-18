# SPEC_ISSUES

Running log of implementation-time contradictions, ambiguities, and decisions that diverge from `anamnesis-protocol-v2/SPEC.md`. Each entry needs a disposition before the protocol spec is cut to v2.0.

## 2026-04-19 · Day 1

### #1 · LLM backend: Claude API → DeepSeek V3.2 reasoning
- **Spec refs**: §6.2 "Node ... 调 LLM (Claude API via Anthropic SDK)"; §8.2 "LLM backend: Claude API (用 Anthropic SDK)".
- **Decision**: 卓冉 override 2026-04-19 — use DeepSeek V3.2 reasoning as LLM backend for both the attested-inference path (Layer 3) and ARC chat. Anamnesis v1 pipeline already uses DeepSeek; keeps one SDK surface + one key in env.
- **Impact**: `inference.ts` attest payload schema needs a `model: "deepseek-v3.2-reasoning"` field; ARC `lib/anamnesis.ts` chat client targets DeepSeek's OpenAI-compatible endpoint. Attestation TCB measurements reference the DeepSeek inference node binary, not an Anthropic proxy.
- **Disposition**: accepted; spec §6/§8 to be rewritten by 沈晚 in v0.3 → v0.4.

### #2 · Node taxonomy mismatch between spec §3.1 and Skuld Brain `dtypes.py`
- **Spec refs**: §3.1 `ChunkPlaintext.node_type: string // belief | project | relation | pattern`.
- **Skuld Brain actual (dtypes.py)**: single node type `Belief` with `category ∈ {fact, preference, procedure, hypothesis}` and `source ∈ {seed, observation, inference, abstraction}`. "Relations" are **edges** via `BeliefGraphInterface.add_dependency(from_id, to_id, weight)`, not nodes. "Project" and "pattern" do not exist as node types in the Skuld Brain runtime — they appear in the `沈晚的眼睛` Claude-conversation extraction output but that is a separate artifact, not the Brain-runtime graph.
- **Decision**:
  - `ChunkPlaintext.node_type` is a string namespace: `"belief.{category}"` for Brain beliefs (e.g. `"belief.fact"`, `"belief.preference"`). Later adapters (e.g. a 沈晚的眼睛 importer) can introduce `"project"` / `"pattern"` / `"relation"` as their own namespaces without schema change.
  - Edges from `add_dependency` get their own chunk type `"edge.dependency"` (separate chunk, `content = {from_id, to_id, weight}`). This keeps the chunk-as-leaf model clean and lets revocation operate per-edge.
- **Disposition**: pending 卓冉 / 沈晚 core-team sign-off on node-type string namespace convention before SPEC.md v1.0.

### #3 · Storage backend as interface, not Shadow-Drive-only
- **Spec refs**: §3.2 "Primary: Shadow Drive ... Fallback: Arweave".
- **Reason**: Shadow Drive credentials arrive Day 2 morning. To avoid a "write-it-once, rewire-later" pattern (per Wren's feedback_no_temp_patches rule, the Arcturus lesson: temporary patches become permanent), Day 1 ships a `StorageBackend` interface with `LocalFsBackend` as the only initial implementation. `ShadowDriveBackend` and `ArweaveBackend` fill in Day 2 as drop-ins.
- **Disposition**: accepted; `sdk-ts/src/storage/backend.ts` is the stable surface, backend identity is stored in `manifest.chunks[i].backend` exactly as spec §3.2 requires.

### #4 · Day 1 test wallet generation without Solana CLI
- **Spec refs**: §2.1 wallet adapter flow.
- **Reason**: Local machine does not have `solana-keygen`. 卓冉 confirmed — Wren generates a devnet test keypair programmatically.
- **Decision**: Day 1 test keypair is generated with `@solana/web3.js` `Keypair.generate()`, serialized to `./wallets/devnet-test.json` (gitignored) in the standard `Uint8Array(64)` secret-key JSON shape — byte-compatible with `solana-keygen`'s output so the same file loads once Solana CLI is installed on Day 2.
- **Disposition**: accepted; format compatibility verified in `sdk-ts/tests/identity.wallet.test.ts`.
