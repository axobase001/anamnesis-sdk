// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Noogenesis Research

import { xchacha20poly1305 } from "@noble/ciphers/chacha";
import { sha256 } from "@noble/hashes/sha256";
import {
  bytesToHex,
  hexToBytes,
  randomBytes,
  utf8ToBytes,
} from "@noble/hashes/utils";
import { promises as fs } from "node:fs";
import * as path from "node:path";
import bs58 from "bs58";

export interface ChunkPlaintext {
  node_id: string;
  node_type: string; // open namespace; see protocol SPEC_ISSUES #P1
  content: string; // JSON-serialized node data
  created_at: number;
  updated_at: number;
}

export interface ChunkCiphertext {
  chunk_id: string; // SHA256(node_id || user_pubkey)[0:16] hex
  nonce: Uint8Array; // 24 bytes XChaCha
  ciphertext: Uint8Array; // includes Poly1305 tag
  size: number; // nonce.length + ciphertext.length
}

export interface IndexPlaintext {
  keywords: Record<string, string[]>;
  node_types: Record<string, string[]>;
  time_buckets: Record<string, string[]>;
}

export interface ManifestChunkEntry {
  chunkId: string;
  backend: string;
  url: string;
  size: number;
}

export interface Manifest {
  owner: string;
  chunks: ManifestChunkEntry[];
  chunkMerkleRoot: string;
  indexUrl: string;
  indexBackend: string;
  version: number;
  updatedAt: number;
}

export const CHUNK_NONCE_BYTES = 24;
const CHUNK_ID_BYTES = 16;

// Tracks (key_fingerprint, nonce) pairs used under encryptChunk / encryptIndex in this process.
// Nonce reuse on the same key under XChaCha20-Poly1305 is catastrophic (it leaks the keystream
// XOR of both plaintexts and permits arbitrary forgeries), so we defend in depth: the public
// encrypt API does not take a nonce parameter (random path is the only path), AND a NonceGuard
// throws at runtime if the same (key, nonce) pair is seen twice. §4.1 test_01.
export class NonceGuard {
  private readonly seen = new Map<string, Set<string>>();

  check(keyFp: string, nonce: Uint8Array): void {
    const nonceHex = bytesToHex(nonce);
    let set = this.seen.get(keyFp);
    if (!set) {
      set = new Set<string>();
      this.seen.set(keyFp, set);
    }
    if (set.has(nonceHex)) {
      throw new NonceReuseError(keyFp, nonceHex);
    }
    set.add(nonceHex);
  }

  reset(): void {
    this.seen.clear();
  }
}

export class NonceReuseError extends Error {
  constructor(keyFp: string, nonceHex: string) {
    super(
      `NonceReuseError: key ${keyFp} already used nonce ${nonceHex.slice(0, 16)}…`
    );
    this.name = "NonceReuseError";
  }
}

const DEFAULT_NONCE_GUARD = new NonceGuard();

export interface EncryptOptions {
  /** Nonce source. Defaults to @noble/hashes randomBytes (Web Crypto). Test code may inject. */
  rng?: (n: number) => Uint8Array;
  /** Nonce reuse detector. Defaults to a module-scoped guard. Tests should pass their own. */
  nonceGuard?: NonceGuard;
}

// 8-byte SHA256 fingerprint of a key, used only for NonceGuard bucketing. Does not reveal key bits.
function fingerprint(key: Uint8Array): string {
  return bytesToHex(sha256(key).slice(0, 8));
}

// Deterministic chunk ID. Given (node_id, user_pubkey) it is fully reproducible, so a user can
// look up a chunk by node_id without a plaintext index. Without user_pubkey the mapping from
// chunk_id back to node_id is one-way (attack test §4.2 test_10).
export function computeChunkId(nodeId: string, userPubkey: string): string {
  const pubkeyBytes = bs58.decode(userPubkey);
  const nodeIdBytes = utf8ToBytes(nodeId);
  const input = new Uint8Array(nodeIdBytes.length + 1 + pubkeyBytes.length);
  input.set(nodeIdBytes, 0);
  input[nodeIdBytes.length] = 0; // domain separator between node_id and pubkey
  input.set(pubkeyBytes, nodeIdBytes.length + 1);
  return bytesToHex(sha256(input).slice(0, CHUNK_ID_BYTES));
}

// Encrypt one chunk with XChaCha20-Poly1305. New random nonce per chunk; we never accept a
// caller-supplied nonce (attack test §4.1 test_01 — nonce reuse on the same key is catastrophic,
// and refusing a nonce parameter at the type level means unsafe code simply cannot be written).
export function encryptChunk(
  plaintext: ChunkPlaintext,
  chunkEncKey: Uint8Array,
  userPubkey: string,
  options: EncryptOptions = {}
): ChunkCiphertext {
  assertKeyLength(chunkEncKey, "chunkEncKey");
  assertHealthyKey(chunkEncKey, "chunkEncKey");
  const rng = options.rng ?? randomBytes;
  const guard = options.nonceGuard ?? DEFAULT_NONCE_GUARD;
  const payload = utf8ToBytes(JSON.stringify(plaintext));
  const nonce = rng(CHUNK_NONCE_BYTES);
  guard.check(fingerprint(chunkEncKey), nonce);
  const aead = xchacha20poly1305(chunkEncKey, nonce);
  const ciphertext = aead.encrypt(payload);
  return {
    chunk_id: computeChunkId(plaintext.node_id, userPubkey),
    nonce,
    ciphertext,
    size: nonce.length + ciphertext.length,
  };
}

export function decryptChunk(
  cipher: ChunkCiphertext,
  chunkEncKey: Uint8Array
): ChunkPlaintext {
  assertKeyLength(chunkEncKey, "chunkEncKey");
  if (cipher.nonce.length !== CHUNK_NONCE_BYTES) {
    throw new Error(
      `chunk nonce must be ${CHUNK_NONCE_BYTES} bytes, got ${cipher.nonce.length}`
    );
  }
  const aead = xchacha20poly1305(chunkEncKey, cipher.nonce);
  const plaintext = aead.decrypt(cipher.ciphertext); // throws on auth failure
  return JSON.parse(new TextDecoder().decode(plaintext)) as ChunkPlaintext;
}

// Wire format: [nonce (24 bytes)][ciphertext with Poly1305 tag]. Nonce travels with the chunk so
// the storage backend contract is a simple (chunk_id -> bytes) key-value interface.
export function serializeChunk(c: ChunkCiphertext): Uint8Array {
  const out = new Uint8Array(c.nonce.length + c.ciphertext.length);
  out.set(c.nonce, 0);
  out.set(c.ciphertext, c.nonce.length);
  return out;
}

export function deserializeChunk(
  chunkId: string,
  wire: Uint8Array
): ChunkCiphertext {
  if (wire.length <= CHUNK_NONCE_BYTES) {
    throw new Error(
      `wire chunk must be > ${CHUNK_NONCE_BYTES} bytes (got ${wire.length})`
    );
  }
  return {
    chunk_id: chunkId,
    nonce: wire.slice(0, CHUNK_NONCE_BYTES),
    ciphertext: wire.slice(CHUNK_NONCE_BYTES),
    size: wire.length,
  };
}

// ───────────────────────────── Inverted index (encrypted) ───────────────────────────────

export function encryptIndex(
  index: IndexPlaintext,
  indexEncKey: Uint8Array,
  options: EncryptOptions = {}
): Uint8Array {
  assertKeyLength(indexEncKey, "indexEncKey");
  assertHealthyKey(indexEncKey, "indexEncKey");
  const rng = options.rng ?? randomBytes;
  const guard = options.nonceGuard ?? DEFAULT_NONCE_GUARD;
  const nonce = rng(CHUNK_NONCE_BYTES);
  guard.check(fingerprint(indexEncKey), nonce);
  const aead = xchacha20poly1305(indexEncKey, nonce);
  const payload = utf8ToBytes(JSON.stringify(index));
  const ciphertext = aead.encrypt(payload);
  const out = new Uint8Array(nonce.length + ciphertext.length);
  out.set(nonce, 0);
  out.set(ciphertext, nonce.length);
  return out;
}

export function decryptIndex(
  wire: Uint8Array,
  indexEncKey: Uint8Array
): IndexPlaintext {
  assertKeyLength(indexEncKey, "indexEncKey");
  if (wire.length <= CHUNK_NONCE_BYTES) {
    throw new Error(`index wire too short: ${wire.length}`);
  }
  const nonce = wire.slice(0, CHUNK_NONCE_BYTES);
  const ct = wire.slice(CHUNK_NONCE_BYTES);
  const aead = xchacha20poly1305(indexEncKey, nonce);
  const pt = aead.decrypt(ct);
  return JSON.parse(new TextDecoder().decode(pt)) as IndexPlaintext;
}

// ───────────────────────────── Merkle root over chunk IDs ───────────────────────────────

// Sorted-leaves binary Merkle root over 16-byte chunk_ids. Sorting makes the root
// order-independent, which is what the on-chain manifest needs since Anchor account reconciliation
// cares about the set of chunks, not insertion order.
export function chunkMerkleRoot(chunkIds: string[]): string {
  if (chunkIds.length === 0) {
    return bytesToHex(new Uint8Array(32));
  }
  let level: Uint8Array[] = chunkIds
    .slice()
    .sort()
    .map((id) => hexToBytes(id));
  while (level.length > 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i]!;
      const right = level[i + 1] ?? left; // duplicate last leaf if odd count
      const combined = new Uint8Array(left.length + right.length);
      combined.set(left, 0);
      combined.set(right, left.length);
      next.push(sha256(combined));
    }
    level = next;
  }
  return bytesToHex(level[0]!);
}

// ─────────────────────────────── Storage backend ────────────────────────────────────────

export interface StorageBackend {
  readonly kind: string;
  put(chunkId: string, bytes: Uint8Array): Promise<{ url: string; size: number }>;
  get(ref: { url: string }): Promise<Uint8Array>;
  delete(ref: { url: string }): Promise<void>;
}

// Local-filesystem backend. Day 1 default. Writes ciphertext (already AEAD-sealed) to a directory
// keyed by chunk_id. ShadowDriveBackend / ArweaveBackend are drop-in replacements added Day 2
// once credentials arrive; the wire shape at rest is identical (the same `serializeChunk` bytes).
export class LocalFsBackend implements StorageBackend {
  readonly kind = "local-fs";

  constructor(private readonly rootDir: string) {}

  async put(
    chunkId: string,
    bytes: Uint8Array
  ): Promise<{ url: string; size: number }> {
    await fs.mkdir(this.rootDir, { recursive: true });
    const filePath = path.join(this.rootDir, `${chunkId}.bin`);
    await fs.writeFile(filePath, bytes);
    return { url: pathToFileUrl(filePath), size: bytes.length };
  }

  async get(ref: { url: string }): Promise<Uint8Array> {
    const filePath = fileUrlToPath(ref.url);
    const buf = await fs.readFile(filePath);
    return new Uint8Array(buf);
  }

  async delete(ref: { url: string }): Promise<void> {
    const filePath = fileUrlToPath(ref.url);
    await fs.unlink(filePath);
  }
}

function pathToFileUrl(p: string): string {
  const abs = path.resolve(p);
  const norm = abs.replace(/\\/g, "/");
  return norm.startsWith("/") ? `file://${norm}` : `file:///${norm}`;
}

function fileUrlToPath(url: string): string {
  if (!url.startsWith("file://")) {
    throw new Error(`expected file:// URL, got ${url}`);
  }
  let p = url.slice("file://".length);
  if (p.startsWith("/") && /^\/[A-Za-z]:\//.test(p)) {
    p = p.slice(1); // file:///C:/foo -> C:/foo on Windows
  }
  return p;
}

// ─────────────────────────────────── Helpers ────────────────────────────────────────────

function assertKeyLength(key: Uint8Array, label: string): void {
  if (key.length !== 32) {
    throw new Error(`${label} must be 32 bytes, got ${key.length}`);
  }
}

// Reject obvious low-entropy keys (all-zeros / all-0xFF / single-byte repeats). Mirrors the check
// in identity.ts — storage is the second line of defence in case a caller bypasses identity.ts.
function assertHealthyKey(key: Uint8Array, label: string): void {
  const sample = key[0];
  if (sample === undefined) throw new Error(`${label} is empty`);
  let uniform = true;
  for (let i = 1; i < key.length; i++) {
    if (key[i] !== sample) {
      uniform = false;
      break;
    }
  }
  if (uniform) {
    throw new Error(`${label} rejected: all 32 bytes identical (low-entropy key)`);
  }
}

// Constant-time byte comparison. Use wherever an early-exit compare could leak tag / signature
// bits by observation of wall-clock time. Required by attack test §4.3 test_11.
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}
