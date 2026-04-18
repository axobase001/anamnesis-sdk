// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Noogenesis Research
//
// §4.1 test_01 — Injecting the same nonce against the same key must throw. Nonce reuse on
// XChaCha20-Poly1305 leaks the XOR of both plaintexts' keystreams and enables arbitrary forgeries,
// so this is the single most dangerous crypto bug we can ship. Defence in depth:
//   (a) public encrypt API does NOT take a nonce parameter — the random path is the only path.
//   (b) NonceGuard throws at runtime if the same (key, nonce) pair is seen twice.
// This test exercises (b) by forcing the RNG to return the same nonce twice.

import { describe, it, expect } from "vitest";
import {
  encryptChunk,
  NonceGuard,
  NonceReuseError,
  type ChunkPlaintext,
} from "anamnesis-sdk";
import { freshWalletAndKeys } from "./test_helpers.js";

describe("§4.1 test_01 · nonce reuse detection", () => {
  it("throws NonceReuseError when the same nonce is reused under the same key", async () => {
    const { wallet, keys } = await freshWalletAndKeys();
    const fixedNonce = new Uint8Array(24);
    for (let i = 0; i < 24; i++) fixedNonce[i] = i + 1; // arbitrary non-zero pattern
    const rng = () => fixedNonce.slice();
    const guard = new NonceGuard();

    const p1: ChunkPlaintext = {
      node_id: "b0001",
      node_type: "belief.fact",
      content: "{}",
      created_at: 1,
      updated_at: 1,
    };
    const p2: ChunkPlaintext = { ...p1, node_id: "b0002" };

    encryptChunk(p1, keys.chunkEncKey, wallet.publicKey, { rng, nonceGuard: guard });

    expect(() =>
      encryptChunk(p2, keys.chunkEncKey, wallet.publicKey, {
        rng,
        nonceGuard: guard,
      })
    ).toThrowError(NonceReuseError);
  });

  it("does not throw when the same nonce appears under DIFFERENT keys (keystream is key-mixed)", async () => {
    const a = await freshWalletAndKeys();
    const b = await freshWalletAndKeys();
    const fixedNonce = new Uint8Array(24).fill(5);
    const rng = () => fixedNonce.slice();
    const guard = new NonceGuard();

    const p: ChunkPlaintext = {
      node_id: "x",
      node_type: "belief.fact",
      content: "{}",
      created_at: 0,
      updated_at: 0,
    };

    // Same nonce under key A, then same nonce under key B — both OK, because the guard buckets
    // by key fingerprint. Reuse is only dangerous within a single key.
    encryptChunk(p, a.keys.chunkEncKey, a.wallet.publicKey, { rng, nonceGuard: guard });
    expect(() =>
      encryptChunk(p, b.keys.chunkEncKey, b.wallet.publicKey, {
        rng,
        nonceGuard: guard,
      })
    ).not.toThrow();
  });

  it("two independent encryptChunk calls with the default RNG do not collide in practice", async () => {
    const { wallet, keys } = await freshWalletAndKeys();
    const guard = new NonceGuard();
    const p: ChunkPlaintext = {
      node_id: "x",
      node_type: "belief.fact",
      content: "{}",
      created_at: 0,
      updated_at: 0,
    };
    for (let i = 0; i < 20; i++) {
      encryptChunk({ ...p, node_id: `b${i}` }, keys.chunkEncKey, wallet.publicKey, {
        nonceGuard: guard,
      });
    }
    // Reaching this assertion means the guard did not throw across 20 encryptions — consistent
    // with a 2^-192 collision probability per draw.
    expect(true).toBe(true);
  });
});
