// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Noogenesis Research
//
// §4.1 test_04 — Decrypting with the wrong key must fail closed (throw), not return partial or
// garbled plaintext. Error messages must not include any part of the plaintext or the wrong key.

import { describe, it, expect } from "vitest";
import {
  encryptChunk,
  decryptChunk,
  type ChunkPlaintext,
} from "anamnesis-sdk";
import { freshWalletAndKeys, unrelatedKey } from "./test_helpers.js";

describe("§4.1 test_04 · wrong-key decryption fails closed", () => {
  it("throws when decrypting with a random unrelated key, and the error does not leak plaintext", async () => {
    const { wallet, keys } = await freshWalletAndKeys();
    const secretMarker = "SECRET_CONTENT_MARKER_" + Math.random().toString(36).slice(2);
    const p: ChunkPlaintext = {
      node_id: "b1",
      node_type: "belief.fact",
      content: secretMarker,
      created_at: 0,
      updated_at: 0,
    };
    const c = encryptChunk(p, keys.chunkEncKey, wallet.publicKey);
    const wrong = unrelatedKey();

    let caught: unknown = null;
    try {
      decryptChunk(c, wrong);
    } catch (e) {
      caught = e;
    }
    expect(caught).not.toBeNull();
    expect(String(caught)).not.toContain(secretMarker);
  });

  it("throws when decrypting with a different user's derived chunk key", async () => {
    const userA = await freshWalletAndKeys();
    const userB = await freshWalletAndKeys();
    const p: ChunkPlaintext = {
      node_id: "b1",
      node_type: "belief.fact",
      content: "alice's secret",
      created_at: 0,
      updated_at: 0,
    };
    const c = encryptChunk(p, userA.keys.chunkEncKey, userA.wallet.publicKey);

    expect(() => decryptChunk(c, userB.keys.chunkEncKey)).toThrow();
  });
});
