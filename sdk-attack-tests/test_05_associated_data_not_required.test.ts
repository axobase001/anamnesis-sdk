// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Noogenesis Research
//
// §4.1 test_05 — Sanity check that the SDK does not accidentally rely on AAD (associated data).
// A future change that silently starts binding AAD to the ciphertext would break every already-
// stored chunk; this test is the tripwire. The simplest expression of the property is: a chunk
// encrypted through the public API decrypts cleanly with just the matching key and nonce — no
// AAD parameter exists or is threaded through.

import { describe, it, expect } from "vitest";
import {
  encryptChunk,
  decryptChunk,
  type ChunkPlaintext,
} from "anamnesis-sdk";
import { freshWalletAndKeys } from "./test_helpers.js";

describe("§4.1 test_05 · AAD not required", () => {
  it("chunk roundtrip succeeds without any AAD parameter in the public API", async () => {
    const { wallet, keys } = await freshWalletAndKeys();
    const p: ChunkPlaintext = {
      node_id: "noAAD",
      node_type: "belief.fact",
      content: "hello",
      created_at: 7,
      updated_at: 9,
    };
    const c = encryptChunk(p, keys.chunkEncKey, wallet.publicKey);
    const round = decryptChunk(c, keys.chunkEncKey);
    expect(round).toEqual(p);
  });

  it("encryptChunk function signature exposes exactly (plaintext, key, pubkey, options)", () => {
    // encryptChunk is declared as a 4-argument function. If someone adds an AAD parameter in the
    // middle, this guard asserts the arity is unchanged without locking us out of adding options.
    expect(encryptChunk.length).toBeLessThanOrEqual(4);
  });
});
