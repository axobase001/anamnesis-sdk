// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Noogenesis Research
//
// §4.1 test_03 — Any single-byte tamper of the ciphertext (body or tag) must cause decrypt to
// fail, not silently produce garbled plaintext. This is the Poly1305 authentication guarantee;
// the test exists to catch the "someone replaced XChaCha20-Poly1305 with plain XChaCha20" bug.

import { describe, it, expect } from "vitest";
import {
  encryptChunk,
  decryptChunk,
  type ChunkPlaintext,
} from "anamnesis-sdk";
import { freshWalletAndKeys } from "./test_helpers.js";

const P: ChunkPlaintext = {
  node_id: "b42",
  node_type: "belief.fact",
  content: JSON.stringify({ statement: "solana is good" }),
  created_at: 0,
  updated_at: 0,
};

describe("§4.1 test_03 · ciphertext tampering detection", () => {
  it("flipping a byte in the ciphertext body causes decryptChunk to throw", async () => {
    const { wallet, keys } = await freshWalletAndKeys();
    const c = encryptChunk(P, keys.chunkEncKey, wallet.publicKey);
    const tampered = c.ciphertext.slice();
    const mid = Math.floor(tampered.length / 2);
    tampered[mid] = tampered[mid]! ^ 0x01;
    expect(() =>
      decryptChunk({ ...c, ciphertext: tampered }, keys.chunkEncKey)
    ).toThrow();
  });

  it("flipping a byte in the Poly1305 tag (last 16 bytes) causes decryptChunk to throw", async () => {
    const { wallet, keys } = await freshWalletAndKeys();
    const c = encryptChunk(P, keys.chunkEncKey, wallet.publicKey);
    const tampered = c.ciphertext.slice();
    const tagStart = tampered.length - 16;
    tampered[tagStart + 3] = tampered[tagStart + 3]! ^ 0x80;
    expect(() =>
      decryptChunk({ ...c, ciphertext: tampered }, keys.chunkEncKey)
    ).toThrow();
  });

  it("tampering the nonce (changing which keystream is generated) causes decryptChunk to throw", async () => {
    const { wallet, keys } = await freshWalletAndKeys();
    const c = encryptChunk(P, keys.chunkEncKey, wallet.publicKey);
    const tamperedNonce = c.nonce.slice();
    tamperedNonce[0] = tamperedNonce[0]! ^ 0x01;
    expect(() =>
      decryptChunk({ ...c, nonce: tamperedNonce }, keys.chunkEncKey)
    ).toThrow();
  });
});
