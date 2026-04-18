// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Noogenesis Research
//
// §4.1 test_02 — Obviously low-entropy keys (all-zeros, all-0xFF, single-byte repeats) are the
// most common "test key leaked into production" failure mode. The SDK must refuse them before
// any AEAD instance is constructed.

import { describe, it, expect } from "vitest";
import {
  deriveSubKeys,
  encryptChunk,
  encryptIndex,
  type ChunkPlaintext,
  type IndexPlaintext,
} from "anamnesis-sdk";
import { freshWalletAndKeys } from "./test_helpers.js";

const P: ChunkPlaintext = {
  node_id: "b0",
  node_type: "belief.fact",
  content: "{}",
  created_at: 0,
  updated_at: 0,
};

const IDX: IndexPlaintext = {
  keywords: {},
  node_types: {},
  time_buckets: {},
};

describe("§4.1 test_02 · low-entropy key rejection", () => {
  const allZero = new Uint8Array(32);
  const allFF = new Uint8Array(32).fill(0xff);
  const allOne = new Uint8Array(32).fill(0x01);

  it("deriveSubKeys refuses an all-zero master", async () => {
    const { wallet } = await freshWalletAndKeys();
    expect(() => deriveSubKeys(allZero, wallet.publicKey)).toThrow(/low-entropy|identical/);
  });

  it("deriveSubKeys refuses an all-0xFF master", async () => {
    const { wallet } = await freshWalletAndKeys();
    expect(() => deriveSubKeys(allFF, wallet.publicKey)).toThrow(/low-entropy|identical/);
  });

  it("deriveSubKeys refuses a single-byte-repeat master (all 0x01)", async () => {
    const { wallet } = await freshWalletAndKeys();
    expect(() => deriveSubKeys(allOne, wallet.publicKey)).toThrow(/low-entropy|identical/);
  });

  it("encryptChunk refuses an all-zero chunk key", async () => {
    const { wallet } = await freshWalletAndKeys();
    expect(() => encryptChunk(P, allZero, wallet.publicKey)).toThrow(/low-entropy|identical/);
  });

  it("encryptChunk refuses an all-0xFF chunk key", async () => {
    const { wallet } = await freshWalletAndKeys();
    expect(() => encryptChunk(P, allFF, wallet.publicKey)).toThrow(/low-entropy|identical/);
  });

  it("encryptIndex refuses an all-zero index key", () => {
    expect(() => encryptIndex(IDX, allZero)).toThrow(/low-entropy|identical/);
  });

  it("refuses a wrong-length key (not 32 bytes)", async () => {
    const { wallet } = await freshWalletAndKeys();
    const short = new Uint8Array(16);
    for (let i = 0; i < 16; i++) short[i] = i + 1;
    expect(() => encryptChunk(P, short, wallet.publicKey)).toThrow(/32 bytes/);
  });
});
