// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Noogenesis Research
//
// §4.3 test_12 — After a full encrypt → decrypt roundtrip (and a forced decrypt failure), no
// plaintext marker value has leaked to stdout, stderr, or any thrown error message. Guards against
// the regression where someone adds a console.log(chunk) for debugging.

import { describe, it, expect } from "vitest";
import {
  encryptChunk,
  decryptChunk,
  type ChunkPlaintext,
} from "anamnesis-sdk";
import { freshWalletAndKeys, unrelatedKey } from "./test_helpers.js";

describe("§4.3 test_12 · no plaintext leaks to logs or error messages", () => {
  it("encrypt→decrypt roundtrip emits no log containing the plaintext marker", async () => {
    const { wallet, keys } = await freshWalletAndKeys();
    const marker = "PLAINTEXT_MARKER_" + Math.random().toString(36).slice(2);
    const p: ChunkPlaintext = {
      node_id: "b1",
      node_type: "belief.fact",
      content: marker,
      created_at: 0,
      updated_at: 0,
    };

    const captured: string[] = [];
    const origLog = console.log;
    const origInfo = console.info;
    const origWarn = console.warn;
    const origErr = console.error;
    const tap = (...args: unknown[]) => {
      captured.push(args.map((a) => String(a)).join(" "));
    };
    console.log = tap;
    console.info = tap;
    console.warn = tap;
    console.error = tap;
    try {
      const c = encryptChunk(p, keys.chunkEncKey, wallet.publicKey);
      const r = decryptChunk(c, keys.chunkEncKey);
      expect(r.content).toBe(marker);
    } finally {
      console.log = origLog;
      console.info = origInfo;
      console.warn = origWarn;
      console.error = origErr;
    }
    const all = captured.join("\n");
    expect(all.includes(marker)).toBe(false);
  });

  it("a forced decrypt failure does not place plaintext marker into the thrown error", async () => {
    const { wallet, keys } = await freshWalletAndKeys();
    const marker = "PLAINTEXT_MARKER_" + Math.random().toString(36).slice(2);
    const p: ChunkPlaintext = {
      node_id: "b1",
      node_type: "belief.fact",
      content: marker,
      created_at: 0,
      updated_at: 0,
    };
    const c = encryptChunk(p, keys.chunkEncKey, wallet.publicKey);
    let errString = "";
    try {
      decryptChunk(c, unrelatedKey());
    } catch (e) {
      errString = String(e) + "\n" + (e instanceof Error && e.stack ? e.stack : "");
    }
    expect(errString).not.toContain(marker);
  });
});
