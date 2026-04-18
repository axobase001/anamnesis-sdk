// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Noogenesis Research
//
// §4.3 test_11 — constantTimeEqual is the function the SDK exposes for byte-wise comparison of
// MACs, tags, and signatures. This test verifies behaviour. A real statistical timing study (with
// sample sizes, percentile-based analysis, isolated-core measurement) is a Phase 2 task, noted in
// PROGRESS.md under "planned follow-ups".

import { describe, it, expect } from "vitest";
import { constantTimeEqual } from "anamnesis-sdk";

describe("§4.3 test_11 · constantTimeEqual behaviour", () => {
  it("returns true for byte-identical arrays", () => {
    const a = new Uint8Array([1, 2, 3, 4, 5]);
    const b = new Uint8Array([1, 2, 3, 4, 5]);
    expect(constantTimeEqual(a, b)).toBe(true);
  });

  it("returns false for arrays that differ in the last byte", () => {
    const a = new Uint8Array([1, 2, 3, 4, 5]);
    const c = new Uint8Array([1, 2, 3, 4, 6]);
    expect(constantTimeEqual(a, c)).toBe(false);
  });

  it("returns false for arrays that differ in the first byte", () => {
    const a = new Uint8Array([1, 2, 3, 4, 5]);
    const c = new Uint8Array([9, 2, 3, 4, 5]);
    expect(constantTimeEqual(a, c)).toBe(false);
  });

  it("returns false for arrays of different length (short-circuits safely)", () => {
    const a = new Uint8Array([1, 2, 3, 4]);
    const b = new Uint8Array([1, 2, 3]);
    expect(constantTimeEqual(a, b)).toBe(false);
  });

  it("returns true for two empty arrays", () => {
    expect(constantTimeEqual(new Uint8Array(), new Uint8Array())).toBe(true);
  });

  it("source inspection: iterates through all bytes, does not early-exit on mismatch", () => {
    // This is a structural smoke test: fetch the function source and verify there's no early
    // `return false` inside the loop body. It's a coarse check — the real guarantee is in the
    // code review of constantTimeEqual itself — but it catches the obvious regression.
    const src = constantTimeEqual.toString();
    const loopBody = src.slice(src.indexOf("for"));
    expect(loopBody).not.toMatch(/return\s+false/);
    expect(loopBody).toMatch(/\|=/); // uses bitwise OR accumulation
  });
});
