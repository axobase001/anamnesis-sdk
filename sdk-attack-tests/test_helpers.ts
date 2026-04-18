// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Noogenesis Research
//
// Shared helpers for the §4 attack vector suite. All test keys use obviously-fake patterns so that
// `grep -R "all-ones" .` makes the test-only status clear. The only "real" keys come from calling
// `deriveSubKeys` on a freshly generated test wallet inside each test.

import {
  LocalKeypairWalletAdapter,
  deriveMasterKey,
  deriveSubKeys,
  type SubKeys,
} from "anamnesis-sdk";

export async function freshWalletAndKeys(): Promise<{
  wallet: LocalKeypairWalletAdapter;
  master: Uint8Array;
  keys: SubKeys;
}> {
  const wallet = LocalKeypairWalletAdapter.generate();
  const master = await deriveMasterKey(wallet);
  const keys = deriveSubKeys(master, wallet.publicKey);
  return { wallet, master, keys };
}

/** A random 32-byte key that is NOT derived from any wallet — used to test wrong-key decryption. */
export function unrelatedKey(): Uint8Array {
  const k = new Uint8Array(32);
  globalThis.crypto.getRandomValues(k);
  // Guard against the vanishingly unlikely all-zeros draw that would trip assertHealthyKey.
  k[0] = k[0] === 0 ? 1 : k[0];
  return k;
}
