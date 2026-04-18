// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Noogenesis Research

import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha256";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils";
import { ed25519 } from "@noble/curves/ed25519";
import {
  generateMnemonic,
  entropyToMnemonic,
  mnemonicToEntropy,
  validateMnemonic,
} from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english";
import { Keypair } from "@solana/web3.js";
import bs58 from "bs58";

// Domain-separated message that the wallet signs to produce the master key.
// Same wallet + same message always yields the same signature (Ed25519 is deterministic per RFC 8032),
// so the same user always derives the same master key without the key ever leaving the wallet.
export const DERIVATION_DOMAIN = "anamnesis.protocol/v2";
export const DERIVATION_PURPOSE = "derive_encryption_key";

const MASTER_INFO = utf8ToBytes("anamnesis-v2-master");
const CHUNK_INFO = utf8ToBytes("anamnesis-v2-chunk");
const INDEX_INFO = utf8ToBytes("anamnesis-v2-index");
const METADATA_INFO = utf8ToBytes("anamnesis-v2-metadata");

export interface WalletAdapter {
  readonly publicKey: string;
  signMessage(message: Uint8Array): Promise<Uint8Array>;
}

export interface SubKeys {
  readonly chunkEncKey: Uint8Array;
  readonly indexEncKey: Uint8Array;
  readonly metadataEncKey: Uint8Array;
}

export function derivationMessage(userPubkeyBase58: string): Uint8Array {
  return utf8ToBytes(
    `${DERIVATION_DOMAIN}\n${userPubkeyBase58}\n${DERIVATION_PURPOSE}`
  );
}

export async function deriveMasterKey(
  wallet: WalletAdapter
): Promise<Uint8Array> {
  const userPubkeyBytes = bs58.decode(wallet.publicKey);
  if (userPubkeyBytes.length !== 32) {
    throw new Error(
      `Solana public key must be 32 bytes, got ${userPubkeyBytes.length}`
    );
  }
  const message = derivationMessage(wallet.publicKey);
  const signature = await wallet.signMessage(message);
  if (signature.length !== 64) {
    throw new Error(
      `Ed25519 signature must be 64 bytes, got ${signature.length}`
    );
  }
  return hkdf(sha256, signature, userPubkeyBytes, MASTER_INFO, 32);
}

export function deriveSubKeys(
  masterKey: Uint8Array,
  userPubkey: string
): SubKeys {
  assertHealthyKey(masterKey, "master");
  const salt = bs58.decode(userPubkey);
  return {
    chunkEncKey: hkdf(sha256, masterKey, salt, CHUNK_INFO, 32),
    indexEncKey: hkdf(sha256, masterKey, salt, INDEX_INFO, 32),
    metadataEncKey: hkdf(sha256, masterKey, salt, METADATA_INFO, 32),
  };
}

// 8-byte SHA256 fingerprint as lowercase hex. Safe to log or show in UI — reveals nothing about
// the key without a preimage attack on SHA256.
export function keyFingerprint(key: Uint8Array): string {
  return bytesToHex(sha256(key).slice(0, 8));
}

// Rejects the most obvious low-entropy keys (all-zeros, all-0xFF, single-byte repeats). Not a real
// entropy estimator; guards the common "test key leaked into production" failure mode flagged by
// attack test §4.1 test_02.
export function assertHealthyKey(key: Uint8Array, label: string): void {
  if (key.length !== 32) {
    throw new Error(`${label} key must be 32 bytes, got ${key.length}`);
  }
  const sample = key[0];
  if (sample === undefined) {
    throw new Error(`${label} key is empty`);
  }
  let uniform = true;
  for (let i = 1; i < key.length; i++) {
    if (key[i] !== sample) {
      uniform = false;
      break;
    }
  }
  if (uniform) {
    throw new Error(
      `${label} key rejected: all 32 bytes identical (obvious low-entropy test key)`
    );
  }
}

export function wipe(buf: Uint8Array): void {
  buf.fill(0);
}

// ───────────────────────────────── Wallet adapters ──────────────────────────────────────

// Test-only local keypair wallet. Production wallets (Phantom / Backpack / Solflare) plug in via
// the same WalletAdapter interface from their respective @solana/wallet-adapter packages.
export class LocalKeypairWalletAdapter implements WalletAdapter {
  private readonly seed: Uint8Array;
  private readonly _publicKey: string;

  private constructor(seed: Uint8Array, publicKey: string) {
    this.seed = seed;
    this._publicKey = publicKey;
  }

  static generate(): LocalKeypairWalletAdapter {
    const kp = Keypair.generate();
    return new LocalKeypairWalletAdapter(
      kp.secretKey.slice(0, 32),
      kp.publicKey.toBase58()
    );
  }

  static fromSecretKey(secretKey: Uint8Array): LocalKeypairWalletAdapter {
    if (secretKey.length !== 64) {
      throw new Error(
        `secretKey must be 64 bytes (Solana CLI format), got ${secretKey.length}`
      );
    }
    const kp = Keypair.fromSecretKey(secretKey);
    return new LocalKeypairWalletAdapter(
      secretKey.slice(0, 32),
      kp.publicKey.toBase58()
    );
  }

  get publicKey(): string {
    return this._publicKey;
  }

  async signMessage(message: Uint8Array): Promise<Uint8Array> {
    return ed25519.sign(message, this.seed);
  }

  // Solana-CLI-compatible 64-byte secretKey JSON array (seed || pubkey). Loadable by
  // `solana-keygen` once the CLI is installed on Day 2.
  exportSecretKeyJson(): number[] {
    const full = new Uint8Array(64);
    full.set(this.seed, 0);
    full.set(bs58.decode(this._publicKey), 32);
    return Array.from(full);
  }
}

// ─────────────────────────────────── Mnemonic ──────────────────────────────────────────

export function generateFreshMnemonic(): string {
  return generateMnemonic(wordlist, 256);
}

// Encode the 32-byte master key as a 24-word BIP39 phrase. The phrase is the canonical backup:
// given the phrase, a user can rederive the master key without holding the wallet signature.
export function masterKeyToMnemonic(masterKey: Uint8Array): string {
  if (masterKey.length !== 32) {
    throw new Error(`masterKey must be 32 bytes, got ${masterKey.length}`);
  }
  return entropyToMnemonic(masterKey, wordlist);
}

export function mnemonicToMasterKey(mnemonic: string): Uint8Array {
  if (!validateMnemonic(mnemonic, wordlist)) {
    throw new Error("invalid BIP39 mnemonic");
  }
  return mnemonicToEntropy(mnemonic, wordlist);
}
