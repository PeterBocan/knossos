/**
 * Dedicated worker holding WebAssembly fallback keys, for algorithms the
 * browser's WebCrypto lacks: ML-DSA-44 outside Chromium and Firefox 162 or
 * later, and Ed25519 in older browsers.
 *
 * Each 32-byte seed is stored encrypted under its own non-extractable
 * AES-GCM key, and the SDK decrypts it only here, so in normal operation it
 * never sits in the page's JavaScript heap and is not stored in plain text.
 *
 * This is much weaker than a WebCrypto key. "Non-extractable" stops the AES
 * key from being exported, not from being used: any script running in the
 * site's origin, including injected script, can read the sealed record from
 * IndexedDB, decrypt it with that key, and steal the seed for good. In the
 * hybrid suite that costs the attacker only the ML-DSA half; the P-384 half
 * stays in WebCrypto.
 */

import initWasm, { WasmKey } from "./wasm/knossos_wasm.js";

/** An algorithm the worker can hold a key for. */
export type Algorithm = "ed25519" | "p384" | "ml-dsa-44" | "rsa-2048" | "rsa-3072";

/** A seed sealed under a non-extractable AES-GCM key. */
export interface SealedSeed {
  wrapKey: CryptoKey;
  iv: Uint8Array;
  ciphertext: Uint8Array;
}

export type WorkerRequest =
  | { id: number; op: "init"; wasmUrl: string }
  | { id: number; op: "create"; alg: Algorithm }
  | { id: number; op: "load"; alg: Algorithm; sealed: SealedSeed }
  | { id: number; op: "sign"; alg: Algorithm; transcript: Uint8Array };

export type WorkerReply =
  | { id: number; ok: true; publicKey?: Uint8Array; sealed?: SealedSeed; signature?: Uint8Array }
  | { id: number; ok: false; error: string };

interface WorkerScope {
  onmessage: ((e: MessageEvent<WorkerRequest>) => void) | null;
  postMessage(message: WorkerReply): void;
}

const scope = self as unknown as WorkerScope;
const keys = new Map<Algorithm, WasmKey>();

function replace(alg: Algorithm, next: WasmKey): Uint8Array {
  keys.get(alg)?.free();
  keys.set(alg, next);
  return next.publicKey();
}

async function seal(seed: Uint8Array): Promise<SealedSeed> {
  const wrapKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
    "encrypt",
    "decrypt",
  ]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv as BufferSource }, wrapKey, seed as BufferSource),
  );
  return { wrapKey, iv, ciphertext };
}

async function unseal(s: SealedSeed): Promise<Uint8Array> {
  return new Uint8Array(
    await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: s.iv as BufferSource },
      s.wrapKey,
      s.ciphertext as BufferSource,
    ),
  );
}

async function handle(msg: WorkerRequest): Promise<WorkerReply> {
  switch (msg.op) {
    case "init":
      await initWasm({ module_or_path: msg.wasmUrl });
      return { id: msg.id, ok: true };
    case "create": {
      const seed = crypto.getRandomValues(new Uint8Array(32));
      try {
        const sealed = await seal(seed);
        const publicKey = replace(msg.alg, WasmKey.fromSeed(msg.alg, seed));
        return { id: msg.id, ok: true, publicKey, sealed };
      } finally {
        seed.fill(0);
      }
    }
    case "load": {
      const seed = await unseal(msg.sealed);
      try {
        return { id: msg.id, ok: true, publicKey: replace(msg.alg, WasmKey.fromSeed(msg.alg, seed)) };
      } finally {
        seed.fill(0);
      }
    }
    case "sign": {
      const key = keys.get(msg.alg);
      if (!key) throw new Error(`no ${msg.alg} key loaded`);
      const entropy = crypto.getRandomValues(new Uint8Array(32));
      try {
        return { id: msg.id, ok: true, signature: key.sign(msg.transcript, entropy) };
      } finally {
        entropy.fill(0);
      }
    }
  }
}

scope.onmessage = (e) => {
  handle(e.data).then(
    (reply) => scope.postMessage(reply),
    (err: unknown) =>
      scope.postMessage({ id: e.data.id, ok: false, error: err instanceof Error ? err.message : String(err) }),
  );
};
