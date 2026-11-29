/**
 * Dedicated worker holding the WebAssembly fallback signer, for browsers
 * without WebCrypto Ed25519.
 *
 * The 32-byte seed is stored encrypted under a non-extractable AES-GCM key,
 * and the SDK decrypts it only here, so in normal operation it never sits
 * in the page's JavaScript heap and is not stored in plain text.
 *
 * This is much weaker than the WebCrypto path. "Non-extractable" stops the
 * AES key from being exported, not from being used: any script running in
 * the site's origin, including injected script, can read the sealed record
 * from IndexedDB, decrypt it with that key, and steal the seed for good.
 */

import initWasm, { WasmKey } from "./wasm/knonos_wasm.js";

/** A seed sealed under a non-extractable AES-GCM key. */
export interface SealedSeed {
  wrapKey: CryptoKey;
  iv: Uint8Array;
  ciphertext: Uint8Array;
}

export type WorkerRequest =
  | { id: number; op: "init"; wasmUrl: string }
  | { id: number; op: "create" }
  | { id: number; op: "load"; sealed: SealedSeed }
  | { id: number; op: "sign"; transcript: Uint8Array };

export type WorkerReply =
  | { id: number; ok: true; publicKey?: Uint8Array; sealed?: SealedSeed; signature?: Uint8Array }
  | { id: number; ok: false; error: string };

interface WorkerScope {
  onmessage: ((e: MessageEvent<WorkerRequest>) => void) | null;
  postMessage(message: WorkerReply): void;
}

const scope = self as unknown as WorkerScope;
let key: WasmKey | null = null;

function replace(next: WasmKey): Uint8Array {
  key?.free();
  key = next;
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
        const publicKey = replace(WasmKey.fromSeed(seed));
        return { id: msg.id, ok: true, publicKey, sealed };
      } finally {
        seed.fill(0);
      }
    }
    case "load": {
      const seed = await unseal(msg.sealed);
      try {
        return { id: msg.id, ok: true, publicKey: replace(WasmKey.fromSeed(seed)) };
      } finally {
        seed.fill(0);
      }
    }
    case "sign": {
      if (!key) throw new Error("no key loaded");
      const entropy = crypto.getRandomValues(new Uint8Array(32));
      const signature = key.sign(msg.transcript, entropy);
      entropy.fill(0);
      return { id: msg.id, ok: true, signature };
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
