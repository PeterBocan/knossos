/**
 * Browser SDK for Knonos.
 *
 * The site key is a non-extractable WebCrypto Ed25519 key kept in IndexedDB,
 * so page scripts can use it but cannot read it. Browsers without WebCrypto
 * Ed25519 fall back to a key held by the WebAssembly module in a dedicated
 * worker (see worker.ts). That fallback key can be stolen by script injected
 * into the site, which the WebCrypto key cannot.
 *
 * The page never holds a root secret: in this site-scoped mode the SDK holds
 * one key, for one site (DESIGN.md section 5).
 */

import initWasm, {
  MetadataBuilder,
  check_rp_id,
  key_id,
  prepare,
  request_context,
} from "./wasm/knonos_wasm.js";
import type { SealedSeed, WorkerReply, WorkerRequest } from "./worker.js";

export const SDK_VERSION = "knonos-web/0.1.0";

/** Where the site key lives. */
export type KeyStorage = "webcrypto" | "wasm";

/** Proof types the SDK produces. Rotation is not exposed yet. */
export type ProofKind = "register" | "authenticate" | "request";

/** What a site sees about the stored key. */
export interface KeyInfo {
  readonly rpId: string;
  readonly storage: KeyStorage;
  readonly publicKey: Uint8Array;
  readonly keyId: Uint8Array;
  readonly deviceId: Uint8Array;
  readonly createdAt: number;
}

/** Extra data bound into a proof. */
export interface ProofOptions {
  /** A server challenge, for challenge mode. */
  challenge?: Uint8Array;
  /** An opaque token from the site, such as an invitation. */
  siteToken?: Uint8Array;
  /** Application-defined string pairs, e.g. a display name. */
  ext?: Record<string, string>;
}

/** The most recent proof, for diagnostics and demos. */
export interface ProofRecord {
  readonly kind: ProofKind;
  /** The bytes sent: `X || envelope` for registration, else the envelope. */
  readonly bytes: Uint8Array;
  /** Time to build, sign and check the proof, in milliseconds. */
  readonly proveMs: number;
}

export interface OpenOptions {
  /** Defaults to the page's host name. */
  rpId?: string;
  /** URL of `knonos_wasm_bg.wasm`; defaults to the copy next to the SDK. */
  wasmUrl?: string | URL;
  /** IndexedDB database name. */
  dbName?: string;
  /** Use the WebAssembly signer even where WebCrypto Ed25519 exists. */
  preferWasmSigner?: boolean;
}

interface StoredKey {
  rpId: string;
  storage: KeyStorage;
  privateKey?: CryptoKey;
  /** WebAssembly signer: the seed, sealed by the worker. */
  sealed?: SealedSeed;
  publicKey: Uint8Array;
  deviceId: Uint8Array;
  createdAt: number;
}

interface ActiveKey {
  info: KeyInfo;
  sign(transcript: Uint8Array): Promise<Uint8Array>;
  dispose(): void;
}

const STORE = "keys";

/**
 * Largest clock correction accepted from a `clock_skew` reply. A larger one
 * would let whoever forges that reply collect proofs dated far in the
 * future; clocks that far off should use challenge mode instead.
 */
export const MAX_CLOCK_CORRECTION_MS = 10 * 60 * 1000;

/** Raised when the server answers `401 invalid_proof`. */
export class ProofRejected extends Error {
  constructor(readonly response: Response) {
    super("the server rejected the proof");
    this.name = "ProofRejected";
  }
}

function random(n: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(n));
}

export function toBase64Url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function request<T>(req: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

function openDb(name: string): Promise<IDBDatabase> {
  const req = indexedDB.open(name, 1);
  req.onupgradeneeded = () => {
    req.result.createObjectStore(STORE, { keyPath: "rpId" });
  };
  return request(req);
}

async function tx<T>(
  db: IDBDatabase,
  mode: IDBTransactionMode,
  run: (s: IDBObjectStore) => IDBRequest<T>,
): Promise<T> {
  const t = db.transaction(STORE, mode);
  const result = await request(run(t.objectStore(STORE)));
  await new Promise<void>((resolve, reject) => {
    t.oncomplete = () => resolve();
    t.onerror = () => reject(t.error);
    t.onabort = () => reject(t.error);
  });
  return result;
}

/** Whether this browser's WebCrypto can make non-extractable Ed25519 keys. */
export async function webCryptoEd25519(): Promise<boolean> {
  try {
    const k = (await crypto.subtle.generateKey({ name: "Ed25519" }, false, [
      "sign",
      "verify",
    ])) as CryptoKeyPair;
    const sig = await crypto.subtle.sign({ name: "Ed25519" }, k.privateKey, new Uint8Array(1));
    return sig.byteLength === 64;
  } catch {
    return false;
  }
}

type WorkerRequestBody = WorkerRequest extends infer R ? (R extends { id: number } ? Omit<R, "id"> : never) : never;

/** The dedicated worker that holds the WebAssembly signer. */
class SignerWorker {
  private next = 0;
  private readonly pending = new Map<
    number,
    { resolve: (r: WorkerReply & { ok: true }) => void; reject: (e: Error) => void }
  >();
  private failed: Error | null = null;

  private constructor(private readonly worker: Worker) {
    worker.onmessage = (e: MessageEvent<WorkerReply>) => {
      const p = this.pending.get(e.data.id);
      this.pending.delete(e.data.id);
      if (!p) return;
      if (e.data.ok) p.resolve(e.data);
      else p.reject(new Error(e.data.error));
    };
    // A worker that fails to load or crashes must not leave calls hanging.
    worker.onerror = (e) => {
      e.preventDefault();
      this.fail(new Error(`signer worker failed: ${e.message || "could not load"}`));
    };
    worker.onmessageerror = () => this.fail(new Error("signer worker sent an unreadable message"));
  }

  private fail(err: Error): void {
    this.failed = err;
    for (const p of this.pending.values()) p.reject(err);
    this.pending.clear();
  }

  static async start(wasmUrl: string): Promise<SignerWorker> {
    const w = new SignerWorker(new Worker(new URL("./worker.js", import.meta.url), { type: "module" }));
    try {
      await w.call({ op: "init", wasmUrl });
    } catch (e) {
      w.terminate();
      throw e;
    }
    return w;
  }

  call(req: WorkerRequestBody, timeoutMs = 10_000): Promise<WorkerReply & { ok: true }> {
    if (this.failed) return Promise.reject(this.failed);
    const id = this.next++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        if (this.pending.delete(id)) reject(new Error("signer worker did not answer"));
      }, timeoutMs);
      this.pending.set(id, {
        resolve: (r) => {
          clearTimeout(timer);
          resolve(r);
        },
        reject: (e) => {
          clearTimeout(timer);
          reject(e);
        },
      });
      this.worker.postMessage({ ...req, id } as WorkerRequest);
    });
  }

  terminate(): void {
    this.worker.terminate();
    this.fail(new Error("signer worker stopped"));
  }
}

function webCryptoKey(stored: StoredKey, info: KeyInfo): ActiveKey {
  const privateKey = stored.privateKey;
  if (!privateKey) throw new Error("stored key is incomplete");
  return {
    info,
    async sign(transcript) {
      const sig = await crypto.subtle.sign({ name: "Ed25519" }, privateKey, transcript as BufferSource);
      return new Uint8Array(sig);
    },
    dispose() {},
  };
}

function workerKey(worker: SignerWorker, info: KeyInfo): ActiveKey {
  return {
    info,
    async sign(transcript) {
      const r = await worker.call({ op: "sign", transcript });
      if (!r.signature) throw new Error("worker returned no signature");
      return r.signature;
    },
    dispose() {
      worker.terminate();
    },
  };
}

function keyInfo(stored: StoredKey): KeyInfo {
  return {
    rpId: stored.rpId,
    storage: stored.storage,
    publicKey: stored.publicKey,
    keyId: key_id(stored.publicKey),
    deviceId: stored.deviceId,
    createdAt: stored.createdAt,
  };
}

async function activate(stored: StoredKey, wasmUrl: string): Promise<ActiveKey> {
  const info = keyInfo(stored);
  if (stored.storage === "webcrypto") return webCryptoKey(stored, info);
  const worker = await SignerWorker.start(wasmUrl);
  try {
    if (!stored.sealed) throw new Error("stored key is incomplete");
    const loaded = await worker.call({ op: "load", sealed: stored.sealed });
    if (loaded.publicKey?.join() !== stored.publicKey.join()) {
      throw new Error("stored key does not match its public key");
    }
  } catch (e) {
    worker.terminate();
    throw e;
  }
  return workerKey(worker, info);
}

/** A site-scoped Knonos client. */
export class KnonosClient {
  /** Server time minus local time, learned from `clock_skew` replies. */
  clockOffsetMs = 0;
  /** The most recent proof produced. */
  lastProof: ProofRecord | null = null;
  private creating: Promise<KeyInfo> | null = null;

  private constructor(
    readonly rpId: string,
    private readonly db: IDBDatabase,
    private readonly preferWasmSigner: boolean,
    private readonly wasmUrl: string,
    private active: ActiveKey | null,
  ) {}

  /** Loads the WebAssembly module and any stored key for this site. */
  static async open(options: OpenOptions = {}): Promise<KnonosClient> {
    const wasmUrl = new URL(
      options.wasmUrl ?? new URL("./wasm/knonos_wasm_bg.wasm", import.meta.url),
      location.href,
    ).href;
    await initWasm({ module_or_path: wasmUrl });
    // Spec section 2: reject upper case rather than normalise it.
    const rpId = options.rpId ?? location.hostname;
    check_rp_id(rpId);
    const db = await openDb(options.dbName ?? "knonos");
    const stored = await tx(db, "readonly", (s) => s.get(rpId) as IDBRequest<StoredKey | undefined>);
    const active = stored ? await activate(stored, wasmUrl) : null;
    return new KnonosClient(rpId, db, options.preferWasmSigner ?? false, wasmUrl, active);
  }

  /** The stored key, or `null` before {@link createKey}. */
  get key(): KeyInfo | null {
    return this.active?.info ?? null;
  }

  /** Creates and stores this browser's key for the site. */
  createKey(): Promise<KeyInfo> {
    // One creation at a time per client; other tabs are handled by add().
    this.creating ??= this.createKeyOnce().finally(() => {
      this.creating = null;
    });
    return this.creating;
  }

  private async createKeyOnce(): Promise<KeyInfo> {
    if (this.active) throw new Error("a key already exists for this site");
    const base = { rpId: this.rpId, deviceId: random(16), createdAt: Date.now() };
    let stored: StoredKey;
    let active: ActiveKey;
    if (!this.preferWasmSigner && (await webCryptoEd25519())) {
      const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, false, [
        "sign",
        "verify",
      ])) as CryptoKeyPair;
      const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
      stored = { ...base, storage: "webcrypto", privateKey: pair.privateKey, publicKey };
      active = webCryptoKey(stored, keyInfo(stored));
    } else {
      const worker = await SignerWorker.start(this.wasmUrl);
      const created = await worker.call({ op: "create" });
      if (!created.publicKey || !created.sealed) {
        worker.terminate();
        throw new Error("worker did not create a key");
      }
      stored = { ...base, storage: "wasm", sealed: created.sealed, publicKey: created.publicKey };
      active = workerKey(worker, keyInfo(stored));
    }
    try {
      // add(), not put(): never overwrite a key another tab created.
      await tx(this.db, "readwrite", (s) => s.add(stored));
    } catch (e) {
      active.dispose();
      if ((e as DOMException | null)?.name !== "ConstraintError") throw e;
      const existing = await tx(
        this.db,
        "readonly",
        (s) => s.get(this.rpId) as IDBRequest<StoredKey | undefined>,
      );
      if (!existing) throw e;
      this.active = await activate(existing, this.wasmUrl);
      throw new Error("a key already exists for this site (created in another tab); it is now loaded");
    }
    this.active = active;
    return active.info;
  }

  /** Deletes the key. Accounts registered with it become unreachable. */
  async deleteKey(): Promise<void> {
    await tx(this.db, "readwrite", (s) => s.delete(this.rpId));
    this.active?.dispose();
    this.active = null;
  }

  /** Builds a proof and returns the bytes to send. */
  async prove(
    kind: ProofKind,
    options: ProofOptions = {},
    context?: Uint8Array,
    offsetMs: number = this.clockOffsetMs,
  ): Promise<Uint8Array> {
    const active = this.active;
    if (!active) throw new Error("no key for this site; call createKey() first");
    const started = performance.now();
    const md = new MetadataBuilder();
    try {
      md.origin(location.origin);
      md.platform("web");
      md.device_id(active.info.deviceId);
      md.client_version(SDK_VERSION);
      if (options.challenge) md.challenge(options.challenge);
      if (options.siteToken) md.site_token(options.siteToken);
      for (const [k, v] of Object.entries(options.ext ?? {})) md.ext(k, v);
      const prepared = prepare(
        kind,
        this.rpId,
        active.info.publicKey,
        Date.now() + offsetMs,
        random(16),
        md,
        context ?? new Uint8Array(0),
      );
      try {
        const signature = await active.sign(prepared.transcript());
        const bytes =
          kind === "register" ? prepared.finish_registration(signature) : prepared.finish(signature);
        this.lastProof = { kind, bytes, proveMs: performance.now() - started };
        return bytes;
      } finally {
        prepared.free();
      }
    } finally {
      md.free();
    }
  }

  /**
   * Posts a registration or login form with the proof in the `knonos` field.
   * Retries once if the server reports clock skew. `fields` are sent
   * alongside but are not covered by the proof; put anything that must be
   * signed in `ext`.
   */
  async submit(
    url: string,
    kind: "register" | "authenticate",
    options: ProofOptions & { fields?: Record<string, string> } = {},
  ): Promise<Response> {
    const resolved = sameOrigin(url);
    return this.withSkewRetry(async (offset) => {
      const form = new URLSearchParams(options.fields ?? {});
      form.set("knonos", toBase64Url(await this.prove(kind, options, undefined, offset)));
      return fetch(resolved, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form.toString(),
        credentials: "same-origin",
      });
    });
  }

  /**
   * Builds `Authorization: Knonos <proof>` for a request. `method` must be
   * sent exactly as given (browsers upper-case only the common methods, so
   * pass it in upper case), `target` is the path and query exactly as sent,
   * and `body` the exact body bytes.
   */
  async requestHeader(
    method: string,
    target: string,
    body: Uint8Array,
    options: ProofOptions = {},
    offsetMs: number = this.clockOffsetMs,
  ): Promise<string> {
    const ctx = request_context(method, target, body);
    return `Knonos ${toBase64Url(await this.prove("request", options, ctx, offsetMs))}`;
  }

  /**
   * `fetch` with a request proof attached. Retries once on clock skew. The
   * body is sent as the exact bytes that were signed.
   */
  async fetch(
    url: string,
    init: { method?: string; body?: string | Uint8Array; headers?: Record<string, string> } = {},
    options: ProofOptions = {},
  ): Promise<Response> {
    const method = (init.method ?? "GET").toUpperCase();
    const body =
      init.body === undefined
        ? new Uint8Array(0)
        : typeof init.body === "string"
          ? new TextEncoder().encode(init.body)
          : init.body;
    if ((method === "GET" || method === "HEAD") && body.length > 0) {
      throw new Error(`${method} requests cannot carry a body`);
    }
    const resolved = sameOrigin(url);
    // Path and query as the browser serialises them, keeping a bare "?".
    let target = resolved.href.slice(resolved.origin.length);
    const hash = target.indexOf("#");
    if (hash >= 0) target = target.slice(0, hash);
    return this.withSkewRetry(async (offset) => {
      const headers = new Headers(init.headers);
      headers.set("Authorization", await this.requestHeader(method, target, body, options, offset));
      return fetch(resolved, {
        method,
        headers,
        credentials: "same-origin",
        ...(method === "GET" || method === "HEAD" ? {} : { body: body as BodyInit }),
      });
    });
  }

  /**
   * Sends once; on a `clock_skew` reply, retries once with the server's
   * clock. The correction is bounded, and kept for later proofs only if the
   * retry succeeds.
   */
  private async withSkewRetry(send: (offsetMs: number) => Promise<Response>): Promise<Response> {
    const res = await send(this.clockOffsetMs);
    if (res.status !== 401) return res;
    const serverTime = await clockSkew(res.clone());
    if (serverTime === null) return res;
    const offset = serverTime - Date.now();
    if (Math.abs(offset) > MAX_CLOCK_CORRECTION_MS) return res;
    const retry = await send(offset);
    if (retry.ok) this.clockOffsetMs = offset;
    return retry;
  }
}

/** Resolves `url` and refuses other origins: proofs are for this site only. */
function sameOrigin(url: string): URL {
  const resolved = new URL(url, location.href);
  if (resolved.origin !== location.origin) {
    throw new Error("Knonos proofs are only sent to this site's origin");
  }
  return resolved;
}

async function clockSkew(res: Response): Promise<number | null> {
  try {
    const body = (await res.json()) as { error?: string; server_time_ms?: number };
    const t = body.server_time_ms;
    return body.error === "clock_skew" && Number.isSafeInteger(t) && (t as number) >= 0
      ? (t as number)
      : null;
  } catch {
    return null;
  }
}
