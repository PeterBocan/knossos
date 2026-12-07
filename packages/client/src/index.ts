/**
 * Browser SDK for Knonos.
 *
 * The site key uses one of three suites: `ed25519`, `p384` (ECDSA P-384), or
 * `p384-mldsa44` (ECDSA P-384 and ML-DSA-44 together; both signatures must
 * verify). New keys use `p384-mldsa44` unless told otherwise.
 *
 * Each part of the key is a non-extractable WebCrypto key kept in IndexedDB
 * where the browser supports the algorithm, so page scripts can use it but
 * cannot read it. Otherwise that part is held by the WebAssembly module in a
 * dedicated worker (see worker.ts), where script injected into the site can
 * steal it. Today every browser has P-384 in WebCrypto, while ML-DSA-44 is in
 * WebCrypto only in Chromium; elsewhere the hybrid key keeps its P-384 half
 * in WebCrypto and its ML-DSA half in the worker.
 *
 * The page never holds a root secret: in this site-scoped mode the SDK holds
 * one key, for one site (DESIGN.md section 5).
 */

import initWasm, {
  MetadataBuilder,
  check_rp_id,
  key_id,
  p384_compress,
  prepare,
  request_context,
} from "./wasm/knonos_wasm.js";
import type { Algorithm, SealedSeed, WorkerReply, WorkerRequest } from "./worker.js";

export type { Algorithm } from "./worker.js";

export const SDK_VERSION = "knonos-web/0.2.0";

/** The proof systems: see the module documentation. */
export type Suite = "ed25519" | "p384" | "p384-mldsa44";

/** The suite for new keys unless {@link OpenOptions.suite} says otherwise. */
export const DEFAULT_SUITE: Suite = "p384-mldsa44";

/** The algorithms that make up each suite's key, in proof order. */
export const SUITE_PARTS: Readonly<Record<Suite, readonly Algorithm[]>> = {
  ed25519: ["ed25519"],
  p384: ["p384"],
  "p384-mldsa44": ["p384", "ml-dsa-44"],
};

/** Where one part of the site key lives. */
export type KeyStorage = "webcrypto" | "wasm";

/** One algorithm's part of the site key. */
export interface KeyPart {
  readonly algorithm: Algorithm;
  readonly storage: KeyStorage;
}

/** Proof types the SDK produces. Rotation is not exposed yet. */
export type ProofKind = "register" | "authenticate" | "request";

/** What a site sees about the stored key. */
export interface KeyInfo {
  readonly rpId: string;
  readonly suite: Suite;
  readonly parts: readonly KeyPart[];
  /** `webcrypto` or `wasm` if every part is stored that way, else `mixed`. */
  readonly storage: KeyStorage | "mixed";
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
  readonly suite: Suite;
  /** The bytes sent: `envelope || X` for registration, else the envelope. */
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
  /** Use the WebAssembly signer for every part, even where WebCrypto could. */
  preferWasmSigner?: boolean;
  /** The suite for keys this client creates. Defaults to {@link DEFAULT_SUITE}. */
  suite?: Suite;
}

interface StoredPart {
  algorithm: Algorithm;
  storage: KeyStorage;
  privateKey?: CryptoKey;
  /** WebAssembly signer: the seed, sealed by the worker. */
  sealed?: SealedSeed;
  publicKey: Uint8Array;
}

interface StoredKey {
  rpId: string;
  /** Absent in records written by SDK 0.1, which were all Ed25519. */
  suite?: Suite;
  parts?: StoredPart[];
  /** The suite's public key: the parts' keys concatenated. */
  publicKey: Uint8Array;
  deviceId: Uint8Array;
  createdAt: number;
  /** SDK 0.1 fields for its single Ed25519 key. */
  storage?: KeyStorage;
  privateKey?: CryptoKey;
  sealed?: SealedSeed;
}

/** A stored key in the current shape, upgrading SDK 0.1 records. */
function normalize(stored: StoredKey): Required<Pick<StoredKey, "suite" | "parts">> & StoredKey {
  if (stored.suite && stored.parts) return stored as Required<Pick<StoredKey, "suite" | "parts">> & StoredKey;
  return {
    ...stored,
    suite: "ed25519",
    parts: [
      {
        algorithm: "ed25519",
        storage: stored.storage ?? "webcrypto",
        ...(stored.privateKey ? { privateKey: stored.privateKey } : {}),
        ...(stored.sealed ? { sealed: stored.sealed } : {}),
        publicKey: stored.publicKey,
      },
    ],
  };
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

/** WebCrypto parameters for each algorithm. */
const WEBCRYPTO: Record<
  Algorithm,
  {
    generate: EcKeyGenParams | Algorithm_;
    sign: EcdsaParams | Algorithm_;
    exportFormat: string;
    signatureLength: number;
  }
> = {
  ed25519: { generate: { name: "Ed25519" }, sign: { name: "Ed25519" }, exportFormat: "raw", signatureLength: 64 },
  p384: {
    generate: { name: "ECDSA", namedCurve: "P-384" },
    sign: { name: "ECDSA", hash: "SHA-384" },
    exportFormat: "raw",
    signatureLength: 96,
  },
  // WICG "Modern Algorithms in WebCrypto"; the context string defaults to empty.
  "ml-dsa-44": {
    generate: { name: "ML-DSA-44" },
    sign: { name: "ML-DSA-44" },
    exportFormat: "raw-public",
    signatureLength: 2420,
  },
};
type Algorithm_ = { name: string };

const support = new Map<Algorithm, Promise<boolean>>();

/** Whether this browser's WebCrypto can make and use non-extractable keys for `alg`. */
export function webCryptoSupports(alg: Algorithm): Promise<boolean> {
  let p = support.get(alg);
  if (!p) {
    p = (async () => {
      try {
        const params = WEBCRYPTO[alg];
        const k = (await crypto.subtle.generateKey(params.generate, false, ["sign", "verify"])) as CryptoKeyPair;
        const sig = await crypto.subtle.sign(params.sign, k.privateKey, new Uint8Array(1));
        await crypto.subtle.exportKey(params.exportFormat as "raw", k.publicKey);
        return sig.byteLength === params.signatureLength;
      } catch {
        return false;
      }
    })();
    support.set(alg, p);
  }
  return p;
}

/** Whether this browser's WebCrypto can make non-extractable Ed25519 keys. */
export function webCryptoEd25519(): Promise<boolean> {
  return webCryptoSupports("ed25519");
}

/** A new non-extractable WebCrypto key for `alg`, with the public key in Knonos form. */
async function generateWebCrypto(alg: Algorithm): Promise<StoredPart> {
  const params = WEBCRYPTO[alg];
  const pair = (await crypto.subtle.generateKey(params.generate, false, ["sign", "verify"])) as CryptoKeyPair;
  let publicKey: Uint8Array = new Uint8Array(
    await crypto.subtle.exportKey(params.exportFormat as "raw", pair.publicKey),
  );
  // WebCrypto exports the 97-byte uncompressed point; Knonos uses 49 bytes.
  if (alg === "p384") publicKey = p384_compress(publicKey);
  return { algorithm: alg, storage: "webcrypto", privateKey: pair.privateKey, publicKey };
}

function concat(parts: readonly Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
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

/** Signs with one part. */
function partSigner(part: StoredPart, worker: SignerWorker | null): (t: Uint8Array) => Promise<Uint8Array> {
  if (part.storage === "webcrypto") {
    const privateKey = part.privateKey;
    if (!privateKey) throw new Error("stored key is incomplete");
    const params = WEBCRYPTO[part.algorithm].sign;
    return async (t) => new Uint8Array(await crypto.subtle.sign(params, privateKey, t as BufferSource));
  }
  if (!worker) throw new Error("no signer worker");
  return async (t) => {
    const r = await worker.call({ op: "sign", alg: part.algorithm, transcript: t });
    if (!r.signature) throw new Error("worker returned no signature");
    return r.signature;
  };
}

function keyInfo(stored: StoredKey & { suite: Suite; parts: StoredPart[] }): KeyInfo {
  const parts = stored.parts.map((p) => ({ algorithm: p.algorithm, storage: p.storage }));
  const kinds = new Set(parts.map((p) => p.storage));
  return {
    rpId: stored.rpId,
    suite: stored.suite,
    parts,
    storage: kinds.size === 1 ? [...kinds][0]! : "mixed",
    publicKey: stored.publicKey,
    keyId: key_id(stored.suite, stored.publicKey),
    deviceId: stored.deviceId,
    createdAt: stored.createdAt,
  };
}

/** Builds the signer for a stored key. Every part signs the same transcript. */
function activeKey(stored: StoredKey & { suite: Suite; parts: StoredPart[] }, worker: SignerWorker | null): ActiveKey {
  const signers = stored.parts.map((p) => partSigner(p, worker));
  return {
    info: keyInfo(stored),
    async sign(transcript) {
      return concat(await Promise.all(signers.map((s) => s(transcript))));
    },
    dispose() {
      worker?.terminate();
    },
  };
}

async function activate(raw: StoredKey, wasmUrl: string): Promise<ActiveKey> {
  const stored = normalize(raw);
  const wasmParts = stored.parts.filter((p) => p.storage === "wasm");
  if (wasmParts.length === 0) return activeKey(stored, null);
  const worker = await SignerWorker.start(wasmUrl);
  try {
    for (const part of wasmParts) {
      if (!part.sealed) throw new Error("stored key is incomplete");
      const loaded = await worker.call({ op: "load", alg: part.algorithm, sealed: part.sealed });
      if (loaded.publicKey?.join() !== part.publicKey.join()) {
        throw new Error("stored key does not match its public key");
      }
    }
    return activeKey(stored, worker);
  } catch (e) {
    worker.terminate();
    throw e;
  }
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
    /** The suite for keys this client creates. */
    readonly suite: Suite,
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
    const suite = options.suite ?? DEFAULT_SUITE;
    if (!Object.hasOwn(SUITE_PARTS, suite)) throw new Error(`unknown suite ${suite}`);
    return new KnonosClient(rpId, db, options.preferWasmSigner ?? false, wasmUrl, suite, active);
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
    const suite = this.suite;
    let worker: SignerWorker | null = null;
    const parts: StoredPart[] = [];
    try {
      for (const alg of SUITE_PARTS[suite]) {
        if (!this.preferWasmSigner && (await webCryptoSupports(alg))) {
          parts.push(await generateWebCrypto(alg));
          continue;
        }
        worker ??= await SignerWorker.start(this.wasmUrl);
        const created = await worker.call({ op: "create", alg });
        if (!created.publicKey || !created.sealed) throw new Error("worker did not create a key");
        parts.push({ algorithm: alg, storage: "wasm", sealed: created.sealed, publicKey: created.publicKey });
      }
    } catch (e) {
      worker?.terminate();
      throw e;
    }
    const stored = {
      rpId: this.rpId,
      suite,
      parts,
      publicKey: concat(parts.map((p) => p.publicKey)),
      deviceId: random(16),
      createdAt: Date.now(),
    };
    let active: ActiveKey;
    try {
      active = activeKey(stored, worker);
    } catch (e) {
      worker?.terminate();
      throw e;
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
        active.info.suite,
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
        this.lastProof = { kind, suite: active.info.suite, bytes, proveMs: performance.now() - started };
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
