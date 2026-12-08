/**
 * Browser SDK for Knossos.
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
 * one key, for one site (see the whitepaper, "Identity").
 */

import initWasm, {
  MetadataBuilder,
  WasmKey,
  check_rp_id,
  enrol_context,
  key_id,
  p384_compress,
  prepare,
  recover_accept_context,
  recover_context,
  recovery_block,
  recovery_handle,
  request_context,
  rescue_code_encode,
  rescue_code_parse,
  rotate_accept_context,
  rotate_context,
} from "./wasm/knossos_wasm.js";
import type { Algorithm, SealedSeed, WorkerReply, WorkerRequest } from "./worker.js";

export type { Algorithm } from "./worker.js";

export const SDK_VERSION = "knossos-web/0.2.0";

/** The proof systems: see the module documentation. */
export type Suite = "ed25519" | "p384" | "p384-mldsa44" | "rsa2048" | "rsa3072" | "rsa3072-mldsa44";

/** The suite for new keys unless {@link OpenOptions.suite} says otherwise. */
export const DEFAULT_SUITE: Suite = "p384-mldsa44";

/**
 * The suite of recovery keys. Always the hybrid: a recovery key must
 * outlast a break of elliptic curves, since it is what recovers the account
 * from one.
 */
export const RECOVERY_SUITE: Suite = "p384-mldsa44";

/** The algorithms that make up each suite's key, in proof order. */
export const SUITE_PARTS: Readonly<Record<Suite, readonly Algorithm[]>> = {
  ed25519: ["ed25519"],
  p384: ["p384"],
  "p384-mldsa44": ["p384", "ml-dsa-44"],
  // Experimental RSA-PSS suites; RSA keys are always WebCrypto keys.
  rsa2048: ["rsa-2048"],
  rsa3072: ["rsa-3072"],
  "rsa3072-mldsa44": ["rsa-3072", "ml-dsa-44"],
};

/** Algorithms only WebCrypto holds: the worker has no RSA signer. */
const WEBCRYPTO_ONLY: ReadonlySet<Algorithm> = new Set(["rsa-2048", "rsa-3072"]);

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
  /** The account label at this site; absent for the default account. */
  readonly account?: string;
  readonly suite: Suite;
  readonly parts: readonly KeyPart[];
  /** `webcrypto` or `wasm` if every part is stored that way, else `mixed`. */
  readonly storage: KeyStorage | "mixed";
  readonly publicKey: Uint8Array;
  readonly keyId: Uint8Array;
  /** Key generation: 0 for a new key, one more after each rotation. */
  readonly epoch: number;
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
  /**
   * Send this site's persona tag, at registration, when the site allows one
   * account per person. It links this browser's accounts at this site only;
   * send it only when the site asks.
   */
  persona?: boolean;
  /**
   * At registration: enrol the recovery key of this rescue code (from
   * {@link KnossosClient.newRescueCode}). Nothing in the SDK keeps the code.
   * Show it to the user before sending, and keep it shown until the site
   * definitively refuses the registration (401 or 409): if the answer is
   * lost, the site may have enrolled it, and only that code can then
   * recover the account. Strings cannot be erased from memory, so a code
   * passed here lingers in the page's heap until it is collected.
   */
  recoveryCode?: string;
}

/** The most recent proof, for diagnostics and demos. */
export interface ProofRecord {
  readonly kind: ProofKind | "rotate" | "recover";
  readonly suite: Suite;
  /**
   * The bytes sent: `envelope || X` for registration, `current || next ||
   * X_next` for rotation, else the envelope.
   */
  readonly bytes: Uint8Array;
  /** Time to build, sign and check the proof, in milliseconds. */
  readonly proveMs: number;
}

export interface OpenOptions {
  /** URL of `knossos_wasm_bg.wasm`; defaults to the copy next to the SDK. */
  wasmUrl?: string | URL;
  /** IndexedDB database name. */
  dbName?: string;
  /** Use the WebAssembly signer for every part, even where WebCrypto could. */
  preferWasmSigner?: boolean;
  /** The suite for keys this client creates. Defaults to {@link DEFAULT_SUITE}. */
  suite?: Suite;
  /**
   * Which of this site's accounts to use, by label (1 to 64 bytes); absent
   * for the default account. Each account has its own, independent key.
   */
  account?: string;
}

interface StoredPart {
  algorithm: Algorithm;
  storage: KeyStorage;
  privateKey?: CryptoKey;
  /** WebAssembly signer: the seed, sealed by the worker. */
  sealed?: SealedSeed;
  publicKey: Uint8Array;
}

/** A key sent to the server in a rotation whose outcome is not yet known. */
interface PendingKey {
  suite: Suite;
  parts: StoredPart[];
  publicKey: Uint8Array;
  epoch: number;
  createdAt: number;
  /**
   * Set when the server confirmed the rotation but applies it only after a
   * cooling-off period: local time (ms) after which the new key is used.
   * Absent when the outcome of the rotation is unknown.
   */
  effectiveAt?: number;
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
  /** Absent before the first rotation; 0. */
  epoch?: number;
  /** The next key of a rotation that may or may not have reached the server. */
  pending?: PendingKey;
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
    generate: EcKeyGenParams | RsaHashedKeyGenParams | Algorithm_;
    sign: EcdsaParams | RsaPssParams | Algorithm_;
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
  "rsa-2048": {
    generate: { name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    sign: { name: "RSA-PSS", saltLength: 32 },
    exportFormat: "jwk",
    signatureLength: 256,
  },
  "rsa-3072": {
    generate: { name: "RSA-PSS", modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-384" },
    sign: { name: "RSA-PSS", saltLength: 48 },
    exportFormat: "jwk",
    signatureLength: 384,
  },
};

/** The modulus of an exported RSA JWK, big-endian, `len` bytes. */
function rsaModulus(jwk: JsonWebKey, len: number): Uint8Array {
  if (jwk.e !== "AQAB") throw new Error("RSA keys must have exponent 65537");
  const b = atob((jwk.n ?? "").replace(/-/g, "+").replace(/_/g, "/"));
  const n = Uint8Array.from(b, (c) => c.charCodeAt(0));
  const start = n.length > len && n[0] === 0 ? 1 : 0;
  if (n.length - start !== len) throw new Error("unexpected RSA modulus length");
  return n.subarray(start);
}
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
        await crypto.subtle.exportKey(params.exportFormat as "raw" | "jwk", k.publicKey);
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

/** A new non-extractable WebCrypto key for `alg`, with the public key in Knossos form. */
async function generateWebCrypto(alg: Algorithm): Promise<StoredPart> {
  const params = WEBCRYPTO[alg];
  const pair = (await crypto.subtle.generateKey(params.generate, false, ["sign", "verify"])) as CryptoKeyPair;
  let publicKey: Uint8Array;
  if (params.exportFormat === "jwk") {
    // RSA: Knossos sends the modulus alone; the exponent is always 65537.
    publicKey = rsaModulus(await crypto.subtle.exportKey("jwk", pair.publicKey), params.signatureLength);
  } else {
    publicKey = new Uint8Array(await crypto.subtle.exportKey(params.exportFormat as "raw", pair.publicKey));
  }
  // WebCrypto exports the 97-byte uncompressed point; Knossos uses 49 bytes.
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
    ...splitRecordId(stored.rpId),
    suite: stored.suite,
    parts,
    storage: kinds.size === 1 ? [...kinds][0]! : "mixed",
    publicKey: stored.publicKey,
    keyId: key_id(stored.suite, stored.publicKey),
    epoch: stored.epoch ?? 0,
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
  return activateParts(stored, wasmUrl);
}

/** The signer for a key whose parts may be held by a worker. */
async function activateParts(
  stored: StoredKey & { suite: Suite; parts: StoredPart[] },
  wasmUrl: string,
): Promise<ActiveKey> {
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

/**
 * IndexedDB key for a site's account: the host for the default account,
 * `host#label` for a labelled one. A host never contains `#`.
 */
function recordIdFor(rpId: string, account?: string): string {
  return account === undefined ? rpId : `${rpId}#${account}`;
}

function splitRecordId(id: string): { rpId: string; account?: string } {
  const at = id.indexOf("#");
  return at < 0 ? { rpId: id } : { rpId: id.slice(0, at), account: id.slice(at + 1) };
}

/** IndexedDB key of the site's persona tag; `!` never occurs in a host. */
function personaIdFor(rpId: string): string {
  return `${rpId}!persona`;
}

/** Checks an account label: 1 to 64 bytes of UTF-8 (spec section 3.1). */
function checkAccountLabel(label: string): void {
  const n = new TextEncoder().encode(label).length;
  if (n < 1 || n > 64) throw new Error("an account label is 1 to 64 bytes");
}

/** The response header a server sets to confirm a rotation: lowercase hex of the new key id. */
export const KEY_ID_HEADER = "Knossos-Key-Id";

/** The response header with a confirmed rotation's cooling-off period, in milliseconds. */
export const ROTATION_DELAY_HEADER = "Knossos-Rotation-Delay-Ms";

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

/**
 * Reads, changes and writes the stored record in one transaction, so a
 * concurrent writer cannot be overwritten with a stale copy. `change`
 * returns the new record, or `undefined` to leave it as it is. Resolves to
 * whether it wrote.
 */
function updateRecord(
  db: IDBDatabase,
  rpId: string,
  change: (r: StoredKey | undefined) => StoredKey | undefined,
): Promise<boolean> {
  return new Promise((resolve, reject) => {
    const t = db.transaction(STORE, "readwrite");
    const store = t.objectStore(STORE);
    let wrote = false;
    const get = store.get(rpId) as IDBRequest<StoredKey | undefined>;
    get.onsuccess = () => {
      const updated = change(get.result);
      if (updated) {
        store.put(updated);
        wrote = true;
      }
    };
    t.oncomplete = () => resolve(wrote);
    t.onerror = () => reject(t.error);
    t.onabort = () => reject(t.error);
  });
}

/** Removes `next` as the pending key, if it still is. */
async function clearPending(db: IDBDatabase, rpId: string, next: PendingKey): Promise<void> {
  await updateRecord(db, rpId, (r) => {
    if (!r?.pending || !sameBytes(r.pending.publicKey, next.publicKey)) return undefined;
    const { pending: _, ...rest } = r;
    return rest;
  });
}

/** The stored record after a rotation to `next`: SDK 0.1 fields and the pending key removed. */
function promote(raw: StoredKey, next: PendingKey): StoredKey {
  return {
    rpId: raw.rpId,
    deviceId: raw.deviceId,
    suite: next.suite,
    parts: next.parts,
    publicKey: next.publicKey,
    epoch: next.epoch,
    createdAt: next.createdAt,
  };
}

/** New key parts for `suite`, in WebCrypto where possible. */
async function generateParts(
  suite: Suite,
  preferWasmSigner: boolean,
  wasmUrl: string,
): Promise<{ parts: StoredPart[]; worker: SignerWorker | null }> {
  let worker: SignerWorker | null = null;
  const parts: StoredPart[] = [];
  try {
    for (const alg of SUITE_PARTS[suite]) {
      if ((!preferWasmSigner || WEBCRYPTO_ONLY.has(alg)) && (await webCryptoSupports(alg))) {
        parts.push(await generateWebCrypto(alg));
        continue;
      }
      if (WEBCRYPTO_ONLY.has(alg)) throw new Error(`this browser's WebCrypto lacks ${alg}`);
      worker ??= await SignerWorker.start(wasmUrl);
      const created = await worker.call({ op: "create", alg });
      if (!created.publicKey || !created.sealed) throw new Error("worker did not create a key");
      parts.push({ algorithm: alg, storage: "wasm", sealed: created.sealed, publicKey: created.publicKey });
    }
  } catch (e) {
    worker?.terminate();
    throw e;
  }
  return { parts, worker };
}

/** Builds, signs and checks one proof; returns the bytes to send. */
async function signProof(
  active: ActiveKey,
  rpId: string,
  kind: ProofKind | "rotate" | "recover",
  options: ProofOptions,
  context: Uint8Array,
  timestampMs: number,
  nonce: Uint8Array,
  personaTag?: Uint8Array,
  recoveryBlock?: Uint8Array,
): Promise<Uint8Array> {
  const md = new MetadataBuilder();
  try {
    md.origin(location.origin);
    md.platform("web");
    md.device_id(active.info.deviceId);
    md.client_version(SDK_VERSION);
    if (options.challenge) md.challenge(options.challenge);
    if (options.siteToken) md.site_token(options.siteToken);
    for (const [k, v] of Object.entries(options.ext ?? {})) md.ext(k, v);
    if (personaTag) md.persona(personaTag);
    const ctx = recoveryBlock ? enrol_context(recoveryBlock) : context;
    const prepared = prepare(kind, rpId, active.info.suite, active.info.publicKey, timestampMs, nonce, md, ctx);
    try {
      const signature = await active.sign(prepared.transcript());
      if (kind !== "register") return prepared.finish(signature);
      return recoveryBlock
        ? prepared.finish_registration_with_recovery(signature, recoveryBlock)
        : prepared.finish_registration(signature);
    } finally {
      prepared.free();
    }
  } finally {
    md.free();
  }
}

/** A site-scoped Knossos client. */
export class KnossosClient {
  /** Server time minus local time, learned from `clock_skew` replies. */
  clockOffsetMs = 0;
  /** The most recent proof produced. */
  lastProof: ProofRecord | null = null;
  private creating: Promise<KeyInfo> | null = null;
  private pending: PendingKey | null = null;
  private changing = false;

  private constructor(
    readonly rpId: string,
    /** The account label, or undefined for the default account. */
    readonly account: string | undefined,
    private readonly db: IDBDatabase,
    private readonly preferWasmSigner: boolean,
    private readonly wasmUrl: string,
    /** The suite for keys this client creates. */
    readonly suite: Suite,
    private active: ActiveKey | null,
  ) {}

  /** Loads the WebAssembly module and any stored key for this site. */
  static async open(options: OpenOptions = {}): Promise<KnossosClient> {
    const wasmUrl = new URL(
      options.wasmUrl ?? new URL("./wasm/knossos_wasm_bg.wasm", import.meta.url),
      location.href,
    ).href;
    await initWasm({ module_or_path: wasmUrl });
    // Spec section 2: the relying party is always the host the page was
    // loaded from, never a value the page or the server supplies. Upper case
    // is rejected rather than normalised.
    const rpId = location.hostname;
    check_rp_id(rpId);
    if (options.account !== undefined) checkAccountLabel(options.account);
    const db = await openDb(options.dbName ?? "knossos");
    const recordId = recordIdFor(rpId, options.account);
    const stored = await tx(db, "readonly", (s) => s.get(recordId) as IDBRequest<StoredKey | undefined>);
    const active = stored ? await activate(stored, wasmUrl) : null;
    const suite = options.suite ?? DEFAULT_SUITE;
    if (!Object.hasOwn(SUITE_PARTS, suite)) throw new Error(`unknown suite ${suite}`);
    const client = new KnossosClient(
      rpId,
      options.account,
      db,
      options.preferWasmSigner ?? false,
      wasmUrl,
      suite,
      active,
    );
    client.pending = stored?.pending ?? null;
    await client.settlePendingKey();
    return client;
  }

  /** The IndexedDB key of this client's account. */
  private get recordId(): string {
    return recordIdFor(this.rpId, this.account);
  }

  /**
   * The labels of this site's accounts held in this browser; `""` stands
   * for the default account.
   */
  async accounts(): Promise<string[]> {
    const keys = (await tx(this.db, "readonly", (s) => s.getAllKeys())) as string[];
    return keys
      .filter((k) => k === this.rpId || k.startsWith(`${this.rpId}#`))
      .map((k) => splitRecordId(k).account ?? "")
      .sort();
  }

  /** This site's persona tag: random, created once, shared by its accounts. */
  private async personaTag(): Promise<Uint8Array> {
    const id = personaIdFor(this.rpId);
    const existing = await tx(this.db, "readonly", (s) => s.get(id) as IDBRequest<{ persona: Uint8Array } | undefined>);
    if (existing) return existing.persona;
    const persona = random(16);
    try {
      await tx(this.db, "readwrite", (s) => s.add({ rpId: id, persona }));
      return persona;
    } catch {
      // Another tab created it first.
      const again = await tx(this.db, "readonly", (s) => s.get(id) as IDBRequest<{ persona: Uint8Array } | undefined>);
      if (!again) throw new Error("could not store the persona tag");
      return again.persona;
    }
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
    const { parts, worker } = await generateParts(suite, this.preferWasmSigner, this.wasmUrl);
    const stored = {
      rpId: this.recordId,
      suite,
      parts,
      publicKey: concat(parts.map((p) => p.publicKey)),
      deviceId: random(16),
      createdAt: Date.now(),
      epoch: 0,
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
        (s) => s.get(this.recordId) as IDBRequest<StoredKey | undefined>,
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
    await tx(this.db, "readwrite", (s) => s.delete(this.recordId));
    this.active?.dispose();
    this.active = null;
    this.pending = null;
  }

  /** Builds a proof and returns the bytes to send. */
  async prove(
    kind: ProofKind,
    options: ProofOptions = {},
    context?: Uint8Array,
    offsetMs: number = this.clockOffsetMs,
  ): Promise<Uint8Array> {
    await this.settlePendingKey();
    const active = this.active;
    if (!active) throw new Error("no key for this site; call createKey() first");
    const started = performance.now();
    const personaTag = options.persona && kind === "register" ? await this.personaTag() : undefined;
    const block =
      options.recoveryCode !== undefined && kind === "register" ? this.recoveryBlock(options.recoveryCode) : undefined;
    const bytes = await signProof(
      active,
      this.rpId,
      kind,
      options,
      context ?? new Uint8Array(0),
      Date.now() + offsetMs,
      random(16),
      personaTag,
      block,
    );
    this.lastProof = { kind, suite: active.info.suite, bytes, proveMs: performance.now() - started };
    return bytes;
  }

  /**
   * A new rescue code: 16 random bytes as 28 characters in groups of four,
   * with a check value. Pass it as {@link ProofOptions.recoveryCode} when
   * registering, and show it to the user once the site has accepted it.
   */
  newRescueCode(): string {
    return rescue_code_encode(random(16));
  }

  /**
   * The recovery handle for a rescue code at this site, as lowercase hex:
   * what the site finds the account's recovery data and epoch by. A rescue
   * code belongs to one account, so the account label does not enter it,
   * and a browser that does not know the label can still recover. Throws
   * if the code is mistyped.
   */
  recoveryHandle(rescueCode: string): string {
    const code = rescue_code_parse(rescueCode);
    try {
      return toHex(recovery_handle(code, this.rpId));
    } finally {
      code.fill(0);
    }
  }

  /** The recovery block enrolling `rescueCode`'s recovery key for this account. */
  private recoveryBlock(rescueCode: string): Uint8Array {
    const code = rescue_code_parse(rescueCode);
    try {
      const key = WasmKey.recovery(code, RECOVERY_SUITE, this.rpId);
      try {
        const handle = recovery_handle(code, this.rpId);
        return recovery_block(RECOVERY_SUITE, key.publicKey(), handle, new Uint8Array(0));
      } finally {
        key.free();
      }
    } finally {
      code.fill(0);
    }
  }

  /**
   * Recovers this site's account with its rescue code, on this browser:
   * the account's recovery key moves it to a new key, created here, and
   * replaces itself with the recovery key of `newRescueCode`. The site
   * applies this at once and cancels any pending rotation; the account's
   * current key, wherever it is, stops working.
   *
   * `currentEpoch` is the account's epoch as the site reports it for the
   * recovery handle ({@link recoveryHandle}). Posts the recovery request to
   * `url` in the `knossos` form field.
   *
   * Show `newRescueCode` to the user before calling this, and keep it shown
   * until the outcome is definite: on success (the `Knossos-Key-Id` header)
   * it is the account's code and the old one is used up; on 401 or 409 the
   * old code still works; after any other failure the site may have applied
   * the recovery, so the user must keep both. A 401 can also mean the
   * account's epoch changed since it was read, for example because a
   * pending rotation took effect: read it again and retry once.
   *
   * This browser's slot for the account must be empty, unless
   * `replaceExistingKey` is set: recovering replaces the key held there,
   * and any pending rotation key, which only makes sense when that key is
   * the account's own key and is lost or compromised.
   *
   * The new key is saved before the request is sent. On a definitive
   * rejection (401 or 409) it is discarded; after any other failure it is
   * kept, as the pending key if this browser already had one, since only
   * the site knows whether the recovery happened.
   */
  async recover(
    url: string,
    rescueCode: string,
    options: ProofOptions & {
      newRescueCode: string;
      currentEpoch: number;
      suite?: Suite;
      replaceExistingKey?: boolean;
    },
  ): Promise<Response> {
    return this.exclusive(() => this.recoverOnce(url, rescueCode, options));
  }

  private async recoverOnce(
    url: string,
    rescueCode: string,
    options: ProofOptions & {
      newRescueCode: string;
      currentEpoch: number;
      suite?: Suite;
      replaceExistingKey?: boolean;
    },
  ): Promise<Response> {
    const suite = options.suite ?? this.suite;
    if (!Object.hasOwn(SUITE_PARTS, suite)) throw new Error(`unknown suite ${suite}`);
    if (!Number.isSafeInteger(options.currentEpoch) || options.currentEpoch < 0) {
      throw new Error("currentEpoch must be the epoch the site reports");
    }
    const resolved = sameOrigin(url);
    const existing = await tx(this.db, "readonly", (s) => s.get(this.recordId) as IDBRequest<StoredKey | undefined>);
    if (existing && !options.replaceExistingKey) {
      throw new Error(
        "this browser already holds a key for this account slot; open another account, or pass replaceExistingKey",
      );
    }
    const code = rescue_code_parse(rescueCode);
    let recoveryKey: WasmKey;
    try {
      recoveryKey = WasmKey.recovery(code, RECOVERY_SUITE, this.rpId);
    } finally {
      code.fill(0);
    }
    const nextBlock = this.recoveryBlock(options.newRescueCode);
    const recoveryPublic = recoveryKey.publicKey();
    const recoverySigner: ActiveKey = {
      info: {
        rpId: this.rpId,
        suite: RECOVERY_SUITE,
        parts: [],
        storage: "wasm",
        publicKey: recoveryPublic,
        keyId: key_id(RECOVERY_SUITE, recoveryPublic),
        epoch: options.currentEpoch,
        deviceId: random(16),
        createdAt: Date.now(),
      },
      sign: async (t) => recoveryKey.sign(t, random(32)),
      dispose: () => recoveryKey.free(),
    };

    let nextActive: ActiveKey | null = null;
    let next: PendingKey | null = null;
    let fresh = false;
    try {
      const { parts, worker } = await generateParts(suite, this.preferWasmSigner, this.wasmUrl);
      next = {
        suite,
        parts,
        publicKey: concat(parts.map((p) => p.publicKey)),
        epoch: options.currentEpoch + 1,
        createdAt: Date.now(),
      };
      const raw = await tx(this.db, "readonly", (s) => s.get(this.recordId) as IDBRequest<StoredKey | undefined>);
      const deviceId = raw?.deviceId ?? random(16);
      try {
        nextActive = activeKey({ rpId: this.recordId, deviceId, ...next }, worker);
      } catch (e) {
        worker?.terminate();
        throw e;
      }
      // Save the new key before sending: the site may apply the recovery
      // even if its answer is lost.
      const pendingNext = next;
      if (raw) {
        await updateRecord(this.db, this.recordId, (r) => (r ? { ...r, pending: pendingNext } : undefined));
      } else {
        fresh = true;
        await tx(this.db, "readwrite", (s) =>
          s.put({ rpId: this.recordId, deviceId, ...pendingNext } satisfies StoredKey),
        );
      }

      const started = performance.now();
      // After a lost answer the site may hold the new key: keep it in use.
      const unknownOutcome = () => {
        if (fresh) {
          this.active?.dispose();
          this.active = nextActive;
          nextActive = null;
        } else {
          this.pending = pendingNext;
        }
      };
      let res: Response;
      try {
        res = await this.withSkewRetry(async (offset) => {
        const timestamp = Date.now() + offset;
        const nonce = random(16);
        const authorise = recover_context(suite, pendingNext.publicKey, pendingNext.epoch, nextBlock);
        const first = await signProof(recoverySigner, this.rpId, "recover", options, authorise, timestamp, nonce);
        const accept = recover_accept_context(recoverySigner.info.keyId, nonce);
        const second = await signProof(nextActive!, this.rpId, "recover", options, accept, timestamp, random(16));
        const bytes = concat([first, second, pendingNext.publicKey, nextBlock]);
        this.lastProof = { kind: "recover", suite, bytes, proveMs: performance.now() - started };
        return fetch(resolved, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({ knossos: toBase64Url(bytes) }).toString(),
          credentials: "same-origin",
        });
      });
      } catch (e) {
        unknownOutcome();
        throw e;
      }

      const confirmed =
        res.ok && !res.redirected && res.headers.get(KEY_ID_HEADER)?.toLowerCase() === toHex(nextActive!.info.keyId);
      if (confirmed) {
        this.active?.dispose();
        this.active = nextActive;
        nextActive = null;
        this.pending = null;
        await updateRecord(this.db, this.recordId, (r) =>
          r && sameBytes((r.pending ?? r).publicKey, pendingNext.publicKey) ? promote(r, pendingNext) : undefined,
        ).catch(() => undefined);
        return res;
      }
      // Refusals that applied nothing: the proof failed (401), the origin
      // was refused (403), the record conflicted (409), or the site was
      // rate-limiting before it looked at the request (429).
      if ([401, 403, 409, 429].includes(res.status)) {
        if (fresh) await tx(this.db, "readwrite", (s) => s.delete(this.recordId));
        else await clearPending(this.db, this.recordId, pendingNext);
      } else {
        unknownOutcome();
      }
      return res;
    } finally {
      nextActive?.dispose();
      recoverySigner.dispose();
    }
  }

  /**
   * The identifier of a rescue code's recovery key at this site, as
   * lowercase hex: compare it with the account's recovery key to learn
   * whether the site enrolled this code. Throws if the code is mistyped.
   */
  recoveryKeyId(rescueCode: string): string {
    const code = rescue_code_parse(rescueCode);
    try {
      const key = WasmKey.recovery(code, RECOVERY_SUITE, this.rpId);
      try {
        return toHex(key_id(RECOVERY_SUITE, key.publicKey()));
      } finally {
        key.free();
      }
    } finally {
      code.fill(0);
    }
  }

  /**
   * Keeps `tag` as this site's persona tag if this browser has none yet:
   * after recovering an account into a new browser, adopt the tag the site
   * has for it, so the browser does not present a second persona.
   */
  async adoptPersonaTag(tag: Uint8Array): Promise<void> {
    if (tag.length !== 16) throw new Error("a persona tag is 16 bytes");
    const id = personaIdFor(this.rpId);
    await tx(this.db, "readwrite", (s) => s.add({ rpId: id, persona: tag })).catch(() => undefined);
  }

  /** The next key of a rotation whose outcome is unknown, if any. See {@link rotateKey}. */
  get pendingKey(): {
    suite: Suite;
    publicKey: Uint8Array;
    keyId: Uint8Array;
    epoch: number;
    /** Local time the server applies it, if the server confirmed a scheduled rotation. */
    effectiveAt?: number;
  } | null {
    const p = this.pending;
    if (!p) return null;
    return {
      suite: p.suite,
      publicKey: p.publicKey,
      keyId: key_id(p.suite, p.publicKey),
      epoch: p.epoch,
      ...(p.effectiveAt !== undefined ? { effectiveAt: p.effectiveAt } : {}),
    };
  }

  /**
   * Switches to a scheduled key once its cooling-off period has passed.
   * Called before every proof and when the client opens.
   */
  async settlePendingKey(): Promise<void> {
    const p = this.pending;
    if (!p?.effectiveAt || Date.now() < p.effectiveAt || this.changing) return;
    await this.adoptPendingKey().catch(() => undefined);
  }

  /**
   * Cancels a pending rotation at `url` with a request proof from the
   * current key, bound to that endpoint. Works whether or not this browser
   * started the rotation: a rotation started by injected script shows up
   * in the site's account data, and the current key can stop it until it
   * takes effect. On success any pending key here is forgotten. Sites
   * should require a challenge, so that a cancellation cannot be signed
   * ahead of time; pass it in `options.challenge`.
   */
  async cancelRotation(url: string, options: ProofOptions = {}): Promise<Response> {
    const res = await this.fetch(url, { method: "POST" }, options);
    if (res.ok) await this.discardPendingKey();
    return res;
  }

  /**
   * Moves this site's account to a new key, possibly of another suite
   * (`options.suite`, default the client's suite), by posting a rotation
   * request to `url` in the `knossos` form field. Sites should require a
   * challenge; pass it in `options.challenge`. `options.currentEpoch` is the
   * record's epoch as the site reports it, if the site's count may differ
   * from this browser's.
   *
   * The new key is saved as pending before the request is sent, and adopted
   * only when the server confirms it with the `Knossos-Key-Id` response
   * header. It is discarded on a definitive rejection (401 or 409). After
   * any other outcome (a network error, a 5xx, a redirect) only the server
   * knows which key the account has, so the new key stays pending:
   * {@link pendingKey} is set, and the site calls {@link adoptPendingKey} if
   * the account has the new key, or {@link discardPendingKey} if not.
   */
  async rotateKey(
    url: string,
    options: ProofOptions & { suite?: Suite; currentEpoch?: number } = {},
  ): Promise<Response> {
    return this.exclusive(() => this.rotateOnce(url, options));
  }

  private async rotateOnce(
    url: string,
    options: ProofOptions & { suite?: Suite; currentEpoch?: number },
  ): Promise<Response> {
    const current = this.active;
    if (!current) throw new Error("no key for this site; call createKey() first");
    const suite = options.suite ?? this.suite;
    if (!Object.hasOwn(SUITE_PARTS, suite)) throw new Error(`unknown suite ${suite}`);
    const resolved = sameOrigin(url);
    // Read inside the lock: another tab may have rotated or left a pending key.
    const raw = await tx(this.db, "readonly", (s) => s.get(this.recordId) as IDBRequest<StoredKey | undefined>);
    if (!raw) throw new Error("the stored key is gone");
    if (raw.pending) {
      this.pending = raw.pending;
      throw new Error("a rotation is pending; adopt or discard it first");
    }
    if (!sameBytes(raw.publicKey, current.info.publicKey)) {
      throw new Error("the stored key was changed in another tab; open the client again");
    }

    const { parts, worker } = await generateParts(suite, this.preferWasmSigner, this.wasmUrl);
    const next: PendingKey = {
      suite,
      parts,
      publicKey: concat(parts.map((p) => p.publicKey)),
      epoch: (options.currentEpoch ?? raw.epoch ?? 0) + 1,
      createdAt: Date.now(),
    };
    let nextActive: ActiveKey;
    try {
      nextActive = activeKey({ rpId: this.recordId, deviceId: raw.deviceId, ...next }, worker);
    } catch (e) {
      worker?.terminate();
      throw e;
    }
    try {
      await updateRecord(this.db, this.recordId, (r) =>
        r && !r.pending && sameBytes(r.publicKey, raw.publicKey) ? { ...r, pending: next } : undefined,
      ).then((written) => {
        if (!written) throw new Error("the stored key was changed in another tab; open the client again");
      });
    } catch (e) {
      nextActive.dispose();
      throw e;
    }

    let sent = false;
    let res: Response;
    try {
      res = await this.withSkewRetry(async (offset) => {
        const started = performance.now();
        const timestamp = Date.now() + offset;
        const nonce = random(16);
        const authorise = rotate_context(suite, next.publicKey, next.epoch);
        const first = await signProof(current, this.rpId, "rotate", options, authorise, timestamp, nonce);
        const accept = rotate_accept_context(current.info.keyId, nonce);
        const second = await signProof(nextActive, this.rpId, "rotate", options, accept, timestamp, random(16));
        const bytes = concat([first, second, next.publicKey]);
        this.lastProof = { kind: "rotate", suite, bytes, proveMs: performance.now() - started };
        const form = new URLSearchParams({ knossos: toBase64Url(bytes) });
        sent = true;
        return fetch(resolved, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: form.toString(),
          credentials: "same-origin",
        });
      });
    } catch (e) {
      nextActive.dispose();
      if (sent) this.pending = next; // the server may have it
      else await clearPending(this.db, this.recordId, next);
      throw e;
    }

    const confirmed =
      res.ok && !res.redirected && res.headers.get(KEY_ID_HEADER)?.toLowerCase() === toHex(nextActive.info.keyId);
    const delayMs = Number(res.headers.get(ROTATION_DELAY_HEADER) ?? "0");
    if (confirmed && Number.isSafeInteger(delayMs) && delayMs > 0) {
      // Scheduled: the current key stays in use, and can cancel, until the
      // server applies the rotation. Then settle() switches keys.
      const scheduled: PendingKey = { ...next, effectiveAt: Date.now() + delayMs };
      await updateRecord(this.db, this.recordId, (r) =>
        r?.pending && sameBytes(r.pending.publicKey, next.publicKey) ? { ...r, pending: scheduled } : undefined,
      ).catch(() => undefined);
      this.pending = scheduled;
      nextActive.dispose();
      return res;
    }
    if (confirmed) {
      this.active = nextActive;
      current.dispose();
      this.pending = null;
      // If this write fails the record keeps the pending key, and the next
      // open() offers it through pendingKey.
      await updateRecord(this.db, this.recordId, (r) =>
        r?.pending && sameBytes(r.pending.publicKey, next.publicKey) ? promote(r, next) : undefined,
      ).catch(() => undefined);
      return res;
    }
    nextActive.dispose();
    if (res.status === 401 || res.status === 409) {
      await clearPending(this.db, this.recordId, next);
    } else {
      this.pending = next;
    }
    return res;
  }

  /** Switches to the pending key of an interrupted rotation. */
  async adoptPendingKey(): Promise<KeyInfo> {
    return this.exclusive(async () => {
      const raw = await tx(this.db, "readonly", (s) => s.get(this.recordId) as IDBRequest<StoredKey | undefined>);
      const next = raw?.pending;
      if (!raw || !next) throw new Error("no pending key");
      const active = await activate(promote(raw, next), this.wasmUrl);
      const written = await updateRecord(this.db, this.recordId, (r) =>
        r?.pending && sameBytes(r.pending.publicKey, next.publicKey) ? promote(r, next) : undefined,
      );
      if (!written) {
        active.dispose();
        throw new Error("the stored key was changed in another tab; open the client again");
      }
      this.active?.dispose();
      this.active = active;
      this.pending = null;
      return active.info;
    });
  }

  /** Forgets the pending key of an interrupted rotation. */
  async discardPendingKey(): Promise<void> {
    return this.exclusive(async () => {
      const raw = await tx(this.db, "readonly", (s) => s.get(this.recordId) as IDBRequest<StoredKey | undefined>);
      if (raw?.pending) await clearPending(this.db, this.recordId, raw.pending);
      this.pending = null;
    });
  }

  /** Runs `fn` alone: one key change at a time in this tab and, where supported, across tabs. */
  private async exclusive<T>(fn: () => Promise<T>): Promise<T> {
    if (this.changing) throw new Error("a key change is already in progress");
    this.changing = true;
    try {
      const locks = (navigator as Navigator & { locks?: LockManager }).locks;
      return locks ? await locks.request(`knossos-key:${this.recordId}`, fn) : await fn();
    } finally {
      this.changing = false;
    }
  }

  /**
   * Posts a registration or login form with the proof in the `knossos` field.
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
      form.set("knossos", toBase64Url(await this.prove(kind, options, undefined, offset)));
      return fetch(resolved, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: form.toString(),
        credentials: "same-origin",
      });
    });
  }

  /**
   * Builds `Authorization: Knossos <proof>` for a request. `method` must be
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
    return `Knossos ${toBase64Url(await this.prove("request", options, ctx, offsetMs))}`;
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
    throw new Error("Knossos proofs are only sent to this site's origin");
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
