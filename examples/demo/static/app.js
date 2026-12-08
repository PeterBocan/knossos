// Demo page logic. All protocol work happens in the SDK (vendor/index.js).
import { KnossosClient, toHex, toBase64Url } from "./vendor/index.js";

const $ = (id) => document.getElementById(id);

const params = new URLSearchParams(location.search);
let client;
let lastRequest = null;

function fromBase64Url(s) {
  const b = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(b, (c) => c.charCodeAt(0));
}

function status(el, text, kind = "") {
  el.textContent = text;
  el.className = `status ${kind}`;
}

const SUITES = {
  ed25519: { byte: 1, label: "Ed25519", proof: [["proof", "Proof R ‖ s", 64]], key: [["pk", "Public key X", 32]] },
  p384: { byte: 2, label: "ECDSA P-384", proof: [["proof", "ECDSA r ‖ s", 96]], key: [["pk", "Public key X (P-384)", 49]] },
  "p384-mldsa44": {
    byte: 3,
    label: "ECDSA P-384 + ML-DSA-44, both must verify",
    proof: [
      ["proof", "ECDSA r ‖ s", 96],
      ["pq", "ML-DSA-44 signature", 2420],
    ],
    key: [
      ["pk", "Public key (P-384)", 49],
      ["pq", "Public key (ML-DSA-44)", 1312],
    ],
  },
};
SUITES.rsa2048 = { byte: 4, label: "RSA-2048 PSS (experimental)", proof: [["proof", "RSA-PSS signature", 256]], key: [["pk", "Public key (modulus)", 256]] };
SUITES.rsa3072 = { byte: 5, label: "RSA-3072 PSS (experimental)", proof: [["proof", "RSA-PSS signature", 384]], key: [["pk", "Public key (modulus)", 384]] };
SUITES["rsa3072-mldsa44"] = {
  byte: 6,
  label: "RSA-3072 + ML-DSA-44, both must verify (experimental)",
  proof: [
    ["proof", "RSA-PSS signature", 384],
    ["pq", "ML-DSA-44 signature", 2420],
  ],
  key: [
    ["pk", "Public key (RSA-3072 modulus)", 384],
    ["pq", "Public key (ML-DSA-44)", 1312],
  ],
};
const SUITE_BY_BYTE = Object.fromEntries(Object.entries(SUITES).map(([name, s]) => [s.byte, name]));
const ALGORITHMS = { ed25519: "Ed25519", p384: "P-384", "ml-dsa-44": "ML-DSA-44", "rsa-2048": "RSA-2048", "rsa-3072": "RSA-3072" };

/** Hex, shortened in the middle when long. */
function shortHex(bytes, keep = 48) {
  if (bytes.length <= keep) return toHex(bytes);
  return `${toHex(bytes.subarray(0, keep))}… (${bytes.length} bytes)`;
}

function ms(x) {
  return x < 1 ? `${(x * 1000).toFixed(0)} µs` : `${x.toFixed(x < 10 ? 2 : 0)} ms`;
}

// ---- identity -------------------------------------------------------------

function renderKey() {
  const k = client.key;
  $("key-facts").hidden = !k;
  $("no-key").hidden = !!k;
  $("create-key").hidden = !!k;
  $("prefer-wasm").parentElement.hidden = !!k;
  $("suite-pick").hidden = !!k;
  // An interrupted rotation (outcome unknown); a scheduled one is shown with the account.
  $("pending-row").hidden = !client.pendingKey || client.pendingKey.effectiveAt !== undefined;
  $("forget-key").hidden = !k;
  for (const id of ["register", "login"]) $(id).disabled = !k;
  $("send").disabled = !k;
  if (!k) return;
  $("key-account").textContent = k.account ?? "default";
  $("key-suite").textContent = SUITES[k.suite].label;
  $("key-storage").textContent = k.parts
    .map(
      (p) =>
        `${ALGORITHMS[p.algorithm]}: ` +
        (p.storage === "webcrypto"
          ? "WebCrypto, non-extractable (page scripts can use it but not read it)"
          : "WebAssembly worker, sealed under a non-extractable AES key (injected script could steal it)"),
    )
    .join(" · ");
  $("key-id").textContent = toHex(k.keyId);
  $("key-pub").textContent = shortHex(k.publicKey, 64);
  $("key-device").textContent = toHex(k.deviceId);
}

async function createKey() {
  $("create-key").disabled = true;
  try {
    await client.createKey();
    renderKey();
    status($("account-status"), "Identity created. Register to open an account with it.", "ok");
  } catch (e) {
    status($("account-status"), `Could not create a key: ${e.message ?? e}`, "bad");
  } finally {
    $("create-key").disabled = false;
  }
}

async function forgetKey() {
  if (!confirm("Forget this identity? Accounts registered with it can no longer be reached from this browser.")) return;
  await client.deleteKey();
  await fetch("/api/logout", { method: "POST" });
  showAccount(null);
  renderKey();
}

// ---- account ----------------------------------------------------------------

let currentAccount = null;
let siteConfig = {};

/** Navigates to the same page with `account` selected (`""` for the default). */
function switchAccount(account) {
  const url = new URL(location.href);
  if (account) url.searchParams.set("account", account);
  else url.searchParams.delete("account");
  location.replace(url);
}

async function renderAccounts() {
  const sel = $("account");
  const labels = new Set(await client.accounts());
  labels.add(client.account ?? "");
  sel.replaceChildren(
    ...[...labels].sort().map((l) => {
      const o = document.createElement("option");
      o.value = l;
      o.textContent = l || "default";
      return o;
    }),
  );
  sel.value = client.account ?? "";
}

let settleTimer = null;

function showRotation(account) {
  const p = account?.pending_rotation;
  $("rotation-banner").hidden = !p;
  $("rotate-row").hidden = !!p;
  clearTimeout(settleTimer);
  if (!p) return;
  const mine = client.pendingKey && toHex(client.pendingKey.keyId) === p.key_id;
  const when = new Date(p.effective_at_ms).toLocaleTimeString();
  $("rotation-text").textContent = mine
    ? `Rotation to a new ${SUITES[p.suite].label} key is scheduled for ${when}. Until then this key keeps working and can cancel it.`
    : `A rotation this browser did not start is pending: the account moves to key ${p.key_id.slice(0, 8)}… at ${when}. If it was not you, cancel it now.`;
  // Switch keys when it takes effect.
  settleTimer = setTimeout(async () => {
    await client.settlePendingKey();
    renderKey();
    const me = await fetch("/api/me");
    showAccount(me.ok ? (await me.json()).account : null);
  }, Math.max(0, p.effective_at_ms - Date.now()) + 500);
}

async function cancelRotation() {
  const el = $("account-status");
  // Cancelling needs a fresh challenge, so a cancellation cannot be signed
  // ahead of time by script that once had the use of the key.
  const res = await client.cancelRotation("/api/rotate/cancel", { challenge: await getChallenge() });
  status(el, res.ok ? "Rotation cancelled; the account keeps its current key." : `Cancel failed: ${res.status}.`, res.ok ? "ok" : "bad");
  const me = await fetch("/api/me");
  if (me.ok) showAccount((await me.json()).account);
  renderKey();
  refreshLog();
}

function showAccount(account) {
  currentAccount = account;
  showRotation(account);
  $("signed-out").hidden = !!account;
  $("signed-in").hidden = !account;
  if (!account) return;
  $("acct-name").textContent = account.name;
  $("acct-balance").textContent = account.balance.toLocaleString();
  $("acct-user").textContent = account.user_id;
  $("acct-recovery").textContent = account.recovery
    ? `rescue code enrolled (recovery key ${account.recovery.key_id.slice(0, 8)}…, ${SUITES[account.recovery.suite].label})`
    : "none: if this key is lost, so is the account";
  $("acct-bytes").textContent = account.stored_bytes;
  $("acct-record").textContent = [
    `user_id     ${account.user_id}   16 B`,
    `key_id      ${account.key_id}   16 B`,
    `suite       ${account.suite}   1 B`,
    `public_key  ${account.public_key.length > 128 ? `${account.public_key.slice(0, 96)}…` : account.public_key}   ${account.public_key.length / 2} B`,
    `epoch       ${account.epoch}   4 B`,
    `created_at  ${new Date(account.created_at_ms).toISOString()}   8 B`,
    ...(account.recovery ? [`recovery    key ${account.recovery.key_id}, handle, data   ${account.recovery.stored_bytes} B`] : []),
  ].join("\n");
}

async function getChallenge() {
  const res = await fetch("/api/challenge", { method: "POST" });
  const body = await res.json();
  return fromBase64Url(body.challenge);
}

async function authenticate(kind) {
  const el = $("account-status");
  const challengeMode = $("challenge-mode").checked;
  const endpoint = kind === "register" ? "/api/register" : "/api/login";
  const name = $("name").value.trim();
  for (const id of ["register", "login"]) $(id).disabled = true;
  try {
    const started = performance.now();
    const options = {};
    if (challengeMode) options.challenge = await getChallenge();
    if (kind === "register" && name) options.ext = { name };
    // The site asks for the persona tag only if it allows one account per person.
    if (kind === "register" && siteConfig.one_account_per_person) options.persona = true;
    // A rescue code, shown before sending: if the answer is lost, the site
    // may have enrolled it, and only this code could then recover the
    // account. A code whose registration outcome is unknown is reused, never
    // replaced.
    const banner = $("rescue-banner");
    const retrying = banner.dataset.state === "unknown-register";
    let rescue = null;
    if (kind === "register" && $("with-recovery").checked) {
      rescue = retrying ? $("rescue-code").textContent : client.newRescueCode();
      options.recoveryCode = rescue;
      if (!retrying) showRescueCode(rescue, "pending");
    }
    const res = await client.submit(
      // Each route has a fixed freshness policy; the client cannot pick it.
      endpoint + (challengeMode ? "/challenge" : ""),
      kind,
      options,
    );
    const total = performance.now() - started;
    const body = await res.json().catch(() => ({}));
    if (res.ok) {
      showAccount(body.account);
      showProof(body.proof, total);
      const verb = kind === "register" ? "Registered" : "Signed in";
      status(el, `${verb} in ${challengeMode ? "two round trips" : "one round trip"}.`, "ok");
      if (rescue) showRescueCode(rescue, "final");
      if (kind === "authenticate") settleUnknownCode(body.account);
    } else if (rescue && ![401, 403, 409, 429].includes(res.status)) {
      showRescueCode(rescue, "unknown-register");
      status(el, `Server answered ${res.status}; the outcome is unknown, so keep the rescue code shown.`, "warn");
    } else if (res.status === 409 && retrying) {
      status(el, "This identity already has an account, perhaps from the attempt whose answer was lost. Sign in to see whether the rescue code shown is the account's.", "warn");
    } else if (res.status === 409 && body.error === "one_account_per_person") {
      status(el, "This site allows one account per person, and you already have one here. Switch to that account and sign in.", "warn");
    } else if (res.status === 409) {
      status(el, "This identity already has an account. Sign in instead.", "warn");
    } else {
      status(el, `Server answered ${res.status} ${body.error ?? ""}.${kind === "authenticate" ? " Is this identity registered?" : ""}`, "bad");
    }
  } catch (e) {
    status(el, `Failed: ${e.message ?? e}`, "bad");
    if ($("rescue-banner").dataset.state === "pending") {
      showRescueCode($("rescue-code").textContent, "unknown-register");
    }
  } finally {
    if ($("rescue-banner").dataset.state === "pending") hideRescueCode();
    renderKey();
    refreshLog();
  }
}

async function rotateKey() {
  const el = $("account-status");
  const suite = $("rotate-suite").value;
  $("rotate").disabled = true;
  try {
    const started = performance.now();
    // Rotation hands the account to a new key, so the server requires a challenge.
    const res = await client.rotateKey("/api/rotate", {
      suite,
      challenge: await getChallenge(),
      // The server's count of key generations is authoritative.
      ...(currentAccount ? { currentEpoch: currentAccount.epoch } : {}),
    });
    const total = performance.now() - started;
    const body = await res.json().catch(() => ({}));
    if (res.ok && client.pendingKey?.effectiveAt !== undefined) {
      showAccount(body.account);
      showProof(body.proof, total);
      status(el, `Rotation scheduled. The account moves to the new ${SUITES[suite].label} key when the cooling-off period ends.`, "ok");
    } else if (client.pendingKey) {
      status(el, `Server answered ${res.status}; the outcome is unknown, so the new key is kept as pending.`, "warn");
    } else if (res.ok) {
      showAccount(body.account);
      showProof(body.proof, total);
      status(el, `Account moved to a new ${SUITES[suite].label} key (epoch ${body.account.epoch}). The old key no longer signs in.`, "ok");
    } else {
      status(el, `Server answered ${res.status} ${body.error ?? ""}; the old key is kept.`, "bad");
    }
  } catch (e) {
    status(el, `Failed: ${e.message ?? e}`, "bad");
  } finally {
    $("rotate").disabled = false;
    renderKey();
    refreshLog();
  }
}

const RESCUE_TEXT = {
  pending:
    "Write down this new rescue code now, before the site answers. If the answer is lost, the site may already have enrolled it, and only this code could then recover the account.",
  final:
    "Write down this rescue code and keep it offline. It is the account's only rescue code; the site cannot show it again, and this browser does not keep it.",
  "unknown-register":
    "The outcome is unknown: the site may have enrolled this rescue code. Keep it. Registering again reuses it, and signing in shows whether it is the account's code.",
  "unknown-recover":
    "The outcome is unknown: the site may have enrolled this new rescue code. Keep it and the old one until signing in shows which applies.",
};

/**
 * After signing in, resolves a code whose outcome was unknown: it is the
 * account's code if the account's recovery key is the code's.
 */
function settleUnknownCode(account) {
  const state = $("rescue-banner").dataset.state;
  if (state !== "unknown-register" && state !== "unknown-recover") return;
  const code = $("rescue-code").textContent;
  let enrolled = false;
  try {
    enrolled = !!account?.recovery && account.recovery.key_id === client.recoveryKeyId(code);
  } catch {
    enrolled = false;
  }
  if (enrolled) showRescueCode(code, "final");
  else hideRescueCode();
}

function fromHex(hex) {
  return Uint8Array.from(hex.match(/../g) ?? [], (b) => parseInt(b, 16));
}

function showRescueCode(code, state) {
  $("rescue-code").textContent = code;
  $("rescue-text").textContent = RESCUE_TEXT[state];
  $("rescue-banner").dataset.state = state;
  $("rescue-banner").hidden = false;
}

function hideRescueCode() {
  $("rescue-code").textContent = "";
  $("rescue-banner").dataset.state = "";
  $("rescue-banner").hidden = true;
}

async function recoveryEpoch(handle) {
  // A POST, so that the handle stays out of URLs and access logs.
  const info = await fetch("/api/recovery", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ handle }),
  });
  return info.ok ? (await info.json()).epoch : null;
}

async function recoverAccount() {
  const el = $("account-status");
  const code = $("rescue-input").value.trim();
  $("recover").disabled = true;
  let newRescueCode = null;
  try {
    // The rescue code finds the account: the site knows it by a handle
    // derived from the code, and reports the epoch the request must name.
    const handle = client.recoveryHandle(code);
    let epoch = await recoveryEpoch(handle);
    if (epoch === null) {
      status(el, "No account here has that rescue code.", "bad");
      return;
    }
    const replaceExistingKey = !!client.key;
    if (replaceExistingKey && !confirm("This browser already holds a key for this account slot. Recovering replaces it. Continue?")) {
      return;
    }
    newRescueCode = client.newRescueCode();
    showRescueCode(newRescueCode, "pending");
    const started = performance.now();
    const attempt = () =>
      client.recover("/api/recover", code, {
        newRescueCode,
        currentEpoch: epoch,
        suite: $("suite").value,
        replaceExistingKey: replaceExistingKey || !!client.key,
      });
    let res = await attempt();
    if (res.status === 401 || res.status === 409) {
      // A pending rotation may have taken effect since the epoch was read,
      // or the record changed while the request was checked: read the
      // epoch again and retry once.
      const again = await recoveryEpoch(handle);
      if (again !== null && (again !== epoch || res.status === 409)) {
        epoch = again;
        res = await attempt();
      }
    }
    const total = performance.now() - started;
    const body = await res.json().catch(() => ({}));
    if (res.ok) {
      $("rescue-input").value = "";
      showAccount(body.account);
      showProof(body.proof, total);
      showRescueCode(newRescueCode, "final");
      // Keep the persona tag the site has for the account, if any, so this
      // browser does not present a second one.
      if (body.account?.persona) await client.adoptPersonaTag(fromHex(body.account.persona));
      status(el, "Account recovered to a new key in this browser. The old key no longer works; the old rescue code is used up.", "ok");
    } else if (res.status === 401 || res.status === 409) {
      hideRescueCode();
      status(el, `Server answered ${res.status} ${body.error ?? ""}; the old rescue code still works.`, "bad");
    } else if ([403, 429].includes(res.status)) {
      hideRescueCode();
      status(el, `Server answered ${res.status} ${body.error ?? ""}; nothing changed, and the old rescue code still works.`, "bad");
    } else {
      showRescueCode(newRescueCode, "unknown-recover");
      status(el, `Server answered ${res.status}; the outcome is unknown.`, "warn");
    }
  } catch (e) {
    if (newRescueCode) showRescueCode(newRescueCode, "unknown-recover");
    status(el, `Recovery failed: ${e.message ?? e}`, "bad");
  } finally {
    $("recover").disabled = false;
    renderKey();
    await renderAccounts();
    refreshLog();
  }
}

async function logout() {
  await fetch("/api/logout", { method: "POST" });
  showAccount(null);
  status($("account-status"), "Signed out. The key stays; sign in again any time.", "");
}

// ---- signed requests --------------------------------------------------------

async function sendTransfer() {
  const el = $("request-status");
  const body = JSON.stringify({ to: $("to").value, amount: Number($("amount").value) });
  $("send").disabled = true;
  try {
    const started = performance.now();
    const res = await client.fetch(
      "/api/transfer",
      { method: "POST", body, headers: { "Content-Type": "application/json" } },
    );
    const total = performance.now() - started;
    const out = await res.json().catch(() => ({}));
    // Keep what was sent so it can be replayed or tampered with.
    lastRequest = {
      body,
      authorization: `Knossos ${toBase64Url(client.lastProof.bytes)}`,
    };
    $("replay").disabled = false;
    $("tamper").disabled = false;
    if (res.ok) {
      showProof(out.proof, total);
      status(el, `Sent ${out.receipt.amount} to ${out.receipt.to}. New balance ${out.receipt.balance}.`, "ok");
      $("acct-balance").textContent = out.receipt.balance.toLocaleString();
    } else if (res.status === 401) {
      status(el, "401 invalid_proof: is this identity registered?", "bad");
    } else {
      status(el, `The proof was valid, but the server refused the transfer (${res.status} ${out.error ?? ""}).`, "warn");
    }
  } catch (e) {
    status(el, `Failed: ${e.message ?? e}`, "bad");
  } finally {
    $("send").disabled = !client.key;
    refreshLog();
  }
}

async function resend(tamper) {
  if (!lastRequest) return;
  const el = $("request-status");
  let body = lastRequest.body;
  if (tamper) {
    const parsed = JSON.parse(body);
    parsed.amount = 900;
    body = JSON.stringify(parsed);
  }
  const res = await fetch("/api/transfer", {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: lastRequest.authorization },
    body,
  });
  const out = await res.json().catch(() => ({}));
  if (res.ok) {
    status(el, "Unexpected: the server accepted it.", "bad");
  } else {
    const what = tamper ? "Changing the amount broke the proof" : "The same proof cannot be used twice";
    status(el, `${what}: ${res.status} ${out.error}. The server log says why.`, "ok");
  }
  refreshLog();
}

// ---- proof inspector ------------------------------------------------------

const HEADER = [
  ["suite", "Suite", 1],
  ["type", "Type", 1],
  ["key_id", "Key ID", 16],
  ["ts", "Timestamp", 8],
  ["nonce", "Nonce", 16],
  ["mlen", "Metadata length", 2],
];

/** Labels the fields of the envelope at `at`; returns them, its suite and where it ends. */
function envelopeAt(bytes, at, prefix) {
  const suite = SUITES[SUITE_BY_BYTE[bytes[at]]];
  const mlen = (bytes[at + 42] << 8) | bytes[at + 43];
  const segs = [];
  for (const [cls, label, n] of [...HEADER, ["md", "Metadata (CBOR)", mlen], ...suite.proof]) {
    segs.push([cls, prefix + label, bytes.subarray(at, at + n)]);
    at += n;
  }
  return { segs, suite, end: at };
}

/**
 * Splits what was sent into labelled fields: an envelope; for registration
 * followed by the public key and any recovery block; for rotation and
 * recovery the first key's envelope, the next key's envelope and the next
 * public key, and for recovery the new recovery block.
 */
function segments(bytes, kind) {
  const two = kind === "rotate" || kind === "recover";
  const first = envelopeAt(bytes, 0, kind === "rotate" ? "Current key: " : kind === "recover" ? "Recovery key: " : "");
  const segs = first.segs;
  let { suite, end } = first;
  if (two) {
    const second = envelopeAt(bytes, end, "Next key: ");
    segs.push(...second.segs);
    ({ suite, end } = second);
  }
  if (kind === "register" || two) {
    for (const [cls, label, n] of suite.key) {
      segs.push([cls, (two ? "Next key: " : "") + label, bytes.subarray(end, end + n)]);
      end += n;
    }
  }
  if (end < bytes.length) {
    // A recovery block: suite, key, handle, data length, data.
    const rsuite = SUITES[SUITE_BY_BYTE[bytes[end]]];
    segs.push(["suite", "Recovery block: suite", bytes.subarray(end, end + 1)]);
    end += 1;
    for (const [cls, label, n] of rsuite.key) {
      segs.push([cls, `Recovery block: ${label.replace("Public key", "recovery key")}`, bytes.subarray(end, end + n)]);
      end += n;
    }
    segs.push(["nonce", "Recovery block: handle", bytes.subarray(end, end + 16)]);
    segs.push(["mlen", "Recovery block: data length", bytes.subarray(end + 16, end + 18)]);
    segs.push(["md", "Recovery block: data", bytes.subarray(end + 18)]);
  }
  return segs;
}

function showProof(proof, totalMs) {
  const rec = client.lastProof;
  $("no-proof").hidden = true;
  $("proof").hidden = false;
  $("m-size").textContent = `${rec.bytes.length}`;
  $("m-prove").textContent = ms(rec.proveMs);
  $("m-verify").textContent = proof ? ms(proof.verify_us / 1000) : "–";
  $("m-rtt").textContent = ms(totalMs);

  const dump = $("hexdump");
  const legend = $("legend");
  dump.replaceChildren();
  legend.replaceChildren();
  for (const [cls, label, bytes] of segments(rec.bytes, rec.kind)) {
    if (bytes.length === 0) continue;
    const span = document.createElement("span");
    span.className = `seg ${cls}`;
    span.title = `${label}: ${bytes.length} bytes`;
    // Post-quantum fields run to kilobytes; show their start.
    span.textContent = bytes.length > 96 ? `${toHex(bytes.subarray(0, 96))}… ${bytes.length - 96} more bytes ` : toHex(bytes);
    dump.append(span);
    const li = document.createElement("li");
    li.innerHTML = `<span class="swatch ${cls}"></span>`;
    li.append(`${label} · ${bytes.length} B`);
    legend.append(li);
  }

  const facts = $("proof-facts");
  facts.replaceChildren();
  if (!proof) return;
  const md = proof.metadata;
  const skew = proof.server_time_ms - proof.timestamp_ms;
  const rows = [
    ["Suite", SUITES[proof.suite]?.label ?? proof.suite],
    ["Type", proof.type],
    ["Freshness", proof.challenged ? "server challenge" : `timestamp, ${skew} ms behind server clock`],
    ["Envelope", `${proof.envelope_len} bytes (44 header + ${proof.metadata_len} metadata + ${proof.proof_len} proof)`],
    ["Origin claimed", md.origin ?? "–"],
    ["Origin observed", proof.observed_origin ?? "–"],
    ["Origins match", proof.origin_matches === null ? "–" : proof.origin_matches ? "yes" : "NO: risk signal"],
    ["Platform", md.platform ?? "–"],
    ["Client", md.client_version ?? "–"],
    ["Device ID", md.device_id ?? "–"],
  ];
  if (md.challenge) rows.push(["Challenge", md.challenge]);
  for (const [k, v] of Object.entries(md.ext ?? {})) rows.push([`ext.${k}`, v]);
  for (const [k, v] of rows) {
    const dt = document.createElement("dt");
    dt.textContent = k;
    const dd = document.createElement("dd");
    dd.textContent = v;
    facts.append(dt, dd);
  }
}

// ---- server log -------------------------------------------------------------

async function refreshLog() {
  try {
    const res = await fetch("/api/events");
    const data = await res.json();
    $("server-stats").textContent =
      `${data.accounts} account(s) stored · ${data.replay_cache_entries} entry(ies) in the replay cache`;
    const ol = $("log");
    ol.replaceChildren();
    for (const e of data.events) {
      const li = document.createElement("li");
      const ok = e.outcome.startsWith("200");
      li.className = ok ? "ok" : e.outcome.startsWith("401") ? "bad" : "warn";
      const time = document.createElement("time");
      time.textContent = new Date(e.at_ms).toLocaleTimeString();
      const action = document.createElement("strong");
      action.textContent = e.action;
      const outcome = document.createElement("span");
      outcome.className = "outcome";
      outcome.textContent = e.outcome;
      const detail = document.createElement("span");
      detail.className = "detail";
      detail.textContent = e.detail;
      li.append(time, action, outcome, detail);
      ol.append(li);
    }
  } catch {
    // The log is cosmetic; ignore network errors.
  }
}

// ---- start ----------------------------------------------------------------

async function start() {
  const prefer = params.get("signer") === "wasm";
  $("prefer-wasm").checked = prefer;
  const suite = params.get("suite") ?? "p384-mldsa44";
  $("suite").value = suite;
  const account = params.get("account") || undefined;
  client = await KnossosClient.open({ preferWasmSigner: prefer, suite, ...(account ? { account } : {}) });
  siteConfig = await (await fetch("/api/config")).json();
  // Offer only the suites this site accepts.
  for (const sel of [$("suite"), $("rotate-suite")]) {
    for (const o of [...sel.options]) if (!siteConfig.suites.includes(o.value)) o.remove();
  }
  await renderAccounts();
  $("account").addEventListener("change", (e) => switchAccount(e.target.value));
  $("open-account").addEventListener("click", () => {
    const label = $("new-account").value.trim();
    if (label) switchAccount(label);
  });
  window.knossos = client; // for poking at in the console and in tests
  $("rp-id").textContent = client.rpId;
  renderKey();
  const me = await fetch("/api/me");
  if (me.ok) showAccount((await me.json()).account);
  $("create-key").addEventListener("click", createKey);
  $("forget-key").addEventListener("click", forgetKey);
  $("prefer-wasm").addEventListener("change", (e) => {
    const url = new URL(location.href);
    if (e.target.checked) url.searchParams.set("signer", "wasm");
    else url.searchParams.delete("signer");
    location.replace(url);
  });
  $("suite").addEventListener("change", (e) => {
    const url = new URL(location.href);
    url.searchParams.set("suite", e.target.value);
    location.replace(url);
  });
  $("register").addEventListener("click", () => authenticate("register"));
  $("login").addEventListener("click", () => authenticate("authenticate"));
  $("logout").addEventListener("click", logout);
  $("rotate").addEventListener("click", rotateKey);
  $("recover").addEventListener("click", recoverAccount);
  $("rescue-done").addEventListener("click", hideRescueCode);
  $("cancel-rotation").addEventListener("click", cancelRotation);
  $("adopt-key").addEventListener("click", async () => {
    await client.adoptPendingKey();
    renderKey();
    status($("account-status"), "Now using the new key. Sign in to check.", "");
  });
  $("discard-key").addEventListener("click", async () => {
    await client.discardPendingKey();
    renderKey();
    status($("account-status"), "Kept the old key; the new one is forgotten.", "");
  });
  $("send").addEventListener("click", sendTransfer);
  $("replay").addEventListener("click", () => resend(false));
  $("tamper").addEventListener("click", () => resend(true));
  refreshLog();
  setInterval(refreshLog, 4000);
  document.body.dataset.ready = "true";
}

start().catch((e) => {
  document.body.dataset.ready = "error";
  status($("account-status"), `Could not start: ${e.message ?? e}`, "bad");
});
