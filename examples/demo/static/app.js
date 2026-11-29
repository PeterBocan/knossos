// Demo page logic. All protocol work happens in the SDK (vendor/index.js).
import { KnonosClient, toHex, toBase64Url } from "./vendor/index.js";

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
  $("forget-key").hidden = !k;
  for (const id of ["register", "login"]) $(id).disabled = !k;
  $("send").disabled = !k;
  if (!k) return;
  $("key-storage").textContent =
    k.storage === "webcrypto"
      ? "WebCrypto, non-extractable: page scripts can use it but not read it"
      : "WebAssembly signer in a worker; the key is sealed under a non-extractable AES key";
  $("key-id").textContent = toHex(k.keyId);
  $("key-pub").textContent = toHex(k.publicKey);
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

function showAccount(account) {
  $("signed-out").hidden = !!account;
  $("signed-in").hidden = !account;
  if (!account) return;
  $("acct-name").textContent = account.name;
  $("acct-balance").textContent = account.balance.toLocaleString();
  $("acct-user").textContent = account.user_id;
  $("acct-bytes").textContent = account.stored_bytes;
  $("acct-record").textContent = [
    `user_id     ${account.user_id}   16 B`,
    `key_id      ${account.key_id}   16 B`,
    `public_key  ${account.public_key}   32 B`,
    `suite       ${account.suite}   1 B`,
    `epoch       ${account.epoch}   4 B`,
    `created_at  ${new Date(account.created_at_ms).toISOString()}   8 B`,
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
    } else if (res.status === 409) {
      status(el, "This identity already has an account. Sign in instead.", "warn");
    } else {
      status(el, `Server answered ${res.status} ${body.error ?? ""}.${kind === "authenticate" ? " Is this identity registered?" : ""}`, "bad");
    }
  } catch (e) {
    status(el, `Failed: ${e.message ?? e}`, "bad");
  } finally {
    renderKey();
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
      authorization: `Knonos ${toBase64Url(client.lastProof.bytes)}`,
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

const FIELDS = [
  ["suite", "Suite", 1],
  ["type", "Type", 1],
  ["key_id", "Key ID", 16],
  ["ts", "Timestamp", 8],
  ["nonce", "Nonce", 16],
  ["mlen", "Metadata length", 2],
  ["md", "Metadata (CBOR)", null],
  ["proof", "Proof R ‖ s", 64],
];

function segments(bytes, isRegistration) {
  const segs = [];
  let at = 0;
  if (isRegistration) {
    segs.push(["pk", "Public key X", bytes.subarray(0, 32)]);
    at = 32;
  }
  const mlen = (bytes[at + 42] << 8) | bytes[at + 43];
  for (const [cls, label, len] of FIELDS) {
    const n = len ?? mlen;
    segs.push([cls, label, bytes.subarray(at, at + n)]);
    at += n;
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
  for (const [cls, label, bytes] of segments(rec.bytes, rec.kind === "register")) {
    if (bytes.length === 0) continue;
    const span = document.createElement("span");
    span.className = `seg ${cls}`;
    span.title = `${label}: ${bytes.length} bytes`;
    span.textContent = toHex(bytes);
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
    ["Type", proof.type],
    ["Freshness", proof.challenged ? "server challenge" : `timestamp, ${skew} ms behind server clock`],
    ["Envelope", `${proof.envelope_len} bytes (108 fixed + ${proof.metadata_len} metadata)`],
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
  client = await KnonosClient.open({ preferWasmSigner: prefer });
  window.knonos = client; // for poking at in the console and in tests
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
  $("register").addEventListener("click", () => authenticate("register"));
  $("login").addEventListener("click", () => authenticate("authenticate"));
  $("logout").addEventListener("click", logout);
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
