// Drives the demo in a browser: every suite, both signers, challenge mode,
// replay and tampering, clock-skew recovery, rotation, recovery with a
// rescue code, keys stored by SDK 0.1, and proving time. Start the demo first.
//
//   cd examples/demo/e2e && npm install && node e2e.mjs
//
// BROWSER selects chromium (default; uses the installed Chrome, or CHROME),
// firefox or webkit (Playwright's builds: npx playwright-core install
// firefox webkit), or moz-firefox (the installed Firefox, or FIREFOX, driven
// over WebDriver BiDi). BASE is the demo URL.
import { chromium, firefox, webkit } from "playwright-core";
import assert from "node:assert/strict";

const BASE = process.env.BASE ?? "http://localhost:8080";
const BROWSER = process.env.BROWSER ?? "chromium";
const browser =
  BROWSER === "chromium"
    ? await chromium.launch({
        executablePath:
          process.env.CHROME ?? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        headless: true,
      })
    : BROWSER === "moz-firefox"
      ? await firefox.launch({
          channel: "moz-firefox",
          ...(process.env.FIREFOX ? { executablePath: process.env.FIREFOX } : {}),
          headless: true,
        })
      : await { firefox, webkit }[BROWSER].launch({ headless: true });
console.log(`${BROWSER} ${browser.version()}`);
// Playwright cannot yet fetch an intercepted request over WebDriver BiDi
// (route.fetch), so the two lost-answer checks are skipped there.
const CAN_FETCH_ROUTE = BROWSER !== "moz-firefox";
const results = [];
const errors = [];

async function page(ctx, query = "", base = BASE) {
  const p = await ctx.newPage();
  p.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  p.on("pageerror", (e) => errors.push(String(e)));
  await p.goto(`${base}/${query}`);
  await p.waitForFunction(() => document.body.dataset.ready);
  assert.equal(await p.evaluate(() => document.body.dataset.ready), "true");
  return p;
}
const text = (p, sel) => p.locator(sel).innerText();

async function flow(label, query, initScript) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 1400 } });
  if (initScript) await ctx.addInitScript(initScript);
  const p = await page(ctx, query);
  await p.click("#create-key");
  await p.waitForSelector("#key-facts:not([hidden])");
  const storage = await text(p, "#key-storage");
  await p.fill("#name", "Ada");
  await p.click("#register");
  await p.waitForSelector("#signed-in:not([hidden])");
  assert.equal(await text(p, "#acct-name"), "Ada");
  const regSize = await text(p, "#m-size");
  // Sign out and back in, in both freshness modes.
  await p.click("#logout");
  await p.waitForSelector("#signed-out:not([hidden])");
  await p.click("#login");
  await p.waitForSelector("#signed-in:not([hidden])");
  const loginSize = await text(p, "#m-size");
  const proveMs = await p.evaluate(() => window.knossos.lastProof.proveMs);
  await p.click("#logout");
  await p.check("#challenge-mode");
  await p.click("#login");
  await p.waitForSelector("#signed-in:not([hidden])");
  assert.match(await text(p, "#proof-facts"), /server challenge/);
  // Signed transfer, then a replay and a tampered copy.
  await p.click("#send");
  await p.waitForFunction(() => /Sent 25 to Grace/.test(document.querySelector("#request-status").textContent));
  await p.click("#replay");
  await p.waitForFunction(() => /cannot be used twice: 401 invalid_proof/.test(document.querySelector("#request-status").textContent));
  await p.click("#tamper");
  await p.waitForFunction(() => /broke the proof: 401 invalid_proof/.test(document.querySelector("#request-status").textContent));
  await p.waitForTimeout(300);
  const log = await text(p, "#log");
  assert.match(log, /replay: this \(key_id, nonce\) was already accepted/);
  assert.match(log, /proof check failed/);
  // The key survives a reload and still signs in.
  await p.reload();
  await p.waitForFunction(() => document.body.dataset.ready === "true");
  await p.click("#logout").catch(() => {});
  await p.uncheck("#challenge-mode");
  await p.click("#login");
  await p.waitForSelector("#signed-in:not([hidden])");
  await p.screenshot({ path: new URL(`./${BROWSER}-${label}.png`, import.meta.url).pathname, fullPage: true });
  const suite = await p.evaluate(() => window.knossos.key.suite);
  results.push({ label, suite, storage: storage.replace(/ \(.*?\)/g, ""), regSize, loginSize, proveMs: proveMs.toFixed(2) });
  await ctx.close();
}

await flow("webcrypto", "");
await flow("p384", "?suite=p384");
await flow("ed25519", "?suite=ed25519");
// The experimental RSA suites, when the demo offers them
// (--experimental-suites).
const offered = (await (await fetch(`${BASE}/api/config`)).json()).suites;
if (offered.includes("rsa2048")) {
  await flow("rsa2048", "?suite=rsa2048");
  await flow("rsa3072", "?suite=rsa3072");
  await flow("rsa3072-mldsa44", "?suite=rsa3072-mldsa44");
}
await flow("wasm", "?signer=wasm");
// A client clock five minutes fast: the SDK must recover from clock_skew.
await flow("skewed-clock", "", () => {
  const real = Date.now;
  Date.now = () => real() + 300_000;
});

// Unregistered key: uniform rejection.
{
  const ctx = await browser.newContext();
  const p = await page(ctx);
  await p.click("#create-key");
  await p.waitForSelector("#key-facts:not([hidden])");
  await p.click("#login");
  await p.waitForFunction(() => /401 invalid_proof/.test(document.querySelector("#account-status").textContent));
  results.push({ label: "unregistered", status: await text(p, "#account-status") });
  await ctx.close();
}

// Two tabs with no key: the second createKey must not overwrite the first.
{
  const ctx = await browser.newContext();
  const a = await page(ctx);
  const b = await page(ctx);
  const first = await a.evaluate(async () => (await window.knossos.createKey()).publicKey.join());
  const second = await b.evaluate(async () => {
    try {
      await window.knossos.createKey();
      return "overwrote";
    } catch (e) {
      return window.knossos.key.publicKey.join();
    }
  });
  assert.equal(second, first, "second tab must load, not replace, the stored key");
  await b.reload();
  await b.waitForFunction(() => document.body.dataset.ready === "true");
  assert.equal(await b.evaluate(() => window.knossos.key.publicKey.join()), first);
  results.push({ label: "two tabs", status: "second tab kept the first key" });
  await ctx.close();
}

// If the signer worker cannot load, createKey fails instead of hanging.
{
  const ctx = await browser.newContext();
  await ctx.route("**/vendor/worker.js", (route) => route.abort());
  const p = await page(ctx, "?signer=wasm");
  const outcome = await p.evaluate(() =>
    Promise.race([
      window.knossos.createKey().then(() => "created", (e) => `rejected: ${e.message}`),
      new Promise((r) => setTimeout(() => r("hung"), 15_000)),
    ]),
  );
  assert.match(outcome, /^rejected/);
  results.push({ label: "worker blocked", status: outcome });
  await ctx.close();
}

// A clock a day off is beyond the bounded correction: no silent retry.
{
  const ctx = await browser.newContext();
  await ctx.addInitScript(() => {
    const real = Date.now;
    Date.now = () => real() + 86_400_000;
  });
  const p = await page(ctx);
  await p.click("#create-key");
  await p.waitForSelector("#key-facts:not([hidden])");
  await p.click("#register");
  await p.waitForFunction(() => /401/.test(document.querySelector("#account-status").textContent));
  assert.equal(await p.evaluate(() => window.knossos.clockOffsetMs), 0);
  // Challenge mode needs no clock, so it still works.
  await p.check("#challenge-mode");
  await p.click("#register");
  await p.waitForSelector("#signed-in:not([hidden])");
  results.push({ label: "clock a day off", status: "timestamp mode refused, challenge mode ok" });
  await ctx.close();
}

// Shared helpers for the rotation flows. The demo applies a rotation after a
// cooling-off period (10 s by default); during it the current key keeps working.
const COOLING_OFF_MS = Number(process.env.COOLING_OFF_MS ?? 10_000);
async function signIn(p) {
  await p.click("#logout").catch(() => {});
  await p.waitForSelector("#signed-out:not([hidden])");
  await p.evaluate(() => (document.querySelector("#account-status").textContent = ""));
  await p.click("#login");
  await p.waitForFunction(() => /Signed in|401/.test(document.querySelector("#account-status").textContent));
  return /Signed in/.test(await text(p, "#account-status"));
}
async function registered(ctx, query, name) {
  const p = await page(ctx, query);
  await p.click("#create-key");
  await p.waitForSelector("#key-facts:not([hidden])");
  await p.fill("#name", name);
  await p.click("#register");
  await p.waitForSelector("#signed-in:not([hidden])");
  return p;
}

// Rotation: an Ed25519 account moves to the hybrid suite after the cooling-off period.
{
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 1600 } });
  const p = await registered(ctx, "?suite=ed25519", "Lin");
  const before = await p.evaluate(() => window.knossos.key.keyId.join());
  await p.selectOption("#rotate-suite", "p384-mldsa44");
  await p.click("#rotate");
  await p.waitForFunction(() => /Rotation scheduled/.test(document.querySelector("#account-status").textContent));
  const rotateSize = await text(p, "#m-size");
  assert.ok(await p.evaluate(() => window.knossos.pendingKey?.effectiveAt), "scheduled, not applied");
  assert.equal(await p.evaluate(() => window.knossos.key.suite), "ed25519");
  assert.match(await text(p, "#rotation-text"), /scheduled for/);
  assert.equal(await signIn(p), true, "the current key works during the cooling-off period");
  // The page switches keys when the period ends.
  await p.waitForFunction(() => window.knossos.key.suite === "p384-mldsa44", null, { timeout: COOLING_OFF_MS + 10_000 });
  const after = await p.evaluate(() => ({ ...window.knossos.key, keyId: window.knossos.key.keyId.join() }));
  assert.equal(after.epoch, 1);
  assert.notEqual(after.keyId, before);
  assert.equal(await signIn(p), true, "the new key signs in");
  assert.equal(await text(p, "#acct-name"), "Lin");
  assert.match(await text(p, "#log"), /moved from ed25519 key .* to p384-mldsa44 key .* at epoch 1/);
  await p.reload();
  await p.waitForFunction(() => document.body.dataset.ready === "true");
  assert.equal(await p.evaluate(() => window.knossos.key.suite), "p384-mldsa44");
  assert.equal(await p.evaluate(() => window.knossos.pendingKey), null);
  await p.screenshot({ path: new URL(`./${BROWSER}-rotation.png`, import.meta.url).pathname, fullPage: true });
  results.push({ label: "rotation", status: `ed25519 -> p384-mldsa44 after cooling-off, ${rotateSize} B request` });
  await ctx.close();
}

// Injected script can sign a rotation to its own key; the user sees it and
// cancels it with the current key before it takes effect.
{
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 1600 } });
  const p = await registered(ctx, "?suite=p384", "Mo");
  await p.evaluate(async () => {
    const r = await fetch("/api/challenge", { method: "POST" });
    const c = (await r.json()).challenge;
    const challenge = Uint8Array.from(atob(c.replace(/-/g, "+").replace(/_/g, "/")), (ch) => ch.charCodeAt(0));
    const res = await window.knossos.rotateKey("/api/rotate", { suite: "p384", challenge });
    if (res.status !== 202) throw new Error(`rotation answered ${res.status}`);
    // The attacker keeps the new key; this browser never had it.
    await window.knossos.discardPendingKey();
  });
  await p.reload();
  await p.waitForFunction(() => document.body.dataset.ready === "true");
  await p.waitForSelector("#rotation-banner:not([hidden])");
  assert.match(await text(p, "#rotation-text"), /did not start/);
  // A cancellation without a challenge is refused: it could have been
  // signed ahead of time.
  const stale = await p.evaluate(async () => (await window.knossos.cancelRotation("/api/rotate/cancel")).status);
  assert.equal(stale, 401, "a cancellation in timestamp mode is refused");
  await p.click("#cancel-rotation");
  await p.waitForFunction(() => /Rotation cancelled/.test(document.querySelector("#account-status").textContent));
  await p.waitForTimeout(COOLING_OFF_MS + 1_000);
  assert.equal(await signIn(p), true, "the account kept its key");
  const me = await p.evaluate(async () => (await (await fetch("/api/me")).json()).account);
  assert.equal(me.pending_rotation, null);
  assert.match(await text(p, "#log"), /current key cancelled the pending rotation/);
  results.push({ label: "injected rotation", status: "seen and cancelled with the current key" });
  await ctx.close();
}

// Recovery: injected script hands the account to its own key and nobody
// cancels in time. The owner recovers it in another browser with the rescue
// code shown at registration; the attacker's key stops working at once.
{
  const ctxA = await browser.newContext({ viewport: { width: 1280, height: 1600 } });
  const a = await registered(ctxA, "?suite=p384", "Ida");
  await a.waitForSelector("#rescue-banner:not([hidden])");
  const code = await text(a, "#rescue-code");
  assert.match(code, /^([0-9A-Z]{4}-){6}[0-9A-Z]{4}$/);
  assert.match(await text(a, "#acct-recovery"), /rescue code enrolled/);
  const regSize = await text(a, "#m-size");
  // The attacker rotates to its own key and keeps it.
  await a.evaluate(async () => {
    const r = await fetch("/api/challenge", { method: "POST" });
    const c = (await r.json()).challenge;
    const challenge = Uint8Array.from(atob(c.replace(/-/g, "+").replace(/_/g, "/")), (ch) => ch.charCodeAt(0));
    const res = await window.knossos.rotateKey("/api/rotate", { suite: "p384", challenge });
    if (res.status !== 202) throw new Error(`rotation answered ${res.status}`);
    window.attackerKey = window.knossos.pendingKey.keyId.join();
    await window.knossos.adoptPendingKey(); // stands in for the attacker's copy
  });
  await a.waitForTimeout(COOLING_OFF_MS + 1_000);
  assert.equal(await signIn(a), true, "the attacker's key now owns the account");

  // The owner, in a fresh browser, with only the rescue code.
  const ctxB = await browser.newContext({ viewport: { width: 1280, height: 1600 } });
  const b = await page(ctxB, "");
  await b.click("#recover-box summary");
  await b.fill("#rescue-input", code.toLowerCase().replace(/-/g, " "));
  await b.click("#recover");
  await b.waitForFunction(() => /recovered|failed|answered|No account/.test(document.querySelector("#account-status").textContent));
  assert.match(await text(b, "#account-status"), /Account recovered/);
  await b.waitForSelector("#signed-in:not([hidden])");
  assert.equal(await text(b, "#acct-name"), "Ida");
  const newCode = await text(b, "#rescue-code");
  assert.notEqual(newCode, code);
  const recoverSize = await text(b, "#m-size");
  const me = await b.evaluate(async () => (await (await fetch("/api/me")).json()).account);
  assert.equal(me.epoch, 2);
  assert.equal(me.suite, "p384-mldsa44");
  assert.equal(await signIn(b), true, "the recovered key signs in");
  assert.equal(await signIn(a), false, "the attacker's key no longer works");
  assert.match(await text(b, "#log"), /the recovery key moved the account/);

  // The used code is spent; the new one works.
  await b.click("#logout");
  await b.waitForSelector("#signed-out:not([hidden])");
  const probe = await b.evaluate(async (c) => (await fetch("/api/recovery", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ handle: window.knossos.recoveryHandle(c) }) })).status, code);
  assert.equal(probe, 404, "the old rescue code is used up");
  const probeNew = await b.evaluate(async (c) => (await fetch("/api/recovery", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ handle: window.knossos.recoveryHandle(c) }) })).status, newCode);
  assert.equal(probeNew, 200);
  // A mistyped code is caught before anything is sent.
  const typo = code.slice(0, -1) + (code.endsWith("0") ? "1" : "0");
  const caught = await b.evaluate((c) => {
    try {
      window.knossos.recoveryHandle(c);
      return false;
    } catch {
      return true;
    }
  }, typo);
  assert.equal(caught, true);
  await b.screenshot({ path: new URL(`./${BROWSER}-recovery.png`, import.meta.url).pathname, fullPage: true });
  results.push({ label: "recovery", status: `injected rotation undone in another browser; register ${regSize} B, recover ${recoverSize} B` });
  await ctxA.close();
  await ctxB.close();
}

// A registration whose answer is lost: the site enrolled the rescue code,
// the page never heard. Retrying must keep the same code, and signing in
// must confirm that it is the account's.
if (!CAN_FETCH_ROUTE) {
  results.push({ label: "lost registration answer", status: "skipped: route.fetch unsupported over BiDi" });
} else {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 1600 } });
  const p = await page(ctx, "?suite=p384");
  await p.click("#create-key");
  await p.waitForSelector("#key-facts:not([hidden])");
  await p.fill("#name", "Lost");
  let drop = true;
  await p.route("**/api/register", async (route) => {
    await route.fetch(); // the site handles it
    if (drop) {
      drop = false;
      await route.abort(); // the answer never arrives
    } else {
      await route.continue();
    }
  });
  await p.click("#register");
  await p.waitForFunction(() => document.querySelector("#rescue-banner").dataset.state === "unknown-register");
  const code = await text(p, "#rescue-code");
  await p.unroute("**/api/register");
  await p.click("#register");
  await p.waitForFunction(() => /already has an account/.test(document.querySelector("#account-status").textContent));
  assert.equal(await text(p, "#rescue-code"), code, "the retry keeps the code");
  await p.click("#login");
  await p.waitForSelector("#signed-in:not([hidden])");
  await p.waitForFunction(() => document.querySelector("#rescue-banner").dataset.state === "final");
  assert.equal(await text(p, "#rescue-code"), code);
  results.push({ label: "lost registration answer", status: "code kept through the retry and confirmed at sign-in" });
  await ctx.close();
}

// A labelled account is recovered from a browser that does not know the
// label: the rescue code alone finds it. A browser whose slot already holds
// a key does not overwrite it without being told to.
{
  const ctxA = await browser.newContext({ viewport: { width: 1280, height: 1600 } });
  const a = await registered(ctxA, "?suite=ed25519&account=work", "Joe");
  await a.waitForSelector("#rescue-banner:not([hidden])");
  const code = await text(a, "#rescue-code");
  const ctxB = await browser.newContext({ viewport: { width: 1280, height: 1600 } });
  const b = await page(ctxB, "");
  await b.click("#recover-box summary");
  await b.fill("#rescue-input", code);
  await b.click("#recover");
  await b.waitForFunction(() => /recovered|failed|answered|No account/.test(document.querySelector("#account-status").textContent));
  assert.match(await text(b, "#account-status"), /Account recovered/);
  assert.equal(await text(b, "#acct-name"), "Joe");
  // The slot is now occupied: the SDK refuses to overwrite it by default.
  const refused = await b.evaluate(async (c) => {
    try {
      await window.knossos.recover("/api/recover", c, { newRescueCode: window.knossos.newRescueCode(), currentEpoch: 1 });
      return false;
    } catch (e) {
      return /already holds a key/.test(e.message);
    }
  }, await text(b, "#rescue-code"));
  assert.equal(refused, true);
  results.push({ label: "labelled recovery", status: "work account recovered without its label; occupied slot protected" });
  await ctxA.close();
  await ctxB.close();
}

// Interrupted rotations: the SDK keeps the new key pending when it cannot
// tell what the server did, and the page lets the user resolve it.
{
  const ctx = await browser.newContext();
  const p = await registered(ctx, "?suite=p384", "Ana");

  // 1. The request never reaches the server.
  await ctx.route("**/api/rotate", (route) => route.abort());
  await p.click("#rotate");
  await p.waitForSelector("#pending-row:not([hidden])");
  assert.ok(await p.evaluate(() => window.knossos.pendingKey));
  assert.equal(await signIn(p), true, "the old key still works");
  await p.click("#discard-key");
  await p.waitForSelector("#pending-row", { state: "hidden" });
  await ctx.unroute("**/api/rotate");

  // 2. The server schedules it, but the answer is lost behind a 502.
  if (!CAN_FETCH_ROUTE) {
    results.push({ label: "interrupted rotation", status: "lost request: kept old key; lost answer: skipped over BiDi" });
  } else {
  await ctx.route("**/api/rotate", async (route) => {
    await route.fetch();
    await route.fulfill({ status: 502, body: "bad gateway" });
  });
  await p.click("#rotate");
  await p.waitForSelector("#pending-row:not([hidden])");
  await ctx.unroute("**/api/rotate");
  await p.reload();
  await p.waitForFunction(() => document.body.dataset.ready === "true");
  assert.ok(await p.evaluate(() => window.knossos.pendingKey), "pending survives a reload");
  assert.equal(await signIn(p), true, "the old key works until the rotation takes effect");
  await p.waitForTimeout(COOLING_OFF_MS + 1_000);
  assert.equal(await signIn(p), false, "then it no longer works");
  await p.click("#adopt-key");
  await p.waitForSelector("#pending-row", { state: "hidden" });
  assert.equal(await p.evaluate(() => window.knossos.key.suite), "p384-mldsa44");
  assert.equal(await signIn(p), true, "the adopted key signs in");
  results.push({ label: "interrupted rotation", status: "lost request: kept old key; lost answer: adopted new key" });
  }
  await ctx.close();
}

// Several accounts at one site: each label has its own, independent key.
{
  const ctx = await browser.newContext();
  const p = await registered(ctx, "?suite=p384", "Ada");
  const personal = await p.evaluate(() => window.knossos.key.keyId.join());
  await p.fill("#new-account", "work");
  await p.click("#open-account");
  await p.waitForFunction(() => document.body.dataset.ready === "true" && new URL(location.href).searchParams.get("account") === "work");
  await p.click("#logout").catch(() => {});
  await p.click("#create-key");
  await p.waitForSelector("#key-facts:not([hidden])");
  assert.equal(await text(p, "#key-account"), "work");
  await p.fill("#name", "Ada at work");
  await p.click("#register");
  await p.waitForSelector("#signed-in:not([hidden])");
  const work = await p.evaluate(() => window.knossos.key.keyId.join());
  assert.notEqual(work, personal, "accounts have independent keys");
  assert.deepEqual(await p.evaluate(() => window.knossos.accounts()), ["", "work"]);
  // Back to the default account, which signs in as Ada.
  await p.selectOption("#account", "");
  await p.waitForFunction(() => document.body.dataset.ready === "true" && !new URL(location.href).searchParams.get("account"));
  assert.equal(await signIn(p), true);
  assert.equal(await text(p, "#acct-name"), "Ada");
  results.push({ label: "two accounts", status: "default and work, independent keys, switchable" });
  await ctx.close();
}

// A site that allows one account per person refuses the second, by the
// persona tag its client sends at registration (BASE_SINGLE: a demo started
// with --one-account-per-person).
if (process.env.BASE_SINGLE) {
  const ctx = await browser.newContext();
  const p = await page(ctx, "?suite=p384", process.env.BASE_SINGLE);
  await p.click("#create-key");
  await p.waitForSelector("#key-facts:not([hidden])");
  await p.click("#register");
  await p.waitForSelector("#signed-in:not([hidden])");
  assert.ok((await p.evaluate(async () => (await (await fetch("/api/me")).json()).account)).persona, "persona tag stored");
  await p.fill("#new-account", "second");
  await p.click("#open-account");
  await p.waitForFunction(() => document.body.dataset.ready === "true" && new URL(location.href).searchParams.get("account") === "second");
  await p.click("#logout").catch(() => {});
  await p.click("#create-key");
  await p.waitForSelector("#key-facts:not([hidden])");
  await p.click("#register");
  await p.waitForFunction(() => /one account per person/.test(document.querySelector("#account-status").textContent));
  assert.match(await text(p, "#log"), /this persona already has an account here/);
  results.push({ label: "one account per person", status: "second registration refused by persona tag" });
  await ctx.close();
}

// A key stored by SDK 0.1 (Ed25519, no suite field) still loads and logs in.
{
  const ctx = await browser.newContext();
  const p = await page(ctx);
  await p.evaluate(async () => {
    const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"]);
    const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
    const db = await new Promise((res, rej) => {
      const r = indexedDB.open("knossos", 1);
      r.onsuccess = () => res(r.result);
      r.onerror = () => rej(r.error);
    });
    await new Promise((res, rej) => {
      const t = db.transaction("keys", "readwrite");
      t.objectStore("keys").put({
        rpId: location.hostname,
        storage: "webcrypto",
        privateKey: pair.privateKey,
        publicKey,
        deviceId: crypto.getRandomValues(new Uint8Array(16)),
        createdAt: Date.now(),
      });
      t.oncomplete = res;
      t.onerror = () => rej(t.error);
    });
    db.close();
  });
  await p.reload();
  await p.waitForFunction(() => document.body.dataset.ready === "true");
  assert.equal(await p.evaluate(() => window.knossos.key.suite), "ed25519");
  await p.click("#register");
  await p.waitForSelector("#signed-in:not([hidden])");
  await p.click("#logout");
  await p.click("#login");
  await p.waitForSelector("#signed-in:not([hidden])");
  results.push({ label: "SDK 0.1 key", status: "loaded as ed25519, registered and logged in" });
  await ctx.close();
}

// Proving time over many proofs, every suite and both signers.
for (const q of ["?suite=ed25519", "?suite=p384", "", "?suite=ed25519&signer=wasm", "?suite=p384&signer=wasm", "?signer=wasm"]) {
  const ctx = await browser.newContext();
  const p = await page(ctx, q);
  await p.click("#create-key");
  await p.waitForSelector("#key-facts:not([hidden])");
  const t = await p.evaluate(async () => {
    const xs = [];
    for (let i = 0; i < 300; i++) {
      await window.knossos.prove("authenticate");
      xs.push(window.knossos.lastProof.proveMs);
    }
    xs.sort((a, b) => a - b);
    return { median: xs[150], p99: xs[296], storage: window.knossos.key.storage, suite: window.knossos.key.suite };
  });
  results.push({
    label: `prove x300 ${t.suite} ${t.storage}`,
    median_ms: t.median.toFixed(3),
    p99_ms: t.p99.toFixed(3),
  });
  await ctx.close();
}

await browser.close();
console.table(results);
console.log(JSON.stringify(results.filter((r) => r.median_ms || r.proveMs)));
const unexpected = errors.filter(
  (e) => !/401 \(Unauthorized\)|404 \(Not Found\)|409 \(Conflict\)|502 \(Bad Gateway\)|net::ERR_FAILED|NetworkError|Load failed|network connection was lost/.test(e),
);
if (unexpected.length) {
  console.error("page errors:", unexpected);
  process.exit(1);
}
console.log("all browser flows passed");
