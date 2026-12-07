// Drives the demo in a browser: every suite, both signers, challenge mode,
// replay and tampering, clock-skew recovery, keys stored by SDK 0.1, and
// proving time. Start the demo first.
//
//   cd examples/demo/e2e && npm install && node e2e.mjs
//
// BROWSER selects chromium (default; uses the installed Chrome, or CHROME),
// firefox or webkit (Playwright's builds: npx playwright-core install
// firefox webkit). BASE is the demo URL.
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
    : await { firefox, webkit }[BROWSER].launch({ headless: true });
console.log(`${BROWSER} ${browser.version()}`);
const results = [];
const errors = [];

async function page(ctx, query = "") {
  const p = await ctx.newPage();
  p.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  p.on("pageerror", (e) => errors.push(String(e)));
  await p.goto(`${BASE}/${query}`);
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

// Rotation: an Ed25519 account moves to the hybrid suite and keeps working.
{
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 1600 } });
  const p = await page(ctx, "?suite=ed25519");
  await p.click("#create-key");
  await p.waitForSelector("#key-facts:not([hidden])");
  await p.fill("#name", "Lin");
  await p.click("#register");
  await p.waitForSelector("#signed-in:not([hidden])");
  const before = await p.evaluate(() => window.knossos.key.keyId.join());
  await p.selectOption("#rotate-suite", "p384-mldsa44");
  await p.click("#rotate");
  await p.waitForFunction(() => /Account moved/.test(document.querySelector("#account-status").textContent));
  const after = await p.evaluate(() => ({ ...window.knossos.key, keyId: window.knossos.key.keyId.join() }));
  assert.equal(after.suite, "p384-mldsa44");
  assert.equal(after.epoch, 1);
  assert.notEqual(after.keyId, before);
  assert.equal(await text(p, "#acct-name"), "Lin");
  const rotateSize = await text(p, "#m-size");
  assert.match(await text(p, "#log"), /moved from ed25519 key .* to p384-mldsa44 key .* at epoch 1/);
  // The new key persists and signs in.
  await p.reload();
  await p.waitForFunction(() => document.body.dataset.ready === "true");
  assert.equal(await p.evaluate(() => window.knossos.key.suite), "p384-mldsa44");
  assert.equal(await p.evaluate(() => window.knossos.pendingKey), null);
  await p.click("#logout").catch(() => {});
  await p.click("#login");
  await p.waitForSelector("#signed-in:not([hidden])");
  assert.equal(await text(p, "#acct-name"), "Lin");
  await p.screenshot({ path: new URL(`./${BROWSER}-rotation.png`, import.meta.url).pathname, fullPage: true });
  results.push({ label: "rotation", status: `ed25519 -> p384-mldsa44, ${rotateSize} B request, signs in after reload` });
  await ctx.close();
}

// Interrupted rotations: the SDK keeps the new key pending when it cannot
// tell what the server did, and the page lets the user resolve it.
{
  const ctx = await browser.newContext();
  const p = await page(ctx, "?suite=p384");
  await p.click("#create-key");
  await p.waitForSelector("#key-facts:not([hidden])");
  await p.click("#register");
  await p.waitForSelector("#signed-in:not([hidden])");
  const login = async () => {
    await p.click("#logout").catch(() => {});
    await p.waitForSelector("#signed-out:not([hidden])");
    await p.click("#login");
    await p.waitForFunction(() => {
      const t = document.querySelector("#account-status").textContent;
      return /Signed in|401/.test(t);
    });
    const ok = /Signed in/.test(await text(p, "#account-status"));
    await p.evaluate(() => (document.querySelector("#account-status").textContent = ""));
    return ok;
  };

  // 1. The request never reaches the server.
  await ctx.route("**/api/rotate", (route) => route.abort());
  await p.click("#rotate");
  await p.waitForSelector("#pending-row:not([hidden])");
  assert.ok(await p.evaluate(() => window.knossos.pendingKey));
  assert.equal(await login(), true, "the old key still works");
  await p.click("#discard-key");
  await p.waitForSelector("#pending-row", { state: "hidden" });
  await ctx.unroute("**/api/rotate");

  // 2. The server commits, but the answer is lost behind a 502.
  await p.click("#login").catch(() => {});
  await p.waitForSelector("#signed-in:not([hidden])");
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
  assert.equal(await login(), false, "the old key no longer works");
  await p.click("#adopt-key");
  await p.waitForSelector("#pending-row", { state: "hidden" });
  assert.equal(await p.evaluate(() => window.knossos.key.suite), "p384-mldsa44");
  assert.equal(await login(), true, "the adopted key signs in");
  results.push({ label: "interrupted rotation", status: "lost request: kept old key; lost answer: adopted new key" });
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
  (e) => !/401 \(Unauthorized\)|409 \(Conflict\)|502 \(Bad Gateway\)|net::ERR_FAILED|NetworkError|Load failed|network connection was lost/.test(e),
);
if (unexpected.length) {
  console.error("page errors:", unexpected);
  process.exit(1);
}
console.log("all browser flows passed");
