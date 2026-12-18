import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { once } from "node:events";
import { Agent, request } from "node:http";
import express from "express";
import fs, { mkdir, mkdtemp, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import sharp from "sharp";
import { OAuthClientStore } from "../src/oauth-client-store.js";

const redirect_uri = "https://example.org/callback";
const password = randomUUID();
const admin = randomUUID();
const week = 7 * 24 * 60 * 60 * 1000;

async function fixture(t: TestContext) {
  const root = await mkdtemp(join(tmpdir(), "oauth-store-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const dir = join(root, "data");
  await mkdir(dir);
  return { dir, path: join(dir, "oauth-clients.json") };
}

async function start(t: TestContext, dir: string) {
  const probe = createServer().listen(0, "127.0.0.1");
  await once(probe, "listening");
  const addr = probe.address();
  assert.ok(addr && typeof addr !== "string");
  await new Promise<void>(resolve => probe.close(() => resolve()));
  const url = "http://127.0.0.1:" + addr.port;
  const child = spawn(process.execPath, ["--import", "tsx", "src/server.ts"], {
    env: {
      PATH: process.env.PATH, PORT: String(addr.port), DATA_DIR: dir,
      PUBLIC_BASE_URL: url, MCP_AUTH_PASSWORD: password, ADMIN_TOKEN: admin
    },
    stdio: ["ignore", "pipe", "inherit"]
  });
  let output = "";
  child.stdout.on("data", chunk => { output += chunk; });
  const exited = once(child, "close");
  const stop = async () => {
    if (child.exitCode === null && child.signalCode === null) child.kill();
    await exited;
  };
  t.after(stop);
  await Promise.race([
    once(child.stdout, "data", { signal: AbortSignal.timeout(15000) }),
    exited.then(() => { throw new Error("Server exited before listening"); })
  ]);
  assert.equal((await fetch(url + "/healthz")).status, 200);
  const register = () => fetch(url + "/oauth/register", {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ redirect_uris: [redirect_uri], client_name: "test" })
  });
  return { url, register, stop, child, exited, output: () => output };
}

async function authorize(url: string, client_id: string) {
  const code_verifier = randomUUID() + randomUUID();
  const form = {
    client_id, redirect_uri, response_type: "code", code_challenge_method: "S256",
    code_challenge: createHash("sha256").update(code_verifier).digest("base64url")
  };
  assert.equal((await fetch(url + "/oauth/authorize?" + new URLSearchParams(form))).status, 200);
  const res = await fetch(url + "/oauth/authorize", {
    method: "POST", redirect: "manual", body: new URLSearchParams({ ...form, password })
  });
  assert.equal(res.status, 200);
  const link = /<a href="([^"]+)"/.exec(await res.text())?.[1];
  assert.ok(link);
  const target = new URL(link.replaceAll("&amp;", "&"));
  assert.ok(!target.searchParams.has("state"));
  const code = target.searchParams.get("code");
  assert.ok(code);
  return { code, client_id, redirect_uri, code_verifier, grant_type: "authorization_code" };
}

test("restart restores registrations without extending expiry, codes stay ephemeral and stickers survive", async t => {
  const { dir, path } = await fixture(t);
  const first = await start(t, dir);
  const png = await sharp({ create: { width: 3, height: 3, channels: 3, background: "blue" } }).png().toBuffer();
  const upload = await fetch(first.url + "/api/stickers", {
    method: "POST", headers: { authorization: "Bearer " + admin, "content-type": "application/json" },
    body: JSON.stringify({ name: "blue", emotions: ["test"], mimeType: "image/png", base64Data: png.toString("base64") })
  });
  assert.equal(upload.status, 201);
  const index = join(dir, "stickers.json");
  const original = await readFile(index);
  const before = Date.now();
  const registration = await first.register();
  assert.equal(registration.status, 201);
  const { client_id, client_id_issued_at } = await registration.json();
  const raw = await readFile(path, "utf8");
  const [{ expires_at }] = JSON.parse(raw);
  assert.ok(expires_at >= before + week && expires_at <= Date.now() + week);
  assert.deepEqual(JSON.parse(raw), [{
    client_id, redirect_uris: [redirect_uri], client_name: "test", issued_at: client_id_issued_at, expires_at
  }]);
  assert.equal((await stat(path)).mode & 0o777, 0o600);
  const pending = await authorize(first.url, client_id);
  await first.stop();
  const second = await start(t, dir);
  const exchange = (data: Record<string, string>) => fetch(second.url + "/oauth/token", {
    method: "POST", body: new URLSearchParams(data)
  });
  assert.equal((await exchange(pending)).status, 400);
  const accepted = await exchange(await authorize(second.url, client_id));
  assert.equal(accepted.status, 200);
  assert.ok((await accepted.json()).access_token);
  assert.equal(await readFile(path, "utf8"), raw);
  assert.deepEqual(await readFile(index), original);
  const list = await fetch(second.url + "/api/stickers", { headers: { authorization: "Bearer " + admin } });
  const [sticker] = await list.json();
  assert.equal(sticker.name, "blue");
  assert.deepEqual(Buffer.from(await (await fetch(second.url + sticker.imageUrl)).arrayBuffer()), png);
  await second.stop();
});

test("unavailable storage cannot produce HTTP 201, later registrations can recover", async t => {
  const { dir } = await fixture(t);
  const server = await start(t, dir);
  await rename(dir, dir + "-offline");
  assert.equal((await server.register()).status, 503);
  await rename(dir + "-offline", dir);
  assert.equal((await server.register()).status, 201);
  await server.stop();
});

test("corrupt, invalid and unreadable registries fail closed without replacement", async t => {
  const { dir, path } = await fixture(t);
  for (const data of ["{", "[{}]"]) {
    await writeFile(path, data, { mode: 0o600 });
    await assert.rejects(OAuthClientStore.open(dir), /Invalid OAuth client registry/);
    assert.equal(await readFile(path, "utf8"), data);
  }
  await rename(path, path + ".bak");
  await mkdir(path);
  await assert.rejects(OAuthClientStore.open(dir));
});

test("registration and cleanup serialize, expired clients are removed on restore", async t => {
  const { dir, path } = await fixture(t);
  const store = await OAuthClientStore.open(dir);
  const ids = Array.from({ length: 20 }, () => randomUUID());
  const now = Date.now();
  const record = (id: string, issued: number) => ({
    client_id: id, redirect_uris: [redirect_uri], issued_at: Math.floor(issued / 1000), expires_at: issued + week
  });
  const expiring = record("expiring", now - week + 1000);
  await store.register(expiring);
  t.mock.timers.enable({ apis: ["Date"], now: now + 2000 });
  await Promise.all(ids.flatMap(id => [store.register(record(id, now)), store.prune()]));
  t.mock.timers.reset();
  const saved = JSON.parse(await readFile(path, "utf8"));
  assert.equal(saved.length, ids.length);
  await store.close();
  await writeFile(path, JSON.stringify([...saved, record("expired", now - week - 1)]));
  const restored = await OAuthClientStore.open(dir);
  for (const id of ids) assert.ok(restored.accepts(id, redirect_uri));
  assert.equal(restored.accepts("expired", redirect_uri), false);
  assert.deepEqual(JSON.parse(await readFile(path, "utf8")), saved);
  await restored.close();
});

function client(id: string) {
  const now = Date.now();
  return { client_id: id, redirect_uris: [redirect_uri], issued_at: Math.floor(now / 1000), expires_at: now + week };
}

type Fault = "write" | "file sync" | "rename" | "directory sync" | "directory close";

// Fail one real filesystem operation while retaining the normal queue and disk reads.
function inject(t: TestContext, fault: Fault, dir: string, beforeFailure?: () => Promise<void>) {
  async function fail(): Promise<never> {
    await beforeFailure?.();
    throw new Error("synthetic I/O failure");
  }
  if (fault === "rename") {
    t.mock.method(fs, "rename", fail, { times: 1 });
    return;
  }
  const open = fs.open;
  let armed = true;
  t.mock.method(fs, "open", async (...args: Parameters<typeof open>) => {
    const handle = await open(...args);
    if (armed && (fault.startsWith("directory") ? args[0] === dir : args[1] === "wx")) {
      armed = false;
      if (fault === "directory close") {
        const close = handle.close.bind(handle);
        handle.close = async () => { await close(); return fail(); };
      } else if (fault === "write") {
        handle.writeFile = fail;
      } else {
        handle.sync = fail;
      }
    }
    return handle;
  });
}

for (const fault of ["write", "file sync", "rename", "directory sync", "directory close"] as const) {
  test(fault + " failure preserves the committed snapshot and allows retry", async t => {
    const { dir, path } = await fixture(t);
    const store = await OAuthClientStore.open(dir);
    t.after(() => store.close());
    const old = client("original");
    const pending = client("pending");
    const retry = client("retry");
    await store.register(old);
    inject(t, fault, dir);
    await assert.rejects(store.register(pending), /synthetic I\/O|directory sync or close/);
    const committed = fault.startsWith("directory");
    const expected = committed ? [old, pending] : [old];
    assert.deepEqual(JSON.parse(await readFile(path, "utf8")), expected);
    assert.ok(store.accepts(old.client_id, redirect_uri));
    assert.equal(store.accepts(pending.client_id, redirect_uri), committed);
    assert.deepEqual(await fs.readdir(dir), ["oauth-clients.json"]);
    assert.ok(await store.register(retry));
    assert.deepEqual(JSON.parse(await readFile(path, "utf8")), [...expected, retry]);
  });
}

test("unconfirmed post-rename state pauses queued and future writes, without sensitive logs", async t => {
  const { dir, path } = await fixture(t);
  const store = await OAuthClientStore.open(dir);
  t.after(() => store.close());
  await store.register(client("original"));
  const log = t.mock.method(console, "error", () => {});
  inject(t, "directory sync", dir, () => writeFile(path, "synthetic-damage"));
  const first = store.register(client("pending"));
  const queued = store.register(client("queued"));
  await Promise.all([
    assert.rejects(first, /unconfirmed/),
    assert.rejects(queued, /paused/)
  ]);
  await assert.rejects(store.register(client("retry")), /paused/);
  assert.equal(await readFile(path, "utf8"), "synthetic-damage");
  assert.deepEqual(log.mock.calls[0]?.arguments, ["OAuth registry state unconfirmed. Writes paused until verified restart."]);
});

test("refuses symlinks, dangling links, non-regular files and permissive modes", async t => {
  const { dir, path } = await fixture(t);
  const target = join(dir, "target");
  await fs.symlink(target, path);
  await assert.rejects(OAuthClientStore.open(dir));
  await writeFile(target, "[]", { mode: 0o600 });
  await assert.rejects(OAuthClientStore.open(dir));
  assert.equal(await readFile(target, "utf8"), "[]");
  await fs.unlink(path);
  await fs.link(target, path);
  await assert.rejects(OAuthClientStore.open(dir), /owner-only/);
  await fs.unlink(path);
  await rename(target, path);
  await fs.chmod(path, 0o644);
  await assert.rejects(OAuthClientStore.open(dir), /owner-only/);
  await rename(path, target);
  await mkdir(path);
  await assert.rejects(OAuthClientStore.open(dir), /owner-only/);
});

test("damaged registry exits the real server before listening, leaving files untouched", async t => {
  const { dir, path } = await fixture(t);
  await writeFile(path, "{invalid", { mode: 0o600 });
  const index = join(dir, "stickers.json");
  await writeFile(index, "[]\n");
  const child = spawn(process.execPath, ["--import", "tsx", "src/server.ts"], {
    env: { PATH: process.env.PATH, PORT: "0", DATA_DIR: dir, PUBLIC_BASE_URL: "https://example.org",
      MCP_AUTH_PASSWORD: password, ADMIN_TOKEN: admin },
    timeout: 15000
  });
  let out = "", err = "";
  child.stdout.on("data", data => { out += data; });
  child.stderr.on("data", data => { err += data; });
  const [status] = await once(child, "close");
  assert.equal(status, 1);
  assert.doesNotMatch(out, /listening/);
  assert.match(err, /Invalid OAuth client registry/);
  assert.equal(await readFile(path, "utf8"), "{invalid");
  assert.equal(await readFile(index, "utf8"), "[]\n");
});

test("duplicate OAuth initialization is rejected and close releases the timer and registry", async t => {
  process.env.MCP_AUTH_PASSWORD = password;
  const { setupOAuth } = await import("../src/oauth.js");
  const { dir } = await fixture(t);
  const app = express();
  const init = () => setupOAuth(app, "https://example.org", "test", dir);
  const timer = t.mock.method(globalThis, "setInterval");
  const release = t.mock.method(globalThis, "clearInterval");
  const first = init();
  await assert.rejects(init(), /already initialized/);
  const auth = await first;
  await assert.rejects(OAuthClientStore.open(dir), /already open/);
  const closing = auth.close();
  assert.equal(auth.close(), closing);
  await closing;
  assert.equal(timer.mock.callCount(), 1);
  assert.equal(release.mock.calls.filter(call => call.arguments[0] === timer.mock.calls[0]?.result).length, 1);
  await assert.rejects(init(), /already initialized/);
  const reopened = await OAuthClientStore.open(dir);
  await reopened.close();
});

test("a lost or externally modified snapshot is never silently recreated", async t => {
  const { dir, path } = await fixture(t);
  t.mock.method(console, "error", () => {});
  for (const change of ["missing", "changed"] as const) {
    const store = await OAuthClientStore.open(dir);
    await store.register(client(change));
    if (change === "missing") await fs.unlink(path);
    else await writeFile(path, "damaged");
    await assert.rejects(store.register(client("new")), /unconfirmed/);
    await assert.rejects(store.prune(), /paused/);
    if (change === "missing") await assert.rejects(stat(path), { code: "ENOENT" });
    else assert.equal(await readFile(path, "utf8"), "damaged");
    await store.close();
  }
});

test("post-rename directory failure returns HTTP 503 and retry keeps both records", async t => {
  process.env.MCP_AUTH_PASSWORD = password;
  const { setupOAuth } = await import("../src/oauth.js");
  const { dir, path } = await fixture(t);
  const app = express();
  const auth = await setupOAuth(app, "https://example.org", "test", dir);
  const server = app.listen(0, "127.0.0.1");
  try {
    await once(server, "listening");
    const addr = server.address();
    assert.ok(addr && typeof addr !== "string");
    const register = () => fetch("http://127.0.0.1:" + addr.port + "/oauth/register", {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ redirect_uris: [redirect_uri] })
    });
    inject(t, "directory sync", dir);
    assert.equal((await register()).status, 503);
    const [saved] = JSON.parse(await readFile(path, "utf8"));
    assert.ok(saved.client_id);
    assert.equal((await register()).status, 201);
    const all = JSON.parse(await readFile(path, "utf8"));
    assert.equal(all.length, 2);
    assert.deepEqual(all[0], saved);
  } finally {
    server.closeAllConnections();
    await new Promise<void>(resolve => server.close(() => resolve()));
    await auth.close();
  }
});

for (const signal of ["SIGTERM", "SIGINT"] as const) {
  test(signal + " drains an active registration and repeated signals clean up once", { timeout: 25000 }, async t => {
    const { dir, path } = await fixture(t);
    const { url, child, exited, output } = await start(t, dir);
    const body = JSON.stringify({ redirect_uris: [redirect_uri] });
    // Wait for the server to acknowledge the headers, then hold the request open.
    const agent = new Agent({ keepAlive: true, timeout: 30000 });
    t.after(() => agent.destroy());
    const req = request(url + "/oauth/register", {
      method: "POST", agent,
      headers: { Expect: "100-continue", "Content-Type": "application/json", "Content-Length": Buffer.byteLength(body) }
    });
    t.after(() => { req.destroy(); });
    await once(req, "continue", { signal: AbortSignal.timeout(5000) });
    assert.ok(child.kill(signal));
    const timeout = AbortSignal.timeout(5000);
    while (!output().includes("HTTP shutdown started")) await once(child.stdout, "data", { signal: timeout });
    assert.match(output(), /HTTP shutdown started/);
    assert.doesNotMatch(output(), /OAuth cleanup complete/);
    assert.ok(child.kill(signal === "SIGTERM" ? "SIGINT" : "SIGTERM"));
    await assert.rejects(fetch(url + "/healthz", { signal: AbortSignal.timeout(2000) }),
      (error: Error) => (error.cause as NodeJS.ErrnoException)?.code === "ECONNREFUSED");
    const response = once(req, "response");
    req.end(body);
    const [res] = await response;
    res.resume();
    assert.equal(res.statusCode, 201);
    assert.deepEqual(await exited, [0, null]);
    assert.equal(output().match(/HTTP shutdown started/g)?.length, 1);
    assert.equal(output().match(/OAuth cleanup complete/g)?.length, 1);
    const saved = JSON.parse(await readFile(path, "utf8"));
    assert.equal(saved.length, 1);
    assert.deepEqual(saved[0].redirect_uris, [redirect_uri]);
  });
}

test("close drains blocked and queued registrations and rejects later writes", async t => {
  const { dir, path } = await fixture(t);
  const store = await OAuthClientStore.open(dir);
  let unblock!: () => void;
  let entered!: () => void;
  const gate = new Promise<void>(resolve => { unblock = resolve; });
  const writing = new Promise<void>(resolve => { entered = resolve; });
  t.mock.method(fs, "rename", async (...args: Parameters<typeof rename>) => {
    entered();
    await gate;
    await rename(...args);
  }, { times: 1 });
  const first = store.register(client("first"));
  const second = store.register(client("second"));
  await writing;
  let drained = false;
  const closing = store.close().then(() => { drained = true; });
  try {
    await assert.rejects(store.register(client("late")), /closed/);
    await assert.rejects(OAuthClientStore.open(dir), /already open/);
    assert.equal(drained, false);
  } finally {
    unblock();
  }
  await closing;
  assert.deepEqual(JSON.parse(await readFile(path, "utf8")).map((c: { client_id: string }) => c.client_id),
    ["first", "second"]);
  assert.deepEqual(await Promise.all([first, second]), [true, true]);
  await assert.rejects(store.register(client("closed")), /closed/);
});

test("shutdown deadline terminates a stalled request without losing a prior registration", { timeout: 30000 }, async t => {
  const { dir, path } = await fixture(t);
  const { url, register, child, exited } = await start(t, dir);
  assert.equal((await register()).status, 201);
  const before = await readFile(path);
  const req = request(url + "/oauth/register", {
    method: "POST", agent: false, headers: { Expect: "100-continue", "Content-Type": "application/json", "Content-Length": 100 }
  });
  req.on("error", () => {}); // The forced exit resets this unfinished request.
  t.after(() => { req.destroy(); });
  await once(req, "continue", { signal: AbortSignal.timeout(5000) });
  const startTime = performance.now();
  assert.ok(child.kill("SIGTERM"));
  assert.deepEqual(await exited, [1, null]);
  assert.ok(performance.now() - startTime >= 14900);
  assert.deepEqual(await readFile(path), before);
});
