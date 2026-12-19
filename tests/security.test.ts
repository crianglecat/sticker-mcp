import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import crypto from "node:crypto";
import { once } from "node:events";
import test from "node:test";
import express from "express";
import { isPublicAddress } from "../src/mcp.js";

test("public address policy rejects private and special-use destinations", () => {
  for (const address of [
    "127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.0.1",
    "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1",
    "192.0.2.1", "198.51.100.1", "203.0.113.1", "::", "::1",
    "fc00::1", "fe80::1", "::ffff:127.0.0.1", "64:ff9b::a00:1",
    "2002:7f00:1::1", "2001:db8::1", "ff00::1"
  ]) {
    assert.equal(isPublicAddress(address), false, address);
  }
  for (const address of ["8.8.8.8", "1.1.1.1", "2001:4860:4860::8888"]) {
    assert.equal(isPublicAddress(address), true, address);
  }
});

test("OAuth enforces redirect binding and PKCE and never redirects with a password", async (t) => {
  process.env.MCP_AUTH_PASSWORD = "test-only-password";
  const { setupOAuth } = await import("../src/oauth.js");
  const app = express();
  app.set("trust proxy", false);
  const dir = await mkdtemp(join(tmpdir(), "oauth-security-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const { bearerAuth: auth, close } = await setupOAuth(app, "https://sticker.example.com", "test", dir);
  app.get("/protected", auth, (_req, res) => res.sendStatus(204));
  const server = app.listen(0, "127.0.0.1");
  try {
    await once(server, "listening");
    const addr = server.address();
    assert.ok(addr && typeof addr !== "string");
    const origin = "http://127.0.0.1:" + addr.port;
    const redirectUri = "https://example.com/callback?fixed=1&source=test";
    const registration = await fetch(origin + "/oauth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ redirect_uris: [redirectUri] })
    });
    assert.equal(registration.status, 201);
    const { client_id } = await registration.json() as { client_id: string };
    const verifier = crypto.randomBytes(32).toString("base64url");
    const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
    const form = {
      client_id,
      redirect_uri: redirectUri,
      response_type: "code",
      code_challenge: challenge,
      code_challenge_method: "S256",
      state: "<script>test</script>& +%\"'中文"
    };
    const post = (path: string, data: Record<string, string>) => fetch(origin + path, {
      method: "POST",
      redirect: "manual",
      body: new URLSearchParams(data)
    });
    const page = await fetch(origin + "/oauth/authorize?" + new URLSearchParams(form));
    assert.equal(page.status, 200);
    assert.equal(page.headers.get("content-security-policy"),
      "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
    const html = await page.text();
    assert.ok(html.includes("&lt;script&gt;"));
    assert.ok(!html.includes("<script>test</script>"));

    const invalid = await post("/oauth/authorize", { ...form, redirect_uri: "https://example.org/wrong", password: "test-only-password" });
    assert.equal(invalid.status, 400);
    const denied = await post("/oauth/authorize", { ...form, password: "mistyped-secret" });
    assert.equal(denied.status, 302);
    assert.ok(!denied.headers.get("location")?.includes("mistyped-secret"));
    const approved = await post("/oauth/authorize", { ...form, password: "test-only-password" });
    assert.equal(approved.status, 200);
    assert.equal(approved.headers.get("location"), null);
    assert.match(approved.headers.get("content-type") ?? "", /^text\/html/);
    assert.equal(approved.headers.get("cache-control"), "no-store");
    assert.equal(approved.headers.get("referrer-policy"), "no-referrer");
    assert.equal(approved.headers.get("x-content-type-options"), "nosniff");
    assert.equal(approved.headers.get("content-security-policy"),
      "default-src 'none'; script-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'");
    const completion = await approved.text();
    assert.ok(!/<(?:script|form|iframe|img)\b/i.test(completion));
    assert.ok(!completion.includes("test-only-password") && !completion.includes(challenge));
    const refresh = /<meta http-equiv="refresh" content="0; url=([^"]+)">/.exec(completion)?.[1];
    const link = /<a href="([^"]+)" rel="noreferrer">/.exec(completion)?.[1];
    assert.ok(link && link === refresh);
    assert.ok(link.includes("&amp;") && !/&(?!amp;)/.test(link));
    const target = new URL(link.replaceAll("&amp;", "&"));
    assert.ok(target.origin + target.pathname === "https://example.com/callback");
    assert.equal(target.searchParams.get("state"), form.state);
    assert.equal(target.searchParams.get("fixed"), "1");
    assert.equal(target.searchParams.get("source"), "test");
    assert.deepEqual([...target.searchParams.keys()], ["fixed", "source", "code", "state"]);
    const code = target.searchParams.get("code");
    assert.ok(code);
    const exchange = { grant_type: "authorization_code", client_id, redirect_uri: redirectUri, code };
    assert.equal((await post("/oauth/token", { ...exchange, code_verifier: "x".repeat(43) })).status, 400);
    const accepted = await post("/oauth/token", { ...exchange, code_verifier: verifier });
    assert.equal(accepted.status, 200);
    const { access_token } = await accepted.json() as { access_token: string };
    assert.equal((await fetch(origin + "/protected", { headers: { Authorization: "Bearer " + access_token } })).status, 204);
    assert.equal((await post("/oauth/token", { ...exchange, code_verifier: verifier })).status, 400);
  } finally {
    await close();
    server.closeAllConnections();
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
  }
});

// These tests run locally in CI without external services or real credentials.
