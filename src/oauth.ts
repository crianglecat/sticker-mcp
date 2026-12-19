/**
 * Minimal OAuth 2.0 Authorization Code + PKCE flow for the MCP server.
 *
 * If MCP_AUTH_PASSWORD is not set, protected routes remain unauthenticated.
 */
import { CLIENT_TTL_MS, OAuthClientStore, validRedirectUri } from "./oauth-client-store.js";
import crypto from "node:crypto";
import express from "express";
import type { Request, Response, NextFunction, Express } from "express";

const PASSWORD = process.env.MCP_AUTH_PASSWORD ?? "";
const ENABLED = PASSWORD.length > 0;
const ACCESS_TOKEN_TTL_SECONDS = 24 * 60 * 60;
const CODE_TTL_MS = 5 * 60 * 1000;
const MAX_FAILURES = 5;
const ATTEMPT_WINDOW_MS = 15 * 60 * 1000;
const BLOCK_MS = 15 * 60 * 1000;

interface AuthorizationCode {
  expires: number;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
}

interface LoginAttempts {
  failures: number;
  resetAt: number;
  blockedUntil: number;
}

const codes = new Map<string, AuthorizationCode>();
const loginAttempts = new Map<string, LoginAttempts>();

function randomHex(bytes = 16) {
  return crypto.randomBytes(bytes).toString("hex");
}

function serviceSlug(serviceName: string) {
  return serviceName.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "mcp";
}

function scalar(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function htmlEscape(value: unknown): string {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function safeSecretEqual(actual: string, expected: string): boolean {
  const left = crypto.createHash("sha256").update(actual).digest();
  const right = crypto.createHash("sha256").update(expected).digest();
  return crypto.timingSafeEqual(left, right);
}

function signPayload(payload: string) {
  return crypto.createHmac("sha256", PASSWORD).update(payload).digest("base64url");
}

function issueAccessToken() {
  const now = Math.floor(Date.now() / 1000);
  const payload = Buffer.from(
    JSON.stringify({ iat: now, exp: now + ACCESS_TOKEN_TTL_SECONDS }),
    "utf8"
  ).toString("base64url");
  return `mcp.${payload}.${signPayload(payload)}`;
}

function verifyAccessToken(token: string) {
  const parts = token.split(".");
  if (parts.length !== 3 || parts[0] !== "mcp") return false;
  const payloadPart = parts[1];
  const signaturePart = parts[2];
  if (!payloadPart || !signaturePart) return false;
  const expected = Buffer.from(signPayload(payloadPart), "base64url");
  const actual = Buffer.from(signaturePart, "base64url");
  if (expected.length !== actual.length || !crypto.timingSafeEqual(expected, actual)) return false;
  try {
    const payload = JSON.parse(Buffer.from(payloadPart, "base64url").toString("utf8")) as { exp?: unknown };
    return typeof payload.exp === "number" && payload.exp > Math.floor(Date.now() / 1000);
  } catch {
    return false;
  }
}

function loginKey(req: Request): string {
  return req.ip || req.socket.remoteAddress || "unknown";
}

function isLoginBlocked(key: string, now = Date.now()): boolean {
  const record = loginAttempts.get(key);
  return Boolean(record && record.blockedUntil > now);
}

function recordLoginFailure(key: string, now = Date.now()): void {
  const current = loginAttempts.get(key);
  const record =
    current && current.resetAt > now
      ? current
      : { failures: 0, resetAt: now + ATTEMPT_WINDOW_MS, blockedUntil: 0 };
  record.failures += 1;
  if (record.failures >= MAX_FAILURES) record.blockedUntil = now + BLOCK_MS;
  loginAttempts.set(key, record);
}

function verifyPkce(verifier: string, challenge: string): boolean {
  if (verifier.length < 43 || verifier.length > 128 || !/^[A-Za-z0-9._~-]+$/.test(verifier)) return false;
  const actual = crypto.createHash("sha256").update(verifier).digest("base64url");
  return safeSecretEqual(actual, challenge);
}

// Express retains the installed routes after close. Reuse requires a fresh app.
const initialized = new WeakSet<Express>();

const urlencodedParser = express.urlencoded({ extended: false, limit: "32kb" });

export async function setupOAuth(app: Express, baseUrl: string | null, serviceName: string, dataDir: string) {
  if (!ENABLED) {
    return { bearerAuth: (_req: Request, _res: Response, next: NextFunction) => next(), close: async () => {} };
  }
  if (!baseUrl) {
    throw new Error("PUBLIC_BASE_URL is required when MCP_AUTH_PASSWORD is set.");
  }

  if (initialized.has(app)) throw new Error("OAuth already initialized for this app");
  initialized.add(app);
  const clients = await OAuthClientStore.open(dataDir).catch(error => {
    initialized.delete(app);
    throw error;
  });
  try {
    const bearerAuth = installRoutes(app, baseUrl, serviceName, clients);
    const timer = setInterval(() => {
      const now = Date.now();
      for (const [code, value] of codes) if (value.expires <= now) codes.delete(code);
      for (const [key, attempts] of loginAttempts) {
        if (attempts.resetAt <= now && attempts.blockedUntil <= now) loginAttempts.delete(key);
      }
      void clients.prune().catch(() => console.error("OAuth client cleanup failed"));
    }, 60_000).unref();
    let closing: Promise<void> | undefined;
    return {
      bearerAuth,
      close() {
        if (!closing) {
          clearInterval(timer);
          closing = clients.close();
        }
        return closing;
      }
    };
  } catch (error) {
    await clients.close();
    throw error;
  }
}

function installRoutes(app: Express, baseUrl: string, serviceName: string, clients: OAuthClientStore) {
  app.get("/.well-known/oauth-authorization-server", (_req, res) => {
    res.json({
      issuer: baseUrl,
      authorization_endpoint: `${baseUrl}/oauth/authorize`,
      token_endpoint: `${baseUrl}/oauth/token`,
      registration_endpoint: `${baseUrl}/oauth/register`,
      response_types_supported: ["code"],
      grant_types_supported: ["authorization_code"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none"],
      scopes_supported: []
    });
  });

  app.get("/.well-known/oauth-protected-resource", (_req, res) => {
    res.json({
      resource: baseUrl,
      authorization_servers: [baseUrl],
      bearer_methods_supported: ["header"]
    });
  });

  app.post("/oauth/register", express.json({ limit: "64kb" }), async (req, res) => {
    const body = (req.body ?? {}) as { redirect_uris?: unknown; client_name?: unknown };
    const redirectUris = Array.isArray(body.redirect_uris)
      ? Array.from(new Set(body.redirect_uris.filter((uri): uri is string => typeof uri === "string")))
      : [];
    if (redirectUris.length === 0 || redirectUris.length > 10 || redirectUris.some((uri) => !validRedirectUri(uri))) {
      res.status(400).json({
        error: "invalid_client_metadata",
        error_description: "Provide 1-10 valid HTTPS redirect_uris (HTTP is allowed only for loopback clients)."
      });
      return;
    }
    const clientName =
      typeof body.client_name === "string" && body.client_name.length <= 100
        ? body.client_name
        : undefined;
    const clientId = `${serviceSlug(serviceName)}-${randomHex(16)}`;
    const now = Date.now();
    const issuedAt = Math.floor(now / 1000);
    try {
      const saved = await clients.register({
        client_id: clientId,
        redirect_uris: redirectUris,
        client_name: clientName,
        issued_at: issuedAt,
        expires_at: now + CLIENT_TTL_MS
      });
      if (!saved) {
        res.status(429).json({ error: "temporarily_unavailable" });
        return;
      }
    } catch {
      console.error("OAuth client registration could not be persisted");
      res.status(503).json({ error: "temporarily_unavailable" });
      return;
    }

    res.status(201).json({
      client_id: clientId,
      client_id_issued_at: issuedAt,
      client_secret_expires_at: 0,
      redirect_uris: redirectUris,
      grant_types: ["authorization_code"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
      client_name: clientName ?? serviceName
    });
  });

  app.get("/oauth/authorize", (req, res) => {
    const clientId = scalar(req.query.client_id);
    const redirectUri = scalar(req.query.redirect_uri);
    const responseType = scalar(req.query.response_type);
    const codeChallenge = scalar(req.query.code_challenge);
    const codeChallengeMethod = scalar(req.query.code_challenge_method);

    if (
      responseType !== "code" ||
      codeChallengeMethod !== "S256" ||
      !/^[A-Za-z0-9_-]{43,128}$/.test(codeChallenge) ||
      !clients.accepts(clientId, redirectUri)
    ) {
      res.status(400).json({ error: "invalid_request", error_description: "Invalid OAuth client, redirect URI, or PKCE parameters." });
      return;
    }

    const hidden = (name: string, value: string) =>
      value ? `<input type="hidden" name="${name}" value="${htmlEscape(value)}">` : "";
    const state = scalar(req.query.state);

    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Cache-Control", "no-store");
    res.setHeader(
      "Content-Security-Policy",
      "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    );
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.send(`<!doctype html>
<html lang="zh"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${htmlEscape(serviceName)} · 授权</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{min-height:100vh;display:flex;align-items:center;justify-content:center;background:#fff2f9;font-family:system-ui,-apple-system,"PingFang SC","Microsoft YaHei UI",sans-serif}
.card{background:#fff;border:1px solid #f3dce9;border-radius:14px;padding:32px 28px;box-shadow:0 4px 20px rgba(180,120,160,.1);max-width:360px;width:100%}
h1{font-size:17px;font-weight:700;color:#3a3340;margin-bottom:6px}
p{font-size:13px;color:#8a7d8f;margin-bottom:22px}
label{font-size:13px;color:#3a3340;display:block;margin-bottom:6px}
input[type=password]{width:100%;padding:10px 12px;border:1px solid #f3dce9;border-radius:8px;font-size:14px;outline:none;transition:border .15s}
input[type=password]:focus{border-color:#e96ba8}
button{margin-top:14px;width:100%;padding:11px;background:#e96ba8;color:#fff;border:none;border-radius:8px;font-size:14px;font-weight:600;cursor:pointer;transition:filter .15s}
button:hover{filter:brightness(1.07)}
.err{margin-top:12px;font-size:13px;color:#e96ba8;text-align:center}
</style>
</head><body>
<div class="card">
  <h1>${htmlEscape(serviceName)}</h1>
  <p>请输入部署时设置的密码以授权访问</p>
  <form method="POST" action="/oauth/authorize">
    ${hidden("redirect_uri", redirectUri)}
    ${hidden("state", state)}
    ${hidden("response_type", responseType)}
    ${hidden("code_challenge", codeChallenge)}
    ${hidden("code_challenge_method", codeChallengeMethod)}
    ${hidden("client_id", clientId)}
    <label for="pw">密码</label>
    <input id="pw" type="password" name="password" autofocus autocomplete="current-password" required>
    <button type="submit">授权</button>
    ${scalar(req.query.error) ? '<div class="err">密码错误，请重试</div>' : ""}
  </form>
</div>
</body></html>`);
  });

  app.post("/oauth/authorize", urlencodedParser, (req, res) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const clientId = scalar(body.client_id);
    const redirectUri = scalar(body.redirect_uri);
    const responseType = scalar(body.response_type);
    const codeChallenge = scalar(body.code_challenge);
    const codeChallengeMethod = scalar(body.code_challenge_method);
    const state = scalar(body.state);
    const key = loginKey(req);

    if (
      responseType !== "code" ||
      codeChallengeMethod !== "S256" ||
      !/^[A-Za-z0-9_-]{43,128}$/.test(codeChallenge) ||
      !clients.accepts(clientId, redirectUri)
    ) {
      res.status(400).json({ error: "invalid_request", error_description: "Invalid OAuth client, redirect URI, or PKCE parameters." });
      return;
    }
    if (isLoginBlocked(key)) {
      res.setHeader("Retry-After", String(Math.ceil(BLOCK_MS / 1000)));
      res.status(429).send("Too many failed attempts. Try again later.");
      return;
    }
    if (!safeSecretEqual(scalar(body.password), PASSWORD)) {
      recordLoginFailure(key);
      const params = new URLSearchParams({
        client_id: clientId,
        redirect_uri: redirectUri,
        response_type: responseType,
        code_challenge: codeChallenge,
        code_challenge_method: codeChallengeMethod,
        error: "1"
      });
      if (state) params.set("state", state);
      res.redirect(`/oauth/authorize?${params.toString()}`);
      return;
    }

    loginAttempts.delete(key);
    const code = randomHex(24);
    codes.set(code, {
      expires: Date.now() + CODE_TTL_MS,
      clientId,
      redirectUri,
      codeChallenge
    });

    const redirect = new URL(redirectUri);
    redirect.searchParams.set("code", code);
    if (state) redirect.searchParams.set("state", state);
    // End the same-origin form submission before navigating to the registered client.
    // A cross-origin 302 here can be blocked by the password page's form-action.
    const callback = htmlEscape(redirect.href);
    res.set({
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy":
        "default-src 'none'; script-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
    });
    res.status(200).type("html").send(`<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="refresh" content="0; url=${callback}">
  <title>授权成功</title>
</head>
<body>
  <h1>授权成功</h1>
  <p>正在返回客户端。如果没有自动跳转，请点击下方链接。</p>
  <a href="${callback}" rel="noreferrer">继续返回客户端</a>
</body>
</html>`);
  });

  app.post("/oauth/token", urlencodedParser, express.json({ limit: "32kb" }), (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    const body = (req.body ?? {}) as Record<string, unknown>;
    const code = scalar(body.code);
    const entry = codes.get(code);
    if (
      scalar(body.grant_type) !== "authorization_code" ||
      !entry ||
      entry.expires <= Date.now() ||
      scalar(body.client_id) !== entry.clientId ||
      scalar(body.redirect_uri) !== entry.redirectUri ||
      !verifyPkce(scalar(body.code_verifier), entry.codeChallenge)
    ) {
      if (entry && entry.expires <= Date.now()) codes.delete(code);
      res.status(400).json({ error: "invalid_grant" });
      return;
    }

    codes.delete(code);
    res.json({
      access_token: issueAccessToken(),
      token_type: "Bearer",
      expires_in: ACCESS_TOKEN_TTL_SECONDS
    });
  });

  return (req: Request, res: Response, next: NextFunction) => {
    const auth = req.headers.authorization ?? "";
    const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
    if (verifyAccessToken(token)) return next();
    res.setHeader("WWW-Authenticate", `Bearer resource_metadata="${baseUrl}/.well-known/oauth-protected-resource"`);
    res.status(401).json({ error: "unauthorized" });
  };
}
