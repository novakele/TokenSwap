/**
 * A tiny canned upstream for the README media, on 127.0.0.1:80. It answers the
 * three demo auth flows with made-up data, so Caido's history and TokenSwap's
 * Test run have something real to work on without touching any real service.
 *
 * Caido reaches it because prepare.mjs adds DNS rewrites sending api.shop.test
 * and shop.test to 127.0.0.1. Run it with enough privilege to bind port 80.
 */
import http from "node:http";
import { DEMO } from "./demo-data.mjs";

const loginPage = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Shop — Sign in</title></head>
<body>
  <h1>Sign in</h1>
  <form method="post" action="/login">
    <input type="hidden" name="csrf_token" value="${DEMO.csrf}">
    <label>Email <input name="email" type="email"></label>
    <label>Password <input name="password" type="password"></label>
    <button type="submit">Sign in</button>
  </form>
</body></html>`;

function json(res, code, obj) {
  res.writeHead(code, { "content-type": "application/json" });
  res.end(JSON.stringify(obj));
}

const server = http.createServer((req, res) => {
  const host = (req.headers.host ?? "").split(":")[0];
  const url = req.url ?? "/";
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    // JWT API (VAmPI / crAPI shape): login hands out a bearer token.
    if (host === "api.shop.test") {
      if (req.method === "POST" && url === "/auth/login")
        return json(res, 200, {
          data: { accessToken: DEMO.accessToken, refreshToken: DEMO.refreshToken },
        });
      if (req.method === "POST" && url === "/auth/refresh")
        return json(res, 200, { data: { accessToken: DEMO.accessToken } });
      if (req.method === "GET" && url === "/orders") {
        const ok = req.headers.authorization === `Bearer ${DEMO.accessToken}`;
        return json(res, ok ? 200 : 401, ok ? { orders: [{ id: 1012, total: 42.5 }] } : { error: "unauthorized" });
      }
      // --- Endpoints for the 0.2-feature GIFs (profiles are imported, not
      // Detect-ed, so these need no seeded history). ---
      // Token inspector: a login that hands out a JWT carrying an `exp`.
      if (req.method === "POST" && url === "/auth/token-exp")
        return json(res, 200, { data: { accessToken: DEMO.jwtExp } });
      // A second identity's login, for the access check (a different token).
      if (req.method === "POST" && url === "/auth/login-bob")
        return json(res, 200, { data: { accessToken: DEMO.accessTokenBob } });
      // Health check target (the default check request is GET /api/me): 200 only
      // when the obtained bearer is injected.
      if (req.method === "GET" && url === "/api/me") {
        const ok = req.headers.authorization === `Bearer ${DEMO.accessToken}`;
        return json(res, ok ? 200 : 401, ok ? { user: DEMO.email, status: "active" } : { error: "unauthorized" });
      }
      // Access-check target: identical content for either valid identity, 401
      // without one — the broken-access-control (IDOR/BOLA) demo.
      if (req.method === "GET" && url === "/api/orders/1") {
        const auth = req.headers.authorization ?? "";
        const ok = auth === `Bearer ${DEMO.accessToken}` || auth === `Bearer ${DEMO.accessTokenBob}`;
        return json(res, ok ? 200 : 401, ok ? { order: { id: 1, item: "Desk lamp", total: 42.5, status: "shipped" } } : { error: "unauthorized" });
      }
    }
    // OAuth2 / OIDC provider (Keycloak shape): a discovery document and a token
    // endpoint, so the "Discover (OIDC)" button has something real to read.
    if (host === "sso.shop.test") {
      if (req.method === "GET" && url.startsWith("/.well-known/openid-configuration"))
        return json(res, 200, {
          issuer: "http://sso.shop.test",
          token_endpoint: "http://sso.shop.test/token",
          authorization_endpoint: "http://sso.shop.test/authorize",
          userinfo_endpoint: "http://sso.shop.test/userinfo",
          jwks_uri: "http://sso.shop.test/jwks",
          grant_types_supported: ["password", "client_credentials", "authorization_code"],
        });
      if (req.method === "POST" && url === "/token")
        return json(res, 200, { access_token: DEMO.accessToken, token_type: "Bearer", expires_in: 3600 });
    }
    // Web app (DVWA shape): a session cookie plus a CSRF field.
    if (host === "shop.test") {
      if (req.method === "GET" && url === "/login") {
        res.writeHead(200, {
          "content-type": "text/html; charset=utf-8",
          "set-cookie": `session=${DEMO.sessAnon}; Path=/; HttpOnly`,
        });
        return res.end(loginPage);
      }
      if (req.method === "POST" && url === "/login") {
        res.writeHead(302, {
          location: "/account",
          "set-cookie": `session=${DEMO.sessAuth}; Path=/; HttpOnly`,
        });
        return res.end();
      }
      if (req.method === "GET" && url === "/account") {
        const ok = (req.headers.cookie ?? "").includes(`session=${DEMO.sessAuth}`);
        res.writeHead(ok ? 200 : 401, { "content-type": "text/html; charset=utf-8" });
        return res.end(ok ? "<!doctype html><title>Account</title><h1>Welcome back, Alex</h1>" : "<!doctype html><title>Sign in</title>");
      }
    }
    res.writeHead(404, { "content-type": "text/plain" });
    res.end("not found");
  });
});

server.listen(80, "127.0.0.1", () => console.log("canned upstream on http://127.0.0.1:80"));
