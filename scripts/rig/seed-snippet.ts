// Paste-in rig seed. NOT compiled or shipped: the backend has no config until
// the frontend pushes one, and the headless rig has no frontend, so to test
// live injection you temporarily seed the profiles from init().
//
// Workflow (see README.md): paste the block below into packages/backend/src/
// index.ts, just before init()'s closing brace, then `pnpm build`, run the rig,
// and REMOVE it again before committing. `step`, `saveConfig`, `discover` and
// `sdk` are all in scope there.
//
// The profiles match the DVA apps on dva-docker.incus and the SimpleSAMLphp lab
// (see README.md for the hosts/ports/creds). The discover() call is a self-test:
// it exercises the real fetchDiscovery path in Caido against the OIDC mock and
// logs the result to the caido-cli log (grep '[RIG]').

  // ===== TEMP RIG SEED — remove before commit (scripts/rig) =====
  const step = (name: string, host: string, port: number, raw: string) => ({
    id: `${name}-s1`,
    name,
    host,
    port,
    tls: false,
    raw: raw.replace(/\n/g, "\r\n"),
  });
  saveConfig(sdk, {
    profiles: [
      {
        id: "rig-vampi",
        name: "VAmPI JWT",
        hosts: ["vampi.test"],
        sequence: [
          step(
            "login",
            "127.0.0.1",
            5000,
            'POST /users/v1/login HTTP/1.1\nHost: 127.0.0.1:5000\nContent-Type: application/json\n\n{"username":"name1","password":"pass1"}',
          ),
        ],
        rules: [
          { id: "r1", name: "ACCESS_TOKEN", method: "json", pattern: "$.auth_token", from: "body" },
        ],
        replace: [
          { location: "header", name: "Authorization", format: "Bearer {{ACCESS_TOKEN}}" },
        ],
        refresh: { mode: "missing" },
      },
      {
        id: "rig-oidc",
        name: "OIDC password",
        hosts: ["oidc.test"],
        sequence: [
          step(
            "token",
            "127.0.0.1",
            9099,
            "POST /token HTTP/1.1\nHost: 127.0.0.1:9099\nContent-Type: application/x-www-form-urlencoded\n\ngrant_type=password&username=alice&password=wonderland&client_id=app",
          ),
        ],
        rules: [
          { id: "r1", name: "ACCESS_TOKEN", method: "json", pattern: "$.access_token", from: "body" },
        ],
        replace: [
          { location: "header", name: "Authorization", format: "Bearer {{ACCESS_TOKEN}}" },
        ],
        refresh: { mode: "missing" },
      },
      {
        id: "rig-dvwa",
        name: "DVWA CSRF + session cookie",
        hosts: ["dvwa.test"],
        sequence: [
          step("get-token", "127.0.0.1", 8080, "GET /login.php HTTP/1.1\nHost: 127.0.0.1:8080\n\n"),
          step(
            "login",
            "127.0.0.1",
            8080,
            "POST /login.php HTTP/1.1\nHost: 127.0.0.1:8080\nContent-Type: application/x-www-form-urlencoded\nCookie: PHPSESSID={{SESSION}}\n\nusername=admin&password=password&Login=Login&user_token={{USER_TOKEN}}",
          ),
        ],
        rules: [
          { id: "r1", name: "USER_TOKEN", method: "regex", pattern: "user_token' value='([a-f0-9]{32})", from: "body", step: 0 },
          { id: "r2", name: "SESSION", method: "regex", pattern: "PHPSESSID=([^;]+)", from: "headers", step: 0 },
        ],
        replace: [{ location: "header", name: "Cookie", format: "PHPSESSID={{SESSION}}", merge: true }],
        refresh: { mode: "missing" },
      },
      {
        id: "rig-saml",
        name: "SAML SP-initiated SSO",
        hosts: ["localhost"],
        followRedirects: true,
        replaySessionCookies: true,
        sequence: [
          step("initiate", "localhost", 8180, "GET /simplesaml/module.php/core/authenticate.php?as=Test-IdP HTTP/1.1\nHost: localhost:8180\n\n"),
          step(
            "login",
            "localhost",
            8083,
            "POST /simplesaml/module.php/core/loginuserpass.php HTTP/1.1\nHost: localhost:8083\nContent-Type: application/x-www-form-urlencoded\n\nusername=user1&password=user1pass&AuthState={{AUTHSTATE|unhtml|url}}",
          ),
          step(
            "acs",
            "localhost",
            8180,
            "POST /simplesaml/module.php/saml/sp/saml2-acs.php/Test-IdP HTTP/1.1\nHost: localhost:8180\nContent-Type: application/x-www-form-urlencoded\n\nSAMLResponse={{SAMLRESPONSE|url}}&RelayState={{RELAYSTATE|url}}",
          ),
        ],
        rules: [
          { id: "r1", name: "AUTHSTATE", method: "regex", pattern: 'name="AuthState" value="([^"]+)"', from: "body", step: 0 },
          { id: "r2", name: "SAMLRESPONSE", method: "regex", pattern: 'name="SAMLResponse" value="([^"]+)"', from: "body", step: 1 },
          { id: "r3", name: "RELAYSTATE", method: "regex", pattern: 'name="RelayState" value="([^"]*)"', from: "body", step: 1 },
        ],
        replace: [],
        refresh: { mode: "missing" },
      },
    ],
  });
  void discover(sdk, "http://127.0.0.1:9099")
    .then((r) =>
      sdk.console.log(
        `[RIG] discover ok=${String(r.ok)} token_endpoint=${r.doc?.tokenEndpoint ?? "-"} grants=${(r.doc?.grantTypesSupported ?? []).join(",")} msg=${r.message}`,
      ),
    )
    .catch((e: unknown) => sdk.console.log(`[RIG] discover threw ${String(e)}`));
  // ===== END TEMP RIG SEED =====
