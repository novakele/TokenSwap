/**
 * Made-up demo data for the README media. This repo is public: nothing here is
 * real. The "tokens" are obviously-fake placeholders, not valid credentials.
 */
// A fake JWT carrying an `exp` an hour out, minted when this module loads so the
// token inspector GIF always shows a live (not long-expired) expiry. Still an
// obvious demo: the signature says so, and nothing here is a real credential.
function demoJwtWithExp() {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const header = b64({ alg: "HS256", typ: "JWT" });
  const payload = b64({
    sub: "alex.martin@shop.test",
    role: "customer",
    exp: Math.floor(Date.now() / 1000) + 3600,
  });
  return `${header}.${payload}.DEMO-signature-not-a-real-token`;
}

export const DEMO = {
  email: "alex.martin@shop.test",
  password: "demo-pass-123",
  // A fake JWT shape (header.payload.signature); the signature says it is a demo.
  accessToken:
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGV4Lm1hcnRpbkBzaG9wLnRlc3QiLCJyb2xlIjoiY3VzdG9tZXIiLCJkZW1vIjp0cnVlfQ.DEMO-signature-not-a-real-token",
  // A second identity's token, for the access-check GIF (a different user).
  accessTokenBob:
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJib2JAc2hvcC50ZXN0Iiwicm9sZSI6ImFuYWx5c3QiLCJkZW1vIjp0cnVlfQ.DEMO-signature-bob-not-real",
  // A JWT with a live `exp`, for the token-inspector GIF.
  jwtExp: demoJwtWithExp(),
  refreshToken: "rt_demo_3f1c8a9b2d7e4056_not_real",
  csrf: "csrf-demo-7a1b2c3d4e5f6071",
  sessAnon: "sess-anon-0000-demo",
  sessAuth: "sess-auth-9f8e7d6c-demo",
};
