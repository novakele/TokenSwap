/**
 * OAuth 2.0 / OpenID Connect discovery: turn an issuer (or a full
 * `.well-known` URL) into the authorization-server metadata, then build a
 * ready-to-edit token-endpoint login step from it — so the user does not have
 * to hand-type the endpoint. Pure: the backend does the fetch and hands the
 * document body here.
 */

import type { Send } from "./engine";
import { safeError } from "./redact";
import { hostHeader, parseAbsoluteUrl } from "./url";

/** The endpoints we read from a discovery document. */
export interface DiscoveryDoc {
  issuer?: string;
  tokenEndpoint?: string;
  authorizationEndpoint?: string;
  userinfoEndpoint?: string;
  jwksUri?: string;
  /** `grant_types_supported`, used to pick a sensible default grant. */
  grantTypesSupported?: string[];
}

/** The grants TokenSwap can drive headless. `authorization_code` is not here:
 * it needs a browser redirect — use the Browser-login (SAML/SSO) section. */
export type TokenGrant = "password" | "client_credentials";

export interface TokenRequest {
  host: string;
  port: number;
  tls: boolean;
  raw: string;
}

/** The backend `discover` reply: the parsed document, or a reason it failed. */
export interface DiscoveryResult {
  ok: boolean;
  message: string;
  doc?: DiscoveryDoc;
}

/** Normalise an issuer or discovery URL to the metadata URL to GET. Accepts an
 * issuer (`https://sso.shop.test[/realm]`) or a URL that already points at a
 * `.well-known/…` document. Undefined if it is not an absolute http(s) URL. */
export function discoveryUrl(input: string): string | undefined {
  const s = input.trim();
  if (parseAbsoluteUrl(s) === undefined) return undefined;
  if (/\/\.well-known\//i.test(s)) return s;
  // Drop any query/fragment on the issuer before appending the metadata path,
  // else the result is a malformed request target.
  const base = s.split(/[?#]/)[0] ?? s;
  return `${base.replace(/\/+$/, "")}/.well-known/openid-configuration`;
}

function str(v: unknown): string | undefined {
  return typeof v === "string" && v !== "" ? v : undefined;
}

/** Parse a discovery document body. Undefined if it is not a JSON object or has
 * no `token_endpoint` (without which there is no login step to build). */
export function parseDiscovery(body: string): DiscoveryDoc | undefined {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return undefined;
  }
  if (typeof parsed !== "object" || parsed === null) return undefined;
  const o = parsed as Record<string, unknown>;
  const tokenEndpoint = str(o.token_endpoint);
  if (tokenEndpoint === undefined) return undefined;
  const grants = Array.isArray(o.grant_types_supported)
    ? o.grant_types_supported.filter((g): g is string => typeof g === "string")
    : undefined;
  return {
    issuer: str(o.issuer),
    tokenEndpoint,
    authorizationEndpoint: str(o.authorization_endpoint),
    userinfoEndpoint: str(o.userinfo_endpoint),
    jwksUri: str(o.jwks_uri),
    grantTypesSupported: grants,
  };
}

/** The grant to default to for a discovered server. */
export function defaultGrant(doc: DiscoveryDoc): TokenGrant {
  const supported = doc.grantTypesSupported ?? [];
  if (supported.includes("password")) return "password";
  if (supported.includes("client_credentials")) return "client_credentials";
  return "password";
}

/** Fetch and parse a discovery document, using an injected `send` (so this is
 * pure and unit-testable; the backend passes a Caido-backed send). Normalises
 * the input to the `.well-known` URL, GETs it, and parses the body. */
export async function fetchDiscovery(
  send: Send,
  url: string,
): Promise<DiscoveryResult> {
  const metaUrl = discoveryUrl(url);
  if (metaUrl === undefined)
    return {
      ok: false,
      message: "Enter an absolute http(s) issuer or discovery URL.",
    };
  const u = parseAbsoluteUrl(metaUrl)!;
  const raw = [
    `GET ${u.target} HTTP/1.1`,
    `Host: ${hostHeader(u)}`,
    "Accept: application/json",
    "",
    "",
  ].join("\r\n");
  let body: string;
  let status: number;
  try {
    const res = await send({ host: u.host, port: u.port, tls: u.tls, raw });
    body = res.body;
    status = res.status;
  } catch (err) {
    return { ok: false, message: safeError(err) };
  }
  const doc = parseDiscovery(body);
  if (doc === undefined)
    return {
      ok: false,
      message: `No OIDC/OAuth metadata at ${metaUrl} (HTTP ${String(status)}).`,
    };
  return { ok: true, message: `Discovered ${metaUrl}`, doc };
}

const PLACEHOLDER_BODY: Record<TokenGrant, string> = {
  password:
    "grant_type=password&username=USERNAME&password=PASSWORD&client_id=CLIENT_ID",
  client_credentials:
    "grant_type=client_credentials&client_id=CLIENT_ID&client_secret=CLIENT_SECRET",
};

/** Build a POST-to-the-token-endpoint login step, with placeholder credentials
 * for the user to fill in. Undefined if the endpoint is not an absolute http(s)
 * URL. Content-Length is omitted on purpose — the backend sets it before send.
 */
export function buildTokenRequest(
  endpoint: string,
  grant: TokenGrant,
): TokenRequest | undefined {
  const u = parseAbsoluteUrl(endpoint);
  if (u === undefined) return undefined;
  const raw = [
    `POST ${u.target} HTTP/1.1`,
    `Host: ${hostHeader(u)}`,
    "Content-Type: application/x-www-form-urlencoded",
    "Accept: application/json",
    "",
    PLACEHOLDER_BODY[grant],
  ].join("\r\n");
  return { host: u.host, port: u.port, tls: u.tls, raw };
}
