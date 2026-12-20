/**
 * Just enough URL handling to follow a redirect's `Location`, pure and
 * platform-neutral (the shared package must not use `new URL`). Covers what an
 * SP-initiated SAML / form-login flow produces: absolute `http(s)://` targets,
 * scheme-relative `//host/…`, root-absolute `/path`, and simple relative paths.
 */

export interface UrlParts {
  tls: boolean;
  host: string;
  /** Resolved port (defaults 443 for https, 80 for http). */
  port: number;
  /** The request target: path plus query, always starting with `/`. */
  target: string;
}

function splitAuthority(
  authority: string,
  tls: boolean,
): {
  host: string;
  port: number;
} {
  // Ignore any userinfo@; keep it simple (no IPv6 literals in these labs).
  const at = authority.lastIndexOf("@");
  const hostport = at === -1 ? authority : authority.slice(at + 1);
  const colon = hostport.lastIndexOf(":");
  if (colon === -1) return { host: hostport, port: tls ? 443 : 80 };
  const host = hostport.slice(0, colon);
  const port = Number.parseInt(hostport.slice(colon + 1), 10);
  return { host, port: Number.isNaN(port) ? (tls ? 443 : 80) : port };
}

function cleanTarget(rest: string): string {
  const hash = rest.indexOf("#");
  const t = hash === -1 ? rest : rest.slice(0, hash);
  return t === "" ? "/" : t;
}

/** Parse an absolute `http(s)://host[:port]/path?query`. Undefined if it is not
 * an absolute http(s) URL. */
export function parseAbsoluteUrl(url: string): UrlParts | undefined {
  const m = /^(https?):\/\/([^/?#]+)([^#]*)/i.exec(url);
  if (m === null) return undefined;
  const tls = (m[1] ?? "").toLowerCase() === "https";
  const { host, port } = splitAuthority(m[2] ?? "", tls);
  // A host with a CR/LF/control char (from a crafted Location) would inject
  // header lines into the follow request — reject it rather than send it.
  // eslint-disable-next-line no-control-regex -- control chars are the target
  if (host === "" || /[\u0000-\u0020\u007f]/.test(host)) return undefined;
  return { tls, host, port, target: cleanTarget(m[3] ?? "") };
}

/** Resolve a `Location` value against the request it answered. Returns the
 * absolute parts to send next, or undefined if it cannot be resolved. */
export function resolveLocation(
  base: UrlParts,
  location: string,
): UrlParts | undefined {
  const loc = location.trim();
  if (loc === "") return undefined;

  // Absolute http(s) URL.
  if (/^https?:\/\//i.test(loc)) return parseAbsoluteUrl(loc);

  // Scheme-relative: //host/path — keep the base scheme.
  if (loc.startsWith("//")) {
    const scheme = base.tls ? "https" : "http";
    return parseAbsoluteUrl(`${scheme}:${loc}`);
  }

  // Root-absolute path.
  if (loc.startsWith("/")) {
    return {
      tls: base.tls,
      host: base.host,
      port: base.port,
      target: cleanTarget(loc),
    };
  }

  // Relative path: resolve against the base target's directory.
  const basePath = base.target.split("?")[0] ?? "/";
  const dir = basePath.slice(0, basePath.lastIndexOf("/") + 1) || "/";
  return {
    tls: base.tls,
    host: base.host,
    port: base.port,
    target: cleanTarget(dir + loc),
  };
}

/** The `Host` header value for these parts (adds the port only when it is not
 * the scheme default). */
export function hostHeader(parts: UrlParts): string {
  const isDefault = parts.port === (parts.tls ? 443 : 80);
  return isDefault ? parts.host : `${parts.host}:${String(parts.port)}`;
}
