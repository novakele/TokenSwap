import {
  getHeader,
  type ParsedMessage,
  parseMessage,
  serializeMessage,
  setHeader,
} from "./http";
import { injectWsse } from "./soap";
import type { ReplaceTarget } from "./types";

/** A `{{VAR}}` reference, optionally with a pipe chain of filters applied left
 * to right, e.g. `{{AuthState|unhtml|url}}`: name then `|filter` zero or more. */
const VAR_RE = /\{\{\s*([A-Za-z0-9_]+)((?:\s*\|\s*[A-Za-z]+)*)\s*\}\}/g;

/** Apply one filter to a value. An unknown filter leaves the value unchanged,
 * so a typo never silently empties a token. */
function applyFilter(value: string, filter: string): string {
  switch (filter) {
    case "url":
      // Percent-encode for a form body or query (base64 `+`/`/`, URLs with `&`).
      return safeEncode(value);
    case "unhtml":
      // Decode the HTML entities a hidden form field uses (`&amp;` last, so an
      // entity is never decoded twice).
      return value
        .replace(/&lt;/g, "<")
        .replace(/&gt;/g, ">")
        .replace(/&quot;/g, '"')
        .replace(/&#0*39;/g, "'")
        .replace(/&#x0*27;/gi, "'")
        .replace(/&amp;/g, "&");
    default:
      return value;
  }
}

/** Replace every `{{VAR}}` (with optional `|filter` chain) with its value;
 * unknown names become empty. */
export function substituteVars(
  text: string,
  vars: Record<string, string>,
): string {
  return text.replace(VAR_RE, (_, name: string, filters: string) => {
    let value = vars[name] ?? "";
    for (const filter of filters.split("|")) {
      const f = filter.trim();
      if (f !== "") value = applyFilter(value, f);
    }
    return value;
  });
}

/** The variable names a template references as `{{VAR}}`, in order, unique.
 * Filters are ignored — only the names matter for "did the login capture it". */
export function referencedVars(text: string): string[] {
  const out: string[] = [];
  for (const m of text.matchAll(VAR_RE)) {
    const name = m[1] ?? "";
    if (name !== "" && !out.includes(name)) out.push(name);
  }
  return out;
}

/**
 * Upsert `pairs` (a Cookie-style `name=value` string, several allowed, joined
 * by `;`) into an existing Cookie header value, keeping the other cookies and
 * their order. Replaces a cookie of the same name in place.
 */
export function upsertCookie(existing: string, pairs: string): string {
  const jar: Array<[string, string]> = [];
  const put = (raw: string): void => {
    for (const part of raw.split(";")) {
      const seg = part.trim();
      if (seg === "") continue;
      const eq = seg.indexOf("=");
      const key = eq === -1 ? seg : seg.slice(0, eq);
      const val = eq === -1 ? "" : seg.slice(eq + 1);
      const i = jar.findIndex(([k]) => k === key);
      if (i === -1) jar.push([key, val]);
      else jar[i] = [key, val];
    }
  };
  put(existing);
  put(pairs);
  return jar.map(([k, v]) => `${k}=${v}`).join("; ");
}

/**
 * A header value with CR and LF removed, so a captured value that happens to
 * contain a line break cannot split one header into several (header injection
 * into the outgoing, authenticated request). Real tokens never contain them.
 */
export function headerSafe(value: string): string {
  return value.replace(/[\r\n]/g, "");
}

/** Whether this target should merge into the Cookie header rather than replace. */
export function isCookieMerge(target: {
  location: string;
  name: string;
  merge?: boolean;
}): boolean {
  return (
    target.merge === true &&
    target.location === "header" &&
    target.name.toLowerCase() === "cookie"
  );
}

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

/** Percent-encode without throwing on a lone UTF-16 surrogate (which a regex
 * capture can grab): replace any unpaired surrogate with U+FFFD first. */
function safeEncode(s: string): string {
  try {
    return encodeURIComponent(s);
  } catch {
    return encodeURIComponent(s.replace(/[\uD800-\uDFFF]/g, "\uFFFD"));
  }
}

/** UTF-8 byte length of a string, without TextEncoder (kept platform-neutral). */
export function utf8Length(s: string): number {
  let n = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x80) n += 1;
    else if (c < 0x800) n += 2;
    else if (c >= 0xd800 && c <= 0xdbff) {
      n += 4;
      i++;
    } else n += 3;
  }
  return n;
}

/**
 * Set or add a query parameter in a query string (no leading `?`), and return
 * the new query string. Shared by the raw rewrite and the backend's
 * `spec.setQuery`.
 */
export function upsertQuery(
  query: string,
  name: string,
  value: string,
): string {
  const pairs = query === "" ? [] : query.split("&").filter((p) => p !== "");
  const encoded = `${safeEncode(name)}=${safeEncode(value)}`;
  let replaced = false;
  const out = pairs.map((p) => {
    const key = p.split("=")[0] ?? "";
    if (safeDecode(key) === name) {
      replaced = true;
      return encoded;
    }
    return p;
  });
  if (!replaced) out.push(encoded);
  return out.join("&");
}

/**
 * Set or add a field in an `application/x-www-form-urlencoded` body and return
 * the new body. Reuses the query logic, since the encoding is the same.
 */
export function upsertForm(body: string, name: string, value: string): string {
  return upsertQuery(body, name, value);
}

/**
 * Set a top-level field in a JSON body and return the new body. If the body is
 * not a JSON object it is returned unchanged.
 */
export function setJsonField(
  body: string,
  name: string,
  value: string,
): string {
  let obj: unknown;
  try {
    obj = JSON.parse(body);
  } catch {
    return body;
  }
  // Arrays are objects too; assigning a named field to one is dropped by
  // JSON.stringify, which would silently reshape the body without the token.
  if (obj === null || typeof obj !== "object" || Array.isArray(obj))
    return body;
  (obj as Record<string, unknown>)[name] = value;
  return JSON.stringify(obj);
}

function applyToPath(m: ParsedMessage, name: string, value: string): void {
  const parts = m.startLine.split(" ");
  const path = parts[1];
  if (path === undefined) return;
  const q = path.indexOf("?");
  const base = q === -1 ? path : path.slice(0, q);
  const query = q === -1 ? "" : path.slice(q + 1);
  const next = upsertQuery(query, name, value);
  parts[1] = next === "" ? base : `${base}?${next}`;
  m.startLine = parts.join(" ");
}

/**
 * Inject the captured values into one outgoing request, given as raw text,
 * and return the new raw text. Used to build the "test run" preview, so the
 * preview is exactly what the backend will send.
 */
export function applyTargets(
  raw: string,
  targets: readonly ReplaceTarget[],
  vars: Record<string, string>,
): string {
  const m = parseMessage(raw);
  for (const target of targets) {
    const value = substituteVars(target.format, vars);
    if (target.location === "header") {
      if (isCookieMerge(target)) {
        setHeader(
          m,
          target.name,
          headerSafe(upsertCookie(getHeader(m, target.name) ?? "", value)),
        );
      } else {
        // Sanitize the NAME too: a CRLF in it would inject a header line.
        setHeader(m, headerSafe(target.name), headerSafe(value));
      }
    } else if (target.location === "query") {
      applyToPath(m, target.name, value);
    } else if (target.location === "wsse") {
      const next = injectWsse(m.body, value, target.name);
      if (next !== m.body) {
        m.body = next;
        setHeader(m, "Content-Length", String(utf8Length(next)));
      }
    } else {
      const next =
        target.location === "form"
          ? upsertForm(m.body, target.name, value)
          : setJsonField(m.body, target.name, value);
      if (next !== m.body) {
        m.body = next;
        setHeader(m, "Content-Length", String(utf8Length(next)));
      }
    }
  }
  return serializeMessage(m);
}
