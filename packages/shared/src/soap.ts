/**
 * SOAP / WS-Security helpers. The SOAP contract is shared with the Tagvertor
 * plugin (code copied, not imported). Platform-neutral string scans — the
 * shared package has no DOM. Namespace-agnostic: elements match by local-name,
 * the `prefix:` ignored.
 *
 * shortcut: a tag scan, not a real parser — it assumes no `>` inside an
 * attribute value and no CDATA/comment hiding a matching tag; token elements
 * never have those. Upgrade to an XML parser if a response needs them.
 */

const WSSE_NS =
  "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd";

const escapeRe = (s: string): string =>
  s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** An optional XML `prefix:` before a local name. */
const PREFIX = "(?:[A-Za-z_][\\w.-]*:)?";

/** Whether the XML carries a SOAP Fault (local-name `Fault`): an error, not a
 * token. */
export function soapHasFault(xml: string): boolean {
  return new RegExp(`<${PREFIX}Fault[\\s/>]`).test(xml);
}

/** The trimmed text of the first element with local-name `name`, or undefined
 * when it is absent or empty. Reads a simple token element, not mixed content. */
export function soapElementText(xml: string, name: string): string | undefined {
  const n = escapeRe(name);
  const open = new RegExp(`<${PREFIX}${n}(?:\\s[^>]*)?>`);
  const m = open.exec(xml);
  if (!m) return undefined;
  const rest = xml.slice(m.index + m[0].length);
  const c = new RegExp(`</${PREFIX}${n}\\s*>`).exec(rest);
  if (!c) return undefined;
  const text = rest.slice(0, c.index).trim();
  return text === "" ? undefined : text;
}

/**
 * Place `token` into the request's SOAP envelope as a `wsse:Security` header,
 * under element local-name `elementName` (default `BinarySecurityToken`).
 * Replaces an existing same-named token (idempotent); otherwise creates the
 * `wsse:Security`, and the `soap:Header` if missing (SOAP 1.1 and 1.2, reusing
 * the envelope's own prefix). Returns the XML unchanged when it is not a SOAP
 * envelope. `token` is inserted verbatim (WS-Security tokens are base64 text).
 */
export function injectWsse(
  xml: string,
  token: string,
  elementName: string,
): string {
  const env = new RegExp(`<(${PREFIX})Envelope(?:\\s[^>]*)?>`).exec(xml);
  if (!env) return xml;
  const prefix = env[1] ?? ""; // "s:" / "soap:" / ""
  const name = elementName === "" ? "BinarySecurityToken" : elementName;
  const n = escapeRe(name);

  // Existing token element → replace only its text (idempotent re-injection).
  const existing = new RegExp(
    `(<${PREFIX}${n}(?:\\s[^>]*)?>)[\\s\\S]*?(</${PREFIX}${n}\\s*>)`,
  );
  if (existing.test(xml)) return xml.replace(existing, `$1${token}$2`);

  // Self-contained (own xmlns) so it is valid whatever the surrounding prefix.
  const tokenEl = `<wsse:${name} xmlns:wsse="${WSSE_NS}">${token}</wsse:${name}>`;
  const security = `<wsse:Security xmlns:wsse="${WSSE_NS}">${tokenEl}</wsse:Security>`;

  // Existing wsse:Security (no such token yet) → add the token inside it.
  const secClose = new RegExp(`</${PREFIX}Security\\s*>`);
  if (new RegExp(`<${PREFIX}Security[\\s>]`).test(xml) && secClose.test(xml)) {
    return xml.replace(secClose, `${tokenEl}$&`);
  }
  // Empty <Header/> → fill it.
  const empty = new RegExp(`<${escapeRe(prefix)}Header\\s*/>`);
  if (empty.test(xml)) {
    return xml.replace(empty, `<${prefix}Header>${security}</${prefix}Header>`);
  }
  // Existing <Header>…</Header> → add Security to it.
  const headerClose = new RegExp(`</${PREFIX}Header\\s*>`);
  if (headerClose.test(xml)) return xml.replace(headerClose, `${security}$&`);

  // No Header → insert one before Body.
  const body = new RegExp(`<${escapeRe(prefix)}Body[\\s>]`).exec(xml);
  if (!body) return xml;
  return (
    xml.slice(0, body.index) +
    `<${prefix}Header>${security}</${prefix}Header>` +
    xml.slice(body.index)
  );
}
