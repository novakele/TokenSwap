/** Parsing and editing raw HTTP messages as text. Pure: no SDK, no network. */

export interface ParsedMessage {
  startLine: string;
  /** Headers in order, name and value kept as written. */
  headers: Array<[string, string]>;
  body: string;
  eol: "\r\n" | "\n";
}

export interface SimpleResponse {
  status: number;
  /** Header values by lowercased name; a name may repeat (e.g. Set-Cookie). */
  headers: Record<string, string[]>;
  /** The header block as text, one `Name: value` per line, for regex rules. */
  rawHeaders: string;
  body: string;
}

/** Split a raw message into its start line, headers and body. */
export function parseMessage(raw: string): ParsedMessage {
  const eol: "\r\n" | "\n" = raw.includes("\r\n") ? "\r\n" : "\n";
  const sep = eol + eol;
  const at = raw.indexOf(sep);
  const head = at === -1 ? raw : raw.slice(0, at);
  const body = at === -1 ? "" : raw.slice(at + sep.length);
  const lines = head.split(eol);
  const startLine = lines.shift() ?? "";
  const headers: Array<[string, string]> = [];
  for (const line of lines) {
    if (line === "") continue;
    const i = line.indexOf(":");
    if (i === -1) continue;
    headers.push([line.slice(0, i).trim(), line.slice(i + 1).trim()]);
  }
  return { startLine, headers, body, eol };
}

/** Put a parsed message back together exactly as it should be sent. */
export function serializeMessage(m: ParsedMessage): string {
  const head = [m.startLine, ...m.headers.map(([k, v]) => `${k}: ${v}`)].join(
    m.eol,
  );
  return `${head}${m.eol}${m.eol}${m.body}`;
}

/** Value of the first header with this name, case-insensitive. */
export function getHeader(m: ParsedMessage, name: string): string | undefined {
  const lower = name.toLowerCase();
  return m.headers.find(([k]) => k.toLowerCase() === lower)?.[1];
}

/** Set a header, replacing any existing ones of the same name. */
export function setHeader(m: ParsedMessage, name: string, value: string): void {
  const lower = name.toLowerCase();
  let set = false;
  const kept: Array<[string, string]> = [];
  for (const [k, v] of m.headers) {
    if (k.toLowerCase() !== lower) {
      kept.push([k, v]);
    } else if (!set) {
      kept.push([k, value]);
      set = true;
    }
  }
  if (!set) kept.push([name, value]);
  m.headers = kept;
}

/** Parse a raw response into the shape extraction rules read. */
export function parseResponse(raw: string): SimpleResponse {
  const m = parseMessage(raw);
  const code = Number.parseInt(m.startLine.split(" ")[1] ?? "", 10);
  const headers: Record<string, string[]> = {};
  for (const [k, v] of m.headers) {
    const key = k.toLowerCase();
    (headers[key] ??= []).push(v);
  }
  const rawHeaders = m.headers.map(([k, v]) => `${k}: ${v}`).join("\n");
  return {
    status: Number.isNaN(code) ? 0 : code,
    headers,
    rawHeaders,
    body: m.body,
  };
}
