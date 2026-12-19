import type { SimpleResponse } from "./http";
import { getJsonPath } from "./jsonpath";
import { compileRegex } from "./regex";
import type { ExtractionRule } from "./types";

function tryParseJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/**
 * Pull the value named by one rule out of a response, or undefined when it is
 * not there. `header` reads a response header by name; `regex` matches against
 * the body or the header block (capture group 1 if present, else the whole
 * match); `json` reads a JSON path from the body.
 */
export function extractToken(
  rule: ExtractionRule,
  response: SimpleResponse,
): string | undefined {
  switch (rule.method) {
    case "header": {
      const values = response.headers[rule.pattern.toLowerCase()];
      return values?.[0];
    }
    case "regex": {
      const source =
        rule.from === "headers" ? response.rawHeaders : response.body;
      // compileRegex never throws; an invalid pattern yields no match rather
      // than failing the whole login sequence.
      const re = compileRegex(rule.pattern);
      if (re === undefined) return undefined;
      const match = re.exec(source);
      if (!match) return undefined;
      return match[1] ?? match[0];
    }
    case "json":
      return getJsonPath(tryParseJson(response.body), rule.pattern);
  }
}
