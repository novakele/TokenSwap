import type { SimpleResponse } from "./http";
import { getJsonPath } from "./jsonpath";
import { compileRegex, looksRiskyRegex } from "./regex";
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
      // Refuse a catastrophic-backtracking (ReDoS) shape before running it on
      // an attacker-influenced body: a pure-JS regex can't be time-boxed, so a
      // pathological pattern would spin the hook. The editor already warns.
      // shortcut: only the clearly-pathological shapes looksRiskyRegex knows
      // are refused; a novel ReDoS it misses still runs — upgrade to a linear
      // engine (re2) or a worker timeout if that proves insufficient.
      if (looksRiskyRegex(rule.pattern)) return undefined;
      // compileRegex never throws; an invalid pattern yields no match rather
      // than failing the whole login sequence.
      const re = compileRegex(rule.pattern);
      if (re === undefined) return undefined;
      const match = re.exec(source);
      if (!match) return undefined;
      // An empty capture is not a usable token; don't cache "" as one.
      const captured = match[1] ?? match[0];
      return captured === "" ? undefined : captured;
    }
    case "json":
      return getJsonPath(tryParseJson(response.body), rule.pattern);
  }
}
