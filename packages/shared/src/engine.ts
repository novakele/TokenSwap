import { extractToken } from "./extract";
import { parseResponse, type SimpleResponse } from "./http";
import { substituteVars } from "./inject";
import type { Profile } from "./types";

/** What the engine needs to send one request. The backend fills these in. */
export interface SendRequest {
  host: string;
  port: number;
  tls: boolean;
  raw: string;
}

/** Sends a request and returns its response. Injected, so the engine is pure. */
export type Send = (request: SendRequest) => Promise<SimpleResponse>;

/** Turn a raw response string into a response the rules can read. */
export function responseFromRaw(raw: string): SimpleResponse {
  return parseResponse(raw);
}

/**
 * Run the login sequence top to bottom and return the captured variables
 * (name -> value). Before each step is sent, its `{{VAR}}` holes are filled
 * from the variables captured so far, so a later step can use an earlier
 * value (for example a refresh token). After each step, every rule that reads
 * that step's response runs; a rule with no explicit `step` reads the last.
 */
export async function runSequence(
  profile: Profile,
  send: Send,
): Promise<Record<string, string>> {
  const vars: Record<string, string> = {};
  const lastStep = profile.sequence.length - 1;
  for (const [index, step] of profile.sequence.entries()) {
    const raw = substituteVars(step.raw, vars);
    const response = await send({
      host: step.host,
      port: step.port,
      tls: step.tls,
      raw,
    });
    for (const rule of profile.rules) {
      const target = rule.step ?? lastStep;
      if (target !== index) continue;
      const value = extractToken(rule, response);
      if (value !== undefined) vars[rule.name] = value;
    }
  }
  return vars;
}
