/**
 * Access-control matrix, pure. Replay one request under several identities and
 * flag when two different ones (or an unauthenticated baseline) get a
 * byte-identical success response — the broken-access-control signal.
 *
 * The response body is never kept: only its length and a short fingerprint,
 * since responses can carry sensitive data (see the no-leak rule in `redact`).
 */

import type { MatrixRow } from "./types";

/**
 * A stable, short, non-cryptographic hash of `body` as hex (djb2). Same input
 * always gives the same output; two different bodies almost always differ. Used
 * to compare responses without storing or revealing their contents.
 */
export function bodyFingerprint(body: string): string {
  let hash = 5381;
  for (let i = 0; i < body.length; i++) {
    hash = ((hash << 5) + hash + body.charCodeAt(i)) >>> 0;
  }
  return hash.toString(16);
}

/** One identity's observed response, before the matrix verdict is decided. */
interface MatrixObservation {
  label: string;
  profileId?: string;
  status: number;
  length: number;
  fingerprint: string;
  error?: string;
}

/**
 * Turn each identity's observed response into a `MatrixRow`, in input order.
 * A success (status 200–399) that is byte-identical (same status + fingerprint)
 * to another identity's response is `same` — possible broken access control; an
 * unauthenticated twin means the endpoint may not be protected at all. A 401/
 * 403/404 is `denied` (proper); an errored send is `error`; anything else is
 * `ok`. The body itself never leaves this module — only length + fingerprint.
 */
export function compareMatrix(rows: MatrixObservation[]): MatrixRow[] {
  return rows.map((row) => {
    if (row.error !== undefined && row.error !== "") {
      return {
        label: row.label,
        profileId: row.profileId,
        status: row.status || 0,
        length: row.length || 0,
        verdict: "error",
        note: `request failed: ${row.error}`,
      };
    }

    if (row.status === 401 || row.status === 403 || row.status === 404) {
      return {
        label: row.label,
        profileId: row.profileId,
        status: row.status,
        length: row.length,
        verdict: "denied",
        note: `access denied (status ${row.status})`,
      };
    }

    const match = rows.find(
      (other) =>
        (other.error === undefined || other.error === "") &&
        other.label !== row.label &&
        other.status === row.status &&
        other.fingerprint === row.fingerprint,
    );

    if (match) {
      const note = /unauth/i.test(match.label)
        ? `identical to the ${match.label} response — this endpoint may not be protected`
        : `identical to ${match.label} — possible broken access control`;
      return {
        label: row.label,
        profileId: row.profileId,
        status: row.status,
        length: row.length,
        verdict: "same",
        note,
      };
    }

    return {
      label: row.label,
      profileId: row.profileId,
      status: row.status,
      length: row.length,
      verdict: "ok",
      note: "distinct response",
    };
  });
}
