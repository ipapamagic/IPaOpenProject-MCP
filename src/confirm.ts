import { createHash, randomBytes, timingSafeEqual } from "node:crypto";

/**
 * Server-issued, single-use confirmation tokens for high-impact writes (two-phase confirmation).
 *
 * Phase 1 (no token): the tool validates the request, performs no upstream mutation, and asks this store
 * to issue a token bound to (OpenProject user, tool, HTTP method, normalized API path, canonical body hash).
 * Phase 2 (token): the tool recomputes the same binding from the *new* call's arguments and consumes the
 * token; it only executes when every bound value matches, the token is unexpired and has not been used.
 *
 * Properties:
 * - Tokens are 256-bit random values created here; nothing about them is derivable from the request, so a
 *   model cannot compute one. Only a SHA-256 of the token is kept (a memory dump does not reveal live tokens).
 * - A presented token is removed on *every* consume attempt, matching or not (single use; no probing).
 * - Refusals never echo the expected binding or a substitute value.
 * - State is in-memory and per process: a restart simply invalidates outstanding tokens (fail closed).
 *
 * What this is NOT: proof that a human approved. The MCP client (and the human watching it) must be shown
 * the phase-1 summary; a client that auto-approves tool calls can still chain both phases. Documented in README.
 */

export interface ConfirmBinding {
  userId: string;
  tool: string;
  method: string;
  /** Normalized path below /api/v3, e.g. /projects/1. */
  path: string;
  /** Anything that determines the request (upstream body and/or the tool arguments). */
  body: unknown;
}

interface Entry {
  userId: string;
  tool: string;
  method: string;
  path: string;
  bodyHash: string;
  expiresAt: number;
}

/** Deterministic JSON: object keys sorted recursively; undefined members dropped (as JSON.stringify does). */
export function canonicalJson(v: unknown): string {
  const norm = (x: unknown, depth: number): unknown => {
    if (depth > 64) throw new Error("value too deep");
    if (Array.isArray(x)) return x.map((y) => (y === undefined ? null : norm(y, depth + 1)));
    if (x && typeof x === "object") {
      const out: Record<string, unknown> = {};
      for (const k of Object.keys(x).sort()) {
        const val = (x as Record<string, unknown>)[k];
        if (val !== undefined) out[k] = norm(val, depth + 1);
      }
      return out;
    }
    return x;
  };
  return JSON.stringify(norm(v, 0)) ?? "null";
}

export const bodyHash = (body: unknown) => createHash("sha256").update(canonicalJson(body)).digest("hex");
const tokenKey = (token: string) => createHash("sha256").update(token).digest("hex");
const eq = (a: string, b: string) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));

export const CONFIRM_TOKEN_PREFIX = "opmcp_ct_";
const MAX_PER_USER = 50;
const MAX_TOTAL = 20_000;

export class ConfirmTokenStore {
  private readonly entries = new Map<string, Entry>();
  constructor(
    readonly ttlMs: number,
    private readonly clock: () => number = Date.now,
  ) {}

  /** Issues a fresh token for `b`. */
  issue(b: ConfirmBinding): { token: string; expiresAt: string; ttlSeconds: number } {
    const t = this.clock();
    this.purge(t);
    // Bound outstanding tokens per user (oldest first) and overall.
    const mine = [...this.entries].filter(([, e]) => e.userId === b.userId);
    for (const [k] of mine.slice(0, Math.max(0, mine.length - MAX_PER_USER + 1))) this.entries.delete(k);
    if (this.entries.size >= MAX_TOTAL) this.entries.delete(this.entries.keys().next().value!);
    const token = CONFIRM_TOKEN_PREFIX + randomBytes(32).toString("base64url");
    const expiresAt = t + this.ttlMs;
    this.entries.set(tokenKey(token), { userId: b.userId, tool: b.tool, method: b.method, path: b.path, bodyHash: bodyHash(b.body), expiresAt });
    return { token, expiresAt: new Date(expiresAt).toISOString(), ttlSeconds: Math.round(this.ttlMs / 1000) };
  }

  /** Consumes `token` (always, whether it matches or not). True only for an unexpired exact match. */
  consume(token: string, b: ConfirmBinding): boolean {
    const k = tokenKey(token);
    const e = this.entries.get(k);
    this.entries.delete(k);
    if (!e) return false;
    if (this.clock() >= e.expiresAt) return false;
    return eq(e.userId, b.userId) && eq(e.tool, b.tool) && eq(e.method, b.method) && eq(e.path, b.path) && eq(e.bodyHash, bodyHash(b.body));
  }

  /** Invalidates `token` without checking it (used when phase 2 fails before the binding is known). */
  revoke(token: string): void {
    this.entries.delete(tokenKey(token));
  }

  /** Number of outstanding tokens (tests/diagnostics). */
  get size(): number {
    return this.entries.size;
  }

  private purge(t: number) {
    for (const [k, e] of this.entries) if (t >= e.expiresAt) this.entries.delete(k);
  }
}

export const CONFIRM_REFUSED =
  "Refused: confirm_token is invalid, expired, already used, or was issued for a different request. Nothing was changed. " +
  "Call the tool again WITHOUT confirm_token to get a new preview and token, show it to the user, and only proceed if the user approves.";
