import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";

export interface ClientRow {
  client_id: string;
  client_secret_hash: string | null;
  client_name: string;
  redirect_uris: string; // JSON array
  token_endpoint_auth_method: "none" | "client_secret_basic" | "client_secret_post";
  created_at: number;
}

export interface PendingAuthRow {
  id: string;
  client_id: string;
  redirect_uri: string;
  code_challenge: string;
  client_state: string | null;
  scope: string;
  resource: string;
  csrf_hash: string;
  stage: "consent" | "upstream";
  upstream_verifier_sealed: string | null;
  expires_at: number;
}

export interface AuthCodeRow {
  code_hash: string;
  client_id: string;
  redirect_uri: string;
  code_challenge: string;
  user_id: string;
  scope: string;
  resource: string;
  expires_at: number;
  used: number;
}

export interface TokenRow {
  token_hash: string;
  kind: "access" | "refresh";
  client_id: string;
  user_id: string;
  scope: string;
  resource: string;
  family_id: string;
  expires_at: number;
  revoked: number;
}

export interface UpstreamGrantRow {
  user_id: string;
  user_login: string | null;
  user_name: string | null;
  refresh_sealed: string;
  access_sealed: string | null;
  access_expires_at: number | null;
  updated_at: number;
}

const SCHEMA = `
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS clients (
  client_id TEXT PRIMARY KEY,
  client_secret_hash TEXT,
  client_name TEXT NOT NULL,
  redirect_uris TEXT NOT NULL,
  token_endpoint_auth_method TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS pending_auth (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL REFERENCES clients(client_id) ON DELETE CASCADE,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  client_state TEXT,
  scope TEXT NOT NULL,
  resource TEXT NOT NULL,
  csrf_hash TEXT NOT NULL,
  stage TEXT NOT NULL,
  upstream_verifier_sealed TEXT,
  expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS auth_codes (
  code_hash TEXT PRIMARY KEY,
  client_id TEXT NOT NULL REFERENCES clients(client_id) ON DELETE CASCADE,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  user_id TEXT NOT NULL,
  scope TEXT NOT NULL,
  resource TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  used INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS tokens (
  token_hash TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  client_id TEXT NOT NULL REFERENCES clients(client_id) ON DELETE CASCADE,
  user_id TEXT NOT NULL,
  scope TEXT NOT NULL,
  resource TEXT NOT NULL,
  family_id TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS tokens_family ON tokens(family_id);
CREATE INDEX IF NOT EXISTS tokens_user ON tokens(user_id);
CREATE TABLE IF NOT EXISTS upstream_grants (
  user_id TEXT PRIMARY KEY,
  user_login TEXT,
  user_name TEXT,
  refresh_sealed TEXT NOT NULL,
  access_sealed TEXT,
  access_expires_at INTEGER,
  updated_at INTEGER NOT NULL
);
`;

export const now = () => Math.floor(Date.now() / 1000);

export class Store {
  readonly db: DatabaseSync;

  constructor(path: string) {
    if (path !== ":memory:") mkdirSync(dirname(path), { recursive: true });
    this.db = new DatabaseSync(path);
    this.db.exec(SCHEMA);
    const v = this.db.prepare("SELECT version FROM schema_version").get() as { version: number } | undefined;
    if (!v) this.db.prepare("INSERT INTO schema_version (version) VALUES (1)").run();
  }

  ping(): boolean {
    const r = this.db.prepare("SELECT 1 AS ok").get() as { ok: number };
    return r.ok === 1;
  }

  tx<T>(fn: () => T): T {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const r = fn();
      this.db.exec("COMMIT");
      return r;
    } catch (e) {
      this.db.exec("ROLLBACK");
      throw e;
    }
  }

  purgeExpired(): void {
    const t = now();
    this.db.prepare("DELETE FROM pending_auth WHERE expires_at < ?").run(t);
    this.db.prepare("DELETE FROM auth_codes WHERE expires_at < ?").run(t - 3600);
    this.db.prepare("DELETE FROM tokens WHERE expires_at < ?").run(t - 86400);
  }

  // clients
  insertClient(c: ClientRow): void {
    this.db
      .prepare(
        "INSERT INTO clients (client_id, client_secret_hash, client_name, redirect_uris, token_endpoint_auth_method, created_at) VALUES (?,?,?,?,?,?)",
      )
      .run(c.client_id, c.client_secret_hash, c.client_name, c.redirect_uris, c.token_endpoint_auth_method, c.created_at);
  }
  getClient(id: string): ClientRow | undefined {
    return this.db.prepare("SELECT * FROM clients WHERE client_id = ?").get(id) as ClientRow | undefined;
  }

  // pending authorizations
  insertPending(p: PendingAuthRow): void {
    this.db
      .prepare(
        "INSERT INTO pending_auth (id, client_id, redirect_uri, code_challenge, client_state, scope, resource, csrf_hash, stage, upstream_verifier_sealed, expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
      )
      .run(
        p.id,
        p.client_id,
        p.redirect_uri,
        p.code_challenge,
        p.client_state,
        p.scope,
        p.resource,
        p.csrf_hash,
        p.stage,
        p.upstream_verifier_sealed,
        p.expires_at,
      );
  }
  getPending(id: string): PendingAuthRow | undefined {
    return this.db.prepare("SELECT * FROM pending_auth WHERE id = ? AND expires_at >= ?").get(id, now()) as
      | PendingAuthRow
      | undefined;
  }
  /** consent -> upstream, recording the scope the user actually granted on the consent page. */
  advancePending(id: string, sealedVerifier: string, grantedScope: string): boolean {
    const r = this.db
      .prepare("UPDATE pending_auth SET stage = 'upstream', upstream_verifier_sealed = ?, scope = ? WHERE id = ? AND stage = 'consent'")
      .run(sealedVerifier, grantedScope, id);
    return r.changes === 1;
  }
  /** Atomically consume a pending authorization (single use). */
  takePending(id: string, stage: PendingAuthRow["stage"]): PendingAuthRow | undefined {
    return this.tx(() => {
      const p = this.getPending(id);
      if (!p || p.stage !== stage) return undefined;
      this.db.prepare("DELETE FROM pending_auth WHERE id = ?").run(id);
      return p;
    });
  }
  deletePending(id: string): void {
    this.db.prepare("DELETE FROM pending_auth WHERE id = ?").run(id);
  }

  // auth codes
  insertCode(c: Omit<AuthCodeRow, "used">): void {
    this.db
      .prepare(
        "INSERT INTO auth_codes (code_hash, client_id, redirect_uri, code_challenge, user_id, scope, resource, expires_at) VALUES (?,?,?,?,?,?,?,?)",
      )
      .run(c.code_hash, c.client_id, c.redirect_uri, c.code_challenge, c.user_id, c.scope, c.resource, c.expires_at);
  }
  /** Marks code used; returns row (including already-used rows so callers can detect replay). */
  useCode(hash: string): AuthCodeRow | undefined {
    return this.tx(() => {
      const row = this.db.prepare("SELECT * FROM auth_codes WHERE code_hash = ?").get(hash) as AuthCodeRow | undefined;
      if (row && !row.used) this.db.prepare("UPDATE auth_codes SET used = 1 WHERE code_hash = ?").run(hash);
      return row;
    });
  }

  // tokens
  insertToken(t: Omit<TokenRow, "revoked">): void {
    this.db
      .prepare(
        "INSERT INTO tokens (token_hash, kind, client_id, user_id, scope, resource, family_id, expires_at, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
      )
      .run(t.token_hash, t.kind, t.client_id, t.user_id, t.scope, t.resource, t.family_id, t.expires_at, now());
  }
  getToken(hash: string): TokenRow | undefined {
    return this.db.prepare("SELECT * FROM tokens WHERE token_hash = ?").get(hash) as TokenRow | undefined;
  }
  revokeToken(hash: string): void {
    this.db.prepare("UPDATE tokens SET revoked = 1 WHERE token_hash = ?").run(hash);
  }
  revokeFamily(familyId: string): void {
    this.db.prepare("UPDATE tokens SET revoked = 1 WHERE family_id = ?").run(familyId);
  }
  revokeUser(userId: string): void {
    this.db.prepare("UPDATE tokens SET revoked = 1 WHERE user_id = ?").run(userId);
  }

  // upstream grants
  upsertGrant(g: UpstreamGrantRow): void {
    this.db
      .prepare(
        `INSERT INTO upstream_grants (user_id, user_login, user_name, refresh_sealed, access_sealed, access_expires_at, updated_at)
         VALUES (?,?,?,?,?,?,?)
         ON CONFLICT(user_id) DO UPDATE SET user_login=excluded.user_login, user_name=excluded.user_name,
           refresh_sealed=excluded.refresh_sealed, access_sealed=excluded.access_sealed,
           access_expires_at=excluded.access_expires_at, updated_at=excluded.updated_at`,
      )
      .run(g.user_id, g.user_login, g.user_name, g.refresh_sealed, g.access_sealed, g.access_expires_at, g.updated_at);
  }
  getGrant(userId: string): UpstreamGrantRow | undefined {
    return this.db.prepare("SELECT * FROM upstream_grants WHERE user_id = ?").get(userId) as UpstreamGrantRow | undefined;
  }
  deleteGrant(userId: string): void {
    this.db.prepare("DELETE FROM upstream_grants WHERE user_id = ?").run(userId);
  }

  close(): void {
    this.db.close();
  }
}
