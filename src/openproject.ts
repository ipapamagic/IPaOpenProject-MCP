import type { Config } from "./config.js";
import { urls } from "./config.js";
import { Sealer } from "./crypto.js";
import { now, Store } from "./db.js";
import type { Logger } from "./log.js";

export class UpstreamAuthError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "UpstreamAuthError";
  }
}

export class UpstreamApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "UpstreamApiError";
  }
}

export interface UpstreamTokens {
  access_token: string;
  refresh_token?: string;
  expires_in?: number;
  token_type?: string;
  scope?: string;
}

export interface OpUser {
  id: string;
  login: string | null;
  name: string | null;
}

const TIMEOUT_MS = 15_000;

/**
 * Talks to OpenProject as an OAuth client (confidential) and calls API v3 on behalf of
 * a user. Only GET requests are ever issued against the API (read-only first release).
 * MCP-issued tokens are never forwarded upstream; upstream tokens never leave this service.
 */
export class OpenProjectClient {
  private readonly u;
  private readonly sealer: Sealer;
  private readonly refreshing = new Map<string, Promise<string>>();

  constructor(
    private readonly cfg: Config,
    private readonly store: Store,
    private readonly log: Logger,
    private readonly fetchImpl: typeof fetch = fetch,
  ) {
    this.u = urls(cfg);
    this.sealer = new Sealer(cfg.encryptionKey);
  }

  private headers(extra: Record<string, string> = {}): Record<string, string> {
    const h: Record<string, string> = { "user-agent": "openproject-mcp/0.1", ...extra };
    if (this.cfg.openprojectApiHostHeader) {
      h["host"] = this.cfg.openprojectApiHostHeader;
      h["x-forwarded-proto"] = "https";
    }
    return h;
  }

  private basicAuth(): string {
    const id = encodeURIComponent(this.cfg.upstreamClientId ?? "");
    const secret = encodeURIComponent(this.cfg.upstreamClientSecret ?? "");
    return "Basic " + Buffer.from(`${id}:${secret}`).toString("base64");
  }

  private async tokenRequest(params: Record<string, string>): Promise<UpstreamTokens> {
    const res = await this.fetchImpl(this.u.upstreamToken, {
      method: "POST",
      headers: this.headers({
        "content-type": "application/x-www-form-urlencoded",
        accept: "application/json",
        authorization: this.basicAuth(),
      }),
      body: new URLSearchParams(params).toString(),
      redirect: "manual",
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    const text = await res.text();
    let body: Record<string, unknown> = {};
    try {
      body = JSON.parse(text);
    } catch {
      /* non-JSON */
    }
    if (!res.ok || typeof body.access_token !== "string") {
      const code = typeof body.error === "string" ? body.error : `http_${res.status}`;
      throw new UpstreamAuthError(`upstream token endpoint rejected request: ${code}`);
    }
    return body as unknown as UpstreamTokens;
  }

  exchangeCode(code: string, verifier: string): Promise<UpstreamTokens> {
    return this.tokenRequest({
      grant_type: "authorization_code",
      code,
      redirect_uri: this.u.callback,
      code_verifier: verifier,
    });
  }

  /** Fetch the user identity with a raw upstream access token. */
  async me(accessToken: string): Promise<OpUser> {
    const body = (await this.rawGet("/users/me", accessToken)) as Record<string, unknown>;
    if (body.id === undefined) throw new UpstreamApiError(502, "users/me returned no id");
    return {
      id: String(body.id),
      login: typeof body.login === "string" ? body.login : null,
      name: typeof body.name === "string" ? body.name : null,
    };
  }

  /** Persist upstream tokens for a user (encrypted, AAD-bound to the user id). */
  saveGrant(user: OpUser, t: UpstreamTokens): void {
    if (!t.refresh_token) throw new UpstreamAuthError("upstream did not issue a refresh token");
    this.store.upsertGrant({
      user_id: user.id,
      user_login: user.login,
      user_name: user.name,
      refresh_sealed: this.sealer.seal(t.refresh_token, `rt:${user.id}`),
      access_sealed: this.sealer.seal(t.access_token, `at:${user.id}`),
      access_expires_at: now() + Math.max(60, (t.expires_in ?? 3600) - 60),
      updated_at: now(),
    });
  }

  /** Returns a valid upstream access token for the user, refreshing (single-flight) if needed. */
  async accessTokenFor(userId: string): Promise<string> {
    const g = this.store.getGrant(userId);
    if (!g) throw new UpstreamAuthError("no upstream grant for user; re-authorization required");
    if (g.access_sealed && g.access_expires_at && g.access_expires_at > now()) {
      return this.sealer.open(g.access_sealed, `at:${userId}`);
    }
    const inflight = this.refreshing.get(userId);
    if (inflight) return inflight;
    const p = this.refresh(userId).finally(() => this.refreshing.delete(userId));
    this.refreshing.set(userId, p);
    return p;
  }

  private async refresh(userId: string): Promise<string> {
    const g = this.store.getGrant(userId);
    if (!g) throw new UpstreamAuthError("no upstream grant for user");
    const rt = this.sealer.open(g.refresh_sealed, `rt:${userId}`);
    let t: UpstreamTokens;
    try {
      t = await this.tokenRequest({ grant_type: "refresh_token", refresh_token: rt });
    } catch (e) {
      if (e instanceof UpstreamAuthError) {
        // Refresh token is dead: drop grant and all MCP tokens so the client re-authorizes.
        this.log.warn("upstream refresh failed; revoking user grant", { user_id: userId, err: e.message });
        this.store.deleteGrant(userId);
        this.store.revokeUser(userId);
      }
      throw e;
    }
    this.saveGrant(
      { id: userId, login: g.user_login, name: g.user_name },
      { ...t, refresh_token: t.refresh_token ?? rt },
    );
    return t.access_token;
  }

  private async rawGet(path: string, accessToken: string, query?: Record<string, string | undefined>): Promise<unknown> {
    if (!path.startsWith("/") || path.includes("..")) throw new Error("invalid api path");
    const url = new URL(this.u.upstreamApi + path);
    for (const [k, v] of Object.entries(query ?? {})) if (v !== undefined) url.searchParams.set(k, v);
    const res = await this.fetchImpl(url, {
      method: "GET",
      headers: this.headers({ authorization: `Bearer ${accessToken}`, accept: "application/hal+json" }),
      redirect: "manual",
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    const text = await res.text();
    if (res.status === 401) throw new UpstreamAuthError("upstream rejected access token");
    if (!res.ok) {
      let msg = `OpenProject API returned HTTP ${res.status}`;
      try {
        const b = JSON.parse(text);
        if (typeof b.message === "string") msg += `: ${b.message}`;
      } catch {
        /* ignore */
      }
      throw new UpstreamApiError(res.status, msg);
    }
    return JSON.parse(text);
  }

  /** Read-only API call as a user. Retries once after a forced refresh on 401. */
  async get(userId: string, path: string, query?: Record<string, string | undefined>): Promise<unknown> {
    const token = await this.accessTokenFor(userId);
    try {
      return await this.rawGet(path, token, query);
    } catch (e) {
      if (!(e instanceof UpstreamAuthError)) throw e;
      const g = this.store.getGrant(userId);
      if (!g) throw e;
      this.store.upsertGrant({ ...g, access_sealed: null, access_expires_at: null });
      const fresh = await this.accessTokenFor(userId);
      return this.rawGet(path, fresh, query);
    }
  }

  /** Lightweight reachability probe used by readiness (no credentials). */
  async probe(): Promise<boolean> {
    try {
      const res = await this.fetchImpl(this.u.upstreamApi, {
        method: "GET",
        headers: this.headers({ accept: "application/hal+json" }),
        redirect: "manual",
        signal: AbortSignal.timeout(5000),
      });
      await res.arrayBuffer();
      return res.status < 500;
    } catch {
      return false;
    }
  }
}
