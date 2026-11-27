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
    /** OpenProject `errorIdentifier` (urn:openproject-org:api:v3:errors:...), safe to log. */
    readonly errorId: string | null = null,
  ) {
    super(message);
    this.name = "UpstreamApiError";
  }
}

/** Optimistic-locking / precondition failure: the resource changed since the caller read it. */
export class UpstreamConflictError extends UpstreamApiError {
  constructor(message: string, errorId: string | null = null) {
    super(409, message, errorId);
    this.name = "UpstreamConflictError";
  }
}

export type ApiMethod = "GET" | "POST" | "PATCH" | "DELETE";

export interface ApiRequest {
  method: ApiMethod;
  /** Path below /api/v3, built only from validated ids/identifiers. */
  path: string;
  query?: Record<string, string | undefined>;
  /** JSON body (HAL). */
  json?: unknown;
  /** Multipart body (attachment upload). */
  form?: () => FormData;
}

/** Paths are assembled from validated parts only; this is a last line of defence (no traversal, no scheme/host). */
const SAFE_PATH = /^\/[A-Za-z0-9_\-./%]*$/;

function describeApiError(status: number, text: string): { message: string; errorId: string | null } {
  let b: Record<string, any> = {};
  try {
    b = JSON.parse(text);
  } catch {
    /* non-JSON */
  }
  const errorId = typeof b.errorIdentifier === "string" ? b.errorIdentifier.slice(0, 200) : null;
  const parts: string[] = [];
  const embedded = Array.isArray(b._embedded?.errors) ? (b._embedded.errors as Record<string, any>[]) : [];
  if (embedded.length > 0) {
    for (const e of embedded.slice(0, 10)) {
      if (typeof e.message === "string") {
        const attr = typeof e._embedded?.details?.attribute === "string" ? `${e._embedded.details.attribute}: ` : "";
        parts.push(attr + e.message);
      }
    }
  } else if (typeof b.message === "string") {
    const attr = typeof b._embedded?.details?.attribute === "string" ? `${b._embedded.details.attribute}: ` : "";
    parts.push(attr + b.message);
  }
  const detail = parts.length ? `: ${parts.join("; ").slice(0, 2000)}` : "";
  let prefix = `OpenProject API returned HTTP ${status}`;
  if (status === 403) prefix = "OpenProject denied this action for your account (HTTP 403)";
  else if (status === 404) prefix = "Not found, or not visible to your OpenProject account (HTTP 404)";
  else if (status === 413) prefix = "Payload too large for OpenProject (HTTP 413)";
  else if (status === 422) prefix = "OpenProject rejected the change (HTTP 422)";
  return { message: prefix + detail, errorId };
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
 * a user, always with that user's own upstream token (never a service account), so every
 * read and write is subject to the user's OpenProject permissions.
 * MCP-issued tokens are never forwarded upstream; upstream tokens never leave this service.
 * Redirects are never followed (no request, and no token, can be steered to another host).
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
    return this.raw({ method: "GET", path, query }, accessToken);
  }

  private async raw(req: ApiRequest, accessToken: string): Promise<unknown> {
    if (!SAFE_PATH.test(req.path) || req.path.includes("..") || req.path.includes("//")) throw new Error("invalid api path");
    const url = new URL(this.u.upstreamApi + req.path);
    for (const [k, v] of Object.entries(req.query ?? {})) if (v !== undefined) url.searchParams.set(k, v);
    const extra: Record<string, string> = { authorization: `Bearer ${accessToken}`, accept: "application/hal+json" };
    let body: string | FormData | undefined;
    if (req.json !== undefined) {
      extra["content-type"] = "application/json";
      body = JSON.stringify(req.json);
    } else if (req.form) {
      body = req.form(); // fetch sets the multipart boundary itself
    }
    const res = await this.fetchImpl(url, {
      method: req.method,
      headers: this.headers(extra),
      body,
      redirect: "manual",
      signal: AbortSignal.timeout(req.form ? TIMEOUT_MS * 4 : TIMEOUT_MS),
    });
    const text = await res.text();
    if (res.status === 401) throw new UpstreamAuthError("upstream rejected access token");
    if (res.status >= 300 && res.status < 400) throw new UpstreamApiError(502, `OpenProject answered with an unexpected redirect (HTTP ${res.status}); not followed`);
    if (!res.ok) {
      const { message, errorId } = describeApiError(res.status, text);
      if (res.status === 409 || errorId?.endsWith(":UpdateConflict")) {
        throw new UpstreamConflictError(
          "Conflict: the resource was modified by someone else since you read it (stale lockVersion). " +
            "Re-read it, reconcile the changes and retry with the current lockVersion." +
            (message.includes(": ") ? ` (${message.slice(message.indexOf(": ") + 2)})` : ""),
          errorId,
        );
      }
      throw new UpstreamApiError(res.status, message, errorId);
    }
    if (res.status === 204 || text.trim() === "") return null;
    return JSON.parse(text);
  }

  /** API call as a user. Retries once after a forced refresh on 401 (a 401 means the request was not executed). */
  async request(userId: string, req: ApiRequest): Promise<unknown> {
    const token = await this.accessTokenFor(userId);
    try {
      return await this.raw(req, token);
    } catch (e) {
      if (!(e instanceof UpstreamAuthError)) throw e;
      const g = this.store.getGrant(userId);
      if (!g) throw e;
      this.store.upsertGrant({ ...g, access_sealed: null, access_expires_at: null });
      const fresh = await this.accessTokenFor(userId);
      return this.raw(req, fresh);
    }
  }

  /** Read-only API call as a user. */
  get(userId: string, path: string, query?: Record<string, string | undefined>): Promise<unknown> {
    return this.request(userId, { method: "GET", path, query });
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
