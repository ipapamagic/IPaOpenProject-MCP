import { readFileSync } from "node:fs";

/**
 * All runtime configuration comes from environment variables.
 * Secrets may alternatively be supplied as `<NAME>_FILE` pointing at a file
 * (Docker secrets style). Nothing here hard-codes a domain, prefix or secret.
 */
export interface Config {
  port: number;
  host: string;
  /** Public origin clients use, e.g. https://openproject.example.com (no trailing slash). */
  publicBaseUrl: string;
  /** Path of the MCP endpoint, e.g. /custom-mcp (served with and without a trailing slash). */
  mcpPath: string;
  /** Prefix for OAuth/AS endpoints, e.g. /custom-mcp-auth. */
  authPath: string;
  /** Host header values accepted (DNS-rebinding protection). */
  allowedHosts: string[];
  /** Optional Origin allowlist for the MCP endpoint (empty = any origin; bearer auth still required). */
  allowedOrigins: string[];
  /** Browser-facing OpenProject origin (authorize redirect). */
  openprojectBaseUrl: string;
  /** Server-side OpenProject origin for token + API calls (defaults to openprojectBaseUrl). */
  openprojectApiBaseUrl: string;
  /** Optional Host header to send to openprojectApiBaseUrl (when using an internal address). */
  openprojectApiHostHeader?: string;
  upstreamClientId?: string;
  upstreamClientSecret?: string;
  upstreamScope: string;
  /** 32-byte key used for AES-256-GCM encryption of upstream tokens at rest. */
  encryptionKey: Buffer;
  databasePath: string;
  accessTokenTtlSec: number;
  refreshTokenTtlSec: number;
  authCodeTtlSec: number;
  pendingAuthTtlSec: number;
  allowDynamicClientRegistration: boolean;
  /** Optional allowlist of redirect URI prefixes for dynamically registered clients. Empty = https or loopback allowed. */
  redirectUriAllowlist: string[];
  trustProxy: string | boolean | number;
  /** Offer the openproject:write scope and register mutation tools for tokens holding it. */
  enableWriteTools: boolean;
  /** Register irreversible delete/remove tools (still require openproject:write + a two-phase confirm_token). */
  enableDestructiveTools: boolean;
  /**
   * Register the generic API v3 tools (openproject_api_get for read, openproject_api_write for write scope).
   * Default off; openproject_api_write is confined to an explicit allowlist of project/work-package endpoints.
   */
  enableGenericApiTools: boolean;
  /** Lifetime of a server-issued two-phase confirm_token, in seconds. */
  confirmTokenTtlSec: number;
  /** Maximum decoded size of one uploaded attachment, in bytes. */
  maxAttachmentBytes: number;
  /** Per-user mutation budget per minute (in-memory, per process). */
  writeRateLimitPerMinute: number;
  logLevel: "debug" | "info" | "warn" | "error";
}

export class ConfigError extends Error {}

type Env = Record<string, string | undefined>;

function readSecret(env: Env, name: string): string | undefined {
  const direct = env[name];
  if (direct !== undefined && direct !== "") return direct;
  const file = env[`${name}_FILE`];
  if (file) {
    try {
      return readFileSync(file, "utf8").trim() || undefined;
    } catch (err) {
      throw new ConfigError(`${name}_FILE could not be read: ${(err as Error).message}`);
    }
  }
  return undefined;
}

function required(env: Env, name: string): string {
  const v = env[name];
  if (!v) throw new ConfigError(`${name} is required`);
  return v;
}

function intEnv(env: Env, name: string, def: number, min = 1): number {
  const raw = env[name];
  if (raw === undefined || raw === "") return def;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min) throw new ConfigError(`${name} must be an integer >= ${min}`);
  return n;
}

function boolEnv(env: Env, name: string, def: boolean): boolean {
  const raw = env[name];
  if (raw === undefined || raw === "") return def;
  if (/^(1|true|yes|on)$/i.test(raw)) return true;
  if (/^(0|false|no|off)$/i.test(raw)) return false;
  throw new ConfigError(`${name} must be a boolean`);
}

function origin(env: Env, name: string, value: string): string {
  let u: URL;
  try {
    u = new URL(value);
  } catch {
    throw new ConfigError(`${name} must be an absolute URL`);
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") throw new ConfigError(`${name} must be http(s)`);
  if (u.search || u.hash) throw new ConfigError(`${name} must not contain query or fragment`);
  return u.toString().replace(/\/+$/, "");
}

function pathEnv(env: Env, name: string, def: string): string {
  const v = (env[name] ?? def).trim();
  if (!/^\/[A-Za-z0-9._~\-\/]*$/.test(v)) throw new ConfigError(`${name} must be an absolute path`);
  const p = v.replace(/\/+$/, "");
  if (p === "") throw new ConfigError(`${name} must not be the root path`);
  return p;
}

function list(env: Env, name: string): string[] {
  return (env[name] ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

export function loadConfig(env: Env = process.env): Config {
  const publicBaseUrl = origin(env, "PUBLIC_BASE_URL", required(env, "PUBLIC_BASE_URL"));
  const openprojectBaseUrl = origin(env, "OPENPROJECT_BASE_URL", required(env, "OPENPROJECT_BASE_URL"));
  const openprojectApiBaseUrl = env.OPENPROJECT_API_BASE_URL
    ? origin(env, "OPENPROJECT_API_BASE_URL", env.OPENPROJECT_API_BASE_URL)
    : openprojectBaseUrl;

  const keyRaw = readSecret(env, "TOKEN_ENCRYPTION_KEY");
  if (!keyRaw) throw new ConfigError("TOKEN_ENCRYPTION_KEY is required (base64 of 32 random bytes)");
  const encryptionKey = Buffer.from(keyRaw, "base64");
  if (encryptionKey.length !== 32) throw new ConfigError("TOKEN_ENCRYPTION_KEY must decode to exactly 32 bytes");

  // /mcp is reserved for OpenProject's native MCP endpoint. Keep this service
  // on a distinct prefix by default so an unset deployment cannot intercept it.
  const mcpPath = pathEnv(env, "MCP_PATH", "/custom-mcp");
  const authPath = pathEnv(env, "AUTH_PATH", "/custom-mcp-auth");
  if (mcpPath === authPath || authPath.startsWith(mcpPath + "/") || mcpPath.startsWith(authPath + "/")) {
    throw new ConfigError("MCP_PATH and AUTH_PATH must not overlap");
  }

  const allowedHosts = list(env, "ALLOWED_HOSTS");
  if (allowedHosts.length === 0) allowedHosts.push(new URL(publicBaseUrl).host);

  let trustProxy: string | boolean | number = env.TRUST_PROXY ?? "loopback, uniquelocal";
  if (/^\d+$/.test(String(trustProxy))) trustProxy = Number(trustProxy);
  else if (trustProxy === "true") trustProxy = true;
  else if (trustProxy === "false") trustProxy = false;

  const maxAttachmentBytes = intEnv(env, "MAX_ATTACHMENT_BYTES", 5 * 1024 * 1024, 1024);
  // The container has a small memory budget and the payload is held in memory (base64 + decoded).
  if (maxAttachmentBytes > 25 * 1024 * 1024) throw new ConfigError("MAX_ATTACHMENT_BYTES must be <= 26214400 (25 MiB)");

  // OpenProject's `api_v3` OAuth scope grants the user's full API v3 rights (reads and writes, always
  // bounded by that user's own OpenProject permissions). Without it no tool can work.
  const upstreamScope = (env.OPENPROJECT_OAUTH_SCOPE || "api_v3").trim();
  if (!upstreamScope.split(/\s+/).includes("api_v3")) throw new ConfigError("OPENPROJECT_OAUTH_SCOPE must include api_v3");

  // Administration paths are never reachable through the generic write tool any more (default-deny allowlist).
  // Fail loudly instead of silently ignoring a deployment that still asks for them.
  if (boolEnv(env, "ENABLE_ADMIN_API_PATHS", false)) {
    throw new ConfigError("ENABLE_ADMIN_API_PATHS is no longer supported: administration resources are never writable through this MCP server; remove the setting");
  }
  const confirmTokenTtlSec = intEnv(env, "CONFIRM_TOKEN_TTL_SECONDS", 300, 30);
  if (confirmTokenTtlSec > 1800) throw new ConfigError("CONFIRM_TOKEN_TTL_SECONDS must be <= 1800");

  const logLevel = (env.LOG_LEVEL ?? "info") as Config["logLevel"];
  if (!["debug", "info", "warn", "error"].includes(logLevel)) throw new ConfigError("LOG_LEVEL invalid");

  return {
    port: intEnv(env, "PORT", 8080),
    host: env.HOST ?? "0.0.0.0",
    publicBaseUrl,
    mcpPath,
    authPath,
    allowedHosts,
    allowedOrigins: list(env, "ALLOWED_ORIGINS"),
    openprojectBaseUrl,
    openprojectApiBaseUrl,
    openprojectApiHostHeader: env.OPENPROJECT_API_HOST_HEADER || undefined,
    upstreamClientId: readSecret(env, "OPENPROJECT_OAUTH_CLIENT_ID"),
    upstreamClientSecret: readSecret(env, "OPENPROJECT_OAUTH_CLIENT_SECRET"),
    upstreamScope,
    encryptionKey,
    databasePath: env.DATABASE_PATH || "/data/mcp.sqlite",
    accessTokenTtlSec: intEnv(env, "ACCESS_TOKEN_TTL_SECONDS", 3600, 60),
    refreshTokenTtlSec: intEnv(env, "REFRESH_TOKEN_TTL_SECONDS", 30 * 24 * 3600, 300),
    authCodeTtlSec: intEnv(env, "AUTH_CODE_TTL_SECONDS", 120, 10),
    pendingAuthTtlSec: intEnv(env, "PENDING_AUTH_TTL_SECONDS", 600, 60),
    allowDynamicClientRegistration: boolEnv(env, "ALLOW_DYNAMIC_CLIENT_REGISTRATION", true),
    redirectUriAllowlist: list(env, "REDIRECT_URI_ALLOWLIST"),
    trustProxy,
    enableWriteTools: boolEnv(env, "ENABLE_WRITE_TOOLS", true),
    enableDestructiveTools: boolEnv(env, "ENABLE_DESTRUCTIVE_TOOLS", false),
    enableGenericApiTools: boolEnv(env, "ENABLE_GENERIC_API_TOOLS", false),
    confirmTokenTtlSec,
    maxAttachmentBytes,
    writeRateLimitPerMinute: intEnv(env, "WRITE_RATE_LIMIT_PER_MINUTE", 60, 1),
    logLevel,
  };
}

/** Derived public URLs. */
export function urls(cfg: Config) {
  const issuer = cfg.publicBaseUrl + cfg.authPath;
  return {
    issuer,
    resource: cfg.publicBaseUrl + cfg.mcpPath + "/",
    authorize: issuer + "/authorize",
    token: issuer + "/token",
    register: issuer + "/register",
    revoke: issuer + "/revoke",
    callback: issuer + "/callback",
    protectedResourceMetadata: issuer + "/.well-known/oauth-protected-resource",
    upstreamAuthorize: cfg.openprojectBaseUrl + "/oauth/authorize",
    upstreamToken: cfg.openprojectApiBaseUrl + "/oauth/token",
    upstreamRevoke: cfg.openprojectApiBaseUrl + "/oauth/revoke",
    upstreamApi: cfg.openprojectApiBaseUrl + "/api/v3",
  };
}

/** Upper bound for an MCP JSON request body: a base64 attachment plus envelope. */
export function mcpBodyLimitBytes(cfg: Config): number {
  return Math.ceil(cfg.maxAttachmentBytes / 3) * 4 + 256 * 1024;
}

export function upstreamConfigured(cfg: Config): boolean {
  return Boolean(cfg.upstreamClientId && cfg.upstreamClientSecret);
}
