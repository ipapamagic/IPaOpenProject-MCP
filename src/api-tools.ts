import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import type { Config } from "./config.js";
import { type Hal, type Runner, ToolInputError } from "./hal.js";
import type { ApiMethod, OpenProjectClient } from "./openproject.js";
import type { WriteDeps } from "./write-tools.js";

/**
 * Generic OpenProject API v3 tools: the escape hatch for everything the dedicated tools do not cover
 * (custom fields, project archive, news, queries, file links, ...). Policy:
 * - Always the connected user's own OpenProject token; OpenProject's permission checks stay the authority.
 * - Paths are confined to /api/v3 (strict segment charset: no traversal, no query/fragment, no scheme/host).
 * - openproject_api_get (read scope) only ever issues GET. openproject_api_write (write scope) issues
 *   POST/PATCH, and DELETE only when ENABLE_DESTRUCTIVE_TOOLS is on.
 * - Broad-impact targets need `confirm` = "<METHOD> /api/v3<path>": every DELETE, project create/update
 *   (incl. archive), memberships, bulk notification marking, and (only with ENABLE_ADMIN_API_PATHS)
 *   user/group administration. Deleting whole projects/users/groups is never offered (use OpenProject's UI).
 * - Mutations accept no query parameters except `notify`, so filter-driven bulk endpoints cannot be steered.
 * - Work package PATCH must carry lockVersion (optimistic locking).
 * - Responses are size-capped and signed download URLs are stripped.
 */

export const GENERIC_GET_TOOL = "openproject_api_get";
export const GENERIC_WRITE_TOOL = "openproject_api_write";

const SEGMENT = /^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}$/;
const MAX_SEGMENTS = 8;
const MAX_BODY_BYTES = 256 * 1024;
const MAX_RESULT_CHARS = 200_000;
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001F\u007F]/;

/** User/group/system administration collections. */
const ADMIN = new Set(["users", "groups", "placeholder_users", "backups", "oauth_applications", "oauth_client_credentials"]);
/** Collections whose top-level resource is a whole project-like container. */
const PROJECT_LIKE = new Set(["projects", "workspaces", "programs", "portfolios"]);

/** Normalizes a caller path to the part below /api/v3 (leading slash, no trailing slash) or throws. */
export function normalizeApiPath(input: string): { path: string; segments: string[] } {
  let p = input.trim();
  if (/[?#\\%\s]/.test(p) || p.includes("://") || CONTROL.test(p)) {
    throw new ToolInputError("path must be a plain API v3 path such as /api/v3/work_packages/7 (no query string, host, or encoded characters; use `query` for parameters)");
  }
  if (p === "/api/v3" || p === "/api/v3/") throw new ToolInputError("path must name a resource below /api/v3");
  if (p.startsWith("/api/v3/")) p = p.slice("/api/v3".length);
  else if (p.startsWith("api/v3/")) p = p.slice("api/v3".length);
  if (!p.startsWith("/")) p = "/" + p;
  if (p.length > 1 && p.endsWith("/")) p = p.slice(0, -1);
  const segments = p.slice(1).split("/");
  if (segments.length === 0 || segments.length > MAX_SEGMENTS || segments.some((s) => !SEGMENT.test(s))) {
    throw new ToolInputError(`path must consist of 1-${MAX_SEGMENTS} segments of letters, digits, '-', '_' or '.' (no '.'/'..' segments)`);
  }
  return { path: "/" + segments.join("/"), segments };
}

const SIGNED_QUERY = /[?&](X-Amz-[A-Za-z-]+|Signature|sig|token|access_token|Key-Pair-Id|Policy|Expires)=/i;

/** Strips signed (credential-bearing) query strings from URLs anywhere in a HAL document. */
export function sanitize(v: unknown, depth = 0): unknown {
  if (depth > 64) return "[depth limit]";
  if (typeof v === "string") return /^https?:\/\//i.test(v) && SIGNED_QUERY.test(v) ? v.split("?")[0] + "?[signed query removed]" : v;
  if (Array.isArray(v)) return v.map((x) => sanitize(x, depth + 1));
  if (v && typeof v === "object") {
    const o: Hal = {};
    for (const [k, x] of Object.entries(v)) o[k] = sanitize(x, depth + 1);
    return o;
  }
  return v;
}

function result(method: ApiMethod, path: string, data: unknown) {
  const clean = sanitize(data);
  const text = JSON.stringify(clean) ?? "null";
  const base = { method, path: "/api/v3" + path };
  if (text.length <= MAX_RESULT_CHARS) return { ...base, data: clean };
  return {
    ...base,
    truncated: true,
    totalChars: text.length,
    note: "Response too large; narrow it (pageSize, filters, select) or use a dedicated tool.",
    preview: text.slice(0, MAX_RESULT_CHARS),
  };
}

const queryValue = z
  .string()
  .max(4000)
  .refine((s) => !CONTROL.test(s), "must not contain control characters");

/** Read-only generic tool (registered for every token). */
export function registerGenericReadTool(server: McpServer, deps: { op: OpenProjectClient; userId: string; run: Runner }): void {
  const { op, userId, run } = deps;
  server.registerTool(
    GENERIC_GET_TOOL,
    {
      title: "OpenProject API v3 GET",
      description:
        "Read any OpenProject API v3 resource as you (GET only), for data the dedicated tools do not cover: e.g. /api/v3/news, /api/v3/queries, " +
        "/api/v3/work_packages/7/file_links, /api/v3/projects/demo/work_packages/schemas, /api/v3/notifications, /api/v3/work_packages/schemas/1-2. " +
        "Pass filters/sortBy/pageSize/select via `query` (JSON-encoded where OpenProject expects JSON). Returns the raw HAL JSON (size-capped). " +
        "Binary file content is not available.",
      inputSchema: z
        .object({
          path: z.string().min(1).max(300).describe("API path, e.g. /api/v3/versions/4 or versions/4"),
          query: z
            .record(z.string().regex(/^[A-Za-z][A-Za-z0-9_[\]]{0,40}$/, "query parameter name"), queryValue)
            .optional()
            .refine((q) => !q || Object.keys(q).length <= 15, "at most 15 query parameters")
            .describe('Query parameters, e.g. {"pageSize":"50","filters":"[{\\"status\\":{\\"operator\\":\\"o\\",\\"values\\":[]}}]"}'),
        })
        .strict(),
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    },
    (a: { path: string; query?: Record<string, string> }): Promise<CallToolResult> =>
      run(GENERIC_GET_TOOL, async () => {
        const { path, segments } = normalizeApiPath(a.path);
        if (segments.at(-1) === "content" || segments.at(-1) === "download") {
          throw new ToolInputError("Binary file content cannot be fetched through MCP; use the attachment metadata instead.");
        }
        return result("GET", path, await op.request(userId, { method: "GET", path, query: a.query }));
      }),
  );
}

export interface WritePolicyDecision {
  /** Phrase the caller must pass as `confirm`, or null when none is needed. */
  confirm: string | null;
}

/** Path/method policy for generic mutations. Throws ToolInputError when refused. Exported for tests. */
export function writePolicy(cfg: Config, method: "POST" | "PATCH" | "DELETE", path: string, segments: string[], body: Hal | undefined): WritePolicyDecision {
  const head = segments[0]!;
  const phrase = `${method} /api/v3${path}`;
  const isAdmin = ADMIN.has(head);
  if (isAdmin && !cfg.enableAdminApiPaths) {
    throw new ToolInputError(`Refused: /api/v3/${head} is user/system administration, which this MCP server does not allow (ENABLE_ADMIN_API_PATHS is off).`);
  }
  if (method === "DELETE") {
    if (!cfg.enableDestructiveTools) throw new ToolInputError("Refused: deletes are disabled on this MCP server (ENABLE_DESTRUCTIVE_TOOLS is off).");
    if (body !== undefined) throw new ToolInputError("DELETE takes no body.");
    if (!/^\d+$/.test(segments.at(-1)!)) throw new ToolInputError("DELETE must target one resource by numeric id (collections cannot be deleted).");
    if ((PROJECT_LIKE.has(head) || isAdmin) && segments.length === 2) {
      throw new ToolInputError(`Refused: deleting a whole ${head.replace(/s$/, "")} is not offered via MCP; use OpenProject's UI.`);
    }
    if (head === "memberships") throw new ToolInputError("Use remove_project_member to remove memberships (it protects your own and global memberships).");
    return { confirm: phrase };
  }
  if (head === "work_packages" && segments.length === 2 && method === "PATCH" && !Number.isInteger(body?.lockVersion)) {
    throw new ToolInputError("PATCH of a work package must include its current lockVersion in the body (from get_work_package).");
  }
  const broad =
    isAdmin ||
    (PROJECT_LIKE.has(head) && segments.length <= 2) ||
    head === "memberships" ||
    (head === "notifications" && segments.length === 2 && !/^\d+$/.test(segments[1]!));
  return { confirm: broad ? phrase : null };
}

/** Generic mutation tool (registered only for write-scoped tokens). */
export function registerGenericWriteTool(server: McpServer, d: WriteDeps, mutate: (tool: string, target: Record<string, unknown>, fields: string[], fn: () => Promise<unknown>) => Promise<CallToolResult>): void {
  const { op, ctx, cfg } = d;
  server.registerTool(
    GENERIC_WRITE_TOOL,
    {
      title: "OpenProject API v3 write",
      description:
        "Perform an OpenProject API v3 change as you, for operations without a dedicated tool (prefer the dedicated tools when one exists). " +
        "method POST or PATCH" +
        (cfg.enableDestructiveTools ? " or DELETE (single resource by id only)" : "") +
        "; body is the HAL JSON payload OpenProject documents for that endpoint. OpenProject enforces your permissions. " +
        'High-impact targets need confirm = "<METHOD> /api/v3<path>" exactly: ' +
        (cfg.enableDestructiveTools ? "every DELETE, " : "") +
        "creating/updating/archiving projects, memberships, bulk notification marking" +
        (cfg.enableAdminApiPaths ? ", user/group administration" : "") +
        ". Work package PATCH needs lockVersion. POST to a .../form endpoint validates without saving.",
      inputSchema: z
        .object({
          method: z.enum(cfg.enableDestructiveTools ? ["POST", "PATCH", "DELETE"] : ["POST", "PATCH"]),
          path: z.string().min(1).max(300).describe("API path, e.g. /api/v3/projects/demo/work_packages"),
          body: z.record(z.string(), z.unknown()).optional().describe("JSON request body (HAL)"),
          notify: z.boolean().optional().describe("Sets ?notify= for endpoints that send notifications"),
          confirm: z.string().max(400).optional().describe('Required for high-impact targets: exactly "<METHOD> /api/v3<path>"'),
        })
        .strict(),
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    },
    (a: { method: "POST" | "PATCH" | "DELETE"; path: string; body?: Hal; notify?: boolean; confirm?: string }): Promise<CallToolResult> => {
      let norm: { path: string; segments: string[] } | null = null;
      try {
        norm = normalizeApiPath(a.path);
      } catch {
        /* reported inside mutate so it is audited */
      }
      const target = { method: a.method, path: norm ? "/api/v3" + norm.path : "(invalid)" };
      const fields = [...Object.keys(a.body ?? {}).filter((k) => k !== "_links"), ...Object.keys(a.body?._links ?? {}).map((k) => `_links.${k}`)];
      return mutate(GENERIC_WRITE_TOOL, target, fields, async () => {
        const { path, segments } = norm ?? normalizeApiPath(a.path);
        if (a.body !== undefined && Buffer.byteLength(JSON.stringify(a.body)) > MAX_BODY_BYTES) {
          throw new ToolInputError(`body exceeds ${MAX_BODY_BYTES} bytes`);
        }
        const { confirm } = writePolicy(cfg, a.method, path, segments, a.body);
        if (confirm && a.confirm !== confirm) throw new ToolInputError(`Refused: this is a high-impact change; set confirm to exactly "${confirm}" to proceed.`);
        const query = a.notify === undefined ? undefined : { notify: a.notify ? "true" : "false" };
        const out = await op.request(ctx.userId, { method: a.method, path, query, json: a.method === "DELETE" ? undefined : (a.body ?? {}) });
        return result(a.method, path, out);
      });
    },
  );
}
