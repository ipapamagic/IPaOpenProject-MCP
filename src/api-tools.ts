import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import type { Config } from "./config.js";
import { type Hal, type Runner, ToolInputError } from "./hal.js";
import type { ApiMethod, OpenProjectClient } from "./openproject.js";
import { confirmTokenArg, type makeTwoPhase, type Mutate, type WriteDeps } from "./write-tools.js";

type TwoPhase = ReturnType<typeof makeTwoPhase>;

/**
 * Generic OpenProject API v3 tools: the escape hatch for everything the dedicated tools do not cover
 * (custom fields, project archive, news, queries, file links, ...). Policy:
 * - Always the connected user's own OpenProject token; OpenProject's permission checks stay the authority.
 * - Paths are confined to /api/v3 (strict segment charset: no traversal, no query/fragment, no scheme/host).
 * - openproject_api_get (read scope) only ever issues GET. openproject_api_write (write scope) is
 *   default-deny: only (method, path-shape) pairs on GENERIC_WRITE_ALLOWLIST are executed — project and work
 *   package level resources. Administration/global resources are never writable. DELETE entries exist only
 *   when ENABLE_DESTRUCTIVE_TOOLS is on, and never for projects, users or memberships.
 * - High-impact entries (project create/update/archive/copy, memberships, bulk notification marking, every
 *   DELETE) are two-phase: preview + server-issued single-use confirm_token, then an identical repeat call.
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

// ---------------------------------------------------------------------------------------------
// Generic write policy: explicit allowlist, default deny.
// ---------------------------------------------------------------------------------------------

export type WriteMethod = "POST" | "PATCH" | "DELETE";
export type Impact = "low" | "high";

/** Segment matchers: a literal, ":id" (numeric id) or ":ref" (project id or identifier). */
const ID = /^\d{1,12}$/;
const REF = /^(\d{1,12}|[a-z][a-z0-9_-]{0,99})$/;
const RESERVED_REF = new Set(["form", "copy", "schema", "schemas", "available_parent_projects"]);

interface Rule {
  method: WriteMethod;
  pattern: string;
  impact: Impact;
  /** Synchronous body checks (throw ToolInputError). */
  check?: (body: Hal | undefined, segs: string[]) => void;
  /** Raises a `low` rule to `high` for this particular body (visibility/sharing changes). */
  escalate?: (body: Hal | undefined) => boolean;
  /** Needs a read-only upstream precondition check (see registerGenericWriteTool). */
  precondition?: "projectMembership";
  /** Human description for previews and docs. */
  what: string;
}

const hasLock = (body: Hal | undefined) => {
  if (!Number.isInteger(body?.lockVersion)) throw new ToolInputError("PATCH of a work package must include its current lockVersion in the body (from get_work_package).");
};
const noSystemSharing = (body: Hal | undefined) => {
  if (body?.sharing === "system") throw new ToolInputError("Refused: system-wide version sharing is global administration and not offered via MCP.");
};
/** Version sharing other than "none" (or any sharing change) exposes the version to other projects. */
const sharingChange = (body: Hal | undefined) => body !== undefined && "sharing" in body && body.sharing !== "none";
const sharingTouched = (body: Hal | undefined) => body !== undefined && "sharing" in body;
/** Making a query public (or changing its public flag) changes who can see it. */
const publicTouched = (body: Hal | undefined) => body !== undefined && "public" in body;
const projectMembershipBody = (body: Hal | undefined) => {
  const href = body?._links?.project?.href;
  if (typeof href !== "string" || !/^\/api\/v3\/projects\/(\d{1,12}|[a-z][a-z0-9_-]{0,99})$/.test(href)) {
    throw new ToolInputError("Refused: a membership must name its project (_links.project.href = /api/v3/projects/<id>); global memberships are administration.");
  }
};

/**
 * Every API v3 mutation the generic tool can perform. Anything not matched here is refused before any
 * upstream call. Administration and global resources (users, groups, placeholder_users, roles, storages,
 * project_storages, custom_fields, days, working_days, backups, oauth_*, configuration, ...) are deliberately absent.
 * `high` entries need a server-issued confirm_token (two-phase); DELETE entries exist only with
 * ENABLE_DESTRUCTIVE_TOOLS and are always `high`.
 */
export const GENERIC_WRITE_ALLOWLIST: readonly Rule[] = [
  // ---- work packages ----
  { method: "POST", pattern: "work_packages", impact: "low", what: "create a work package" },
  { method: "POST", pattern: "work_packages/form", impact: "low", what: "validate a new work package (nothing saved)" },
  { method: "POST", pattern: "projects/:ref/work_packages", impact: "low", what: "create a work package in a project" },
  { method: "POST", pattern: "projects/:ref/work_packages/form", impact: "low", what: "validate a new work package (nothing saved)" },
  { method: "PATCH", pattern: "work_packages/:id", impact: "low", check: hasLock, what: "update a work package" },
  { method: "POST", pattern: "work_packages/:id/form", impact: "low", what: "validate a work package change (nothing saved)" },
  { method: "POST", pattern: "work_packages/:id/activities", impact: "low", what: "comment on a work package" },
  { method: "PATCH", pattern: "activities/:id", impact: "low", what: "edit a comment" },
  { method: "POST", pattern: "work_packages/:id/watchers", impact: "low", what: "add a watcher" },
  { method: "POST", pattern: "work_packages/:id/relations", impact: "low", what: "relate work packages" },
  { method: "PATCH", pattern: "relations/:id", impact: "low", what: "update a relation" },
  { method: "POST", pattern: "work_packages/:id/file_links", impact: "low", what: "link files to a work package" },
  // ---- time entries / versions / news / queries (project level) ----
  { method: "POST", pattern: "time_entries", impact: "low", what: "log time" },
  { method: "POST", pattern: "time_entries/form", impact: "low", what: "validate a time entry (nothing saved)" },
  { method: "PATCH", pattern: "time_entries/:id", impact: "low", what: "update a time entry" },
  { method: "POST", pattern: "time_entries/:id/form", impact: "low", what: "validate a time entry change (nothing saved)" },
  { method: "POST", pattern: "versions", impact: "low", check: noSystemSharing, escalate: sharingChange, what: "create a version" },
  { method: "POST", pattern: "versions/form", impact: "low", check: noSystemSharing, what: "validate a version (nothing saved)" },
  { method: "PATCH", pattern: "versions/:id", impact: "low", check: noSystemSharing, escalate: sharingTouched, what: "update a version" },
  { method: "POST", pattern: "versions/:id/form", impact: "low", check: noSystemSharing, what: "validate a version change (nothing saved)" },
  { method: "POST", pattern: "news", impact: "low", what: "publish project news" },
  { method: "PATCH", pattern: "news/:id", impact: "low", what: "edit project news" },
  { method: "POST", pattern: "queries", impact: "low", escalate: publicTouched, what: "save a work package query" },
  { method: "POST", pattern: "queries/form", impact: "low", what: "validate a query (nothing saved)" },
  { method: "PATCH", pattern: "queries/:id", impact: "low", escalate: publicTouched, what: "update a saved query" },
  { method: "PATCH", pattern: "queries/:id/star", impact: "low", what: "star a query" },
  { method: "PATCH", pattern: "queries/:id/unstar", impact: "low", what: "unstar a query" },
  // ---- own notifications ----
  { method: "POST", pattern: "notifications/:id/read_ian", impact: "low", what: "mark a notification read" },
  { method: "POST", pattern: "notifications/:id/unread_ian", impact: "low", what: "mark a notification unread" },
  { method: "POST", pattern: "notifications/read_ian", impact: "high", what: "mark ALL your notifications read" },
  { method: "POST", pattern: "notifications/unread_ian", impact: "high", what: "mark ALL your notifications unread" },
  // ---- projects (validation forms are harmless; real changes are high impact) ----
  { method: "POST", pattern: "projects/form", impact: "low", what: "validate a new project (nothing saved)" },
  { method: "POST", pattern: "projects/:ref/form", impact: "low", what: "validate a project change (nothing saved)" },
  { method: "POST", pattern: "projects/:ref/copy/form", impact: "low", what: "validate a project copy (nothing saved)" },
  { method: "POST", pattern: "projects", impact: "high", what: "create a project" },
  { method: "PATCH", pattern: "projects/:ref", impact: "high", what: "update/archive a project" },
  { method: "POST", pattern: "projects/:ref/copy", impact: "high", what: "copy a whole project" },
  // ---- project memberships ----
  { method: "POST", pattern: "memberships", impact: "high", check: projectMembershipBody, what: "add a project member" },
  { method: "PATCH", pattern: "memberships/:id", impact: "high", precondition: "projectMembership", what: "change a project member's roles" },
  // ---- deletes (only with ENABLE_DESTRUCTIVE_TOOLS; never projects, users, memberships or global resources) ----
  { method: "DELETE", pattern: "work_packages/:id", impact: "high", what: "delete a work package" },
  { method: "DELETE", pattern: "relations/:id", impact: "high", what: "delete a relation" },
  { method: "DELETE", pattern: "time_entries/:id", impact: "high", what: "delete a time entry" },
  { method: "DELETE", pattern: "versions/:id", impact: "high", what: "delete a version" },
  { method: "DELETE", pattern: "attachments/:id", impact: "high", what: "delete an attachment" },
  { method: "DELETE", pattern: "news/:id", impact: "high", what: "delete project news" },
  { method: "DELETE", pattern: "queries/:id", impact: "high", what: "delete a saved query" },
  { method: "DELETE", pattern: "work_packages/:id/watchers/:id", impact: "high", what: "remove a watcher" },
  { method: "DELETE", pattern: "file_links/:id", impact: "high", what: "delete a file link" },
];

function matches(pattern: string, segs: string[]): boolean {
  const pat = pattern.split("/");
  if (pat.length !== segs.length) return false;
  return pat.every((p, i) => {
    const s = segs[i]!;
    if (p === ":id") return ID.test(s);
    if (p === ":ref") return REF.test(s) && !RESERVED_REF.has(s);
    return p === s;
  });
}

export interface WritePolicyDecision {
  impact: Impact;
  rule: Rule;
}

/** Allowlist decision for a generic mutation. Throws ToolInputError when refused. Exported for tests. */
export function writePolicy(cfg: Config, method: WriteMethod, path: string, segments: string[], body: Hal | undefined): WritePolicyDecision {
  if (method === "DELETE") {
    if (!cfg.enableDestructiveTools) throw new ToolInputError("Refused: deletes are disabled on this MCP server (ENABLE_DESTRUCTIVE_TOOLS is off).");
    if (body !== undefined) throw new ToolInputError("DELETE takes no body.");
  }
  // Format suffixes / dotted segments (e.g. users.json, 7.xml) are never part of an allowlisted shape:
  // refuse them explicitly so no router-level suffix handling can turn them into a different resource.
  if (segments.some((s) => s.includes("."))) {
    throw new ToolInputError(`Refused: ${method} /api/v3${path} contains a '.' segment or format suffix (e.g. .json); write paths must be plain allowlisted resource paths.`);
  }
  const rule = GENERIC_WRITE_ALLOWLIST.find((r) => r.method === method && matches(r.pattern, segments));
  if (!rule) {
    throw new ToolInputError(
      `Refused: ${method} /api/v3${path} is not on this MCP server's write allowlist (project and work package endpoints only; ` +
        "administration and global resources are never writable here). Use a dedicated tool or OpenProject's UI.",
    );
  }
  rule.check?.(body, segments);
  const impact: Impact = method === "DELETE" || rule.impact === "high" || rule.escalate?.(body) ? "high" : "low";
  return { impact, rule };
}

/** Generic mutation tool (registered only for write-scoped tokens). */
export function registerGenericWriteTool(server: McpServer, d: WriteDeps, mutate: Mutate, twoPhase: TwoPhase): void {
  const { op, ctx, cfg } = d;
  server.registerTool(
    GENERIC_WRITE_TOOL,
    {
      title: "OpenProject API v3 write (allowlisted)",
      description:
        "Perform an allowlisted OpenProject API v3 change as you, for project / work package operations without a dedicated tool " +
        "(prefer the dedicated tools). Allowed: work packages (+form, activities, watchers, relations, file_links), activities, relations, " +
        "time_entries, versions, news, queries, own notifications, projects (create, update/archive, copy), project memberships" +
        (cfg.enableDestructiveTools ? ", and DELETE of single work packages/relations/time entries/versions/attachments/news/queries/watchers/file links" : "") +
        ". Everything else (users, groups, roles, custom fields, storages, working days, settings, ...) is refused. " +
        "method POST or PATCH" +
        (cfg.enableDestructiveTools ? " or DELETE" : "") +
        "; body is the HAL JSON payload OpenProject documents for that endpoint. OpenProject enforces your permissions. " +
        "High-impact targets (projects, project copy, memberships, bulk notification marking, version sharing and query public/visibility changes" +
        (cfg.enableDestructiveTools ? ", every DELETE" : "") +
        ") are two-phase: the first call (no confirm_token) only previews and returns a server-issued confirm_token; repeat the identical call " +
        "with it only after the user approves. Work package PATCH needs lockVersion. POST to a .../form endpoint validates without saving.",
      inputSchema: z
        .object({
          method: z.enum(cfg.enableDestructiveTools ? ["POST", "PATCH", "DELETE"] : ["POST", "PATCH"]),
          path: z.string().min(1).max(300).describe("API path, e.g. /api/v3/projects/demo/work_packages"),
          body: z.record(z.string(), z.unknown()).optional().describe("JSON request body (HAL)"),
          notify: z.boolean().optional().describe("Sets ?notify= for endpoints that send notifications"),
          confirm_token: confirmTokenArg,
        })
        .strict(),
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    },
    (a: { method: WriteMethod; path: string; body?: Hal; notify?: boolean; confirm_token?: string }): Promise<CallToolResult> => {
      let norm: { path: string; segments: string[] } | null = null;
      try {
        norm = normalizeApiPath(a.path);
      } catch {
        /* reported inside mutate so it is audited */
      }
      const target = { method: a.method, path: norm ? "/api/v3" + norm.path : "(invalid)" };
      const fields = [...Object.keys(a.body ?? {}).filter((k) => k !== "_links"), ...Object.keys(a.body?._links ?? {}).map((k) => `_links.${k}`)];
      const query = a.notify === undefined ? undefined : { notify: a.notify ? "true" : "false" };

      // Everything that is decidable without the network, shared by both execution modes.
      const decide = () => {
        const { path, segments } = norm ?? normalizeApiPath(a.path);
        if (a.body !== undefined && Buffer.byteLength(JSON.stringify(a.body)) > MAX_BODY_BYTES) {
          throw new ToolInputError(`body exceeds ${MAX_BODY_BYTES} bytes`);
        }
        return { path, ...writePolicy(cfg, a.method, path, segments, a.body) };
      };
      const send = async (path: string) =>
        result(a.method, path, await op.request(ctx.userId, { method: a.method, path, query, json: a.method === "DELETE" ? undefined : (a.body ?? {}) }));

      let decision: ReturnType<typeof decide> | null = null;
      try {
        decision = decide();
      } catch {
        /* rethrown (and audited) below */
      }
      if (!decision || decision.impact === "low") {
        if (a.confirm_token !== undefined && decision) {
          // Not a two-phase target: refuse rather than silently ignore a token (keeps behaviour unambiguous).
          return mutate(GENERIC_WRITE_TOOL, target, fields, async () => {
            throw new ToolInputError("confirm_token is only used for high-impact targets; call again without it.");
          });
        }
        return mutate(GENERIC_WRITE_TOOL, target, fields, async () => {
          const { path } = decide();
          return send(path);
        });
      }
      const dec = decision;
      return twoPhase(GENERIC_WRITE_TOOL, target, fields, { ...a, path: "/api/v3" + dec.path }, async () => {
        const details: Record<string, unknown> = {};
        if (dec.rule.precondition === "projectMembership") {
          const id = dec.path.split("/").pop()!;
          const m = (await op.get(ctx.userId, `/memberships/${id}`)) as Hal;
          if (!m?._links?.project?.href) throw new ToolInputError("Refused: global (non-project) memberships are system administration and not supported.");
          details.project = m._links.project.title ?? m._links.project.href;
          details.principal = m._links?.principal?.title ?? m._links?.principal?.href ?? null;
        }
        return {
          method: a.method,
          path: dec.path,
          body: a.method === "DELETE" ? undefined : { body: a.body ?? {}, query: query ?? null },
          summary: `${dec.rule.what}: ${a.method} /api/v3${dec.path}${query ? ` (notify=${query.notify})` : ""}.`,
          ...(Object.keys(details).length ? { details } : {}),
          execute: () => send(dec.path),
        };
      });
    },
  );
}
