import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult, ToolAnnotations } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import type { Config } from "./config.js";
import {
  type Hal,
  hoursToDuration,
  id,
  isoDate,
  mapActivity,
  mapAttachment,
  mapMembership,
  mapProject,
  mapRelation,
  mapTimeEntry,
  mapVersion,
  mapWorkPackage,
  projectRef,
  type Runner,
  ToolInputError,
} from "./hal.js";
import { registerGenericWriteTool } from "./api-tools.js";
import { CONFIRM_REFUSED, type ConfirmTokenStore } from "./confirm.js";
import type { Logger } from "./log.js";
import { type ApiRequest, type OpenProjectClient, UpstreamApiError, UpstreamAuthError, UpstreamConflictError } from "./openproject.js";

/**
 * Mutation tools. Design rules:
 * - Every call goes upstream with the connected user's own OpenProject token; OpenProject's permission
 *   checks are the authority (403/404/422 are surfaced verbatim, never worked around).
 * - One tool per action, strict input schemas (unknown keys rejected), bounded sizes.
 * - Work package changes require the caller's lockVersion (OpenProject optimistic locking -> 409).
 *   Resources without lockVersion require `expectedUpdatedAt` and are re-read before changing.
 * - No dedicated system/global administration tools (users, groups, global roles, settings, project archive/delete).
 *   The generic openproject_api_write tool (api-tools.ts) covers the rest of API v3 under its own path policy.
 * - High-impact changes (project create/update, membership changes, every delete) are two-phase: a call without
 *   `confirm_token` only validates and returns a preview plus a server-issued, single-use token bound to
 *   (user, tool, method, path, canonical body); only an identical repeat call carrying that token executes.
 *   There is no fixed/derivable confirm phrase. Low-impact work-package-level changes execute directly.
 * - Irreversible deletes are registered only when ENABLE_DESTRUCTIVE_TOOLS is on.
 * - Every mutation emits one audit log line with ids, field *names* and outcome; never values or content.
 */

export interface WriteDeps {
  op: OpenProjectClient;
  ctx: { userId: string; clientId: string; scope: string };
  log: Logger;
  cfg: Config;
  guard: WriteGuard;
  confirms: ConfirmTokenStore;
  run: Runner;
}

export type Mutate = (
  tool: string,
  target: Record<string, unknown>,
  fields: string[],
  fn: () => Promise<unknown>,
  okOutcome?: string,
) => Promise<CallToolResult>;

/** Optional `confirm_token` argument of every two-phase tool. */
export const confirmTokenArg = z
  .string()
  .min(1)
  .max(200)
  .optional()
  .describe(
    "Omit on the first call: the server then only previews the change and returns a single-use confirm_token. " +
      "Pass that exact token (with otherwise identical arguments) only after the user approved the preview. Never invent one.",
  );

const TWO_PHASE =
  " Two-phase: the first call (no confirm_token) only previews and returns a confirm_token; repeat the identical call with it after the user approves.";
const LOW_IMPACT_TOKEN = "confirm_token is only used for high-impact changes; call again without it.";

/** What a two-phase tool executes, prepared identically in both phases. */
export interface PreparedChange {
  method: "POST" | "PATCH" | "DELETE";
  /** Normalized path below /api/v3. */
  path: string;
  /** Upstream request body (bound into the token and shown in the preview). */
  body?: unknown;
  /** Human-readable description of the effect. */
  summary: string;
  /** Extra facts for the preview (current values etc.). */
  details?: Record<string, unknown>;
  execute: () => Promise<unknown>;
}

/**
 * Runs a high-impact change in two phases. Without a token: prepare (validation and read-only precondition
 * checks), issue a token, return the preview; nothing is mutated. With a token: prepare again from the new
 * call's arguments, consume the token against that exact binding, then execute.
 */
export function makeTwoPhase(d: WriteDeps, mutate: Mutate) {
  const { confirms, ctx } = d;
  return (
    tool: string,
    target: Record<string, unknown>,
    fields: string[],
    args: Record<string, unknown>,
    prepare: () => Promise<PreparedChange>,
  ): Promise<CallToolResult> => {
    const { confirm_token: token, ...bound } = args as { confirm_token?: string };
    const binding = (p: PreparedChange) => ({ userId: ctx.userId, tool, method: p.method, path: p.path, body: { args: bound, request: p.body ?? null } });
    if (token === undefined) {
      return mutate(
        tool,
        target,
        fields,
        async () => {
          const p = await prepare();
          const t = confirms.issue(binding(p));
          return {
            status: "confirmation_required",
            executed: false,
            dryRun: true,
            tool,
            request: { method: p.method, path: "/api/v3" + p.path, ...(p.body !== undefined ? { body: p.body } : {}) },
            summary: p.summary,
            ...(p.details ? { details: p.details } : {}),
            confirm_token: t.token,
            expiresAt: t.expiresAt,
            next:
              `Nothing has been changed. Show this preview to the user. Only if the user explicitly approves, call ${tool} again with exactly ` +
              `the same arguments plus confirm_token (single use, valid ${t.ttlSeconds}s). Any change to the arguments needs a new preview.`,
          };
        },
        "preview",
      );
    }
    return mutate(tool, target, fields, async () => {
      let p: PreparedChange;
      try {
        p = await prepare();
      } catch (e) {
        confirms.revoke(token);
        throw e;
      }
      if (!confirms.consume(token, binding(p))) throw new ToolInputError(CONFIRM_REFUSED);
      return p.execute();
    });
  };
}

/** Per-user sliding-window mutation budget (in-memory, per process). */
export class WriteGuard {
  private readonly hits = new Map<string, number[]>();
  constructor(
    private readonly perMinute: number,
    private readonly clock: () => number = Date.now,
  ) {}
  take(userId: string): boolean {
    const t = this.clock();
    const recent = (this.hits.get(userId) ?? []).filter((x) => t - x < 60_000);
    if (recent.length >= this.perMinute) {
      this.hits.set(userId, recent);
      return false;
    }
    recent.push(t);
    this.hits.set(userId, recent);
    if (this.hits.size > 10_000) for (const [k, v] of this.hits) if (v.every((x) => t - x >= 60_000)) this.hits.delete(k);
    return true;
  }
}

/** Resolve a project identifier to its numeric id (some API filters and links accept ids only). */
export async function resolveProjectId(op: OpenProjectClient, userId: string, ref: string): Promise<number> {
  if (/^\d+$/.test(ref)) return Number(ref);
  const p = (await op.get(userId, `/projects/${encodeURIComponent(ref)}`)) as Hal;
  if (typeof p.id !== "number") throw new UpstreamApiError(502, "project lookup returned no id");
  return p.id;
}

// ---------- validation ----------

const MAX_DESCRIPTION = 65_536;
const MAX_COMMENT = 32_768;
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/;
const text = (max: number) =>
  z
    .string()
    .max(max)
    .refine((s) => !CONTROL.test(s), "must not contain control characters");
const nonBlank = (max: number) => text(max).refine((s) => s.trim().length > 0, "must not be blank");

const userRef = z.union([z.literal("me"), id("User")]).describe('"me" or a numeric user id');
const roleIds = z.array(id("Role")).min(1).max(20).describe("Role ids (see list_roles)");
const lockVersion = z.number().int().min(0).describe("lockVersion from get_work_package (optimistic locking)");
const expectedUpdatedAt = z
  .string()
  .max(64)
  .refine((s) => !Number.isNaN(Date.parse(s)), "must be an ISO 8601 timestamp")
  .describe("updatedAt value you last read; the change is refused if the resource changed since");
const notify = z.boolean().default(true).describe("Send OpenProject notifications for this change");
const RELATION_TYPES = ["relates", "duplicates", "duplicated", "blocks", "blocked", "precedes", "follows", "includes", "partof", "requires", "required"] as const;
const FILE_NAME = /^[^\\/\u0000-\u001F\u007F]{1,255}$/;
const CONTENT_TYPE = /^[a-z0-9][a-z0-9!#$&^_.+-]{0,126}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}$/i;
const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;

/** Work package fields settable by create/update (status and assignment have dedicated tools). */
const wpFieldShape = {
  subject: nonBlank(255).optional(),
  description: text(MAX_DESCRIPTION).optional().describe("Markdown"),
  type: id("Type").optional(),
  priority: id("Priority").optional(),
  version: id("Version").nullable().optional().describe("Version id, or null to clear"),
  category: id("Category").nullable().optional().describe("Category id, or null to clear"),
  parent: id("Parent work package").nullable().optional().describe("Parent work package id, or null to clear"),
  startDate: isoDate.nullable().optional(),
  dueDate: isoDate.nullable().optional(),
  estimatedHours: z.number().min(0).max(100_000).nullable().optional(),
  percentageDone: z.number().int().min(0).max(100).nullable().optional(),
};

const strict = <T extends z.ZodRawShape>(shape: T) => z.object(shape).strict();

const ANN = {
  create: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  update: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
  remove: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: true },
  /** POSTs to OpenProject *form* endpoints: validation only, nothing is persisted. */
  formRead: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
} satisfies Record<string, ToolAnnotations>;

const api = (coll: string, v: number | string) => `/api/v3/${coll}/${v}`;

/** Audited, rate-limited mutation. `target` holds ids only; `fields` holds attribute names only. */
export function makeMutate(d: WriteDeps): Mutate {
  const { ctx, log, cfg, guard, run } = d;
  const uid = ctx.userId;
  return (tool, target, fields, fn, okOutcome = "ok") =>
    run(tool, async () => {
      const started = Date.now();
      const base = { tool, user_id: uid, client_id: ctx.clientId, target, fields };
      if (!guard.take(uid)) {
        log.warn("audit", { ...base, outcome: "rate_limited" });
        throw new ToolInputError(`Write rate limit exceeded (${cfg.writeRateLimitPerMinute} changes per minute). Try again shortly.`);
      }
      try {
        const out = await fn();
        log.info("audit", { ...base, outcome: okOutcome, ms: Date.now() - started });
        return out;
      } catch (e) {
        const outcome =
          e instanceof UpstreamConflictError ? "conflict" : e instanceof ToolInputError ? "rejected" : e instanceof UpstreamAuthError ? "auth_error" : "error";
        log.warn("audit", {
          ...base,
          outcome,
          status: e instanceof UpstreamApiError ? e.status : null,
          error_id: e instanceof UpstreamApiError ? e.errorId : null,
          ms: Date.now() - started,
        });
        throw e;
      }
    });
}

export function registerWriteTools(server: McpServer, d: WriteDeps): void {
  const { op, ctx, log, cfg, guard, run } = d;
  const uid = ctx.userId;
  const call = (req: ApiRequest) => op.request(uid, req) as Promise<Hal>;
  const get = (path: string) => op.get(uid, path) as Promise<Hal>;
  const userHref = (u: "me" | number) => api("users", u === "me" ? uid : u);
  const notifyQ = (n: boolean) => ({ notify: n ? "true" : "false" });

  const mutate = makeMutate(d);
  const twoPhase = makeTwoPhase(d, mutate);

  const tool = (
    name: string,
    title: string,
    description: string,
    shape: z.ZodRawShape,
    annotations: ToolAnnotations,
    handler: (a: any) => Promise<CallToolResult>,
  ) => server.registerTool(name, { title, description, inputSchema: strict(shape), annotations }, handler);

  /** Re-read a resource and refuse if it changed after the caller's `expectedUpdatedAt`. */
  const assertUnchanged = async (path: string, expected: string, what: string): Promise<Hal> => {
    const cur = await get(path);
    if (typeof cur.updatedAt !== "string" || Date.parse(cur.updatedAt) !== Date.parse(expected)) {
      throw new UpstreamConflictError(
        `Conflict: ${what} was modified since you read it (updatedAt is now ${String(cur.updatedAt)}, expected ${expected}). Re-read it, reconcile and retry.`,
      );
    }
    return cur;
  };

  /** Report a validation failure detected before any upstream call. */
  const reject = (tool: string, e: unknown): Promise<CallToolResult> =>
    run(tool, async () => {
      throw e;
    });
  const nothing = (tool: string, msg = "Nothing to change: pass at least one field.") => reject(tool, new ToolInputError(msg));
  const payloadOr = (tool: string, a: Record<string, any>) => {
    try {
      return wpPayload(a);
    } catch (e) {
      return reject(tool, e);
    }
  };

  const wpPayload = (a: Record<string, any>) => {
    const body: Hal = {};
    const links: Hal = {};
    const fields: string[] = [];
    const set = (k: string, f: () => void) => {
      if (a[k] === undefined) return;
      fields.push(k);
      f();
    };
    set("subject", () => (body.subject = a.subject));
    set("description", () => (body.description = { raw: a.description }));
    set("startDate", () => (body.startDate = a.startDate));
    set("dueDate", () => (body.dueDate = a.dueDate));
    set("estimatedHours", () => (body.estimatedTime = a.estimatedHours === null ? null : hoursToDuration(a.estimatedHours)));
    set("percentageDone", () => (body.percentageDone = a.percentageDone));
    set("type", () => (links.type = { href: api("types", a.type) }));
    set("priority", () => (links.priority = { href: api("priorities", a.priority) }));
    set("status", () => (links.status = { href: api("statuses", a.status) }));
    set("version", () => (links.version = { href: a.version === null ? null : api("versions", a.version) }));
    set("category", () => (links.category = { href: a.category === null ? null : api("categories", a.category) }));
    set("parent", () => (links.parent = { href: a.parent === null ? null : api("work_packages", a.parent) }));
    set("assignee", () => (links.assignee = { href: a.assignee === null ? null : userHref(a.assignee) }));
    set("responsible", () => (links.responsible = { href: a.responsible === null ? null : userHref(a.responsible) }));
    if (a.startDate && a.dueDate && a.startDate > a.dueDate) throw new ToolInputError("startDate must not be after dueDate");
    if (Object.keys(links).length) body._links = links;
    return { body, fields };
  };

  // ======================= work packages =======================

  tool(
    "get_work_package_allowed_values",
    "Allowed values for a work package",
    "Ask OpenProject which statuses (workflow transitions for your roles), types, priorities, versions and categories this work package can be set to. Validation only; nothing is changed.",
    { id: id("Work package") },
    ANN.formRead,
    ({ id: wp }) =>
      run("get_work_package_allowed_values", async () => {
        const cur = await get(`/work_packages/${wp}`);
        const form = await call({ method: "POST", path: `/work_packages/${wp}/form`, json: { lockVersion: cur.lockVersion } });
        const schema: Hal = form?._embedded?.schema ?? {};
        const allowed = (k: string) => {
          const f: Hal | undefined = schema[k];
          if (!f) return null;
          const emb = f._embedded?.allowedValues;
          if (Array.isArray(emb)) return emb.map((v: Hal) => ({ id: v.id, name: v.name ?? null }));
          const links = f._links?.allowedValues;
          if (Array.isArray(links)) return links.filter((l: Hal) => l?.href).map((l: Hal) => ({ id: Number(String(l.href).split("/").pop()), name: l.title ?? null }));
          return null;
        };
        return {
          id: wp,
          lockVersion: cur.lockVersion ?? null,
          currentStatusId: mapWorkPackage(cur).statusId,
          statuses: allowed("status"),
          types: allowed("type"),
          priorities: allowed("priority"),
          versions: allowed("version"),
          categories: allowed("category"),
          note: "Assignees: use list_available_assignees. Values are what OpenProject allows for your account right now.",
        };
      }),
  );

  tool(
    "create_work_package",
    "Create work package",
    "Create a work package in a project. Only `project` and `subject` are required; OpenProject applies defaults (type, status, priority) and validates the rest.",
    {
      project: projectRef,
      ...wpFieldShape,
      subject: nonBlank(255),
      status: id("Status").optional(),
      assignee: userRef.optional(),
      responsible: userRef.optional(),
      notify,
    },
    ANN.create,
    async (a) => {
      const p = payloadOr("create_work_package", a);
      if (p instanceof Promise) return p;
      const { body, fields } = p;
      return mutate("create_work_package", { project: a.project }, fields, async () =>
        mapWorkPackage(
          await call({ method: "POST", path: `/projects/${encodeURIComponent(a.project)}/work_packages`, query: notifyQ(a.notify), json: body }),
          true,
        ),
      );
    },
  );

  tool(
    "update_work_package",
    "Update work package fields",
    "Change subject, description, type, priority, version, category, parent, dates, estimate or progress of a work package. Requires its current lockVersion. Use change_work_package_status / assign_work_package for status and people.",
    { id: id("Work package"), lockVersion, ...wpFieldShape, notify },
    ANN.update,
    async (a) => {
      const { lockVersion: _lv, id: _id, notify: _n, ...rest } = a;
      const p = payloadOr("update_work_package", rest);
      if (p instanceof Promise) return p;
      const { body, fields } = p;
      if (fields.length === 0) return nothing("update_work_package");
      return mutate("update_work_package", { work_package: a.id }, fields, async () =>
        mapWorkPackage(await call({ method: "PATCH", path: `/work_packages/${a.id}`, query: notifyQ(a.notify), json: { lockVersion: a.lockVersion, ...body } }), true),
      );
    },
  );

  tool(
    "change_work_package_status",
    "Change work package status",
    "Move a work package to another status. OpenProject enforces the workflow for your roles (see get_work_package_allowed_values). Optionally adds a comment after the status change.",
    { id: id("Work package"), lockVersion, status: id("Status"), comment: nonBlank(MAX_COMMENT).optional(), notify },
    ANN.update,
    (a) =>
      mutate("change_work_package_status", { work_package: a.id, status: a.status }, a.comment ? ["status", "comment"] : ["status"], async () => {
        const wp = await call({
          method: "PATCH",
          path: `/work_packages/${a.id}`,
          query: notifyQ(a.notify),
          json: { lockVersion: a.lockVersion, _links: { status: { href: api("statuses", a.status) } } },
        });
        const out: Hal = { workPackage: mapWorkPackage(wp) };
        if (a.comment) {
          try {
            out.comment = mapActivity(
              await call({ method: "POST", path: `/work_packages/${a.id}/activities`, query: notifyQ(a.notify), json: { comment: { raw: a.comment } } }),
            );
          } catch (e) {
            if (!(e instanceof UpstreamApiError)) throw e;
            out.commentError = `Status was changed, but adding the comment failed: ${e.message}`;
          }
        }
        return out;
      }),
  );

  tool(
    "assign_work_package",
    "Assign work package",
    "Set or clear the assignee and/or accountable (responsible) user of a work package. Requires its current lockVersion.",
    { id: id("Work package"), lockVersion, assignee: userRef.nullable().optional(), responsible: userRef.nullable().optional(), notify },
    ANN.update,
    (a) => {
      const { body, fields } = wpPayload({ assignee: a.assignee, responsible: a.responsible });
      if (fields.length === 0) return nothing("assign_work_package", "Pass assignee and/or responsible (null clears).");
      return mutate("assign_work_package", { work_package: a.id }, fields, async () =>
        mapWorkPackage(await call({ method: "PATCH", path: `/work_packages/${a.id}`, query: notifyQ(a.notify), json: { lockVersion: a.lockVersion, ...body } })),
      );
    },
  );

  // ======================= comments =======================

  tool(
    "add_work_package_comment",
    "Comment on work package",
    "Add a comment (Markdown) to a work package's activity.",
    { id: id("Work package"), comment: nonBlank(MAX_COMMENT), notify },
    ANN.create,
    (a) =>
      mutate("add_work_package_comment", { work_package: a.id }, ["comment"], async () =>
        mapActivity(await call({ method: "POST", path: `/work_packages/${a.id}/activities`, query: notifyQ(a.notify), json: { comment: { raw: a.comment } } })),
      ),
  );

  tool(
    "update_work_package_comment",
    "Edit comment",
    "Edit the text of a comment (activity). OpenProject only allows editing comments you may edit (usually your own).",
    { activityId: id("Activity"), comment: nonBlank(MAX_COMMENT) },
    ANN.update,
    (a) =>
      mutate("update_work_package_comment", { activity: a.activityId }, ["comment"], async () =>
        mapActivity(await call({ method: "PATCH", path: `/activities/${a.activityId}`, json: { comment: { raw: a.comment } } })),
      ),
  );

  // ======================= watchers =======================

  tool(
    "add_work_package_watcher",
    "Add watcher",
    "Add a user as watcher of a work package.",
    { id: id("Work package"), user: userRef },
    ANN.create,
    (a) =>
      mutate("add_work_package_watcher", { work_package: a.id, user: a.user === "me" ? uid : a.user }, ["watcher"], async () => {
        await call({ method: "POST", path: `/work_packages/${a.id}/watchers`, json: { user: { href: userHref(a.user) } } });
        return { workPackage: a.id, watcherAdded: a.user === "me" ? Number(uid) : a.user };
      }),
  );

  tool(
    "remove_work_package_watcher",
    "Remove watcher",
    "Remove a user from the watchers of a work package." + TWO_PHASE,
    { id: id("Work package"), user: userRef, confirm_token: confirmTokenArg },
    ANN.remove,
    (a) => {
      const user = a.user === "me" ? uid : a.user;
      return twoPhase("remove_work_package_watcher", { work_package: a.id, user }, ["watcher"], { ...a, user }, async () => ({
        method: "DELETE",
        path: `/work_packages/${a.id}/watchers/${user}`,
        summary: `Remove user #${user} from the watchers of work package #${a.id}.`,
        execute: async () => {
          await call({ method: "DELETE", path: `/work_packages/${a.id}/watchers/${user}` });
          return { workPackage: a.id, watcherRemoved: Number(user) };
        },
      }));
    },
  );

  // ======================= relations =======================

  tool(
    "create_work_package_relation",
    "Relate work packages",
    "Create a relation from one work package to another (e.g. `blocks`, `precedes`, `relates`).",
    {
      from: id("Work package (from)"),
      to: id("Work package (to)"),
      type: z.enum(RELATION_TYPES),
      description: text(1000).optional(),
      lag: z.number().int().min(0).max(2000).optional().describe("Working days between precedes/follows"),
    },
    ANN.create,
    (a) => {
      if (a.from === a.to) return nothing("create_work_package_relation", "A work package cannot be related to itself.");
      const body: Hal = { type: a.type, _links: { to: { href: api("work_packages", a.to) } } };
      if (a.description !== undefined) body.description = a.description;
      if (a.lag !== undefined) body.lag = a.lag;
      return mutate("create_work_package_relation", { from: a.from, to: a.to, type: a.type }, ["relation"], async () =>
        mapRelation(await call({ method: "POST", path: `/work_packages/${a.from}/relations`, json: body })),
      );
    },
  );

  tool(
    "delete_work_package_relation",
    "Remove relation",
    "Delete a relation between work packages (by relation id from list_work_package_relations). The work packages themselves are untouched." +
      TWO_PHASE,
    { relationId: id("Relation"), confirm_token: confirmTokenArg },
    ANN.remove,
    (a) =>
      twoPhase("delete_work_package_relation", { relation: a.relationId }, ["relation"], a, async () => {
        const rel = await get(`/relations/${a.relationId}`);
        return {
          method: "DELETE",
          path: `/relations/${a.relationId}`,
          summary: `Delete relation #${a.relationId}${rel.type ? ` (${String(rel.type)})` : ""}.`,
          details: { from: rel._links?.from?.title ?? rel._links?.from?.href ?? null, to: rel._links?.to?.title ?? rel._links?.to?.href ?? null },
          execute: async () => {
            await call({ method: "DELETE", path: `/relations/${a.relationId}` });
            return { relationDeleted: a.relationId };
          },
        };
      }),
  );

  // ======================= attachments =======================

  const maxB64 = Math.ceil(cfg.maxAttachmentBytes / 3) * 4;
  tool(
    "upload_work_package_attachment",
    "Upload attachment",
    `Attach a file to a work package. Content must be inline base64 (max ${cfg.maxAttachmentBytes} bytes decoded); URLs are never fetched.`,
    {
      id: id("Work package"),
      fileName: z.string().regex(FILE_NAME, "file name without path separators or control characters"),
      contentBase64: z.string().min(4).max(maxB64).regex(BASE64, "standard base64 without whitespace"),
      contentType: z.string().regex(CONTENT_TYPE, "MIME type").default("application/octet-stream"),
      description: text(1000).optional(),
    },
    ANN.create,
    (a) => {
      const fileName = a.fileName.trim();
      return mutate("upload_work_package_attachment", { work_package: a.id }, ["attachment"], async () => {
        if (!fileName || fileName === "." || fileName === "..") throw new ToolInputError("invalid fileName");
        if (a.contentBase64.length % 4 !== 0) throw new ToolInputError("contentBase64 length must be a multiple of 4");
        const bytes = Buffer.from(a.contentBase64, "base64");
        if (bytes.length === 0) throw new ToolInputError("attachment is empty");
        if (bytes.length > cfg.maxAttachmentBytes) throw new ToolInputError(`attachment exceeds ${cfg.maxAttachmentBytes} bytes`);
        const metadata: Hal = { fileName };
        if (a.description) metadata.description = { raw: a.description };
        const form = () => {
          const f = new FormData();
          f.append("metadata", JSON.stringify(metadata));
          f.append("file", new Blob([bytes], { type: a.contentType }), fileName);
          return f;
        };
        return mapAttachment(await call({ method: "POST", path: `/work_packages/${a.id}/attachments`, form }));
      });
    },
  );

  // ======================= time entries =======================

  const hours = z.number().gt(0).max(24).describe("Decimal hours, e.g. 1.5");
  const timeTarget = (a: { workPackage?: number; project?: string }) => {
    if (a.workPackage) return { workPackage: { href: api("work_packages", a.workPackage) } };
    if (a.project) return null;
    throw new ToolInputError("Pass workPackage or project.");
  };

  tool(
    "list_time_entry_activities",
    "Time entry activities",
    "List the time tracking activities (e.g. Development, Management) allowed for a work package or project. Validation only; nothing is changed.",
    { workPackage: id("Work package").optional(), project: projectRef.optional() },
    ANN.formRead,
    (a) =>
      run("list_time_entry_activities", async () => {
        const links: Hal = timeTarget(a) ?? { project: { href: api("projects", await resolveProjectId(op, uid, a.project!)) } };
        const form = await call({ method: "POST", path: "/time_entries/form", json: { _links: links } });
        const act: Hal = form?._embedded?.schema?.activity ?? {};
        const emb = act._embedded?.allowedValues;
        const items = Array.isArray(emb)
          ? emb.map((v: Hal) => ({ id: v.id, name: v.name ?? null, default: v.default ?? null }))
          : (Array.isArray(act._links?.allowedValues) ? act._links.allowedValues : []).map((l: Hal) => ({
              id: Number(String(l.href).split("/").pop()),
              name: l.title ?? null,
            }));
        return { items };
      }),
  );

  tool(
    "create_time_entry",
    "Log time",
    "Log spent time on a work package (or directly on a project). Logging for another user needs the corresponding OpenProject permission.",
    {
      workPackage: id("Work package").optional(),
      project: projectRef.optional(),
      hours,
      spentOn: isoDate.describe("Day the time was spent (YYYY-MM-DD)"),
      activity: id("Time entry activity").optional().describe("See list_time_entry_activities"),
      comment: text(1000).optional(),
      user: userRef.optional().describe("Defaults to you"),
    },
    ANN.create,
    (a) =>
      mutate("create_time_entry", { work_package: a.workPackage ?? null, project: a.project ?? null }, ["time_entry"], async () => {
        const links: Hal = timeTarget(a) ?? { project: { href: api("projects", await resolveProjectId(op, uid, a.project!)) } };
        if (a.activity) links.activity = { href: api("time_entries/activities", a.activity) };
        if (a.user) links.user = { href: userHref(a.user) };
        const body: Hal = { hours: hoursToDuration(a.hours), spentOn: a.spentOn, _links: links };
        if (a.comment !== undefined) body.comment = { raw: a.comment };
        return mapTimeEntry(await call({ method: "POST", path: "/time_entries", json: body }));
      }),
  );

  tool(
    "update_time_entry",
    "Update time entry",
    "Change hours, date, activity, comment or work package of a time entry. Requires the updatedAt you last read (precondition).",
    {
      id: id("Time entry"),
      expectedUpdatedAt,
      hours: hours.optional(),
      spentOn: isoDate.optional(),
      activity: id("Time entry activity").optional(),
      comment: text(1000).optional(),
      workPackage: id("Work package").optional(),
    },
    ANN.update,
    (a) => {
      const body: Hal = {};
      const links: Hal = {};
      const fields: string[] = [];
      if (a.hours !== undefined) (body.hours = hoursToDuration(a.hours)), fields.push("hours");
      if (a.spentOn !== undefined) (body.spentOn = a.spentOn), fields.push("spentOn");
      if (a.comment !== undefined) (body.comment = { raw: a.comment }), fields.push("comment");
      if (a.activity !== undefined) (links.activity = { href: api("time_entries/activities", a.activity) }), fields.push("activity");
      if (a.workPackage !== undefined) (links.workPackage = { href: api("work_packages", a.workPackage) }), fields.push("workPackage");
      if (Object.keys(links).length) body._links = links;
      if (!fields.length) return nothing("update_time_entry");
      return mutate("update_time_entry", { time_entry: a.id }, fields, async () => {
        await assertUnchanged(`/time_entries/${a.id}`, a.expectedUpdatedAt, `time entry #${a.id}`);
        return mapTimeEntry(await call({ method: "PATCH", path: `/time_entries/${a.id}`, json: body }));
      });
    },
  );

  // ======================= versions =======================

  const versionStatus = z.enum(["open", "locked", "closed"]);
  // `system` sharing is a global (admin-only) setting and deliberately not offered.
  const versionSharing = z.enum(["none", "descendants", "hierarchy", "tree"]);

  tool(
    "create_version",
    "Create version",
    "Create a version (milestone/sprint) in a project. Needs the 'manage versions' permission there. " +
      "Sharing other than \"none\" exposes the version to other projects and is two-phase (preview + confirm_token).",
    {
      project: projectRef,
      name: nonBlank(60),
      description: text(MAX_DESCRIPTION).optional(),
      startDate: isoDate.optional(),
      endDate: isoDate.optional(),
      status: versionStatus.default("open"),
      sharing: versionSharing.default("none"),
      confirm_token: confirmTokenArg,
    },
    ANN.create,
    (a) => {
      const build = async () => {
        if (a.startDate && a.endDate && a.startDate > a.endDate) throw new ToolInputError("startDate must not be after endDate");
        const pid = await resolveProjectId(op, uid, a.project);
        const body: Hal = { name: a.name, status: a.status, sharing: a.sharing, _links: { definingProject: { href: api("projects", pid) } } };
        if (a.description !== undefined) body.description = { raw: a.description };
        if (a.startDate) body.startDate = a.startDate;
        if (a.endDate) body.endDate = a.endDate;
        return body;
      };
      if (a.sharing === "none") {
        if (a.confirm_token !== undefined) return reject("create_version", new ToolInputError(LOW_IMPACT_TOKEN));
        return mutate("create_version", { project: a.project }, ["version"], async () =>
          mapVersion(await call({ method: "POST", path: "/versions", json: await build() })),
        );
      }
      return twoPhase("create_version", { project: a.project, sharing: a.sharing }, ["version", "sharing"], a, async () => {
        const body = await build();
        return {
          method: "POST",
          path: "/versions",
          body,
          summary: `Create version "${a.name}" in project ${a.project} shared with "${a.sharing}" (visible to other projects).`,
          execute: async () => mapVersion(await call({ method: "POST", path: "/versions", json: body })),
        };
      });
    },
  );

  tool(
    "update_version",
    "Update version",
    "Change name, description, dates, status or sharing of a version. Requires the updatedAt you last read (precondition). " +
      "Changing sharing (visibility to other projects) is two-phase (preview + confirm_token).",
    {
      id: id("Version"),
      expectedUpdatedAt,
      name: nonBlank(60).optional(),
      description: text(MAX_DESCRIPTION).optional(),
      startDate: isoDate.nullable().optional(),
      endDate: isoDate.nullable().optional(),
      status: versionStatus.optional(),
      sharing: versionSharing.optional(),
      confirm_token: confirmTokenArg,
    },
    ANN.update,
    (a) => {
      const body: Hal = {};
      for (const k of ["name", "startDate", "endDate", "status", "sharing"] as const) if (a[k] !== undefined) body[k] = a[k];
      if (a.description !== undefined) body.description = { raw: a.description };
      const fields = Object.keys(body);
      if (!fields.length) return nothing("update_version");
      const check = async () => {
        if (a.startDate && a.endDate && a.startDate > a.endDate) throw new ToolInputError("startDate must not be after endDate");
        return assertUnchanged(`/versions/${a.id}`, a.expectedUpdatedAt, `version #${a.id}`);
      };
      if (a.sharing === undefined) {
        if (a.confirm_token !== undefined) return reject("update_version", new ToolInputError(LOW_IMPACT_TOKEN));
        return mutate("update_version", { version: a.id }, fields, async () => {
          await check();
          return mapVersion(await call({ method: "PATCH", path: `/versions/${a.id}`, json: body }));
        });
      }
      return twoPhase("update_version", { version: a.id }, fields, a, async () => {
        const cur = await check();
        return {
          method: "PATCH",
          path: `/versions/${a.id}`,
          body,
          summary: `Update version #${a.id} "${cur.name ?? ""}", changing sharing from "${String(cur.sharing ?? "?")}" to "${a.sharing}".`,
          details: { currentSharing: cur.sharing ?? null },
          execute: async () => mapVersion(await call({ method: "PATCH", path: `/versions/${a.id}`, json: body })),
        };
      });
    },
  );

  // ======================= project membership (two-phase) =======================

  /** Membership must belong to a project: global (system-role) memberships are administration and out of scope. */
  const projectMembership = async (mid: number, expected: string): Promise<Hal> => {
    const m = await assertUnchanged(`/memberships/${mid}`, expected, `membership #${mid}`);
    if (!m._links?.project?.href) throw new ToolInputError("Refused: global (non-project) memberships are system administration and not supported.");
    return m;
  };
  const memberFacts = (m: Hal) => ({
    project: m._links?.project?.title ?? m._links?.project?.href ?? null,
    principal: m._links?.principal?.title ?? m._links?.principal?.href ?? null,
    currentRoles: (Array.isArray(m._links?.roles) ? m._links.roles : []).map((r: Hal) => r?.title ?? r?.href),
  });

  tool(
    "add_project_member",
    "Add project member",
    "Add a user or group to a project with the given roles. Needs the 'manage members' permission in that project. " +
      "Two-phase: the first call (no confirm_token) only previews and returns a confirm_token; repeat with it after the user approves.",
    {
      project: projectRef,
      principal: id("User or group"),
      principalType: z.enum(["user", "group"]).default("user"),
      roles: roleIds,
      notificationMessage: text(2000).optional(),
      sendNotification: z.boolean().default(true),
      confirm_token: confirmTokenArg,
    },
    ANN.create,
    (a) =>
      twoPhase("add_project_member", { project: a.project, principal: a.principal, roles: a.roles }, ["membership"], a, async () => {
        const pid = await resolveProjectId(op, uid, a.project);
        const body: Hal = {
          _links: {
            project: { href: api("projects", pid) },
            principal: { href: api(a.principalType === "group" ? "groups" : "users", a.principal) },
            roles: a.roles.map((r: number) => ({ href: api("roles", r) })),
          },
          _meta: { sendNotifications: a.sendNotification, ...(a.notificationMessage ? { notificationMessage: { raw: a.notificationMessage } } : {}) },
        };
        return {
          method: "POST",
          path: "/memberships",
          body,
          summary: `Add ${a.principalType} #${a.principal} to project ${a.project} (#${pid}) with role ids ${a.roles.join(", ")}.`,
          execute: async () => mapMembership(await call({ method: "POST", path: "/memberships", json: body })),
        };
      }),
  );

  tool(
    "update_project_member_roles",
    "Change member roles",
    "Replace the roles of a project membership. Requires the updatedAt you last read (precondition). Two-phase (preview, then confirm_token).",
    { membershipId: id("Membership"), expectedUpdatedAt, roles: roleIds, confirm_token: confirmTokenArg },
    ANN.update,
    (a) =>
      twoPhase("update_project_member_roles", { membership: a.membershipId, roles: a.roles }, ["roles"], a, async () => {
        const m = await projectMembership(a.membershipId, a.expectedUpdatedAt);
        const body = { _links: { roles: a.roles.map((r: number) => ({ href: api("roles", r) })) } };
        return {
          method: "PATCH",
          path: `/memberships/${a.membershipId}`,
          body,
          summary: `Replace the roles of membership #${a.membershipId} with role ids ${a.roles.join(", ")}.`,
          details: memberFacts(m),
          execute: async () => mapMembership(await call({ method: "PATCH", path: `/memberships/${a.membershipId}`, json: body })),
        };
      }),
  );

  // ======================= projects (two-phase) =======================

  const projectStatus = z.enum(["on_track", "at_risk", "off_track", "not_started", "finished", "discontinued"]);
  const projectFieldShape = {
    description: text(MAX_DESCRIPTION).optional().describe("Markdown"),
    public: z.boolean().optional().describe("Visible to every logged-in user"),
    parent: projectRef.nullable().optional().describe("Parent project id/identifier, or null for a top-level project"),
    status: projectStatus.nullable().optional().describe("Project status code, or null to clear"),
    statusExplanation: text(MAX_DESCRIPTION).optional(),
  };
  const projectPayload = async (a: Record<string, any>) => {
    const body: Hal = {};
    const links: Hal = {};
    if (a.name !== undefined) body.name = a.name;
    if (a.identifier !== undefined) body.identifier = a.identifier;
    if (a.description !== undefined) body.description = { raw: a.description };
    if (a.public !== undefined) body.public = a.public;
    if (a.statusExplanation !== undefined) body.statusExplanation = { raw: a.statusExplanation };
    if (a.status !== undefined) links.status = { href: a.status === null ? null : api("project_statuses", a.status) };
    if (a.parent !== undefined) links.parent = { href: a.parent === null ? null : api("projects", await resolveProjectId(op, uid, a.parent)) };
    if (Object.keys(links).length) body._links = links;
    return body;
  };
  const projectFields = (a: Record<string, any>) =>
    ["name", "identifier", "description", "public", "parent", "status", "statusExplanation"].filter((k) => a[k] !== undefined);

  tool(
    "create_project",
    "Create project",
    "Create a project (optionally as a subproject). Needs OpenProject's 'create project' (or 'add subproject' on the parent) permission. " +
      "Two-phase: the first call (no confirm_token) only previews; repeat with the returned confirm_token after the user approves. Archiving and deleting projects are not offered here.",
    {
      name: nonBlank(255),
      identifier: z
        .string()
        .regex(/^[a-z][a-z0-9_-]{0,99}$/, "lowercase letters, digits, - and _, starting with a letter")
        .optional()
        .describe("URL identifier; OpenProject derives one from the name when omitted"),
      ...projectFieldShape,
      confirm_token: confirmTokenArg,
    },
    ANN.create,
    (a) =>
      twoPhase("create_project", { parent: a.parent ?? null }, projectFields(a), a, async () => {
        const body = await projectPayload(a);
        return {
          method: "POST",
          path: "/projects",
          body,
          summary: `Create project "${a.name}"${a.identifier ? ` (${a.identifier})` : ""}${a.parent ? ` under ${a.parent}` : " at top level"}${a.public ? ", public" : ""}.`,
          execute: async () => mapProject(await call({ method: "POST", path: "/projects", json: body })),
        };
      }),
  );

  tool(
    "update_project",
    "Update project",
    "Change name, description, visibility, parent or status of a project. Requires the updatedAt you last read from get_project (precondition). Needs 'edit project' permission. " +
      "Two-phase (preview, then confirm_token).",
    { project: projectRef, expectedUpdatedAt, name: nonBlank(255).optional(), ...projectFieldShape, confirm_token: confirmTokenArg },
    ANN.update,
    (a) => {
      const fields = projectFields(a);
      if (!fields.length) return nothing("update_project");
      return twoPhase("update_project", { project: a.project }, fields, a, async () => {
        const pid = await resolveProjectId(op, uid, a.project);
        const cur = await assertUnchanged(`/projects/${pid}`, a.expectedUpdatedAt, `project ${a.project}`);
        const body = await projectPayload(a);
        return {
          method: "PATCH",
          path: `/projects/${pid}`,
          body,
          summary: `Update project ${cur.name ?? a.project} (#${pid}): ${fields.join(", ")}.`,
          details: { currentName: cur.name ?? null, currentIdentifier: cur.identifier ?? null },
          execute: async () => mapProject(await call({ method: "PATCH", path: `/projects/${pid}`, json: body })),
        };
      });
    },
  );

  // ======================= notifications =======================

  tool(
    "set_notification_read",
    "Mark notification read/unread",
    "Mark one of your own in-app notifications as read (read=true) or unread (read=false). Reversible.",
    { notificationId: id("Notification"), read: z.boolean().default(true) },
    { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: true },
    (a) =>
      mutate("set_notification_read", { notification: a.notificationId }, ["readIAN"], async () => {
        await call({ method: "POST", path: `/notifications/${a.notificationId}/${a.read ? "read_ian" : "unread_ian"}` });
        return { notificationId: a.notificationId, read: a.read };
      }),
  );

  // ======================= generic API v3 (allowlisted escape hatch) =======================

  if (cfg.enableGenericApiTools) registerGenericWriteTool(server, d, mutate, twoPhase);

  // ======================= irreversible (opt-in, two-phase) =======================

  if (!cfg.enableDestructiveTools) return;


  tool(
    "delete_work_package",
    "Delete work package (irreversible)",
    "Permanently delete a work package and its children, journals and attachments. Requires its current lockVersion." + TWO_PHASE,
    { id: id("Work package"), lockVersion, confirm_token: confirmTokenArg },
    ANN.remove,
    (a) =>
      twoPhase("delete_work_package", { work_package: a.id }, ["delete"], a, async () => {
        const cur = await get(`/work_packages/${a.id}`);
        if (cur.lockVersion !== a.lockVersion) {
          throw new UpstreamConflictError(`Conflict: work package #${a.id} changed since you read it (lockVersion). Re-read it and preview again.`);
        }
        return {
          method: "DELETE",
          path: `/work_packages/${a.id}`,
          summary: `Permanently delete work package #${a.id} "${cur.subject ?? ""}" including its children, journals and attachments.`,
          details: { project: cur._links?.project?.title ?? null, subject: cur.subject ?? null },
          execute: async () => {
            await call({ method: "DELETE", path: `/work_packages/${a.id}` });
            return { workPackageDeleted: a.id };
          },
        };
      }),
  );

  tool(
    "delete_attachment",
    "Delete attachment (irreversible)",
    "Permanently delete an attachment." + TWO_PHASE,
    { attachmentId: id("Attachment"), confirm_token: confirmTokenArg },
    ANN.remove,
    (a) =>
      twoPhase("delete_attachment", { attachment: a.attachmentId }, ["delete"], a, async () => {
        const cur = await get(`/attachments/${a.attachmentId}`);
        return {
          method: "DELETE",
          path: `/attachments/${a.attachmentId}`,
          summary: `Permanently delete attachment #${a.attachmentId} "${cur.fileName ?? ""}".`,
          execute: async () => {
            await call({ method: "DELETE", path: `/attachments/${a.attachmentId}` });
            return { attachmentDeleted: a.attachmentId };
          },
        };
      }),
  );

  tool(
    "delete_time_entry",
    "Delete time entry (irreversible)",
    "Delete a time entry. Requires the updatedAt you last read." + TWO_PHASE,
    { id: id("Time entry"), expectedUpdatedAt, confirm_token: confirmTokenArg },
    ANN.remove,
    (a) =>
      twoPhase("delete_time_entry", { time_entry: a.id }, ["delete"], a, async () => {
        await assertUnchanged(`/time_entries/${a.id}`, a.expectedUpdatedAt, `time entry #${a.id}`);
        return {
          method: "DELETE",
          path: `/time_entries/${a.id}`,
          summary: `Delete time entry #${a.id}.`,
          execute: async () => {
            await call({ method: "DELETE", path: `/time_entries/${a.id}` });
            return { timeEntryDeleted: a.id };
          },
        };
      }),
  );

  tool(
    "delete_version",
    "Delete version (irreversible)",
    "Delete a version (OpenProject refuses while work packages use it). Requires the updatedAt you last read." + TWO_PHASE,
    { id: id("Version"), expectedUpdatedAt, confirm_token: confirmTokenArg },
    ANN.remove,
    (a) =>
      twoPhase("delete_version", { version: a.id }, ["delete"], a, async () => {
        const cur = await assertUnchanged(`/versions/${a.id}`, a.expectedUpdatedAt, `version #${a.id}`);
        return {
          method: "DELETE",
          path: `/versions/${a.id}`,
          summary: `Delete version #${a.id} "${cur.name ?? ""}".`,
          execute: async () => {
            await call({ method: "DELETE", path: `/versions/${a.id}` });
            return { versionDeleted: a.id };
          },
        };
      }),
  );

  tool(
    "remove_project_member",
    "Remove project member (irreversible)",
    "Remove a membership from a project. You cannot remove your own membership here. Requires the updatedAt you last read." + TWO_PHASE,
    { membershipId: id("Membership"), expectedUpdatedAt, confirm_token: confirmTokenArg },
    ANN.remove,
    (a) =>
      twoPhase("remove_project_member", { membership: a.membershipId }, ["delete"], a, async () => {
        const m = await projectMembership(a.membershipId, a.expectedUpdatedAt);
        const principal = String(m._links?.principal?.href ?? "");
        if (principal === api("users", uid)) throw new ToolInputError("Refused: removing your own project membership is not supported via MCP.");
        return {
          method: "DELETE",
          path: `/memberships/${a.membershipId}`,
          summary: `Remove membership #${a.membershipId} from its project.`,
          details: memberFacts(m),
          execute: async () => {
            await call({ method: "DELETE", path: `/memberships/${a.membershipId}` });
            return { membershipRemoved: a.membershipId };
          },
        };
      }),
  );
}
