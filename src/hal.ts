import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import type { Logger } from "./log.js";
import { UpstreamApiError, UpstreamAuthError } from "./openproject.js";

/** Shared HAL mapping helpers and tool plumbing for read and write tools. */

export type Hal = Record<string, any>;

export const linkTitle = (o: Hal, k: string): string | null => o?._links?.[k]?.title ?? null;
export const hrefId = (href: unknown): string | null => {
  if (typeof href !== "string") return null;
  const m = href.match(/\/([^/]+)$/);
  return m ? decodeURIComponent(m[1]!) : null;
};
export const linkId = (o: Hal, k: string): string | null => hrefId(o?._links?.[k]?.href);
const numId = (o: Hal, k: string): number | null => {
  const id = linkId(o, k);
  return id !== null && /^\d+$/.test(id) ? Number(id) : null;
};
/** `{id, name}` for a HAL link, or null when the link is absent/empty. */
export const linkRef = (o: Hal, k: string) => {
  const l = o?._links?.[k];
  if (!l?.href) return null;
  return { id: numId(o, k) ?? linkId(o, k), name: l.title ?? null };
};
export const formattable = (v: Hal | undefined | null) => (v && typeof v === "object" ? (v.raw ?? null) : null);

/** ISO 8601 duration (PT1H30M, P1DT2H, PT1.5H) to decimal hours; null when absent/unparseable. */
export function durationToHours(d: unknown): number | null {
  if (typeof d !== "string") return null;
  const m = /^P(?:(\d+(?:\.\d+)?)D)?(?:T(?:(\d+(?:\.\d+)?)H)?(?:(\d+(?:\.\d+)?)M)?(?:(\d+(?:\.\d+)?)S)?)?$/.exec(d);
  if (!m) return null;
  const [, days, h, mi, se] = m;
  const hours = Number(days ?? 0) * 24 + Number(h ?? 0) + Number(mi ?? 0) / 60 + Number(se ?? 0) / 3600;
  return Math.round(hours * 100) / 100;
}

/** Decimal hours to an ISO 8601 duration rounded to whole minutes (e.g. 1.5 -> PT1H30M). */
export function hoursToDuration(hours: number): string {
  const total = Math.round(hours * 60);
  return `PT${Math.floor(total / 60)}H${total % 60}M`;
}

export function mapUser(u: Hal) {
  return {
    id: u.id,
    login: u.login ?? null,
    name: u.name ?? null,
    firstName: u.firstName ?? null,
    lastName: u.lastName ?? null,
    email: u.email ?? null,
    admin: u.admin ?? null,
    status: u.status ?? null,
    language: u.language ?? null,
  };
}

export function mapProject(p: Hal) {
  return {
    id: p.id,
    identifier: p.identifier,
    name: p.name,
    active: p.active ?? null,
    public: p.public ?? null,
    status: linkTitle(p, "status") ?? p.status ?? null,
    parent: linkTitle(p, "parent"),
    description: formattable(p.description),
    createdAt: p.createdAt ?? null,
    updatedAt: p.updatedAt ?? null,
  };
}

export function mapWorkPackage(w: Hal, withDescription = false) {
  return {
    id: w.id,
    lockVersion: w.lockVersion ?? null,
    subject: w.subject,
    type: linkTitle(w, "type"),
    typeId: numId(w, "type"),
    status: linkTitle(w, "status"),
    statusId: numId(w, "status"),
    priority: linkTitle(w, "priority"),
    priorityId: numId(w, "priority"),
    project: linkTitle(w, "project"),
    projectId: linkId(w, "project"),
    assignee: linkTitle(w, "assignee"),
    assigneeId: numId(w, "assignee"),
    responsible: linkTitle(w, "responsible"),
    responsibleId: numId(w, "responsible"),
    author: linkTitle(w, "author"),
    version: linkTitle(w, "version"),
    versionId: numId(w, "version"),
    category: linkTitle(w, "category"),
    categoryId: numId(w, "category"),
    parent: w._links?.parent?.href ? { id: linkId(w, "parent"), title: linkTitle(w, "parent") } : null,
    startDate: w.startDate ?? null,
    dueDate: w.dueDate ?? null,
    percentageDone: w.percentageDone ?? null,
    estimatedTime: w.estimatedTime ?? null,
    estimatedHours: durationToHours(w.estimatedTime),
    createdAt: w.createdAt ?? null,
    updatedAt: w.updatedAt ?? null,
    ...(withDescription ? { description: formattable(w.description) } : {}),
  };
}

export function mapActivity(a: Hal) {
  return {
    id: a.id,
    type: a._type,
    user: linkTitle(a, "user"),
    userId: numId(a, "user"),
    version: a.version ?? null,
    createdAt: a.createdAt ?? null,
    comment: formattable(a.comment),
    details: Array.isArray(a.details) ? a.details.map((d: Hal) => d?.raw).filter(Boolean) : [],
  };
}

export const mapNamed = (x: Hal) => ({ id: x.id, name: x.name ?? null });

export function mapStatus(s: Hal) {
  return { id: s.id, name: s.name, isClosed: s.isClosed ?? null, isDefault: s.isDefault ?? null, position: s.position ?? null };
}

export function mapType(t: Hal) {
  return { id: t.id, name: t.name, isMilestone: t.isMilestone ?? null, isDefault: t.isDefault ?? null, position: t.position ?? null };
}

export function mapPriority(p: Hal) {
  return { id: p.id, name: p.name, isDefault: p.isDefault ?? null, isActive: p.isActive ?? null, position: p.position ?? null };
}

export function mapVersion(v: Hal) {
  return {
    id: v.id,
    name: v.name,
    description: formattable(v.description),
    status: v.status ?? null,
    sharing: v.sharing ?? null,
    startDate: v.startDate ?? null,
    endDate: v.endDate ?? null,
    definingProject: linkRef(v, "definingProject"),
    createdAt: v.createdAt ?? null,
    updatedAt: v.updatedAt ?? null,
  };
}

export function mapCategory(c: Hal) {
  return { id: c.id, name: c.name, defaultAssignee: linkRef(c, "defaultAssignee") };
}

export function mapPrincipal(p: Hal) {
  return { id: p.id, name: p.name ?? null, type: p._type ?? null, login: p.login ?? null };
}

export function mapMembership(m: Hal) {
  const roles = Array.isArray(m._links?.roles) ? (m._links.roles as Hal[]).map((r) => ({ id: Number(hrefId(r.href)), name: r.title ?? null })) : [];
  return {
    id: m.id,
    project: linkRef(m, "project"),
    principal: linkRef(m, "principal"),
    roles,
    createdAt: m.createdAt ?? null,
    updatedAt: m.updatedAt ?? null,
  };
}

export function mapRelation(r: Hal) {
  return {
    id: r.id,
    type: r.type ?? null,
    reverseType: r.reverseType ?? null,
    description: r.description ?? null,
    lag: r.lag ?? r.delay ?? null,
    from: linkRef(r, "from"),
    to: linkRef(r, "to"),
  };
}

/**
 * Attachment metadata. Download locations are deliberately omitted: with remote storage they are
 * pre-signed URLs (bearer-like secrets) and this service never fetches attachment content.
 */
export function mapAttachment(a: Hal) {
  return {
    id: a.id,
    fileName: a.fileName ?? a.title ?? null,
    fileSize: a.fileSize ?? null,
    contentType: a.contentType ?? null,
    description: formattable(a.description),
    status: a.status ?? null,
    author: linkRef(a, "author"),
    container: linkRef(a, "container"),
    createdAt: a.createdAt ?? null,
  };
}

export function mapTimeEntry(t: Hal) {
  return {
    id: t.id,
    hours: durationToHours(t.hours),
    hoursIso: t.hours ?? null,
    spentOn: t.spentOn ?? null,
    comment: formattable(t.comment),
    ongoing: t.ongoing ?? null,
    project: linkRef(t, "project"),
    workPackage: linkRef(t, "workPackage") ?? linkRef(t, "entity"),
    user: linkRef(t, "user"),
    activity: linkRef(t, "activity"),
    createdAt: t.createdAt ?? null,
    updatedAt: t.updatedAt ?? null,
  };
}

export function mapNotification(n: Hal) {
  return {
    id: n.id,
    reason: n.reason ?? null,
    read: n.readIAN ?? null,
    createdAt: n.createdAt ?? null,
    updatedAt: n.updatedAt ?? null,
    project: linkRef(n, "project"),
    actor: linkRef(n, "actor"),
    resource: linkRef(n, "resource"),
    resourceType: typeof n._links?.resource?.href === "string" ? (n._links.resource.href.split("/").at(-2) ?? null) : null,
  };
}

export function page(c: Hal, items: unknown[]) {
  return { total: c.total ?? null, count: c.count ?? items.length, pageSize: c.pageSize ?? null, offset: c.offset ?? null, items };
}

export const elements = (c: Hal | null | undefined): Hal[] => (Array.isArray(c?._embedded?.elements) ? c._embedded.elements : []);

export function ok(data: unknown): CallToolResult {
  return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }], structuredContent: data as Record<string, unknown> };
}

export function fail(message: string): CallToolResult {
  return { content: [{ type: "text", text: message }], isError: true };
}

/** Caller-facing validation/precondition error raised by tool code before or instead of calling upstream. */
export class ToolInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ToolInputError";
  }
}

// ---------- shared argument schemas ----------

export const projectRef = z
  .string()
  .regex(/^[A-Za-z0-9_-]{1,100}$/, "project id (numeric) or identifier")
  .describe("Project numeric id or identifier (slug)");
export const id = (what: string) => z.number().int().min(1).max(2_147_483_647).describe(`${what} id`);
export const pageArgs = {
  page: z.number().int().min(1).max(10000).default(1).describe("1-based page number"),
  pageSize: z.number().int().min(1).max(100).default(25).describe("Items per page (max 100)"),
};
export const isoDate = z
  .string()
  .regex(/^\d{4}-\d{2}-\d{2}$/, "date must be YYYY-MM-DD")
  .refine((d) => {
    const t = new Date(d + "T00:00:00Z");
    return !Number.isNaN(t.getTime()) && t.toISOString().startsWith(d);
  }, "invalid calendar date");

/** Wraps a tool body: maps upstream/auth/validation errors to tool errors without leaking internals. */
export function makeRunner(log: Logger, userId: string) {
  return async (tool: string, fn: () => Promise<unknown>): Promise<CallToolResult> => {
    try {
      return ok(await fn());
    } catch (e) {
      if (e instanceof UpstreamAuthError) {
        log.warn("tool upstream auth failure", { tool, user_id: userId });
        return fail("OpenProject authorization has expired or was revoked. Please re-authorize this MCP connection.");
      }
      if (e instanceof UpstreamApiError || e instanceof ToolInputError) return fail(e.message);
      log.error("tool failed", { tool, user_id: userId, err: (e as Error).name });
      return fail("Unexpected error while calling OpenProject.");
    }
  };
}
export type Runner = ReturnType<typeof makeRunner>;
