import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { Config } from "./config.js";
import {
  elements,
  type Hal,
  id,
  isoDate,
  makeRunner,
  mapActivity,
  mapAttachment,
  mapCategory,
  mapMembership,
  mapNotification,
  mapNamed,
  mapPrincipal,
  mapPriority,
  mapProject,
  mapRelation,
  mapStatus,
  mapTimeEntry,
  mapType,
  mapUser,
  mapVersion,
  mapWorkPackage,
  page,
  pageArgs,
  projectRef,
} from "./hal.js";
import { registerGenericReadTool } from "./api-tools.js";
import type { ConfirmTokenStore } from "./confirm.js";
import type { Logger } from "./log.js";
import { hasScope, WRITE_SCOPE } from "./oauth.js";
import type { OpenProjectClient } from "./openproject.js";
import { registerWriteTools, resolveProjectId, type WriteGuard } from "./write-tools.js";

export { mapActivity, mapProject, mapUser, mapWorkPackage } from "./hal.js";

export const SERVER_INFO = { name: "openproject-mcp", version: "0.4.0" };

/** Read tools only ever issue GET requests upstream. */
const READ_ONLY = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true } as const;

export interface McpContext {
  /** OpenProject user id the MCP token was issued for. */
  userId: string;
  clientId: string;
  /** Canonical granted MCP scope string. */
  scope: string;
}

export interface BuildOptions {
  cfg: Config;
  writeGuard: WriteGuard;
  confirms: ConfirmTokenStore;
}

export function writeToolsEnabled(cfg: Config, scope: string): boolean {
  return cfg.enableWriteTools && hasScope(scope, WRITE_SCOPE);
}

export function buildMcpServer(op: OpenProjectClient, ctx: McpContext, log: Logger, opts: BuildOptions): McpServer {
  const { userId } = ctx;
  const canWrite = writeToolsEnabled(opts.cfg, ctx.scope);
  const server = new McpServer(SERVER_INFO, {
    capabilities: { tools: {} },
    instructions: canWrite
      ? "Access to OpenProject (API v3) as the authorized user; OpenProject enforces that user's permissions. " +
        "Discover with list_projects / search_work_packages, and ids with list_statuses, list_types, list_priorities, " +
        "list_project_versions, list_project_categories, list_available_assignees, get_work_package_allowed_values. " +
        "Every work package change needs the current lockVersion from get_work_package; on a conflict error re-read and retry. " +
        (opts.cfg.enableGenericApiTools ? "For allowlisted project/work-package endpoints without a dedicated tool use openproject_api_get / openproject_api_write (API v3 paths). " : "") +
        "High-impact changes (projects, memberships, deletes, bulk changes) run in two phases: a first call without confirm_token only previews and returns a server-issued confirm_token; " +
        "show the preview to the user and repeat the identical call with that confirm_token only after the user explicitly approves. Never invent a confirm_token. " +
        "Only call mutation tools when the user asked for that change."
      : "Read-only access to OpenProject (API v3) as the authorized user. Use list_projects to discover projects and search_work_packages to find work packages. No tool can modify data (re-authorize with the openproject:write scope to enable changes).",
  });

  const run = makeRunner(log, userId);
  const reg = (name: string, title: string, description: string, inputSchema: z.ZodRawShape, fn: (a: any) => Promise<unknown>) =>
    server.registerTool(name, { title, description, inputSchema, annotations: READ_ONLY }, (a: any) => run(name, () => fn(a)));
  const get = (path: string, query?: Record<string, string | undefined>) => op.get(userId, path, query) as Promise<Hal>;
  const listQuery = (filters: Hal[], pg: number, pageSize: number, sortBy?: unknown) => ({
    filters: JSON.stringify(filters),
    offset: String(pg),
    pageSize: String(pageSize),
    ...(sortBy ? { sortBy: JSON.stringify(sortBy) } : {}),
  });
  const pj = (p: string) => `/projects/${encodeURIComponent(p)}`;

  reg("get_current_user", "Current OpenProject user", "Return the OpenProject user this MCP connection acts as.", {}, async () =>
    mapUser(await get("/users/me")),
  );

  reg(
    "list_projects",
    "List projects",
    "List OpenProject projects visible to the current user. Optionally filter by name/identifier text.",
    {
      search: z.string().max(200).optional().describe("Substring matched against project name or identifier"),
      includeArchived: z.boolean().default(false).describe("Include archived (inactive) projects"),
      ...pageArgs,
    },
    async ({ search, includeArchived, page: pg, pageSize }) => {
      const filters: Hal[] = [];
      if (!includeArchived) filters.push({ active: { operator: "=", values: ["t"] } });
      if (search) filters.push({ name_and_identifier: { operator: "~", values: [search] } });
      const c = await get("/projects", listQuery(filters, pg, pageSize, [["name", "asc"]]));
      return page(c, elements(c).map(mapProject));
    },
  );

  reg("get_project", "Get project", "Get one OpenProject project by numeric id or identifier.", { project: projectRef }, async ({ project }) =>
    mapProject(await get(pj(project))),
  );

  reg(
    "search_work_packages",
    "Search work packages",
    "Search OpenProject work packages (tasks, bugs, features...). Filter by project, status (open/closed/all), assignee, and text in subject or id. Sorted by last update, newest first.",
    {
      project: projectRef.optional().describe("Limit to this project (id or identifier); includes subprojects"),
      query: z.string().max(200).optional().describe("Text matched against subject or work package id"),
      status: z.enum(["open", "closed", "all"]).default("open"),
      assignee: z
        .string()
        .regex(/^(me|\d{1,12})$/)
        .optional()
        .describe('"me" for the current user, or a numeric user id'),
      sortBy: z.enum(["updatedAt", "createdAt", "dueDate", "priority", "id"]).default("updatedAt"),
      sortDirection: z.enum(["asc", "desc"]).default("desc"),
      ...pageArgs,
    },
    async (a) => {
      const filters: Hal[] = [];
      if (a.status === "open") filters.push({ status: { operator: "o", values: [] } });
      if (a.status === "closed") filters.push({ status: { operator: "c", values: [] } });
      if (a.assignee) filters.push({ assignee: { operator: "=", values: [a.assignee] } });
      if (a.query) filters.push({ subjectOrId: { operator: "**", values: [a.query] } });
      const path = a.project ? `${pj(a.project)}/work_packages` : "/work_packages";
      const c = await get(path, listQuery(filters, a.page, a.pageSize, [[a.sortBy, a.sortDirection]]));
      return page(c, elements(c).map((w) => mapWorkPackage(w)));
    },
  );

  reg(
    "get_work_package",
    "Get work package",
    "Get one work package by id, including its description, ids of its status/type/priority/assignee/version/category, and its lockVersion (needed for any change).",
    { id: id("Work package") },
    async ({ id: wp }) => mapWorkPackage(await get(`/work_packages/${wp}`), true),
  );

  reg(
    "list_work_package_activities",
    "List work package activities",
    "List the activity journal (comments and field changes) of a work package, oldest first.",
    { id: id("Work package") },
    async ({ id: wp }) => {
      const c = await get(`/work_packages/${wp}/activities`);
      return page(c, elements(c).map(mapActivity));
    },
  );

  reg(
    "list_work_package_watchers",
    "List work package watchers",
    "List users watching a work package.",
    { id: id("Work package") },
    async ({ id: wp }) => {
      const c = await get(`/work_packages/${wp}/watchers`);
      return page(c, elements(c).map(mapPrincipal));
    },
  );

  reg(
    "list_work_package_relations",
    "List work package relations",
    "List relations (relates, blocks, precedes, duplicates, ...) involving a work package.",
    { id: id("Work package") },
    async ({ id: wp }) => {
      const c = await get("/relations", { filters: JSON.stringify([{ involved: { operator: "=", values: [String(wp)] } }]), pageSize: "100" });
      return page(c, elements(c).map(mapRelation));
    },
  );

  reg(
    "list_work_package_attachments",
    "List work package attachments",
    "List attachment metadata (name, size, type, author) of a work package. File contents are not downloaded.",
    { id: id("Work package") },
    async ({ id: wp }) => {
      const c = await get(`/work_packages/${wp}/attachments`);
      return page(c, elements(c).map(mapAttachment));
    },
  );

  reg("list_statuses", "List statuses", "List all work package statuses (id, name, closed flag).", {}, async () => {
    const c = await get("/statuses");
    return page(c, elements(c).map(mapStatus));
  });

  reg("list_priorities", "List priorities", "List all work package priorities.", {}, async () => {
    const c = await get("/priorities");
    return page(c, elements(c).map(mapPriority));
  });

  reg(
    "list_types",
    "List types",
    "List work package types; with a project, only the types enabled in that project.",
    { project: projectRef.optional() },
    async ({ project }) => {
      const c = await get(project ? `${pj(project)}/types` : "/types");
      return page(c, elements(c).map(mapType));
    },
  );

  reg("list_project_versions", "List project versions", "List versions (milestones/sprints) available in a project.", { project: projectRef }, async ({ project }) => {
    const c = await get(`${pj(project)}/versions`);
    return page(c, elements(c).map(mapVersion));
  });

  reg("list_project_categories", "List project categories", "List work package categories of a project.", { project: projectRef }, async ({ project }) => {
    const c = await get(`${pj(project)}/categories`);
    return page(c, elements(c).map(mapCategory));
  });

  reg(
    "list_available_assignees",
    "List available assignees",
    "List principals that can be assigned to work packages in a project.",
    { project: projectRef },
    async ({ project }) => {
      const c = await get(`${pj(project)}/available_assignees`);
      return page(c, elements(c).map(mapPrincipal));
    },
  );

  reg(
    "search_principals",
    "Search users and groups",
    "Search users/groups visible to you by name, optionally only members of a project.",
    {
      query: z.string().min(1).max(100).optional().describe("Name/login/email substring"),
      project: projectRef.optional().describe("Only members of this project"),
      ...pageArgs,
    },
    async ({ query, project, page: pg, pageSize }) => {
      const filters: Hal[] = [{ status: { operator: "=", values: ["1"] } }];
      if (query) filters.push({ any_name_attribute: { operator: "~", values: [query] } });
      if (project) filters.push({ member: { operator: "=", values: [String(await resolveProjectId(op, userId, project))] } });
      const c = await get("/principals", listQuery(filters, pg, pageSize));
      return page(c, elements(c).map(mapPrincipal));
    },
  );

  reg(
    "list_project_members",
    "List project members",
    "List memberships (principal + roles) of a project.",
    { project: projectRef, ...pageArgs },
    async ({ project, page: pg, pageSize }) => {
      const pid = await resolveProjectId(op, userId, project);
      const c = await get("/memberships", listQuery([{ project: { operator: "=", values: [String(pid)] } }], pg, pageSize));
      return page(c, elements(c).map(mapMembership));
    },
  );

  reg("list_roles", "List roles", "List roles that can be given to project members.", {}, async () => {
    const c = await get("/roles");
    return page(c, elements(c).map(mapNamed));
  });

  reg(
    "list_time_entries",
    "List time entries",
    "List logged time, filtered by project, work package, user and date range. Newest first.",
    {
      project: projectRef.optional(),
      workPackage: id("Work package").optional(),
      user: z
        .string()
        .regex(/^(me|\d{1,12})$/)
        .optional()
        .describe('"me" or a numeric user id'),
      from: isoDate.optional().describe("Spent on or after (YYYY-MM-DD)"),
      to: isoDate.optional().describe("Spent on or before (YYYY-MM-DD)"),
      ...pageArgs,
    },
    async (a) => {
      const filters: Hal[] = [];
      if (a.project) filters.push({ project: { operator: "=", values: [String(await resolveProjectId(op, userId, a.project))] } });
      if (a.workPackage) filters.push({ work_package: { operator: "=", values: [String(a.workPackage)] } });
      if (a.user) filters.push({ user: { operator: "=", values: [a.user === "me" ? userId : a.user] } });
      if (a.from || a.to) filters.push({ spent_on: { operator: "<>d", values: [a.from ?? "", a.to ?? ""] } });
      const c = await get("/time_entries", listQuery(filters, a.page, a.pageSize, [["spent_on", "desc"]]));
      return page(c, elements(c).map(mapTimeEntry));
    },
  );

  reg(
    "list_notifications",
    "List my notifications",
    "List your OpenProject in-app notifications (mentions, assignments, watched changes), newest first.",
    { unreadOnly: z.boolean().default(true), project: projectRef.optional(), ...pageArgs },
    async ({ unreadOnly, project, page: pg, pageSize }) => {
      const filters: Hal[] = [];
      if (unreadOnly) filters.push({ readIAN: { operator: "=", values: ["f"] } });
      if (project) filters.push({ project: { operator: "=", values: [String(await resolveProjectId(op, userId, project))] } });
      const c = await get("/notifications", listQuery(filters, pg, pageSize, [["id", "desc"]]));
      return page(c, elements(c).map(mapNotification));
    },
  );

  if (opts.cfg.enableGenericApiTools) registerGenericReadTool(server, { op, userId, run });

  if (canWrite) registerWriteTools(server, { op, ctx, log, cfg: opts.cfg, guard: opts.writeGuard, confirms: opts.confirms, run });

  return server;
}
