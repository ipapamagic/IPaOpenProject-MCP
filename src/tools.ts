import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { z } from "zod";
import type { Logger } from "./log.js";
import { OpenProjectClient, UpstreamApiError, UpstreamAuthError } from "./openproject.js";

export const SERVER_INFO = { name: "openproject-mcp", version: "0.1.0" };

/** Every tool in this release is read-only. Write tools are intentionally absent. */
const READ_ONLY = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true } as const;

type Hal = Record<string, any>;

const linkTitle = (o: Hal, k: string): string | null => o?._links?.[k]?.title ?? null;
const linkId = (o: Hal, k: string): string | null => {
  const href: unknown = o?._links?.[k]?.href;
  if (typeof href !== "string") return null;
  const m = href.match(/\/([^/]+)$/);
  return m ? decodeURIComponent(m[1]!) : null;
};
const formattable = (v: Hal | undefined | null) => (v && typeof v === "object" ? (v.raw ?? null) : null);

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
    subject: w.subject,
    type: linkTitle(w, "type"),
    status: linkTitle(w, "status"),
    priority: linkTitle(w, "priority"),
    project: linkTitle(w, "project"),
    projectId: linkId(w, "project"),
    assignee: linkTitle(w, "assignee"),
    responsible: linkTitle(w, "responsible"),
    author: linkTitle(w, "author"),
    version: linkTitle(w, "version"),
    parent: w._links?.parent?.href ? { id: linkId(w, "parent"), title: linkTitle(w, "parent") } : null,
    startDate: w.startDate ?? null,
    dueDate: w.dueDate ?? null,
    percentageDone: w.percentageDone ?? null,
    estimatedTime: w.estimatedTime ?? null,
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
    createdAt: a.createdAt ?? null,
    comment: formattable(a.comment),
    details: Array.isArray(a.details) ? a.details.map((d: Hal) => d?.raw).filter(Boolean) : [],
  };
}

function page(c: Hal, items: unknown[]) {
  return { total: c.total ?? null, count: c.count ?? items.length, pageSize: c.pageSize ?? null, offset: c.offset ?? null, items };
}

function ok(data: unknown): CallToolResult {
  return { content: [{ type: "text", text: JSON.stringify(data, null, 2) }], structuredContent: data as Record<string, unknown> };
}

function fail(message: string): CallToolResult {
  return { content: [{ type: "text", text: message }], isError: true };
}

const projectRef = z
  .string()
  .regex(/^[A-Za-z0-9_-]{1,100}$/, "project id (numeric) or identifier")
  .describe("Project numeric id or identifier (slug)");
const pageArgs = {
  page: z.number().int().min(1).max(10000).default(1).describe("1-based page number"),
  pageSize: z.number().int().min(1).max(100).default(25).describe("Items per page (max 100)"),
};

export function buildMcpServer(op: OpenProjectClient, userId: string, log: Logger): McpServer {
  const server = new McpServer(SERVER_INFO, {
    capabilities: { tools: {} },
    instructions:
      "Read-only access to OpenProject (API v3) as the authorized user. Use list_projects to discover projects and search_work_packages to find work packages. No tool can modify data.",
  });

  const run = async (tool: string, fn: () => Promise<unknown>): Promise<CallToolResult> => {
    try {
      return ok(await fn());
    } catch (e) {
      if (e instanceof UpstreamAuthError) {
        log.warn("tool upstream auth failure", { tool, user_id: userId });
        return fail("OpenProject authorization has expired or was revoked. Please re-authorize this MCP connection.");
      }
      if (e instanceof UpstreamApiError) return fail(e.message);
      log.error("tool failed", { tool, user_id: userId, err: (e as Error).message });
      return fail("Unexpected error while calling OpenProject.");
    }
  };

  server.registerTool(
    "get_current_user",
    { title: "Current OpenProject user", description: "Return the OpenProject user this MCP connection acts as.", inputSchema: {}, annotations: READ_ONLY },
    () => run("get_current_user", async () => mapUser((await op.get(userId, "/users/me")) as Hal)),
  );

  server.registerTool(
    "list_projects",
    {
      title: "List projects",
      description: "List OpenProject projects visible to the current user. Optionally filter by name/identifier text.",
      inputSchema: {
        search: z.string().max(200).optional().describe("Substring matched against project name or identifier"),
        includeArchived: z.boolean().default(false).describe("Include archived (inactive) projects"),
        ...pageArgs,
      },
      annotations: READ_ONLY,
    },
    ({ search, includeArchived, page: pg, pageSize }) =>
      run("list_projects", async () => {
        const filters: Hal[] = [];
        if (!includeArchived) filters.push({ active: { operator: "=", values: ["t"] } });
        if (search) filters.push({ name_and_identifier: { operator: "~", values: [search] } });
        const c = (await op.get(userId, "/projects", {
          filters: JSON.stringify(filters),
          offset: String(pg),
          pageSize: String(pageSize),
          sortBy: JSON.stringify([["name", "asc"]]),
        })) as Hal;
        return page(c, (c._embedded?.elements ?? []).map(mapProject));
      }),
  );

  server.registerTool(
    "get_project",
    {
      title: "Get project",
      description: "Get one OpenProject project by numeric id or identifier.",
      inputSchema: { project: projectRef },
      annotations: READ_ONLY,
    },
    ({ project }) => run("get_project", async () => mapProject((await op.get(userId, `/projects/${encodeURIComponent(project)}`)) as Hal)),
  );

  server.registerTool(
    "search_work_packages",
    {
      title: "Search work packages",
      description:
        "Search OpenProject work packages (tasks, bugs, features...). Filter by project, status (open/closed/all), assignee, and text in subject or id. Sorted by last update, newest first.",
      inputSchema: {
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
      annotations: READ_ONLY,
    },
    (a) =>
      run("search_work_packages", async () => {
        const filters: Hal[] = [];
        if (a.status === "open") filters.push({ status: { operator: "o", values: [] } });
        if (a.status === "closed") filters.push({ status: { operator: "c", values: [] } });
        if (a.assignee) filters.push({ assignee: { operator: "=", values: [a.assignee] } });
        if (a.query) filters.push({ subjectOrId: { operator: "**", values: [a.query] } });
        const path = a.project ? `/projects/${encodeURIComponent(a.project)}/work_packages` : "/work_packages";
        const c = (await op.get(userId, path, {
          filters: JSON.stringify(filters),
          offset: String(a.page),
          pageSize: String(a.pageSize),
          sortBy: JSON.stringify([[a.sortBy, a.sortDirection]]),
        })) as Hal;
        return page(c, (c._embedded?.elements ?? []).map((w: Hal) => mapWorkPackage(w)));
      }),
  );

  server.registerTool(
    "get_work_package",
    {
      title: "Get work package",
      description: "Get one work package by id, including its description.",
      inputSchema: { id: z.number().int().min(1).describe("Work package id") },
      annotations: READ_ONLY,
    },
    ({ id }) => run("get_work_package", async () => mapWorkPackage((await op.get(userId, `/work_packages/${id}`)) as Hal, true)),
  );

  server.registerTool(
    "list_work_package_activities",
    {
      title: "List work package activities",
      description: "List the activity journal (comments and field changes) of a work package, oldest first.",
      inputSchema: { id: z.number().int().min(1).describe("Work package id") },
      annotations: READ_ONLY,
    },
    ({ id }) =>
      run("list_work_package_activities", async () => {
        const c = (await op.get(userId, `/work_packages/${id}/activities`)) as Hal;
        return page(c, (c._embedded?.elements ?? []).map(mapActivity));
      }),
  );

  return server;
}
