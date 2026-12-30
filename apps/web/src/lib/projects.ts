import { api, ApiError, unwrap } from "@/lib/api/client";
import type { components } from "@/lib/api/schema";

export type Project = components["schemas"]["ProjectsSummary"];

export type CreateProjectInput = {
  workspaceId: string;
  name: string;
  slug: string;
  description: string;
};

export type UpdateProjectInput = CreateProjectInput & {
  projectId: string;
};

export type ProjectLifecycleInput = {
  workspaceId: string;
  projectId: string;
};

export type DeleteProjectInput = ProjectLifecycleInput & {
  confirmationSlug: string;
};

export type DeleteProjectResult = {
  workspaceId: string;
  projectId: string;
};

export function projectQueryKey(userId: string | undefined, workspaceId: string | undefined) {
  return ["swellfin", "projects", userId, workspaceId] as const;
}

export function projectListQueryKey(
  userId: string | undefined,
  workspaceId: string | undefined,
  archived = false,
) {
  const key = projectQueryKey(userId, workspaceId);

  return archived ? ([...key, "archived"] as const) : key;
}

export function projectDetailQueryKey(
  userId: string | undefined,
  workspaceId: string | undefined,
  projectId: string | undefined,
) {
  return [...projectQueryKey(userId, workspaceId), "detail", projectId] as const;
}

export function projectsPath(workspaceId?: string, archived = false): string {
  const params = new URLSearchParams();

  if (workspaceId) {
    params.set("workspaceId", workspaceId);
  }

  if (archived) {
    params.set("archived", "true");
  }

  const query = params.toString();

  return query ? `/projects?${query}` : "/projects";
}

export function projectPath(workspaceId: string, projectId: string): string {
  return `/projects/${encodeURIComponent(workspaceId)}/${encodeURIComponent(projectId)}`;
}

const collectionPath = "/api/v1/workspaces/{workspaceId}/projects";
const itemPath = "/api/v1/workspaces/{workspaceId}/projects/{projectId}";

export function getProjectErrorCode(error: unknown): string | undefined {
  return error instanceof ApiError ? error.code : undefined;
}

const finalCodes = new Set([
  "unauthenticated",
  "permission_denied",
  "invalid_request",
  "project_not_found",
]);

// Asking again would get the same answer.
export function isFinalProjectError(error: unknown): boolean {
  return finalCodes.has(getProjectErrorCode(error) ?? "");
}

export async function listProjects(workspaceId: string, archived = false): Promise<Project[]> {
  const result = await api.GET(collectionPath, {
    params: { path: { workspaceId }, query: { archived } },
  });

  return unwrap(result).projects;
}

export async function getProject(workspaceId: string, projectId: string): Promise<Project> {
  return unwrap(await api.GET(itemPath, { params: { path: { workspaceId, projectId } } }));
}

export async function createProject({
  workspaceId,
  ...body
}: CreateProjectInput): Promise<Project> {
  return unwrap(await api.POST(collectionPath, { params: { path: { workspaceId } }, body }));
}

export async function updateProject({
  workspaceId,
  projectId,
  ...body
}: UpdateProjectInput): Promise<Project> {
  return unwrap(await api.PUT(itemPath, { params: { path: { workspaceId, projectId } }, body }));
}

export async function archiveProject(input: ProjectLifecycleInput): Promise<Project> {
  return unwrap(await api.POST(`${itemPath}/archive`, { params: { path: input } }));
}

export async function restoreProject(input: ProjectLifecycleInput): Promise<Project> {
  return unwrap(await api.POST(`${itemPath}/restore`, { params: { path: input } }));
}

export async function deleteProject({
  workspaceId,
  projectId,
  confirmationSlug,
}: DeleteProjectInput): Promise<DeleteProjectResult> {
  const result = await api.DELETE(itemPath, {
    params: { path: { workspaceId, projectId }, query: { confirmationSlug } },
  });

  return unwrap(result);
}
