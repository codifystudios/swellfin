import { api, ApiError, unwrap } from "@/lib/api/client";
import type { components } from "@/lib/api/schema";

export type Environment = components["schemas"]["EnvironmentsSummary"];

export type EnvironmentScope = {
  workspaceId: string;
  projectId: string;
};

export type CreateEnvironmentInput = EnvironmentScope & {
  name: string;
  slug: string;
  description: string;
};

export type UpdateEnvironmentInput = CreateEnvironmentInput & {
  environmentId: string;
};

export type EnvironmentLifecycleInput = EnvironmentScope & {
  environmentId: string;
};

export type BindEnvironmentTargetInput = EnvironmentLifecycleInput & {
  targetId: string;
};

export type DeleteEnvironmentInput = EnvironmentLifecycleInput & {
  confirmationSlug: string;
};

export type DeleteEnvironmentResult = EnvironmentLifecycleInput;

export function environmentQueryKey(userId: string | undefined, workspaceId: string | undefined) {
  return ["swellfin", "environments", userId, workspaceId] as const;
}

export function environmentProjectQueryKey(
  userId: string | undefined,
  workspaceId: string | undefined,
  projectId: string | undefined,
) {
  return [...environmentQueryKey(userId, workspaceId), projectId] as const;
}

export function environmentListQueryKey(
  userId: string | undefined,
  workspaceId: string | undefined,
  projectId: string | undefined,
  archived = false,
) {
  return [
    ...environmentProjectQueryKey(userId, workspaceId, projectId),
    "list",
    archived ? "archived" : "active",
  ] as const;
}

export function environmentDetailQueryKey(
  userId: string | undefined,
  workspaceId: string | undefined,
  projectId: string | undefined,
  environmentId: string | undefined,
) {
  return [
    ...environmentProjectQueryKey(userId, workspaceId, projectId),
    "detail",
    environmentId,
  ] as const;
}

export function getEnvironmentErrorCode(error: unknown): string | undefined {
  return error instanceof ApiError ? error.code : undefined;
}

const finalCodes = new Set([
  "unauthenticated",
  "permission_denied",
  "invalid_request",
  "environment_not_found",
]);

// Asking again would get the same answer.
export function isFinalEnvironmentError(error: unknown): boolean {
  return finalCodes.has(getEnvironmentErrorCode(error) ?? "");
}

const collectionPath = "/api/v1/workspaces/{workspaceId}/projects/{projectId}/environments";
const itemPath =
  "/api/v1/workspaces/{workspaceId}/projects/{projectId}/environments/{environmentId}";

export async function listEnvironments(
  workspaceId: string,
  projectId: string,
  archived = false,
): Promise<Environment[]> {
  const result = await api.GET(collectionPath, {
    params: { path: { workspaceId, projectId }, query: { archived } },
  });

  return unwrap(result).environments;
}

export async function getEnvironment(
  workspaceId: string,
  projectId: string,
  environmentId: string,
): Promise<Environment> {
  return unwrap(
    await api.GET(itemPath, { params: { path: { workspaceId, projectId, environmentId } } }),
  );
}

export async function createEnvironment({
  workspaceId,
  projectId,
  name,
  slug,
  description,
}: CreateEnvironmentInput): Promise<Environment> {
  const result = await api.POST(collectionPath, {
    params: { path: { workspaceId, projectId } },
    body: { name, slug, description },
  });

  return unwrap(result);
}

export async function updateEnvironment({
  workspaceId,
  projectId,
  environmentId,
  name,
  slug,
  description,
}: UpdateEnvironmentInput): Promise<Environment> {
  const result = await api.PUT(itemPath, {
    params: { path: { workspaceId, projectId, environmentId } },
    body: { name, slug, description },
  });

  return unwrap(result);
}

export async function archiveEnvironment({
  workspaceId,
  projectId,
  environmentId,
}: EnvironmentLifecycleInput): Promise<Environment> {
  const result = await api.POST(`${itemPath}/archive`, {
    params: { path: { workspaceId, projectId, environmentId } },
  });

  return unwrap(result);
}

export async function restoreEnvironment({
  workspaceId,
  projectId,
  environmentId,
}: EnvironmentLifecycleInput): Promise<Environment> {
  const result = await api.POST(`${itemPath}/restore`, {
    params: { path: { workspaceId, projectId, environmentId } },
  });

  return unwrap(result);
}

export async function deleteEnvironment({
  workspaceId,
  projectId,
  environmentId,
  confirmationSlug,
}: DeleteEnvironmentInput): Promise<DeleteEnvironmentResult> {
  const result = await api.DELETE(itemPath, {
    params: { path: { workspaceId, projectId, environmentId }, query: { confirmationSlug } },
  });

  return unwrap(result);
}

export async function bindEnvironmentTarget({
  workspaceId,
  projectId,
  environmentId,
  targetId,
}: BindEnvironmentTargetInput): Promise<Environment> {
  const result = await api.PUT(`${itemPath}/target`, {
    params: { path: { workspaceId, projectId, environmentId } },
    body: { targetId },
  });

  return unwrap(result);
}

export async function unbindEnvironmentTarget({
  workspaceId,
  projectId,
  environmentId,
}: EnvironmentLifecycleInput): Promise<Environment> {
  const result = await api.DELETE(`${itemPath}/target`, {
    params: { path: { workspaceId, projectId, environmentId } },
  });

  return unwrap(result);
}
