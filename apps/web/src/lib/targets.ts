import { api, ApiError, unwrap } from "@/lib/api/client";
import type { components } from "@/lib/api/schema";

export type DeploymentTarget = components["schemas"]["TargetsSummary"];

export type TargetProvider = DeploymentTarget["provider"];

export type TargetProviderDefinition = components["schemas"]["TargetsProviderDefinition"];

export type TargetMetadata = {
  name: string;
  slug: string;
  description: string;
};

export type CreateTargetInput = TargetMetadata & {
  workspaceId: string;
  provider: TargetProvider;
};

export type TargetLifecycleInput = {
  workspaceId: string;
  targetId: string;
};

export type UpdateTargetInput = TargetLifecycleInput & TargetMetadata;

export function isTargetProvider(value: unknown): value is TargetProvider {
  return value === "docker" || value === "podman";
}

export function targetProviderLabel(provider: TargetProvider): string {
  return provider === "docker" ? "Docker Engine" : "Podman";
}

export function targetQueryKey(userId: string | undefined, workspaceId: string | undefined) {
  return ["swellfin", "targets", userId, workspaceId] as const;
}

export function targetListQueryKey(
  userId: string | undefined,
  workspaceId: string | undefined,
  archived = false,
) {
  return [
    ...targetQueryKey(userId, workspaceId),
    "list",
    archived ? "archived" : "active",
  ] as const;
}

export function targetProvidersQueryKey(
  userId: string | undefined,
  workspaceId: string | undefined,
) {
  return [...targetQueryKey(userId, workspaceId), "providers"] as const;
}

export function targetDetailQueryKey(
  userId: string | undefined,
  workspaceId: string | undefined,
  targetId: string | undefined,
) {
  return [...targetQueryKey(userId, workspaceId), "detail", targetId] as const;
}

export function getTargetErrorCode(error: unknown): string | undefined {
  return error instanceof ApiError ? error.code : undefined;
}

const finalCodes = new Set([
  "unauthenticated",
  "permission_denied",
  "invalid_request",
  "target_not_found",
]);

export function retryTargetQuery(failureCount: number, error: unknown): boolean {
  return !finalCodes.has(getTargetErrorCode(error) ?? "") && failureCount < 1;
}

const collectionPath = "/api/v1/workspaces/{workspaceId}/targets";
const itemPath = "/api/v1/workspaces/{workspaceId}/targets/{targetId}";

export async function listTargetProviders(
  workspaceId: string,
): Promise<TargetProviderDefinition[]> {
  const result = await api.GET("/api/v1/workspaces/{workspaceId}/target-providers", {
    params: { path: { workspaceId } },
  });

  return unwrap(result).providers;
}

export async function listTargets(
  workspaceId: string,
  archived = false,
): Promise<DeploymentTarget[]> {
  const result = await api.GET(collectionPath, {
    params: { path: { workspaceId }, query: { archived } },
  });

  return unwrap(result).targets;
}

export async function getTarget(input: TargetLifecycleInput): Promise<DeploymentTarget> {
  return unwrap(await api.GET(itemPath, { params: { path: input } }));
}

export async function createTarget({
  workspaceId,
  name,
  slug,
  description,
  provider,
}: CreateTargetInput): Promise<DeploymentTarget> {
  const result = await api.POST(collectionPath, {
    params: { path: { workspaceId } },
    body: { name, slug, description, provider },
  });

  return unwrap(result);
}

export async function updateTarget({
  workspaceId,
  targetId,
  name,
  slug,
  description,
}: UpdateTargetInput): Promise<DeploymentTarget> {
  const result = await api.PUT(itemPath, {
    params: { path: { workspaceId, targetId } },
    body: { name, slug, description },
  });

  return unwrap(result);
}

export async function archiveTarget({
  workspaceId,
  targetId,
}: TargetLifecycleInput): Promise<DeploymentTarget> {
  const result = await api.POST(`${itemPath}/archive`, {
    params: { path: { workspaceId, targetId } },
  });

  return unwrap(result);
}

export async function restoreTarget({
  workspaceId,
  targetId,
}: TargetLifecycleInput): Promise<DeploymentTarget> {
  const result = await api.POST(`${itemPath}/restore`, {
    params: { path: { workspaceId, targetId } },
  });

  return unwrap(result);
}
