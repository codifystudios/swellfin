import { api, ApiError, unwrap } from "@/lib/api/client";
import type { components } from "@/lib/api/schema";
import type { WorkspaceRole } from "@/lib/workspaces";

export const MAX_SECRET_BYTES = 64 * 1024;
export const SECRET_NAME_PATTERN = /^[A-Z_][A-Z0-9_]{0,127}$/;

export type SecretScope = {
  workspaceId: string;
  projectId?: string;
  environmentId?: string;
};

export type SecretMetadata = components["schemas"]["SecretsSummary"];

export type SecretVersion = components["schemas"]["SecretsVersionSummary"];

export type SecretAction =
  | { kind: "create" }
  | { kind: "replace" | "enable" | "disable" | "delete" | "versions"; secret: SecretMetadata };

export function canManageSecrets(role: WorkspaceRole | undefined): boolean {
  return role === "owner" || role === "admin";
}

export function secretQueryKey(userId: string | undefined, workspaceId: string | undefined) {
  return ["swellfin", "secrets", userId, workspaceId] as const;
}

export function secretScopeQueryKey(userId: string, scope: SecretScope) {
  return [
    ...secretQueryKey(userId, scope.workspaceId),
    scope.projectId ?? null,
    scope.environmentId ?? null,
  ] as const;
}

export function secretListQueryKey(userId: string, scope: SecretScope) {
  return [...secretScopeQueryKey(userId, scope), "list"] as const;
}

export function secretVersionsQueryKey(userId: string, scope: SecretScope, secretId: string) {
  return [...secretScopeQueryKey(userId, scope), "versions", secretId] as const;
}

export function secretsPath(workspaceId: string | undefined): string {
  return workspaceId ? `/secrets?workspaceId=${encodeURIComponent(workspaceId)}` : "/secrets";
}

export function secretChannel(workspaceId: string): string {
  return `workspace-secrets:${workspaceId}`;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isSecretChanged(value: unknown): boolean {
  return isRecord(value) && Object.keys(value).length === 1 && value.type === "secret.changed";
}

export function getSecretErrorCode(error: unknown): string | undefined {
  return error instanceof SecretError ? error.code : undefined;
}

export function isSecretAccessError(error: unknown): boolean {
  const code = getSecretErrorCode(error);
  return code === "unauthenticated" || code === "permission_denied";
}

export function secretErrorMessage(error: unknown): string {
  switch (getSecretErrorCode(error)) {
    case "unauthenticated":
      return "Your session is no longer valid. Please sign in again.";
    case "permission_denied":
      return "You do not have permission to manage these secrets.";
    case "invalid_request":
    case "request_too_large":
      return "The secret request is invalid. Check the name, value or confirmation.";
    case "secret_not_found":
      return "The secret or its scope no longer exists. Refresh before retrying.";
    case "secret_conflict":
      return "The name is already in use, or the secret or its scope is in a conflicting state. Refresh before retrying.";
    case "encryption_unavailable":
      return "Secret encryption is unavailable. Contact your platform administrator.";
    default:
      return "The secret operation could not be confirmed. Refresh before retrying.";
  }
}

class SecretError extends Error {
  readonly code: string | undefined;

  constructor(code?: string) {
    super("Secret operation failed.");
    this.name = "SecretError";
    this.code = code;
  }
}

// Never retain or propagate raw transport errors or response bodies.
async function secretRequest<T>(send: () => Promise<T>): Promise<T> {
  try {
    return await send();
  } catch (error) {
    throw new SecretError(error instanceof ApiError ? error.code : undefined);
  }
}

// Copies the metadata fields only, so nothing else of a response is cached.
function metadata(value: SecretMetadata, scope: SecretScope, secretId?: string): SecretMetadata {
  if (
    value.workspaceId !== scope.workspaceId ||
    value.projectId !== (scope.projectId ?? null) ||
    value.environmentId !== (scope.environmentId ?? null) ||
    (secretId !== undefined && value.id !== secretId)
  ) {
    throw new SecretError();
  }

  const { id, workspaceId, projectId, environmentId, name, latestVersion } = value;
  const { createdAt, updatedAt, disabledAt } = value;

  return {
    id,
    workspaceId,
    projectId,
    environmentId,
    scope: value.scope,
    name,
    latestVersion,
    createdAt,
    updatedAt,
    disabledAt,
  };
}

const collectionPath = "/api/v1/workspaces/{workspaceId}/secrets";
const itemPath = "/api/v1/workspaces/{workspaceId}/secrets/{secretId}";

function scopeParams({ workspaceId, projectId, environmentId }: SecretScope) {
  return { path: { workspaceId }, query: { projectId, environmentId } };
}

function secretParams(scope: SecretScope, secretId: string) {
  const { path, query } = scopeParams(scope);
  return { path: { ...path, secretId }, query };
}

export async function listSecrets(scope: SecretScope): Promise<SecretMetadata[]> {
  const { secrets } = await secretRequest(async () =>
    unwrap(await api.GET(collectionPath, { params: scopeParams(scope) })),
  );

  return secrets.map((secret) => metadata(secret, scope));
}

export async function listSecretVersions(
  scope: SecretScope,
  secretId: string,
): Promise<SecretVersion[]> {
  const { versions } = await secretRequest(async () =>
    unwrap(await api.GET(`${itemPath}/versions`, { params: secretParams(scope, secretId) })),
  );

  return versions
    .map(({ id, version, createdAt }) => ({ id, version, createdAt }))
    .toSorted((a, b) => b.version - a.version);
}

// Base64 is transport encoding, not encryption. Values are never returned by the API.
export function encodeSecretValue(value: string): string {
  const bytes = new TextEncoder().encode(value);

  try {
    if (bytes.length > MAX_SECRET_BYTES) {
      throw new SecretError("invalid_request");
    }

    let binary = "";
    for (const byte of bytes) {
      binary += String.fromCharCode(byte);
    }

    return btoa(binary);
  } finally {
    bytes.fill(0);
  }
}

// This must be called directly from the form, not through a cached mutation.
export async function writeSecret(
  scope: SecretScope,
  action: SecretAction,
  name: string,
  valueBase64: string,
): Promise<void> {
  switch (action.kind) {
    case "create": {
      const data = await secretRequest(async () =>
        unwrap(
          await api.POST(collectionPath, {
            params: scopeParams(scope),
            body: { name, valueBase64 },
          }),
        ),
      );
      metadata(data, scope);
      return;
    }
    case "replace": {
      const data = await secretRequest(async () =>
        unwrap(
          await api.PUT(`${itemPath}/value`, {
            params: secretParams(scope, action.secret.id),
            body: { valueBase64 },
          }),
        ),
      );
      metadata(data, scope, action.secret.id);
      return;
    }
    case "enable":
    case "disable": {
      const path =
        action.kind === "enable"
          ? (`${itemPath}/enable` as const)
          : (`${itemPath}/disable` as const);
      const data = await secretRequest(async () =>
        unwrap(
          await api.POST(path, {
            params: secretParams(scope, action.secret.id),
          }),
        ),
      );
      metadata(data, scope, action.secret.id);
      return;
    }
    case "delete": {
      const params = secretParams(scope, action.secret.id);
      const data = await secretRequest(async () =>
        unwrap(
          await api.DELETE(itemPath, {
            params: { path: params.path, query: { ...params.query, confirmationName: name } },
          }),
        ),
      );
      if (data.workspaceId !== scope.workspaceId || data.secretId !== action.secret.id) {
        throw new SecretError();
      }
      return;
    }
    case "versions":
      throw new SecretError();
  }
}
