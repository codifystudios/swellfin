import { api, unwrap } from "@/lib/api/client";
import type { components } from "@/lib/api/schema";

export type Workspace = components["schemas"]["WorkspacesSummary"];

export type WorkspaceRole = Workspace["role"];

export async function listWorkspaces(): Promise<Workspace[]> {
  return unwrap(await api.GET("/api/v1/workspaces")).workspaces;
}
