import { useGetIdentity, useOnError } from "@refinedev/core";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { useMatch, useNavigate, useSearchParams } from "react-router";

import { useLiveEvents } from "@/hooks/use-live-events";
import { ApiError } from "@/lib/api/client";
import type { Identity } from "@/lib/auth";
import { projectsPath } from "@/lib/projects";
import { secretsPath } from "@/lib/secrets";
import { listWorkspaces, type Workspace } from "@/lib/workspaces";
import { RealtimeContext } from "@/providers/realtime-context";
import { SecretAccessContext } from "@/providers/secret-access-context";
import { WorkspaceContext, type WorkspaceStatus } from "@/providers/workspace-context";

type WorkspaceProviderProps = {
  children: ReactNode;
};

type WorkspaceSelection = {
  userId: string;
  workspaceId: string;
};

const EMPTY_WORKSPACES: Workspace[] = [];

const errorRetry = 5_000;

function isUnauthenticated(error: unknown): boolean {
  return error instanceof ApiError && error.code === "unauthenticated";
}

export function WorkspaceProvider({ children }: WorkspaceProviderProps) {
  const navigate = useNavigate();

  const detailRoute = useMatch("/projects/:workspaceId/:id");
  const listRoute = useMatch("/projects");
  const secretRoute = useMatch("/secrets");

  const [searchParams] = useSearchParams();

  const isProjectDetail = detailRoute !== null;
  const isProjectList = listRoute !== null;
  const isSecretList = secretRoute !== null;

  const detailWorkspaceId = detailRoute?.params.workspaceId?.toLowerCase();

  const routeWorkspaceId =
    detailWorkspaceId ??
    (isProjectList || isSecretList ? searchParams.get("workspaceId")?.toLowerCase() : undefined);

  const { data: identity, isError: identityError } = useGetIdentity<Identity>();

  const userId = identity?.id;

  const [selection, setSelection] = useState<WorkspaceSelection | null>(null);

  const query = useQuery({
    queryKey: ["swellfin", "workspaces", userId],
    queryFn: () => listWorkspaces(),
    enabled: Boolean(userId),
    staleTime: 0,
    gcTime: 0,
    retry: 1,
    // Without workspaces there is no event stream to notice a server that is
    // back, so ask again. A missing login does not come back by itself.
    refetchInterval: ({ state }) =>
      state.status === "error" && !isUnauthenticated(state.error) ? errorRetry : false,
  });

  // A session that ends while the dashboard is open leads to the login.
  const { mutate: handleAuthError } = useOnError();
  const sessionEnded = isUnauthenticated(query.error);

  useEffect(() => {
    if (sessionEnded) {
      handleAuthError({ statusCode: 401 });
    }
  }, [sessionEnded, handleAuthError]);

  let status: WorkspaceStatus = "ready";

  if (identityError || query.isError) {
    status = "error";
  } else if (!userId || query.isPending) {
    status = "loading";
  }

  const workspaces = status === "ready" ? (query.data ?? EMPTY_WORKSPACES) : EMPTY_WORKSPACES;

  const selectedId = selection && selection.userId === userId ? selection.workspaceId : undefined;

  const routeWorkspace = workspaces.find((workspace) => workspace.id === routeWorkspaceId);

  const selectedWorkspace = workspaces.find((workspace) => workspace.id === selectedId);

  const activeWorkspace =
    isProjectDetail || (isSecretList && routeWorkspaceId !== undefined)
      ? (routeWorkspace ?? null)
      : (routeWorkspace ?? selectedWorkspace ?? workspaces[0] ?? null);

  const { connection, secretAccess } = useLiveEvents({
    userId,
    workspaceId: activeWorkspace?.id,
    enabled: status === "ready",
  });

  const realtime = useMemo(() => ({ connection }), [connection]);

  const selectWorkspace = useCallback(
    (workspaceId: string) => {
      if (!userId || !workspaces.some((workspace) => workspace.id === workspaceId)) {
        return;
      }

      setSelection({
        userId,
        workspaceId,
      });

      if (isProjectList || (isProjectDetail && detailWorkspaceId !== workspaceId)) {
        void navigate(projectsPath(workspaceId));
      } else if (isSecretList) {
        void navigate(secretsPath(workspaceId));
      }
    },
    [userId, workspaces, isProjectList, isProjectDetail, isSecretList, detailWorkspaceId, navigate],
  );

  const value = useMemo(
    () => ({
      workspaces,
      activeWorkspace,
      status,
      selectWorkspace,
    }),
    [workspaces, activeWorkspace, status, selectWorkspace],
  );

  return (
    <RealtimeContext.Provider value={realtime}>
      <WorkspaceContext.Provider value={value}>
        <SecretAccessContext.Provider value={secretAccess}>{children}</SecretAccessContext.Provider>
      </WorkspaceContext.Provider>
    </RealtimeContext.Provider>
  );
}
