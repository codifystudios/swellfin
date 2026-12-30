import { useQueryClient, type QueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useState } from "react";
import { toast } from "sonner";

import { environmentQueryKey } from "@/lib/environments";
import { projectQueryKey } from "@/lib/projects";
import { secretQueryKey } from "@/lib/secrets";
import { targetQueryKey } from "@/lib/targets";
import { isWorkspaceEvent, type WorkspaceEvent } from "@/lib/workspace-events";
import type { ConnectionState } from "@/providers/realtime-context";
import type { SecretAccess } from "@/providers/secret-access-context";

const firstRetry = 1_000;
const lastRetry = 30_000;

type LiveEventsOptions = {
  userId: string | undefined;
  workspaceId: string | undefined;
  enabled: boolean;
};

type LiveEvents = {
  connection: ConnectionState;
  secretAccess: SecretAccess;
};

type Grant = {
  userId: string;
  workspaceId: string;
};

function parse(data: unknown): unknown {
  try {
    return typeof data === "string" ? JSON.parse(data) : undefined;
  } catch {
    return undefined;
  }
}

// The queries a change of each kind makes stale.
function invalidate(
  queryClient: QueryClient,
  type: WorkspaceEvent["type"],
  userId: string,
  workspaceId: string,
): void {
  const projects = projectQueryKey(userId, workspaceId);
  const environments = environmentQueryKey(userId, workspaceId);
  const targets = targetQueryKey(userId, workspaceId);

  let keys: (readonly unknown[])[];

  switch (type) {
    case "project.created":
    case "project.updated":
      keys = [projects];
      break;

    case "project.archived":
    case "project.restored":
    case "project.deleted":
      keys = [projects, environments, targets];
      break;

    case "target.created":
    case "target.updated":
    case "target.archived":
    case "target.restored":
      keys = [targets];
      break;

    default:
      keys = [environments];
  }

  for (const queryKey of keys) {
    void queryClient.invalidateQueries({ queryKey });
  }
}

// Follows the changes of one workspace. Secrets can be used only while the
// stream is open and has granted access to them.
export function useLiveEvents({ userId, workspaceId, enabled }: LiveEventsOptions): LiveEvents {
  const queryClient = useQueryClient();
  const [connection, setConnection] = useState<ConnectionState>("connecting");
  const [grant, setGrant] = useState<Grant | null>(null);

  const purge = useCallback(() => {
    const queryKey = secretQueryKey(userId, workspaceId);
    void queryClient.cancelQueries({ queryKey });
    queryClient.removeQueries({ queryKey });
  }, [queryClient, userId, workspaceId]);

  const reloadWorkspaces = useCallback(() => {
    void queryClient.invalidateQueries({
      queryKey: ["swellfin", "workspaces", userId],
      exact: true,
    });
  }, [queryClient, userId]);

  const revoke = useCallback(() => {
    setGrant(null);
    purge();
    reloadWorkspaces();
  }, [purge, reloadWorkspaces]);

  useEffect((): (() => void) | undefined => {
    if (!enabled || !userId || !workspaceId) {
      return undefined;
    }

    let source: EventSource | undefined;
    let timer: number | undefined;
    let delay = firstRetry;
    let notified = false;

    const drop = () => {
      source?.close();
      source = undefined;
      setGrant(null);
      purge();
    };

    const connect = () => {
      setConnection("connecting");
      source = new EventSource(`/api/v1/workspaces/${encodeURIComponent(workspaceId)}/events`);

      source.addEventListener("ready", (message) => {
        const data = parse(message.data);
        const secrets =
          typeof data === "object" && data !== null && "secrets" in data && data.secrets === true;

        delay = firstRetry;
        notified = false;
        setConnection("connected");

        if (secrets) {
          setGrant({ userId, workspaceId });
        } else {
          setGrant(null);
          purge();
        }

        // Events may have been missed, or the role has changed: load everything.
        reloadWorkspaces();
        invalidate(queryClient, "project.deleted", userId, workspaceId);
        void queryClient.invalidateQueries({ queryKey: secretQueryKey(userId, workspaceId) });
      });

      source.addEventListener("workspace", (message) => {
        const data = parse(message.data);

        if (isWorkspaceEvent(data)) {
          invalidate(queryClient, data.type, userId, workspaceId);
        }
      });

      source.addEventListener("secret", () => {
        void queryClient.invalidateQueries({ queryKey: secretQueryKey(userId, workspaceId) });
      });

      const retry = () => {
        drop();
        setConnection("disconnected");
        // The login or the membership may be gone.
        reloadWorkspaces();

        if (!notified) {
          notified = true;
          toast.warning("Live updates are unavailable.");
        }

        window.clearTimeout(timer);
        timer = window.setTimeout(connect, delay);
        delay = Math.min(delay * 2, lastRetry);
      };

      source.addEventListener("end", retry);
      source.addEventListener("error", retry);
    };

    connect();

    return () => {
      window.clearTimeout(timer);
      drop();
    };
  }, [enabled, purge, queryClient, reloadWorkspaces, userId, workspaceId]);

  return {
    connection,
    secretAccess: {
      workspaceId,
      allowed:
        enabled && grant !== null && grant.userId === userId && grant.workspaceId === workspaceId,
      revoke,
    },
  };
}
