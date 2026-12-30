import { createContext, useContext } from "react";

export type ConnectionState = "connecting" | "connected" | "disconnected";

type RealtimeContextValue = {
  connection: ConnectionState;
};

export const RealtimeContext = createContext<RealtimeContextValue | null>(null);

export function useRealtime(): RealtimeContextValue {
  const context = useContext(RealtimeContext);

  if (context === null) {
    throw new Error("useRealtime must be used within the workspace provider");
  }

  return context;
}
