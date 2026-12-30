import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useRealtime } from "@/providers/realtime-context";

export default function DashboardPage() {
  const { connection } = useRealtime();

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-semibold tracking-tight">Overview</h1>

      <Card className="rounded-md shadow-none">
        <CardHeader>
          <CardTitle>Live updates</CardTitle>
        </CardHeader>

        <CardContent>
          <p className="text-sm text-muted-foreground">Status: {connection}</p>
        </CardContent>
      </Card>
    </div>
  );
}
