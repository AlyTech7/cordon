"use client";

import Link from "next/link";
import { useEffect, useState } from "react";

import { api, type AuditEvent } from "@/lib/api";

export default function TrafficPage() {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [sessions, setSessions] = useState<
    Array<{ sessionId: string; events: number; lastDecision: string; maxRisk: number }>
  >([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const source = new EventSource("/cp/api/telemetry/sse");
    source.onmessage = (message) => {
      const parsed = JSON.parse(message.data) as { type?: string; payload?: { event?: AuditEvent } };
      if (parsed.type === "audit" && parsed.payload?.event !== undefined) {
        setEvents((current) => [parsed.payload!.event!, ...current].slice(0, 200));
      }
    };
    async function load() {
      try {
        const [feed, sessionList] = await Promise.all([api.events(200), api.sessions()]);
        setEvents([...feed.events].reverse());
        setSessions(sessionList.sessions);
        setError(null);
      } catch (err) {
        setError(err instanceof Error ? err.message : "traffic_unavailable");
      }
    }
    void load();
    const timer = setInterval(() => void load(), 4000);
    return () => {
      source.close();
      clearInterval(timer);
    };
  }, []);

  return (
    <div className="space-y-4">
      <header>
        <h1 className="text-lg">Live Traffic & Kill-Chain Inspector</h1>
        <p className="text-mute text-xs">SSE audit stream plus session drill-down.</p>
      </header>
      {error !== null ? <div className="text-danger text-sm">{error}</div> : null}
      <div className="grid grid-cols-[minmax(220px,260px)_minmax(0,1fr)] gap-4">
        <div className="border border-line bg-panel min-w-0">
          <div className="px-3 py-2 text-xs text-mute border-b border-line">Sessions</div>
          <div className="max-h-[70vh] overflow-auto">
            {sessions.map((session) => (
              <Link
                key={session.sessionId}
                href={`/traffic/${session.sessionId}`}
                className="block px-3 py-2 border-b border-line hover:bg-ink"
              >
                <div className="text-xs break-all">{session.sessionId}</div>
                <div className="text-[11px] text-mute">
                  {session.lastDecision} · risk {session.maxRisk} · {session.events} events
                </div>
              </Link>
            ))}
          </div>
        </div>
        <div className="border border-line bg-panel overflow-auto max-h-[70vh] min-w-0">
          <table className="w-full min-w-[720px] text-xs">
            <thead className="text-mute">
              <tr>
                <th className="text-left p-2 whitespace-nowrap">Seq</th>
                <th className="text-left p-2 whitespace-nowrap">Session</th>
                <th className="text-left p-2 whitespace-nowrap">Route</th>
                <th className="text-left p-2 whitespace-nowrap">Decision</th>
                <th className="text-left p-2">Reasons</th>
                <th className="text-left p-2 whitespace-nowrap">ms</th>
              </tr>
            </thead>
            <tbody>
              {events.map((event) => (
                <tr key={event.id} className="border-t border-line align-top">
                  <td className="p-2 whitespace-nowrap">{event.seq}</td>
                  <td className="p-2 whitespace-nowrap">
                    <Link href={`/traffic/${event.sessionId}`} className="text-accent">
                      {event.sessionId}
                    </Link>
                  </td>
                  <td className="p-2 whitespace-nowrap">{event.route}</td>
                  <td className={`p-2 whitespace-nowrap ${event.decision === "BLOCK" ? "text-danger" : "text-accent"}`}>
                    {event.decision}
                  </td>
                  <td className="p-2">{event.reasons.join(", ") || "—"}</td>
                  <td className="p-2 whitespace-nowrap">{event.latencyMs.toFixed(1)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
