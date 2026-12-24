"use client";

import { use, useEffect, useState } from "react";

import { DiffView } from "@/components/DiffView";
import { KillChain } from "@/components/KillChain";
import { api, type AuditEvent } from "@/lib/api";

export default function SessionPage({ params }: { params: Promise<{ sessionId: string }> }) {
  const { sessionId } = use(params);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [taint, setTaint] = useState<string[]>([]);
  const [quarantined, setQuarantined] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    async function load() {
      try {
        const [session, live] = await Promise.all([api.session(sessionId), api.sessionTaint(sessionId)]);
        setEvents(session.events);
        setTaint(live.taint.labels);
        setQuarantined(live.taint.quarantined);
        setError(null);
      } catch (err) {
        setError(err instanceof Error ? err.message : "session_unavailable");
      }
    }
    void load();
    const timer = setInterval(() => void load(), 2500);
    return () => clearInterval(timer);
  }, [sessionId]);

  const latest = events[events.length - 1];

  return (
    <div className="space-y-4">
      <header>
        <h1 className="text-lg">Session {sessionId}</h1>
        <p className="text-mute text-xs">
          Taint: {taint.join(", ") || "none"} {quarantined ? "· QUARANTINED" : ""}
        </p>
      </header>
      {error !== null ? <div className="text-danger text-sm">{error}</div> : null}
      <KillChain events={events} />
      <div className="border border-line bg-panel p-3">
        <div className="text-xs text-mute mb-2">Turn timeline</div>
        <ol className="space-y-2 text-xs">
          {events.map((event) => (
            <li key={event.id} className="border border-line p-2">
              <div>
                #{event.seq} {event.route} → {event.decision} ({event.latencyMs.toFixed(1)} ms)
              </div>
              <div className="text-mute">{event.reasons.join(", ") || "no rule hits"}</div>
              <div className="text-mute">
                timings:{" "}
                {(event.metadata?.timings ?? [])
                  .map((item) => `${item.rule} ${item.durationMs}ms`)
                  .join(" · ") || "n/a"}
              </div>
            </li>
          ))}
        </ol>
      </div>
      <DiffView original={latest?.metadata?.originalText} sanitized={latest?.metadata?.sanitizedText} />
    </div>
  );
}
