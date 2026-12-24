"use client";

import { useEffect, useState } from "react";

import { api, type HitlTicket } from "@/lib/api";

export default function HitlPage() {
  const [tickets, setTickets] = useState<HitlTicket[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  async function load() {
    try {
      const data = await api.hitl();
      setTickets(data.tickets);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "hitl_unavailable");
    }
  }

  useEffect(() => {
    void load();
    const timer = setInterval(() => void load(), 1500);
    return () => clearInterval(timer);
  }, []);

  async function act(id: string, kind: "approve" | "deny") {
    setBusy(id);
    try {
      if (kind === "approve") {
        await api.approve(id);
      } else {
        await api.deny(id);
      }
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "hitl_action_failed");
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="space-y-4">
      <header>
        <h1 className="text-lg">HITL Approval Queue</h1>
        <p className="text-mute text-xs">Approve Once unblocks the waiting gateway request. Deny quarantines the session.</p>
      </header>
      {error !== null ? <div className="text-danger text-sm">{error}</div> : null}
      {tickets.length === 0 ? <div className="text-mute text-sm">No pending high-risk tool calls.</div> : null}
      <div className="space-y-3">
        {tickets.map((ticket) => (
          <div key={ticket.id} className="border border-line bg-panel p-3 text-xs space-y-2">
            <div>
              {ticket.toolName} · session {ticket.sessionId} · risk {ticket.riskScore}
            </div>
            <div className="text-mute">{ticket.reasons.join(", ")}</div>
            <pre className="bg-ink border border-line p-2 overflow-auto">
              {JSON.stringify(ticket.arguments, null, 2)}
            </pre>
            <div className="flex gap-2">
              <button
                className="border border-accent text-accent px-3 py-1"
                disabled={busy === ticket.id}
                onClick={() => void act(ticket.id, "approve")}
              >
                Approve Once
              </button>
              <button
                className="border border-danger text-danger px-3 py-1"
                disabled={busy === ticket.id}
                onClick={() => void act(ticket.id, "deny")}
              >
                Deny & Quarantine Session
              </button>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
