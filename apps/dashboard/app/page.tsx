"use client";

import { useEffect, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { api, type Overview } from "@/lib/api";

function Kpi({ label, value }: { label: string; value: string }) {
  return (
    <div className="border border-line bg-panel p-3">
      <div className="text-mute text-[11px] uppercase tracking-wide">{label}</div>
      <div className="text-xl mt-1">{value}</div>
    </div>
  );
}

export default function OverviewPage() {
  const [data, setData] = useState<Overview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [quarantined, setQuarantined] = useState(0);

  useEffect(() => {
    let cancelled = false;
    async function load() {
      try {
        const [overview, runtime] = await Promise.all([api.overview(), api.runtime()]);
        if (!cancelled) {
          setData(overview);
          setQuarantined(runtime.quarantined);
          setError(null);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : "overview_unavailable");
        }
      }
    }
    void load();
    const timer = setInterval(() => void load(), 2000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, []);

  const owasp = Object.entries(data?.owasp ?? {}).map(([name, count]) => ({ name, count }));
  const atlas = Object.entries(data?.atlas ?? {}).map(([name, count]) => ({ name, count }));

  return (
    <div className="space-y-5">
      <header>
        <h1 className="text-lg">Command Overview</h1>
        <p className="text-mute text-xs">Live control-plane and gateway telemetry. No cached demo series.</p>
      </header>
      {error !== null ? <div className="text-danger text-sm">{error}</div> : null}
      <div className="grid grid-cols-4 gap-3">
        <Kpi label="Requests / min" value={String(data?.requestsPerMin ?? "—")} />
        <Kpi label="Block rate" value={data === null ? "—" : `${(data.blockRate * 100).toFixed(1)}%`} />
        <Kpi label="Tokenize rate" value={data === null ? "—" : `${(data.tokenizeRate * 100).toFixed(1)}%`} />
        <Kpi label="p50 / p95 ms" value={data === null ? "—" : `${data.p50.toFixed(1)} / ${data.p95.toFixed(1)}`} />
        <Kpi label="Quarantined sessions" value={String(quarantined)} />
        <Kpi label="Shadow WOULD_BLOCK" value={String(data?.wouldBlock ?? "—")} />
        <Kpi label="Pending HITL" value={String(data?.pendingHitl ?? "—")} />
        <Kpi label="Audit events" value={String(data?.requests ?? "—")} />
      </div>
      <div className="grid grid-cols-2 gap-4">
        <div className="border border-line bg-panel p-3 h-64">
          <div className="text-xs text-mute mb-2">OWASP LLM tags</div>
          <ResponsiveContainer width="100%" height="90%">
            <BarChart data={owasp}>
              <CartesianGrid stroke="#1c2533" />
              <XAxis dataKey="name" stroke="#8b97a8" fontSize={11} />
              <YAxis stroke="#8b97a8" fontSize={11} allowDecimals={false} />
              <Tooltip />
              <Bar dataKey="count" fill="#3ee0b2" />
            </BarChart>
          </ResponsiveContainer>
        </div>
        <div className="border border-line bg-panel p-3 h-64">
          <div className="text-xs text-mute mb-2">MITRE ATLAS tags</div>
          <ResponsiveContainer width="100%" height="90%">
            <BarChart data={atlas}>
              <CartesianGrid stroke="#1c2533" />
              <XAxis dataKey="name" stroke="#8b97a8" fontSize={11} />
              <YAxis stroke="#8b97a8" fontSize={11} allowDecimals={false} />
              <Tooltip />
              <Bar dataKey="count" fill="#f5c451" />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>
    </div>
  );
}
