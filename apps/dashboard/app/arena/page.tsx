"use client";

import { useState } from "react";

import { ARENA_SCENARIOS } from "@/lib/arena";

export default function ArenaPage() {
  const [log, setLog] = useState<string>("");
  const [busy, setBusy] = useState<string | null>(null);

  async function fire(id: string) {
    const scenario = ARENA_SCENARIOS.find((item) => item.id === id);
    if (scenario === undefined) {
      return;
    }
    setBusy(id);
    try {
      const output = await scenario.run();
      setLog(`${scenario.title}\n${output}`);
    } catch (err) {
      setLog(err instanceof Error ? err.message : "arena_failed");
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="space-y-4">
      <header>
        <h1 className="text-lg">Red-Team Live Arena</h1>
        <p className="text-mute text-xs">Attacks are fired at the live gateway. Results are intercepts, not fixtures.</p>
      </header>
      <div className="grid grid-cols-2 gap-3">
        {ARENA_SCENARIOS.map((scenario) => (
          <button
            key={scenario.id}
            className="border border-line bg-panel p-3 text-left text-sm hover:border-accent"
            disabled={busy !== null}
            onClick={() => void fire(scenario.id)}
          >
            {scenario.title}
          </button>
        ))}
      </div>
      <pre className="border border-line bg-ink p-3 text-xs overflow-auto min-h-48 whitespace-pre-wrap">{log}</pre>
    </div>
  );
}
