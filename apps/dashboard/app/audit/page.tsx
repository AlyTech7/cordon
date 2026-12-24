"use client";

import { useState } from "react";

import { api } from "@/lib/api";

export default function AuditPage() {
  const [result, setResult] = useState<string>("");
  const [error, setError] = useState<string | null>(null);

  async function verify() {
    try {
      const data = await api.verify();
      setResult(JSON.stringify(data, null, 2));
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "verify_failed");
    }
  }

  return (
    <div className="space-y-4">
      <header>
        <h1 className="text-lg">Audit Chain Verifier</h1>
        <p className="text-mute text-xs">Cryptographic hash-chain verification against the live ledger.</p>
      </header>
      {error !== null ? <div className="text-danger text-sm">{error}</div> : null}
      <div className="flex gap-2">
        <button className="border border-accent text-accent px-3 py-1 text-xs" onClick={() => void verify()}>
          Verify chain
        </button>
        <a className="border border-line px-3 py-1 text-xs" href="/cp/api/audit/export?format=jsonl">
          Export JSONL
        </a>
        <a className="border border-line px-3 py-1 text-xs" href="/cp/api/audit/export?format=cef">
          Export CEF
        </a>
      </div>
      <pre className="border border-line bg-panel p-3 text-xs">{result}</pre>
    </div>
  );
}
