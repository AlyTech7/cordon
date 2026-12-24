"use client";

import { useEffect, useState } from "react";

import { api, type McpPin } from "@/lib/api";

export default function McpPage() {
  const [pins, setPins] = useState<McpPin[]>([]);
  const [error, setError] = useState<string | null>(null);

  async function load() {
    try {
      const data = await api.pins();
      setPins(data.pins);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "mcp_unavailable");
    }
  }

  useEffect(() => {
    void load();
    const timer = setInterval(() => void load(), 2500);
    return () => clearInterval(timer);
  }, []);

  return (
    <div className="space-y-4">
      <header>
        <h1 className="text-lg">MCP Tool Trust Registry</h1>
        <p className="text-mute text-xs">Pinned SHA-256 digests from live tools/list inspections.</p>
      </header>
      {error !== null ? <div className="text-danger text-sm">{error}</div> : null}
      <table className="w-full text-xs border border-line">
        <thead className="text-mute bg-panel">
          <tr>
            <th className="text-left p-2">Tool</th>
            <th className="text-left p-2">Status</th>
            <th className="text-left p-2">Digest</th>
            <th className="text-left p-2">Actions</th>
          </tr>
        </thead>
        <tbody>
          {pins.map((pin) => (
            <tr key={`${pin.serverId}:${pin.toolName}`} className="border-t border-line">
              <td className="p-2">
                <div>{pin.toolName}</div>
                <div className="text-mute">{pin.description}</div>
              </td>
              <td className="p-2">{pin.status}</td>
              <td className="p-2 break-all">{pin.digest}</td>
              <td className="p-2 space-x-2">
                <button
                  className="border border-accent text-accent px-2 py-1"
                  onClick={() => void api.approvePin(pin.toolName).then(load)}
                >
                  Approve
                </button>
                <button
                  className="border border-danger text-danger px-2 py-1"
                  onClick={() => void api.revokePin(pin.toolName).then(load)}
                >
                  Revoke
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
