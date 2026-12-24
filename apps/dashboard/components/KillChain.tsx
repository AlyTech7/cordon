import type { AuditEvent } from "@/lib/api";

const LAYERS = [
  { id: "ingress", label: "Ingress" },
  { id: "inspect", label: "Inspect" },
  { id: "model", label: "Model" },
  { id: "tools", label: "Tools" },
  { id: "egress", label: "Egress" },
] as const;

function layerOf(event: AuditEvent): (typeof LAYERS)[number]["id"] {
  if (event.route.includes("tools/list") || event.route.includes("tools/call") || event.route === "/mcp") {
    return "tools";
  }
  if (event.decision === "BLOCK" || event.decision === "WOULD_BLOCK" || event.reasons.length > 0) {
    return "inspect";
  }
  if (event.protocol === "llm" && event.route.includes("/v1/")) {
    return event.metadata?.sanitizedText !== undefined && event.metadata.sanitizedText !== event.metadata.originalText
      ? "egress"
      : "model";
  }
  return "ingress";
}

export function KillChain({ events }: { events: AuditEvent[] }) {
  const width = 920;
  const height = Math.max(220, 80 + events.length * 28);
  const colX = [40, 220, 400, 580, 760];

  return (
    <svg viewBox={`0 0 ${width} ${height}`} className="w-full min-h-56 bg-ink border border-line">
      {LAYERS.map((layer, index) => (
        <g key={layer.id}>
          <text x={colX[index]} y={22} fill="#8b9bb0" fontSize="11">
            {layer.label}
          </text>
          <line
            x1={colX[index]! + 36}
            y1={36}
            x2={colX[index]! + 36}
            y2={height - 16}
            stroke="#1c2533"
            strokeWidth="1"
          />
        </g>
      ))}
      {events.map((event, index) => {
        const layer = layerOf(event);
        const col = LAYERS.findIndex((item) => item.id === layer);
        const x = colX[col] ?? 40;
        const y = 48 + index * 28;
        const blocked = event.decision === "BLOCK" || event.decision === "WOULD_BLOCK";
        const prev = events[index - 1];
        const prevCol = prev === undefined ? col : LAYERS.findIndex((item) => item.id === layerOf(prev));
        const prevX = (colX[prevCol] ?? 40) + 72;
        const prevY = 48 + (index - 1) * 28 + 10;
        return (
          <g key={event.id}>
            {index > 0 ? (
              <path
                d={`M ${prevX} ${prevY} C ${prevX + 40} ${prevY}, ${x - 20} ${y + 10}, ${x} ${y + 10}`}
                fill="none"
                stroke={blocked ? "#ff5d6c" : "#3ee0b2"}
                strokeWidth="1.5"
              />
            ) : null}
            <circle cx={x + 8} cy={y + 10} r="6" fill={blocked ? "#ff5d6c" : "#3ee0b2"} />
            <text x={x + 20} y={y + 8} fill="#e7edf5" fontSize="10">
              {event.route.slice(0, 18)}
            </text>
            <text x={x + 20} y={y + 20} fill={blocked ? "#ff5d6c" : "#8b9bb0"} fontSize="9">
              {event.decision} · risk {event.riskScore}
            </text>
          </g>
        );
      })}
    </svg>
  );
}
