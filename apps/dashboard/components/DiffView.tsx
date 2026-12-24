export function DiffView({
  original,
  sanitized,
}: {
  original?: string | null;
  sanitized?: string | null;
}) {
  return (
    <div className="grid grid-cols-2 gap-3">
      <div className="border border-line bg-ink p-3">
        <div className="text-mute text-xs mb-2">Original</div>
        <pre className="whitespace-pre-wrap text-xs">{original ?? "—"}</pre>
      </div>
      <div className="border border-line bg-ink p-3">
        <div className="text-mute text-xs mb-2">Sanitized</div>
        <pre className="whitespace-pre-wrap text-xs">{sanitized ?? original ?? "—"}</pre>
      </div>
    </div>
  );
}
