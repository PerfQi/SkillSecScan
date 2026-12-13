import type { EngineResult } from "../lib/api";

const STATUS_LABEL: Record<string, string> = {
  pending: "等待",
  running: "运行中",
  clean: "Clean",
  suspicious: "Suspicious",
  malicious: "Malicious",
  degraded: "Degraded",
  not_installed: "Not installed",
  error: "Error",
  link_out: "Link-out",
};

export function EngineGrid({
  engines,
  selectedId,
  onSelect,
}: {
  engines: EngineResult[];
  selectedId?: string;
  onSelect: (engine: EngineResult) => void;
}) {
  return (
    <div className="engine-grid">
      {engines.map((engine, index) => (
        <button
          key={engine.engine_id}
          type="button"
          className={`engine-tile ${selectedId === engine.engine_id ? "active" : ""}`}
          style={{ animationDelay: `${Math.min(index, 12) * 0.04}s` }}
          onClick={() => onSelect(engine)}
        >
          <div className="name">{engine.engine_name}</div>
          <div className="status">
            <span className={`dot ${engine.status}`} />
            {STATUS_LABEL[engine.status] || engine.status}
          </div>
          {engine.summary && (
            <div className="report-meta" style={{ marginTop: 10 }}>
              {engine.summary.length > 90 ? `${engine.summary.slice(0, 90)}…` : engine.summary}
            </div>
          )}
        </button>
      ))}
    </div>
  );
}
