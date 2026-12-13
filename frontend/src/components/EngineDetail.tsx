import type { EngineResult } from "../lib/api";

export function EngineDetail({ engine }: { engine: EngineResult }) {
  return (
    <div className="detail-panel">
      <h3>{engine.engine_name}</h3>
      <div className="summary">
        <strong>{engine.status}</strong>
        {engine.risk_level ? ` · risk ${engine.risk_level}` : ""}
        {engine.risk_score != null ? ` · score ${engine.risk_score}` : ""}
        {engine.duration_ms != null ? ` · ${engine.duration_ms}ms` : ""}
        {engine.degraded_reason ? ` · reason: ${engine.degraded_reason}` : ""}
      </div>
      {engine.summary && <p className="summary">{engine.summary}</p>}
      {engine.error && <p className="summary">错误：{engine.error}</p>}
      {engine.external_url && (
        <p>
          <a href={engine.external_url} target="_blank" rel="noreferrer">
            打开引擎主页 / 报告
          </a>
        </p>
      )}

      {engine.findings?.length > 0 ? (
        <div className="findings">
          {engine.findings.map((f, i) => (
            <div className="finding" key={`${f.title}-${i}`}>
              <strong>
                <span className="sev">{f.severity}</span>
                {f.title}
              </strong>
              {f.description && <div className="report-meta">{f.description}</div>}
              {f.location && <div className="report-meta">{f.location}</div>}
              {f.evidence && <code>{f.evidence}</code>}
            </div>
          ))}
        </div>
      ) : (
        <p className="summary">暂无 findings 明细。</p>
      )}
    </div>
  );
}
