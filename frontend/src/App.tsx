import { useEffect, useRef, useState } from "react";
import {
  getScan,
  scanPaste,
  scanUpload,
  scanUrl,
  type EngineResult,
  type JobDetail,
} from "./lib/api";
import { EngineGrid } from "./components/EngineGrid";
import { EngineDetail } from "./components/EngineDetail";

type Mode = "url" | "paste" | "upload";

export default function App() {
  const [mode, setMode] = useState<Mode>("url");
  const [url, setUrl] = useState("");
  const [paste, setPaste] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [job, setJob] = useState<JobDetail | null>(null);
  const [selected, setSelected] = useState<EngineResult | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const pollRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (pollRef.current) window.clearInterval(pollRef.current);
    };
  }, []);

  useEffect(() => {
    if (!job) {
      setSelected(null);
      return;
    }
    if (!selected) {
      const firstDone = job.engines.find((e) => e.status !== "pending" && e.status !== "running");
      setSelected(firstDone || job.engines[0] || null);
      return;
    }
    const fresh = job.engines.find((e) => e.engine_id === selected.engine_id);
    if (fresh) setSelected(fresh);
  }, [job]); // eslint-disable-line react-hooks/exhaustive-deps

  function startPolling(id: string) {
    if (pollRef.current) window.clearInterval(pollRef.current);
    pollRef.current = window.setInterval(async () => {
      try {
        const next = await getScan(id);
        setJob(next);
        if (next.status === "completed" || next.status === "failed") {
          if (pollRef.current) window.clearInterval(pollRef.current);
          pollRef.current = null;
          setBusy(false);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err));
      }
    }, 1200);
  }

  async function onSubmit() {
    setError(null);
    setBusy(true);
    setJob(null);
    setSelected(null);
    try {
      let created: JobDetail;
      if (mode === "url") {
        if (!url.trim()) throw new Error("请输入 Skill URL");
        created = await scanUrl(url.trim());
      } else if (mode === "paste") {
        if (!paste.trim()) throw new Error("请粘贴 SKILL.md 内容");
        created = await scanPaste(paste);
      } else {
        const file = fileRef.current?.files?.[0];
        if (!file) throw new Error("请选择文件或 zip");
        created = await scanUpload(file);
      }
      const detail = await getScan(created.id);
      setJob(detail);
      startPolling(created.id);
    } catch (err) {
      setBusy(false);
      setError(err instanceof Error ? err.message : String(err));
    }
  }

  const verdict = job?.verdict || (busy ? "scanning" : null);

  return (
    <div className="app-shell">
      <header className="topbar">
        <a className="brand" href="/">
          <span className="brand-mark" aria-hidden />
          <span className="brand-name">SkillSecScan</span>
        </a>
        <span className="brand-tag">多引擎 Skill 安全审计聚合</span>
      </header>

      <section className="hero">
        <h1>
          扫描一个 <em>Skill</em>
        </h1>
        <p>粘贴 GitHub / marketplace / SKILL.md 链接，或上传文件。聚合多家在线与本地扫描引擎，不做虚构结果。</p>

        {mode === "url" && (
          <div className="scan-bar">
            <input
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://github.com/org/repo/blob/main/skills/foo/SKILL.md"
              onKeyDown={(e) => e.key === "Enter" && !busy && onSubmit()}
            />
            <div className="scan-actions">
              <button
                className="btn btn-ghost"
                type="button"
                onClick={() => {
                  setMode("upload");
                  queueMicrotask(() => fileRef.current?.click());
                }}
                disabled={busy}
              >
                上传
              </button>
              <button className="btn btn-primary" type="button" onClick={onSubmit} disabled={busy}>
                {busy ? "扫描中…" : "开始扫描"}
              </button>
            </div>
          </div>
        )}

        {mode === "paste" && (
          <div className="paste-panel">
            <textarea
              value={paste}
              onChange={(e) => setPaste(e.target.value)}
              placeholder={"---\nname: my-skill\n---\n# ..."}
            />
            <div className="scan-actions" style={{ justifyContent: "flex-end", marginTop: 10 }}>
              <button className="btn btn-primary" type="button" onClick={onSubmit} disabled={busy}>
                {busy ? "扫描中…" : "开始扫描"}
              </button>
            </div>
          </div>
        )}

        {mode === "upload" && (
          <div className="paste-panel">
            <input ref={fileRef} type="file" accept=".md,.txt,.zip,application/zip" />
            <div className="scan-actions" style={{ justifyContent: "flex-end", marginTop: 10 }}>
              <button className="btn btn-primary" type="button" onClick={onSubmit} disabled={busy}>
                {busy ? "扫描中…" : "开始扫描"}
              </button>
            </div>
          </div>
        )}

        <div className="mode-row">
          {(
            [
              ["url", "URL"],
              ["paste", "粘贴"],
              ["upload", "上传"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              className={`mode-chip ${mode === id ? "active" : ""}`}
              onClick={() => setMode(id)}
            >
              {label}
            </button>
          ))}
        </div>
      </section>

      {error && <div className="error-banner">{error}</div>}

      {job && (
        <section className="report">
          <div className="report-head">
            <div>
              <h2>聚合报告</h2>
              <div className="report-meta">
                {job.target.display}
                {" · "}
                {job.engines_done}/{job.engines_total} 引擎
                {job.id ? ` · #${job.id}` : ""}
              </div>
            </div>
            <div className={`verdict-pill ${verdict || "degraded"}`}>
              <span className={`dot ${verdict === "scanning" ? "running" : verdict || "degraded"}`} />
              {verdict === "scanning"
                ? "扫描进行中"
                : verdict === "clean"
                  ? "未发现明确风险"
                  : verdict === "suspicious"
                    ? "建议审查"
                    : verdict === "malicious"
                      ? "高风险信号"
                      : verdict === "partial"
                        ? "部分引擎通过"
                        : "降级 / 不完整"}
            </div>
          </div>

          <EngineGrid
            engines={job.engines}
            selectedId={selected?.engine_id}
            onSelect={setSelected}
          />
          {selected && <EngineDetail engine={selected} />}
        </section>
      )}

      <p className="footer-note">
        引擎结果均为真实探测。降级 / 未安装 / 外链表示无法代扫，不会伪造 verdict。
      </p>
    </div>
  );
}
