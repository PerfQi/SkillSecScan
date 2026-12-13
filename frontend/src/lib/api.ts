export type EngineStatus =
  | "pending"
  | "running"
  | "clean"
  | "suspicious"
  | "malicious"
  | "degraded"
  | "not_installed"
  | "error"
  | "link_out";

export type Finding = {
  title: string;
  severity: string;
  description?: string | null;
  evidence?: string | null;
  location?: string | null;
  category?: string | null;
};

export type EngineResult = {
  engine_id: string;
  engine_name: string;
  category: string;
  status: EngineStatus;
  summary?: string | null;
  risk_score?: number | null;
  risk_level?: string | null;
  findings: Finding[];
  raw?: Record<string, unknown> | null;
  external_url?: string | null;
  error?: string | null;
  degraded_reason?: string | null;
  duration_ms?: number | null;
};

export type JobDetail = {
  id: string;
  status: string;
  created_at: string;
  updated_at: string;
  target: {
    kind: string;
    url?: string | null;
    filename?: string | null;
    display: string;
    skill_name?: string | null;
    owner_repo?: string | null;
  };
  engines_total: number;
  engines_done: number;
  verdict?: string | null;
  risk_score?: number | null;
  engines: EngineResult[];
};

async function parse<T>(res: Response): Promise<T> {
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const body = await res.json();
      detail = body.detail || JSON.stringify(body);
    } catch {
      /* ignore */
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export async function scanUrl(url: string): Promise<JobDetail> {
  const res = await fetch("/api/scans/url", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url }),
  });
  return parse(res);
}

export async function scanPaste(content: string, filename = "SKILL.md"): Promise<JobDetail> {
  const res = await fetch("/api/scans/paste", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ content, filename }),
  });
  return parse(res);
}

export async function scanUpload(file: File): Promise<JobDetail> {
  const fd = new FormData();
  fd.append("file", file);
  const res = await fetch("/api/scans/upload", { method: "POST", body: fd });
  return parse(res);
}

export async function getScan(id: string): Promise<JobDetail> {
  const res = await fetch(`/api/scans/${id}`);
  return parse(res);
}
