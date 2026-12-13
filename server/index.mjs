/**
 * Publishable Node host: serves frontend/dist and a FastAPI-compatible API subset.
 * Prefer the Python FastAPI backend for full local fidelity (SkillTotal/SkillSpector via uvx).
 * This server always calls real APIs and never fabricates engine verdicts.
 */
import express from "express";
import multer from "multer";
import { randomUUID } from "crypto";
import { mkdir, writeFile } from "fs/promises";
import { existsSync } from "fs";
import os from "os";
import path from "path";
import { fileURLToPath } from "url";
import { spawn } from "child_process";
import dns from "dns/promises";
import { getIdentity } from "../cursor/identity.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const DIST = path.join(ROOT, "frontend", "dist");
// Published host filesystem is read-only under the app root; keep workspaces in /tmp.
const DATA = path.join(os.tmpdir(), "skillsecscan-workspaces");
const PORT = Number(process.env.PORT || 3000);
const MAX_PASTE = 500_000;
const MAX_UPLOAD = 5 * 1024 * 1024;
const MAX_FETCH = 5 * 1024 * 1024;
const RATE_WINDOW_MS = 60_000;
const RATE_MAX = 10;
const MAX_ACTIVE = 3;

const ALLOWED_HOSTS = new Set([
  "github.com",
  "www.github.com",
  "raw.githubusercontent.com",
  "gist.githubusercontent.com",
  "objects.githubusercontent.com",
]);

const rateBuckets = new Map();

const ENGINES = [
  { id: "snyk_labs", name: "Snyk Agent Scan", category: "online", homepage: "https://labs.snyk.io/experiments/skill-scan/" },
  { id: "skills_sh", name: "skills.sh Audits", category: "online", homepage: "https://skills.sh/audits" },
  { id: "skillsecurity", name: "SkillSecurity", category: "online", homepage: "https://skillsecurity.net/zh" },
  { id: "unpwned", name: "UNPWNED", category: "online", homepage: "https://www.unpwned.io/skill-scanner" },
  { id: "skilltotal", name: "SkillTotal", category: "online", homepage: "https://www.skilltotal.ai/" },
  { id: "skillaudit", name: "SkillAudit", category: "online", homepage: "https://skillaudit.vercel.app/" },
  { id: "skillrisk", name: "SkillRisk", category: "link_out", homepage: "https://skillrisk.org/" },
  { id: "cisco_skill_scanner", name: "Cisco skill-scanner", category: "local", homepage: "https://pypi.org/project/skill-scanner/" },
  { id: "nvidia_skillspector", name: "NVIDIA SkillSpector", category: "local", homepage: "https://pypi.org/project/skillspector/" },
  { id: "snyk_cli", name: "Snyk CLI (Agent Scan)", category: "local", homepage: "https://pypi.org/project/snyk-agent-scan/" },
];

const jobs = new Map();
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: MAX_UPLOAD } });

function safeFilename(name, fallback = "SKILL.md") {
  const base = path.basename(String(name || fallback));
  if (!base || base === "." || base === "..") return fallback;
  return base.slice(0, 180);
}

function isBlockedIp(ip) {
  if (!ip) return true;
  if (ip === "127.0.0.1" || ip === "::1" || ip === "0.0.0.0") return true;
  if (ip.startsWith("10.") || ip.startsWith("192.168.") || ip.startsWith("169.254.")) return true;
  const m = ip.match(/^172\.(\d+)\./);
  if (m && Number(m[1]) >= 16 && Number(m[1]) <= 31) return true;
  if (ip.startsWith("fc") || ip.startsWith("fd") || ip.startsWith("fe80")) return true;
  return false;
}

async function assertPublicHost(host) {
  const h = String(host || "").toLowerCase().replace(/\.$/, "");
  if (!h) throw new Error("missing host");
  if (h === "metadata.google.internal" || h === "metadata.google.com") throw new Error("blocked host");
  if (/^\d+\.\d+\.\d+\.\d+$/.test(h) || h.includes(":")) {
    if (isBlockedIp(h)) throw new Error("blocked address");
    return;
  }
  const records = await dns.lookup(h, { all: true });
  if (!records.length) throw new Error("DNS failed");
  for (const r of records) {
    if (isBlockedIp(r.address)) throw new Error("host resolves to a private address");
  }
}

function hostAllowed(host) {
  const h = String(host || "").toLowerCase().replace(/\.$/, "");
  if (ALLOWED_HOSTS.has(h)) return true;
  if (h.endsWith(".githubusercontent.com")) return true;
  return false;
}

function validateFetchUrl(url) {
  let u;
  try {
    u = new URL(String(url || "").trim());
  } catch {
    throw new Error("invalid url");
  }
  if (u.protocol !== "https:") throw new Error("only https URLs are allowed");
  if (u.username || u.password) throw new Error("URLs with credentials are not allowed");
  if (!hostAllowed(u.hostname)) {
    throw new Error("URL host not allowed — use a GitHub skill URL");
  }
  return u.toString();
}

async function safeFetchText(url, redirectsLeft = 3) {
  const current = validateFetchUrl(url);
  await assertPublicHost(new URL(current).hostname);
  const res = await fetch(current, { redirect: "manual" });
  if ([301, 302, 303, 307, 308].includes(res.status)) {
    if (redirectsLeft <= 0) throw new Error("too many redirects");
    const loc = res.headers.get("location");
    if (!loc) throw new Error("redirect without location");
    const next = loc.startsWith("http") ? loc : new URL(loc, current).toString();
    return safeFetchText(next, redirectsLeft - 1);
  }
  if (!res.ok) throw new Error(`fetch ${res.status}`);
  const buf = Buffer.from(await res.arrayBuffer());
  if (buf.length > MAX_FETCH) throw new Error("response too large");
  return buf.toString("utf8");
}

function rateCheck(ownerId) {
  const now = Date.now();
  let bucket = rateBuckets.get(ownerId);
  if (!bucket) {
    bucket = [];
    rateBuckets.set(ownerId, bucket);
  }
  while (bucket.length && now - bucket[0] > RATE_WINDOW_MS) bucket.shift();
  if (bucket.length >= RATE_MAX) {
    const err = new Error("rate limit exceeded");
    err.status = 429;
    throw err;
  }
  const active = [...jobs.values()].filter(
    (j) => j.owner_id === ownerId && (j.status === "queued" || j.status === "running"),
  ).length;
  if (active >= MAX_ACTIVE) {
    const err = new Error("too many active scans");
    err.status = 429;
    throw err;
  }
  bucket.push(now);
}

async function requireOwner(req, res) {
  const identity = await getIdentity(req);
  if (!identity.verified) {
    res.status(401).json({ detail: "authentication required", reason: identity.reason });
    return null;
  }
  return identity.sub;
}

function pending(engine) {
  return {
    engine_id: engine.id,
    engine_name: engine.name,
    category: engine.category,
    status: "pending",
    findings: [],
    external_url: engine.homepage,
  };
}

function mapRisk(level, score) {
  const t = String(level || "").toLowerCase();
  if (["clean", "safe", "allow", "pass", "ok", "none", "low"].includes(t)) return "clean";
  if (["critical", "malicious", "deny", "block", "unsafe"].includes(t)) return "malicious";
  if (["high", "suspicious", "warn", "warning", "review", "moderate", "medium"].includes(t)) return "suspicious";
  if (typeof score === "number") {
    if (score >= 80) return "malicious";
    if (score >= 40) return "suspicious";
    return "clean";
  }
  return "suspicious";
}

function githubRawFromBlob(url) {
  const m = url.match(/https?:\/\/github\.com\/([^/]+)\/([^/]+)\/blob\/([^/]+)\/(.+)/);
  if (!m) return null;
  return {
    raw: `https://raw.githubusercontent.com/${m[1]}/${m[2]}/${m[3]}/${m[4]}`,
    ownerRepo: `${m[1]}/${m[2]}`,
    skillName: path.basename(path.dirname(m[4])) === m[2] ? path.basename(m[4], ".md") : path.basename(path.dirname(m[4])),
  };
}

async function materializeUrl(url, workspace) {
  await mkdir(workspace, { recursive: true });
  validateFetchUrl(url);
  const blob = githubRawFromBlob(url);
  let sourceUrl = url;
  let skillText;
  let ownerRepo = null;
  let skillName = null;
  if (blob) {
    skillText = await safeFetchText(blob.raw);
    sourceUrl = blob.raw;
    ownerRepo = blob.ownerRepo;
    skillName = blob.skillName;
  } else {
    // Non-blob URLs must still pass the GitHub host allowlist.
    skillText = await safeFetchText(url);
  }
  const skillMd = path.join(workspace, "SKILL.md");
  await writeFile(skillMd, skillText, "utf8");
  return { source_url: sourceUrl, skill_text: skillText, skill_md: skillMd, owner_repo: ownerRepo, skill_name: skillName, display: url };
}

function run(cmd, args, opts = {}) {
  return new Promise((resolve) => {
    const child = spawn(cmd, args, { ...opts, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    let settled = false;
    const finish = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(result);
    };
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      finish({ code: -1, stdout, stderr: stderr + "\ntimeout" });
    }, opts.timeout || 120000);
    child.on("error", (err) => {
      finish({
        code: err.code === "ENOENT" ? 127 : -1,
        stdout,
        stderr: stderr + String(err.message || err),
      });
    });
    child.on("close", (code) => {
      finish({ code, stdout, stderr });
    });
  });
}

async function adapterSkillAudit(meta) {
  const started = Date.now();
  const body = meta.source_url
    ? { url: meta.source_url }
    : { content: meta.skill_text };
  const endpoint = meta.source_url
    ? "https://skillaudit.vercel.app/scan/url"
    : "https://skillaudit.vercel.app/scan/content";
  const res = await fetch(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    return {
      engine_id: "skillaudit",
      engine_name: "SkillAudit",
      category: "online",
      status: "degraded",
      summary: `HTTP ${res.status}`,
      degraded_reason: "http_error",
      findings: [],
      external_url: "https://skillaudit.vercel.app/",
      duration_ms: Date.now() - started,
    };
  }
  const data = await res.json();
  const findings = (data.findings || []).map((item) => ({
    title: item.title || item.rule || item.id || "Finding",
    severity: String(item.severity || item.level || "unknown").toLowerCase(),
    description: item.description || item.message || null,
    evidence: item.evidence || item.match || null,
    location: item.line != null ? String(item.line) : null,
  }));
  return {
    engine_id: "skillaudit",
    engine_name: "SkillAudit",
    category: "online",
    status: mapRisk(data.riskLevel, data.riskScore),
    summary: `risk=${data.riskLevel} score=${data.riskScore} findings=${findings.length}`,
    risk_score: data.riskScore ?? null,
    risk_level: data.riskLevel ?? null,
    findings,
    raw: data,
    external_url: "https://skillaudit.vercel.app/",
    duration_ms: Date.now() - started,
  };
}

async function adapterSkillsSh(meta) {
  const started = Date.now();
  const base = {
    engine_id: "skills_sh",
    engine_name: "skills.sh Audits",
    category: "online",
    findings: [],
    external_url: "https://skills.sh/audits",
    duration_ms: 0,
  };
  if (!meta.owner_repo || !meta.skill_name) {
    return {
      ...base,
      status: "degraded",
      summary: "无法解析 owner/repo + skill（仅支持已收录审计查询）",
      degraded_reason: "lookup_only_needs_github_skill",
      duration_ms: Date.now() - started,
    };
  }
  const url = `https://skills.sh/api/audit?source=${encodeURIComponent(meta.owner_repo)}&skills=${encodeURIComponent(meta.skill_name)}`;
  const res = await fetch(url);
  if (!res.ok) {
    return {
      ...base,
      status: "degraded",
      summary: `HTTP ${res.status}`,
      degraded_reason: "http_error",
      duration_ms: Date.now() - started,
    };
  }
  const data = await res.json();
  const skillData = data[meta.skill_name];
  if (!skillData) {
    return {
      ...base,
      status: "degraded",
      summary: `skills.sh 暂无 ${meta.owner_repo}/${meta.skill_name} 的审计记录`,
      degraded_reason: "not_in_catalog",
      duration_ms: Date.now() - started,
      external_url: `https://skills.sh/${meta.owner_repo}/${meta.skill_name}`,
    };
  }
  let worst = "clean";
  const findings = Object.entries(skillData).map(([engine, payload]) => {
    const risk = payload?.risk || "unknown";
    const st = mapRisk(risk);
    if (st === "malicious") worst = "malicious";
    else if (st === "suspicious" && worst === "clean") worst = "suspicious";
    return {
      title: `${engine}: ${risk}`,
      severity: st === "malicious" ? "high" : st === "suspicious" ? "medium" : "low",
      description: `analyzedAt=${payload?.analyzedAt} alerts=${payload?.alerts} score=${payload?.score}`,
      category: engine,
    };
  });
  return {
    ...base,
    status: worst,
    summary: `catalog lookup ${meta.owner_repo}/${meta.skill_name}`,
    findings,
    raw: skillData,
    external_url: `https://skills.sh/${meta.owner_repo}/${meta.skill_name}`,
    duration_ms: Date.now() - started,
  };
}

async function adapterSkillTotal(meta) {
  const started = Date.now();
  const uvx = process.env.HOME ? path.join(process.env.HOME, ".local", "bin", "uvx") : "uvx";
  const bin = existsSync(uvx) ? uvx : "uvx";
  const result = await run(bin, ["--from", "skilltotal==1.38.0", "skilltotal", "scan", "--json", meta.workspace], {
    timeout: 180000,
  });
  if (result.code === 127 || /not found|ENOENT/i.test(result.stderr)) {
    return {
      engine_id: "skilltotal",
      engine_name: "SkillTotal",
      category: "online",
      status: "not_installed",
      summary: "需要 uv/uvx 以运行 skilltotal CLI",
      degraded_reason: "uvx_missing",
      findings: [],
      external_url: "https://www.skilltotal.ai/",
      duration_ms: Date.now() - started,
    };
  }
  const idx = result.stdout.indexOf("{");
  if (idx < 0) {
    return {
      engine_id: "skilltotal",
      engine_name: "SkillTotal",
      category: "online",
      status: "degraded",
      summary: "SkillTotal 无 JSON 输出",
      error: result.stderr.slice(0, 500),
      degraded_reason: "cli_error",
      findings: [],
      external_url: "https://www.skilltotal.ai/",
      duration_ms: Date.now() - started,
    };
  }
  try {
    const data = JSON.parse(result.stdout.slice(idx));
    return {
      engine_id: "skilltotal",
      engine_name: "SkillTotal",
      category: "online",
      status: mapRisk(data.risk_level, data.risk_score),
      summary: data.verdict?.headline || data.summary || `risk=${data.risk_level}`,
      risk_score: data.risk_score ?? null,
      risk_level: data.risk_level ?? null,
      findings: (data.findings || []).slice(0, 50).map((item) => ({
        title: item.title || item.rule || item.id || "Finding",
        severity: String(item.severity || "unknown").toLowerCase(),
        description: item.message || item.summary || null,
        evidence: item.snippet || null,
        location: item.file ? `${item.file}:${item.line_start || ""}` : null,
      })),
      raw: { risk_score: data.risk_score, risk_level: data.risk_level, verdict: data.verdict },
      external_url: "https://www.skilltotal.ai/",
      duration_ms: Date.now() - started,
    };
  } catch (err) {
    return {
      engine_id: "skilltotal",
      engine_name: "SkillTotal",
      category: "online",
      status: "degraded",
      summary: "无法解析 SkillTotal JSON",
      error: String(err),
      degraded_reason: "parse_error",
      findings: [],
      external_url: "https://www.skilltotal.ai/",
      duration_ms: Date.now() - started,
    };
  }
}

function staticDegraded(engine, summary, reason, status = "degraded") {
  return {
    engine_id: engine.id,
    engine_name: engine.name,
    category: engine.category,
    status,
    summary,
    degraded_reason: reason,
    findings: [],
    external_url: engine.homepage,
  };
}

async function runEngines(job) {
  const meta = job.meta;
  const byId = Object.fromEntries(ENGINES.map((e) => [e.id, e]));
  const tasks = [
    adapterSkillAudit(meta),
    adapterSkillsSh(meta),
    adapterSkillTotal(meta),
    Promise.resolve(staticDegraded(byId.snyk_labs, "Snyk Labs API 常拒绝自动化请求；请用官网或本地 CLI", "auth_or_bot_block")),
    Promise.resolve(staticDegraded(byId.skillsecurity, "API 需要 Cloudflare Turnstile，无法在服务端代扫", "turnstile_required")),
    Promise.resolve(
      staticDegraded(
        byId.unpwned,
        process.env.UNPWNED_API_KEY ? "Node host 未接线 UNPWNED CLI；请用 Python 后端" : "需要 UNPWNED_API_KEY",
        process.env.UNPWNED_API_KEY ? "use_python_backend" : "api_key_required",
      ),
    ),
    Promise.resolve(staticDegraded(byId.skillrisk, "SkillRisk 为纯浏览器端扫描", "client_local_only", "link_out")),
    Promise.resolve(staticDegraded(byId.cisco_skill_scanner, "Node host：请用 Python 后端 + uvx skill-scanner", "use_python_backend", "not_installed")),
    Promise.resolve(staticDegraded(byId.nvidia_skillspector, "Node host：请用 Python 后端 + uvx skillspector", "use_python_backend", "not_installed")),
    Promise.resolve(staticDegraded(byId.snyk_cli, "Node host：请用 Python 后端 + uvx snyk-agent-scan", "use_python_backend", "not_installed")),
  ];

  const results = await Promise.all(
    tasks.map(async (p) => {
      try {
        return await p;
      } catch (err) {
        return {
          engine_id: "unknown",
          engine_name: "unknown",
          category: "online",
          status: "error",
          summary: "adapter crashed",
          error: String(err),
          findings: [],
        };
      }
    }),
  );

  // Keep engine order from ENGINES
  const map = new Map(results.map((r) => [r.engine_id, r]));
  job.engines = ENGINES.map((e) => map.get(e.id) || pending(e));
  job.engines_done = job.engines.length;
  const statuses = job.engines.map((e) => e.status);
  if (statuses.includes("malicious")) job.verdict = "malicious";
  else if (statuses.includes("suspicious")) job.verdict = "suspicious";
  else if (statuses.filter((s) => ["clean", "suspicious", "malicious"].includes(s)).every((s) => s === "clean") && statuses.includes("clean"))
    job.verdict = "clean";
  else job.verdict = "degraded";
  job.status = "completed";
  job.updated_at = new Date().toISOString();
}

function publicJob(job) {
  return {
    id: job.id,
    status: job.status,
    created_at: job.created_at,
    updated_at: job.updated_at,
    target: job.target,
    engines_total: job.engines_total,
    engines_done: job.engines_done,
    verdict: job.verdict,
    risk_score: job.risk_score,
    engines: job.engines,
  };
}

const app = express();
app.disable("x-powered-by");
app.use(express.json({ limit: "512kb" }));

app.get("/api/health", (_req, res) => {
  res.json({ ok: true, service: "SkillSecScan", host: "node", engines: ENGINES.length });
});

app.get("/api/engines", (_req, res) => {
  res.json(ENGINES.map((e) => ({ id: e.id, name: e.name, category: e.category, homepage: e.homepage })));
});

app.post("/api/scans/url", async (req, res) => {
  try {
    const ownerId = await requireOwner(req, res);
    if (!ownerId) return;
    rateCheck(ownerId);
    const url = String(req.body?.url || "").trim();
    if (!url) return res.status(400).json({ detail: "url required" });
    if (url.length > 2000) return res.status(400).json({ detail: "url too long" });
    const id = randomUUID().replace(/-/g, "").slice(0, 12);
    const workspace = path.join(DATA, id);
    const meta = await materializeUrl(url, workspace);
    meta.workspace = workspace;
    const job = {
      id,
      owner_id: ownerId,
      status: "running",
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
      target: {
        kind: "url",
        url,
        filename: null,
        display: url,
        skill_name: meta.skill_name,
        owner_repo: meta.owner_repo,
      },
      engines_total: ENGINES.length,
      engines_done: 0,
      verdict: null,
      risk_score: null,
      engines: ENGINES.map(pending),
      meta,
    };
    jobs.set(id, job);
    res.set("Cache-Control", "private, no-store");
    res.json(publicJob(job));
    runEngines(job).catch((err) => {
      job.status = "failed";
      job.verdict = "degraded";
      job.updated_at = new Date().toISOString();
      console.error(err);
    });
  } catch (err) {
    const status = err.status || 400;
    res.status(status).json({ detail: `无法获取 skill：${err.message || err}` });
  }
});

app.post("/api/scans/paste", async (req, res) => {
  try {
    const ownerId = await requireOwner(req, res);
    if (!ownerId) return;
    rateCheck(ownerId);
    const content = String(req.body?.content || "");
    const filename = safeFilename(req.body?.filename || "SKILL.md");
    if (!content) return res.status(400).json({ detail: "content required" });
    if (content.length > MAX_PASTE) return res.status(400).json({ detail: "content too large" });
    const id = randomUUID().replace(/-/g, "").slice(0, 12);
    const workspace = path.join(DATA, id);
    await mkdir(workspace, { recursive: true });
    const skillMd = path.join(workspace, filename);
    if (!skillMd.startsWith(workspace + path.sep)) {
      return res.status(400).json({ detail: "invalid filename" });
    }
    await writeFile(skillMd, content, "utf8");
    const meta = {
      workspace,
      skill_text: content,
      skill_md: skillMd,
      source_url: null,
      owner_repo: null,
      skill_name: null,
      display: filename,
    };
    const job = {
      id,
      owner_id: ownerId,
      status: "running",
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
      target: { kind: "paste", url: null, filename, display: filename, skill_name: null, owner_repo: null },
      engines_total: ENGINES.length,
      engines_done: 0,
      verdict: null,
      risk_score: null,
      engines: ENGINES.map(pending),
      meta,
    };
    jobs.set(id, job);
    res.set("Cache-Control", "private, no-store");
    res.json(publicJob(job));
    runEngines(job).catch(console.error);
  } catch (err) {
    const status = err.status || 400;
    res.status(status).json({ detail: String(err.message || err) });
  }
});

app.post("/api/scans/upload", upload.single("file"), async (req, res) => {
  try {
    const ownerId = await requireOwner(req, res);
    if (!ownerId) return;
    rateCheck(ownerId);
    if (!req.file) return res.status(400).json({ detail: "file required" });
    if (req.file.size > MAX_UPLOAD) return res.status(400).json({ detail: "file too large (max 5MB)" });
    const id = randomUUID().replace(/-/g, "").slice(0, 12);
    const workspace = path.join(DATA, id);
    await mkdir(workspace, { recursive: true });
    const filename = safeFilename(req.file.originalname || "SKILL.md");
    const destName = filename.toLowerCase().endsWith(".md") ? filename : "SKILL.md";
    const skillMd = path.join(workspace, destName);
    if (!skillMd.startsWith(workspace + path.sep)) {
      return res.status(400).json({ detail: "invalid filename" });
    }
    await writeFile(skillMd, req.file.buffer);
    const content = req.file.buffer.toString("utf8");
    const meta = {
      workspace,
      skill_text: content,
      skill_md: skillMd,
      source_url: null,
      owner_repo: null,
      skill_name: null,
      display: filename,
    };
    const job = {
      id,
      owner_id: ownerId,
      status: "running",
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
      target: { kind: "upload", url: null, filename, display: filename, skill_name: null, owner_repo: null },
      engines_total: ENGINES.length,
      engines_done: 0,
      verdict: null,
      risk_score: null,
      engines: ENGINES.map(pending),
      meta,
    };
    jobs.set(id, job);
    res.set("Cache-Control", "private, no-store");
    res.json(publicJob(job));
    runEngines(job).catch(console.error);
  } catch (err) {
    const status = err.status || 400;
    res.status(status).json({ detail: String(err.message || err) });
  }
});

app.get("/api/scans", async (req, res) => {
  const ownerId = await requireOwner(req, res);
  if (!ownerId) return;
  const list = [...jobs.values()]
    .filter((j) => j.owner_id === ownerId)
    .sort((a, b) => (a.created_at < b.created_at ? 1 : -1))
    .slice(0, 20)
    .map(publicJob);
  res.set("Cache-Control", "private, no-store");
  res.json(list);
});

app.get("/api/scans/:id", async (req, res) => {
  const ownerId = await requireOwner(req, res);
  if (!ownerId) return;
  const id = String(req.params.id || "");
  if (!/^[a-zA-Z0-9]{1,32}$/.test(id)) return res.status(404).json({ detail: "scan not found" });
  const job = jobs.get(id);
  if (!job || job.owner_id !== ownerId) return res.status(404).json({ detail: "scan not found" });
  res.set("Cache-Control", "private, no-store");
  res.json(publicJob(job));
});

if (existsSync(DIST)) {
  app.use(
    express.static(DIST, {
      fallthrough: true,
      index: false,
      dotfiles: "deny",
    }),
  );
  app.get("*", (req, res) => {
    if (req.path.startsWith("/api/")) return res.status(404).json({ detail: "not found" });
    res.sendFile(path.join(DIST, "index.html"), { root: undefined, dotfiles: "deny" });
  });
} else {
  app.get("/", (_req, res) => {
    res.type("html").send("<p>frontend/dist missing — run npm run build</p>");
  });
}

app.listen(PORT, "0.0.0.0", () => {
  console.log(`SkillSecScan listening on http://127.0.0.1:${PORT}`);
});
