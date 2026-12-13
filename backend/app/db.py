from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DATA_DIR = Path(__file__).resolve().parents[1] / "data"
DB_PATH = DATA_DIR / "skillsecscan.db"

_lock = threading.Lock()


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def connect() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with _lock:
        conn = connect()
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS jobs (
                    id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    target_json TEXT NOT NULL,
                    workspace TEXT,
                    verdict TEXT,
                    risk_score REAL,
                    engines_total INTEGER NOT NULL DEFAULT 0,
                    engines_done INTEGER NOT NULL DEFAULT 0,
                    owner_id TEXT
                );
                CREATE TABLE IF NOT EXISTS engine_results (
                    job_id TEXT NOT NULL,
                    engine_id TEXT NOT NULL,
                    result_json TEXT NOT NULL,
                    PRIMARY KEY (job_id, engine_id),
                    FOREIGN KEY (job_id) REFERENCES jobs(id)
                );
                """
            )
            cols = {r[1] for r in conn.execute("PRAGMA table_info(jobs)").fetchall()}
            if "owner_id" not in cols:
                conn.execute("ALTER TABLE jobs ADD COLUMN owner_id TEXT")
            conn.commit()
        finally:
            conn.close()


def create_job(
    job_id: str,
    target: dict[str, Any],
    workspace: str,
    engines_total: int,
    owner_id: str,
) -> None:
    now = _utcnow()
    with _lock:
        conn = connect()
        try:
            conn.execute(
                """
                INSERT INTO jobs (id, status, created_at, updated_at, target_json, workspace,
                                  engines_total, engines_done, owner_id)
                VALUES (?, 'queued', ?, ?, ?, ?, ?, 0, ?)
                """,
                (job_id, now, now, json.dumps(target), workspace, engines_total, owner_id),
            )
            conn.commit()
        finally:
            conn.close()


def update_job(
    job_id: str,
    *,
    status: str | None = None,
    engines_done: int | None = None,
    verdict: str | None = None,
    risk_score: float | None = None,
) -> None:
    fields: list[str] = ["updated_at = ?"]
    values: list[Any] = [_utcnow()]
    if status is not None:
        fields.append("status = ?")
        values.append(status)
    if engines_done is not None:
        fields.append("engines_done = ?")
        values.append(engines_done)
    if verdict is not None:
        fields.append("verdict = ?")
        values.append(verdict)
    if risk_score is not None:
        fields.append("risk_score = ?")
        values.append(risk_score)
    values.append(job_id)
    with _lock:
        conn = connect()
        try:
            conn.execute(
                f"UPDATE jobs SET {', '.join(fields)} WHERE id = ?",
                values,
            )
            conn.commit()
        finally:
            conn.close()


def upsert_engine_result(job_id: str, engine_id: str, result: dict[str, Any]) -> None:
    with _lock:
        conn = connect()
        try:
            conn.execute(
                """
                INSERT INTO engine_results (job_id, engine_id, result_json)
                VALUES (?, ?, ?)
                ON CONFLICT(job_id, engine_id) DO UPDATE SET result_json = excluded.result_json
                """,
                (job_id, engine_id, json.dumps(result)),
            )
            conn.commit()
        finally:
            conn.close()


def get_job(job_id: str) -> dict[str, Any] | None:
    with _lock:
        conn = connect()
        try:
            row = conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
            if not row:
                return None
            engines = conn.execute(
                "SELECT result_json FROM engine_results WHERE job_id = ?",
                (job_id,),
            ).fetchall()
            return {
                "id": row["id"],
                "status": row["status"],
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
                "target": json.loads(row["target_json"]),
                "workspace": row["workspace"],
                "verdict": row["verdict"],
                "risk_score": row["risk_score"],
                "engines_total": row["engines_total"],
                "engines_done": row["engines_done"],
                "owner_id": row["owner_id"] if "owner_id" in row.keys() else None,
                "engines": [json.loads(e["result_json"]) for e in engines],
            }
        finally:
            conn.close()


def list_jobs(limit: int = 20, owner_id: str | None = None) -> list[dict[str, Any]]:
    with _lock:
        conn = connect()
        try:
            if owner_id:
                rows = conn.execute(
                    "SELECT * FROM jobs WHERE owner_id = ? ORDER BY created_at DESC LIMIT ?",
                    (owner_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM jobs ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [
                {
                    "id": r["id"],
                    "status": r["status"],
                    "created_at": r["created_at"],
                    "updated_at": r["updated_at"],
                    "target": json.loads(r["target_json"]),
                    "verdict": r["verdict"],
                    "risk_score": r["risk_score"],
                    "engines_total": r["engines_total"],
                    "engines_done": r["engines_done"],
                    "owner_id": r["owner_id"] if "owner_id" in r.keys() else None,
                }
                for r in rows
            ]
        finally:
            conn.close()


def count_active_jobs(owner_id: str) -> int:
    with _lock:
        conn = connect()
        try:
            row = conn.execute(
                "SELECT COUNT(*) AS c FROM jobs WHERE owner_id = ? AND status IN ('queued','running')",
                (owner_id,),
            ).fetchone()
            return int(row["c"] if row else 0)
        finally:
            conn.close()
