"""SQLite persistence layer for PhishGuard scan history and statistics."""

from __future__ import annotations

import csv
import io
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from .config import DEFAULT_DB_PATH


class ScanStorage:
    """Thread-safe lightweight SQLite storage for scan records."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path) if db_path else DEFAULT_DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    scan_type TEXT NOT NULL,
                    target TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    risk_level TEXT NOT NULL,
                    risk_label TEXT NOT NULL,
                    findings_json TEXT NOT NULL,
                    recommendations_json TEXT NOT NULL,
                    metadata_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_scans_risk_level ON scans(risk_level)"
            )

    def save_scan(self, result: dict[str, Any]) -> dict[str, Any]:
        """Persist a scan result and return it enriched with id and created_at."""
        created_at = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO scans (
                    created_at, scan_type, target, risk_score, risk_level,
                    risk_label, findings_json, recommendations_json, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    created_at,
                    result["scan_type"],
                    result["target"],
                    int(result["risk_score"]),
                    result["risk_level"],
                    result["risk_label"],
                    json.dumps(result.get("findings", [])),
                    json.dumps(result.get("recommendations", [])),
                    json.dumps(result.get("metadata", {})),
                ),
            )
            scan_id = cursor.lastrowid
        enriched = dict(result)
        enriched["id"] = scan_id
        enriched["created_at"] = created_at
        return enriched

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "created_at": row["created_at"],
            "scan_type": row["scan_type"],
            "target": row["target"],
            "risk_score": row["risk_score"],
            "risk_level": row["risk_level"],
            "risk_label": row["risk_label"],
            "findings": json.loads(row["findings_json"]),
            "recommendations": json.loads(row["recommendations_json"]),
            "metadata": json.loads(row["metadata_json"]),
        }

    def list_scans(
        self,
        limit: int = 50,
        risk_level: str | None = None,
        scan_type: str | None = None,
    ) -> list[dict[str, Any]]:
        """Retrieve recent scans with optional risk_level and scan_type filters."""
        limit = max(1, min(int(limit), 500))
        clauses: list[str] = []
        params: list[Any] = []
        if risk_level in {"safe", "suspicious", "phishing"}:
            clauses.append("risk_level = ?")
            params.append(risk_level)
        if scan_type in {"url", "email"}:
            clauses.append("scan_type = ?")
            params.append(scan_type)

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM scans {where} ORDER BY id DESC LIMIT ?",
                params,
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_scan(self, scan_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        return self._row_to_dict(row) if row else None

    def delete_scan(self, scan_id: int) -> bool:
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return cursor.rowcount > 0

    def clear_history(self) -> int:
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM scans")
        return cursor.rowcount

    def get_stats(self) -> dict[str, Any]:
        """Return aggregate KPIs across all stored scans."""
        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
            avg_score = conn.execute(
                "SELECT COALESCE(AVG(risk_score), 0) FROM scans"
            ).fetchone()[0]
            by_level = dict(
                conn.execute(
                    "SELECT risk_level, COUNT(*) FROM scans GROUP BY risk_level"
                ).fetchall()
            )
            by_type = dict(
                conn.execute(
                    "SELECT scan_type, COUNT(*) FROM scans GROUP BY scan_type"
                ).fetchall()
            )

        return {
            "total_scans": total,
            "safe_count": by_level.get("safe", 0),
            "suspicious_count": by_level.get("suspicious", 0),
            "phishing_count": by_level.get("phishing", 0),
            "url_scans": by_type.get("url", 0),
            "email_scans": by_type.get("email", 0),
            "average_risk_score": round(float(avg_score), 1),
        }

    def export_csv(self) -> str:
        """Export scan history as CSV text."""
        scans = self.list_scans(limit=500)
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            "id", "created_at", "scan_type", "target",
            "risk_score", "risk_level", "risk_label", "top_finding",
        ])
        for s in scans:
            top = s["findings"][0]["title"] if s["findings"] else ""
            writer.writerow([
                s["id"], s["created_at"], s["scan_type"], s["target"],
                s["risk_score"], s["risk_level"], s["risk_label"], top,
            ])
        return buf.getvalue()
