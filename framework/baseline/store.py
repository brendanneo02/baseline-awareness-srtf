import sqlite3
from datetime import datetime, timezone, timedelta
from pathlib import Path

from framework.fingerprint.fingerprint import Fingerprint


def _now_iso() -> str:
    return datetime.now(timezone(timedelta(hours=8))).strftime("%Y-%m-%dT%H:%M:%S+08:00")


_DEFAULT_DB = Path(__file__).parent / "baseline.sqlite3"
_SCHEMA = Path(__file__).parent / "schema.sql"


class BaselineStore:
    """A wrapper around the SQLite baseline database."""

    def __init__(self, db_path=_DEFAULT_DB):
        self.db_path = str(db_path)
        self._conn = sqlite3.connect(self.db_path)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._ensure_schema()

    def _ensure_schema(self):
        with open(_SCHEMA) as f:
            self._conn.executescript(f.read())
        # Defensive migration for DBs created before scenario_label existed.
        cols = [r[1] for r in self._conn.execute(
            "PRAGMA table_info(scan_runs)")]
        if "scenario_label" not in cols:
            self._conn.execute(
                "ALTER TABLE scan_runs ADD COLUMN scenario_label TEXT")
        if "duration_ms" not in cols:
            self._conn.execute(
                "ALTER TABLE scan_runs ADD COLUMN duration_ms REAL")
        self._conn.commit()

    def close(self):
        self._conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def add_fingerprints(self, fingerprints) -> int:
        """Insert fingerprints, ignoring any whose id already exists."""
        inserted = 0
        sql = (
            "INSERT OR IGNORE INTO fingerprints "
            "(id, target, endpoint, method, vulnerability_class, severity, "
            "payload, detection_type, detection_value, status, "
            "source_scanner, created_at, last_verified_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        )
        for fp in fingerprints:
            cur = self._conn.execute(
                sql,
                (
                    fp.id, fp.target, fp.endpoint, fp.method,
                    fp.vulnerability_class, fp.severity, fp.payload,
                    fp.detection_type, fp.detection_value, fp.status,
                    fp.source_scanner, fp.created_at, fp.last_verified_at,
                ),
            )
            inserted += cur.rowcount
        self._conn.commit()
        return inserted

    def get_baseline(self, target):
        """Return all fingerprints for a target as a list of dicts."""
        rows = self._conn.execute(
            "SELECT * FROM fingerprints WHERE target = ? ORDER BY id",
            (target,),
        ).fetchall()
        return [dict(row) for row in rows]

    def get_fingerprint(self, fingerprint_id):
        """Return a single fingerprint by id, or None if not found."""
        row = self._conn.execute(
            "SELECT * FROM fingerprints WHERE id = ?",
            (fingerprint_id,),
        ).fetchone()
        return dict(row) if row else None

    def set_status(self, fingerprint_id, status) -> bool:
        """Update a fingerprint's status. Returns True if a row changed."""
        if status not in ("open", "remediated", "regressed"):
            raise ValueError("Invalid status: " + str(status))
        cur = self._conn.execute(
            "UPDATE fingerprints SET status = ?, last_verified_at = ? "
            "WHERE id = ?",
            (status, _now_iso(), fingerprint_id),
        )
        self._conn.commit()
        return cur.rowcount > 0

    def mark_remediated(self, fingerprint_id) -> bool:
        return self.set_status(fingerprint_id, "remediated")

    def mark_regressed(self, fingerprint_id) -> bool:
        return self.set_status(fingerprint_id, "regressed")

    def start_scan_run(self, target, scanner, pipeline_build_id="",
                       scenario_label="") -> int:
        """Record the start of a scan run and return its row id."""
        cur = self._conn.execute(
            "INSERT INTO scan_runs "
            "(pipeline_build_id, target, scanner, started_at, scenario_label) "
            "VALUES (?, ?, ?, ?, ?)",
            (pipeline_build_id, target, scanner, _now_iso(), scenario_label),
        )
        self._conn.commit()
        return cur.lastrowid

    def complete_scan_run(self, scan_run_id, duration_ms=None):
        """Stamp a scan run as completed, optionally recording its duration."""
        self._conn.execute(
            "UPDATE scan_runs SET completed_at = ?, duration_ms = ? "
            "WHERE id = ?",
            (_now_iso(), duration_ms, scan_run_id),
        )
        self._conn.commit()

    def record_result(self, scan_run_id, fingerprint_id, classification,
                      raw_evidence="") -> int:
        """Record one classified finding for a scan run."""
        cur = self._conn.execute(
            "INSERT INTO scan_results "
            "(scan_run_id, fingerprint_id, classification, detected_at, "
            "raw_evidence) VALUES (?, ?, ?, ?, ?)",
            (scan_run_id, fingerprint_id, classification, _now_iso(),
             raw_evidence),
        )
        self._conn.commit()
        return cur.lastrowid