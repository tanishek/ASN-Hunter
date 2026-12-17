"""SQLite storage."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  asn INTEGER NOT NULL,
  holder TEXT, announced INTEGER, rir TEXT, peeringdb TEXT,
  started_at TEXT NOT NULL, finished_at TEXT,
  status TEXT NOT NULL DEFAULT 'running',
  progress TEXT, error TEXT,
  prefix_count INTEGER DEFAULT 0,
  candidate_count INTEGER DEFAULT 0,
  malicious_count INTEGER DEFAULT 0,
  suspicious_count INTEGER DEFAULT 0,
  options TEXT, source_status TEXT, asn_flags TEXT, warnings TEXT
);
CREATE TABLE IF NOT EXISTS prefixes(
  scan_id INTEGER NOT NULL, prefix TEXT NOT NULL, version INTEGER NOT NULL,
  PRIMARY KEY(scan_id, prefix)
);
CREATE TABLE IF NOT EXISTS ips(
  scan_id INTEGER NOT NULL, ip TEXT NOT NULL, version INTEGER, prefix TEXT,
  score INTEGER, confidence INTEGER, verdict TEXT,
  categories TEXT, sources TEXT, source_count INTEGER,
  ports TEXT, hostnames TEXT, tags TEXT, vulns TEXT,
  first_seen TEXT, is_new INTEGER DEFAULT 0, last_observed TEXT, benign INTEGER DEFAULT 0,
  PRIMARY KEY(scan_id, ip)
);
CREATE TABLE IF NOT EXISTS evidence(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id INTEGER NOT NULL, ip TEXT NOT NULL,
  source TEXT, category TEXT, severity REAL, reliability REAL,
  detail TEXT, observed_at TEXT, url TEXT
);
CREATE TABLE IF NOT EXISTS net_findings(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id INTEGER NOT NULL, prefix TEXT, feed_net TEXT, relation TEXT,
  source TEXT, category TEXT, detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_ips_scan_score ON ips(scan_id, score DESC);
CREATE INDEX IF NOT EXISTS idx_ev_scan_ip ON evidence(scan_id, ip);
CREATE INDEX IF NOT EXISTS idx_scans_asn ON scans(asn, id);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def connect(path: Path | str) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path), timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(SCHEMA)
    return conn


def create_scan(conn: sqlite3.Connection, asn: int, options: dict) -> int:
    cur = conn.execute(
        "INSERT INTO scans(asn, started_at, status, progress, options) VALUES(?,?,?,?,?)",
        (asn, now_iso(), "running", "queued", json.dumps(options)),
    )
    conn.commit()
    return int(cur.lastrowid)


def update_scan(conn: sqlite3.Connection, scan_id: int, **fields) -> None:
    if not fields:
        return
    cols = ", ".join(f"{k}=?" for k in fields)
    vals = [json.dumps(v) if isinstance(v, (list, dict)) else v for v in fields.values()]
    conn.execute(f"UPDATE scans SET {cols} WHERE id=?", (*vals, scan_id))
    conn.commit()


def set_progress(conn: sqlite3.Connection, scan_id: int, msg: str) -> None:
    update_scan(conn, scan_id, progress=msg)
