"""SQLite 歷史流量趨勢與告警靜音儲存層。"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

from app.models import NetworkSnapshot


class NetworkStorage:
    def __init__(self, db_path: str | Path, retention_days: int = 30) -> None:
        self.db_path = Path(db_path)
        self.retention_days = retention_days
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._conn() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS metrics_history (
                    ts INTEGER NOT NULL,
                    ip TEXT NOT NULL,
                    name TEXT NOT NULL,
                    cpu_pct REAL,
                    mem_pct REAL,
                    uplink_in_mbps REAL,
                    uplink_out_mbps REAL,
                    up_ports INTEGER,
                    rtt_ms REAL
                );
                CREATE INDEX IF NOT EXISTS idx_metrics_ts ON metrics_history(ts);
                CREATE INDEX IF NOT EXISTS idx_metrics_ip_ts ON metrics_history(ip, ts);

                CREATE TABLE IF NOT EXISTS muted_alerts (
                    alert_key TEXT PRIMARY KEY,
                    muted_at INTEGER NOT NULL,
                    reason TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS latest_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    payload TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                """
            )

    def save_snapshot(self, snap: NetworkSnapshot) -> None:
        now_ts = int(time.time())
        cutoff = now_ts - self.retention_days * 86400
        with self._conn() as conn:
            for sw in snap.switches:
                up_in = round(sum(i.in_mbps for i in sw.interfaces if i.is_uplink), 3)
                up_out = round(sum(i.out_mbps for i in sw.interfaces if i.is_uplink), 3)
                conn.execute(
                    """
                    INSERT INTO metrics_history
                        (ts, ip, name, cpu_pct, mem_pct, uplink_in_mbps, uplink_out_mbps, up_ports, rtt_ms)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (now_ts, sw.ip, sw.name, sw.cpu_pct, sw.mem_pct, up_in, up_out, sw.up_ports, sw.icmp_rtt_ms),
                )
            conn.execute(
                """
                INSERT INTO latest_state (id, payload, updated_at) VALUES (1, ?, ?)
                ON CONFLICT(id) DO UPDATE SET payload = excluded.payload, updated_at = excluded.updated_at
                """,
                (json.dumps(snap.to_dict(), ensure_ascii=False), now_ts),
            )
            conn.execute("DELETE FROM metrics_history WHERE ts < ?", (cutoff,))

    def get_history(self, hours: int = 24, ip: str | None = None) -> list[dict[str, Any]]:
        since = int(time.time()) - max(1, hours) * 3600
        with self._conn() as conn:
            if ip:
                rows = conn.execute(
                    "SELECT * FROM metrics_history WHERE ts >= ? AND ip = ? ORDER BY ts ASC", (since, ip)
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM metrics_history WHERE ts >= ? ORDER BY ts ASC", (since,)
                ).fetchall()
        return [dict(r) for r in rows]

    def get_muted_keys(self) -> set[str]:
        with self._conn() as conn:
            rows = conn.execute("SELECT alert_key FROM muted_alerts").fetchall()
        return {str(r["alert_key"]) for r in rows}

    def mute(self, alert_key: str, reason: str = "") -> None:
        with self._conn() as conn:
            conn.execute(
                "INSERT INTO muted_alerts (alert_key, muted_at, reason) VALUES (?, ?, ?) "
                "ON CONFLICT(alert_key) DO UPDATE SET muted_at = excluded.muted_at, reason = excluded.reason",
                (alert_key, int(time.time()), reason),
            )

    def unmute(self, alert_key: str) -> None:
        with self._conn() as conn:
            conn.execute("DELETE FROM muted_alerts WHERE alert_key = ?", (alert_key,))
