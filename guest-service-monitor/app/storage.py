"""SQLite WAL 持久化狀態儲存：預期運行基準 (Baseline)、死前最後遺言、Uptime 追蹤、維護視窗與靜音設定。"""

from __future__ import annotations

import sqlite3
import threading
import time
from pathlib import Path
from typing import Any


class GuestStateStore:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS guest_baseline (
                    guest_key TEXT PRIMARY KEY,
                    name TEXT NOT NULL DEFAULT '',
                    expected_running INTEGER NOT NULL DEFAULT 1,
                    manual_override INTEGER NOT NULL DEFAULT 0,
                    maintenance_until_ts INTEGER NOT NULL DEFAULT 0,
                    first_running_ts INTEGER NOT NULL DEFAULT 0,
                    last_uptime_sec INTEGER NOT NULL DEFAULT 0,
                    last_good_metrics TEXT NOT NULL DEFAULT '',
                    cached_ip TEXT NOT NULL DEFAULT '',
                    cached_ip_source TEXT NOT NULL DEFAULT '',
                    updated_ts INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS muted_alerts (
                    alert_key TEXT PRIMARY KEY,
                    until_ts INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS meta (
                    k TEXT PRIMARY KEY,
                    v TEXT NOT NULL
                );
                """
            )

    def get_all_baselines(self) -> dict[str, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM guest_baseline").fetchall()
        return {str(r["guest_key"]): dict(r) for r in rows}

    def upsert_baseline(
        self,
        *,
        guest_key: str,
        name: str,
        expected_running: bool,
        manual_override: bool = False,
        maintenance_until_ts: int = 0,
        first_running_ts: int = 0,
        last_uptime_sec: int = 0,
        last_good_metrics: str = "",
        cached_ip: str = "",
        cached_ip_source: str = "",
    ) -> None:
        now_ts = int(time.time())
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO guest_baseline (
                    guest_key, name, expected_running, manual_override, maintenance_until_ts,
                    first_running_ts, last_uptime_sec, last_good_metrics, cached_ip, cached_ip_source, updated_ts
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(guest_key) DO UPDATE SET
                    name = excluded.name,
                    expected_running = excluded.expected_running,
                    manual_override = excluded.manual_override,
                    maintenance_until_ts = excluded.maintenance_until_ts,
                    first_running_ts = excluded.first_running_ts,
                    last_uptime_sec = excluded.last_uptime_sec,
                    last_good_metrics = excluded.last_good_metrics,
                    cached_ip = CASE WHEN excluded.cached_ip != '' THEN excluded.cached_ip ELSE guest_baseline.cached_ip END,
                    cached_ip_source = CASE WHEN excluded.cached_ip != '' THEN excluded.cached_ip_source ELSE guest_baseline.cached_ip_source END,
                    updated_ts = excluded.updated_ts
                """,
                (
                    guest_key,
                    name,
                    1 if expected_running else 0,
                    1 if manual_override else 0,
                    int(maintenance_until_ts),
                    int(first_running_ts),
                    int(last_uptime_sec),
                    last_good_metrics,
                    cached_ip,
                    cached_ip_source,
                    now_ts,
                ),
            )

    def set_expected_running(self, guest_key: str, expected: bool) -> None:
        now_ts = int(time.time())
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO guest_baseline (guest_key, expected_running, manual_override, updated_ts)
                VALUES (?, ?, 1, ?)
                ON CONFLICT(guest_key) DO UPDATE SET
                    expected_running = excluded.expected_running,
                    manual_override = 1,
                    updated_ts = excluded.updated_ts
                """,
                (guest_key, 1 if expected else 0, now_ts),
            )

    def set_guest_maintenance(self, guest_key: str, minutes: int) -> int:
        until_ts = int(time.time()) + max(0, int(minutes)) * 60 if minutes > 0 else 0
        now_ts = int(time.time())
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO guest_baseline (guest_key, maintenance_until_ts, updated_ts)
                VALUES (?, ?, ?)
                ON CONFLICT(guest_key) DO UPDATE SET
                    maintenance_until_ts = excluded.maintenance_until_ts,
                    updated_ts = excluded.updated_ts
                """,
                (guest_key, until_ts, now_ts),
            )
        return until_ts

    def get_global_maintenance_until(self) -> int:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT v FROM meta WHERE k = 'global_maintenance_until'").fetchone()
        return int(row["v"]) if row and str(row["v"]).isdigit() else 0

    def set_global_maintenance(self, minutes: int) -> int:
        until_ts = int(time.time()) + max(0, int(minutes)) * 60 if minutes > 0 else 0
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO meta (k, v) VALUES ('global_maintenance_until', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                (str(until_ts),),
            )
        return until_ts

    def mute_alert(self, alert_key: str, hours: int = 24) -> int:
        until_ts = int(time.time()) + max(1, int(hours)) * 3600
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO muted_alerts (alert_key, until_ts) VALUES (?, ?) ON CONFLICT(alert_key) DO UPDATE SET until_ts = excluded.until_ts",
                (alert_key, until_ts),
            )
        return until_ts

    def unmute_alert(self, alert_key: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM muted_alerts WHERE alert_key = ?", (alert_key,))

    def get_active_muted_keys(self) -> set[str]:
        now_ts = int(time.time())
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM muted_alerts WHERE until_ts <= ?", (now_ts,))
            rows = conn.execute("SELECT alert_key FROM muted_alerts WHERE until_ts > ?", (now_ts,)).fetchall()
        return {str(r["alert_key"]) for r in rows}
