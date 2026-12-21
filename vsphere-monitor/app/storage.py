"""SQLite 歷史趨勢、Datastore 空間預測、告警歷史與 Teams 冷卻狀態儲存模組。"""

from __future__ import annotations

import json
import math
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from app.models import PollSnapshot, utc_now_iso


class Storage:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS site_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    collected_at TEXT NOT NULL,
                    hosts_connected INTEGER NOT NULL,
                    hosts_total INTEGER NOT NULL,
                    used_cpu_pct REAL NOT NULL,
                    used_ram_pct REAL NOT NULL,
                    storage_usage_pct REAL NOT NULL,
                    vms_powered_on INTEGER NOT NULL,
                    total_snapshots INTEGER NOT NULL DEFAULT 0,
                    alert_crit_count INTEGER NOT NULL DEFAULT 0,
                    alert_warn_count INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_site_samples_ts ON site_samples(ts);

                CREATE TABLE IF NOT EXISTS host_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    collected_at TEXT NOT NULL,
                    host TEXT NOT NULL,
                    cluster TEXT NOT NULL,
                    connection_state TEXT NOT NULL,
                    cpu_pct REAL NOT NULL,
                    ram_pct REAL NOT NULL,
                    vm_powered_on INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_host_samples_host_ts ON host_samples(host, ts);

                CREATE TABLE IF NOT EXISTS vm_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    collected_at TEXT NOT NULL,
                    mo_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    host TEXT NOT NULL,
                    power_state TEXT NOT NULL,
                    cpu_pct REAL NOT NULL,
                    ram_pct REAL NOT NULL,
                    ballooned_mb INTEGER NOT NULL DEFAULT 0,
                    swapped_mb INTEGER NOT NULL DEFAULT 0,
                    cpu_ready_pct REAL DEFAULT 0.0,
                    disk_read_bps REAL DEFAULT 0.0,
                    disk_write_bps REAL DEFAULT 0.0,
                    net_in_bps REAL DEFAULT 0.0,
                    net_out_bps REAL DEFAULT 0.0
                );
                CREATE INDEX IF NOT EXISTS idx_vm_samples_moid_ts ON vm_samples(mo_id, ts);

                CREATE TABLE IF NOT EXISTS datastore_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    datastore TEXT NOT NULL,
                    used_bytes INTEGER NOT NULL,
                    capacity_bytes INTEGER NOT NULL,
                    usage_pct REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_datastore_samples_ds_ts ON datastore_samples(datastore, ts);

                CREATE TABLE IF NOT EXISTS alert_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    occurred_at TEXT NOT NULL,
                    alert_key TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    category TEXT NOT NULL,
                    target TEXT NOT NULL,
                    title TEXT NOT NULL,
                    message TEXT NOT NULL,
                    teams_sent INTEGER NOT NULL DEFAULT 0,
                    teams_error TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_alert_events_ts ON alert_events(ts);

                CREATE TABLE IF NOT EXISTS muted_alerts (
                    alert_key TEXT PRIMARY KEY,
                    reason TEXT NOT NULL DEFAULT '',
                    muted_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS teams_notify_state (
                    alert_key TEXT PRIMARY KEY,
                    state TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    last_notified_ts INTEGER NOT NULL,
                    last_title TEXT NOT NULL DEFAULT '',
                    last_target TEXT NOT NULL DEFAULT '',
                    last_category TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS latest_snapshot (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    collected_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS external_state (
                    key TEXT PRIMARY KEY,
                    updated_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                """
            )
            # 相容既有 SQLite 資料庫：自動補齊新版 vm_samples 效能欄位
            existing_cols = {
                str(r["name"]) for r in conn.execute("PRAGMA table_info(vm_samples)").fetchall()
            }
            for col_name, col_def in (
                ("cpu_ready_pct", "REAL DEFAULT 0.0"),
                ("disk_read_bps", "REAL DEFAULT 0.0"),
                ("disk_write_bps", "REAL DEFAULT 0.0"),
                ("net_in_bps", "REAL DEFAULT 0.0"),
                ("net_out_bps", "REAL DEFAULT 0.0"),
            ):
                if col_name not in existing_cols:
                    conn.execute(f"ALTER TABLE vm_samples ADD COLUMN {col_name} {col_def};")

    def save_snapshot(self, snapshot: PollSnapshot) -> None:
        now_ts = int(time.time())
        s = snapshot.summary
        crit_cnt = sum(1 for a in snapshot.alerts if a.severity == "critical" and not a.muted)
        warn_cnt = sum(1 for a in snapshot.alerts if a.severity == "warning" and not a.muted)

        with self._lock, self._connect() as conn:
            # 僅在採集成功（非 error）時寫入趨勢樣本，避免短暫連線失敗在趨勢圖造成歸零斷崖
            if snapshot.collector_status != "error":
                conn.execute(
                    """
                    INSERT INTO site_samples (
                        ts, collected_at, hosts_connected, hosts_total,
                        used_cpu_pct, used_ram_pct, storage_usage_pct,
                        vms_powered_on, total_snapshots, alert_crit_count, alert_warn_count
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        now_ts,
                        snapshot.collected_at,
                        s.hosts_connected,
                        s.hosts_total,
                        round(s.used_cpu_pct, 2),
                        round(s.used_ram_pct, 2),
                        round(s.storage_usage_pct, 2),
                        s.vms_powered_on,
                        s.total_snapshots,
                        crit_cnt,
                        warn_cnt,
                    ),
                )

            for h in snapshot.hosts:
                conn.execute(
                    """
                    INSERT INTO host_samples (
                        ts, collected_at, host, cluster, connection_state, cpu_pct, ram_pct, vm_powered_on
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        now_ts,
                        snapshot.collected_at,
                        h.name,
                        h.cluster,
                        h.connection_state,
                        round(h.cpu_usage_pct, 2),
                        round(h.mem_usage_pct, 2),
                        h.vm_powered_on,
                    ),
                )

            for vm in snapshot.vms:
                if vm.template:
                    continue
                conn.execute(
                    """
                    INSERT INTO vm_samples (
                        ts, collected_at, mo_id, name, host, power_state,
                        cpu_pct, ram_pct, ballooned_mb, swapped_mb,
                        cpu_ready_pct, disk_read_bps, disk_write_bps, net_in_bps, net_out_bps
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        now_ts,
                        snapshot.collected_at,
                        vm.mo_id,
                        vm.name,
                        vm.host,
                        vm.power_state,
                        round(vm.cpu_usage_pct, 2),
                        round(vm.mem_usage_pct, 2),
                        vm.ballooned_mb,
                        vm.swapped_mb,
                        round(vm.cpu_ready_pct or 0.0, 2),
                        round(vm.disk_read_bps, 2),
                        round(vm.disk_write_bps, 2),
                        round(vm.net_in_bps, 2),
                        round(vm.net_out_bps, 2),
                    ),
                )

            for ds in snapshot.datastores:
                if ds.capacity_bytes <= 0:
                    continue
                conn.execute(
                    """
                    INSERT INTO datastore_samples (ts, datastore, used_bytes, capacity_bytes, usage_pct)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (now_ts, ds.name, ds.used_bytes, ds.capacity_bytes, round(ds.usage_pct, 2)),
                )

            conn.execute(
                """
                INSERT INTO latest_snapshot (id, collected_at, payload_json)
                VALUES (1, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    collected_at = excluded.collected_at,
                    payload_json = excluded.payload_json
                """,
                (snapshot.collected_at, json.dumps(snapshot.to_dict(), ensure_ascii=False)),
            )

    def estimate_days_to_full(self, datastore_name: str, target_pct: float = 90.0) -> float | None:
        """依最近 14 天內的線性增長速率估算距離寫滿 target_pct 還剩幾天。"""
        cutoff = int(time.time()) - 14 * 86400
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT ts, usage_pct FROM datastore_samples
                WHERE datastore = ? AND ts >= ?
                ORDER BY ts ASC
                """,
                (datastore_name, cutoff),
            ).fetchall()

        if len(rows) < 4:
            return None
        first_ts, first_pct = int(rows[0]["ts"]), float(rows[0]["usage_pct"])
        last_ts, last_pct = int(rows[-1]["ts"]), float(rows[-1]["usage_pct"])
        span_days = (last_ts - first_ts) / 86400.0
        if span_days < 3.0:
            return None
        if last_pct >= target_pct:
            return 0.0
        rate_per_day = (last_pct - first_pct) / span_days
        if rate_per_day <= 0.02:
            return None
        return round(min((target_pct - last_pct) / rate_per_day, 999.0), 1)

    def get_site_trend(self, hours: int = 24, max_points: int = 120) -> list[dict[str, Any]]:
        cutoff = int(time.time()) - hours * 3600
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT collected_at, hosts_connected, hosts_total,
                       used_cpu_pct, used_ram_pct, storage_usage_pct,
                       vms_powered_on, total_snapshots, alert_crit_count, alert_warn_count
                FROM site_samples
                WHERE ts >= ?
                ORDER BY ts ASC
                """,
                (cutoff,),
            ).fetchall()
        return self._downsample([dict(r) for r in rows], max_points)

    def get_host_trend(self, host: str, hours: int = 24, max_points: int = 120) -> list[dict[str, Any]]:
        cutoff = int(time.time()) - hours * 3600
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT collected_at, cpu_pct, ram_pct, vm_powered_on
                FROM host_samples
                WHERE host = ? AND ts >= ?
                ORDER BY ts ASC
                """,
                (host, cutoff),
            ).fetchall()
        return self._downsample([dict(r) for r in rows], max_points)

    def get_vm_trend(self, mo_id: str, hours: int = 24, max_points: int = 120) -> list[dict[str, Any]]:
        cutoff = int(time.time()) - hours * 3600
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT collected_at, cpu_pct, ram_pct, ballooned_mb, swapped_mb,
                       COALESCE(cpu_ready_pct, 0.0) AS cpu_ready_pct,
                       COALESCE(disk_read_bps, 0.0) AS disk_read_bps,
                       COALESCE(disk_write_bps, 0.0) AS disk_write_bps,
                       COALESCE(net_in_bps, 0.0) AS net_in_bps,
                       COALESCE(net_out_bps, 0.0) AS net_out_bps
                FROM vm_samples
                WHERE mo_id = ? AND ts >= ?
                ORDER BY ts ASC
                """,
                (mo_id, cutoff),
            ).fetchall()
        return self._downsample([dict(r) for r in rows], max_points)

    @staticmethod
    def _downsample(items: list[dict[str, Any]], max_points: int) -> list[dict[str, Any]]:
        if len(items) <= max_points:
            return items
        step = len(items) / max_points
        res = [items[int(i * step)] for i in range(max_points - 1)]
        res.append(items[-1])
        return res

    def seed_demo_history(self, snapshot: PollSnapshot) -> None:
        """若為離線 Demo 模式且資料庫為空，預先補入 24 小時擬真趨勢曲線與 10 天儲存樣本。"""
        with self._lock, self._connect() as conn:
            cnt = conn.execute("SELECT COUNT(*) FROM site_samples").fetchone()[0]
            if cnt > 0:
                return

        now_ts = int(time.time())
        points = 48
        s = snapshot.summary
        with self._lock, self._connect() as conn:
            for idx in range(points):
                ts = now_ts - (points - idx) * 1800
                iso = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds")
                w1 = math.sin(idx / 5.0)
                w2 = math.cos(idx / 3.5)
                cpu = max(4.0, min(85.0, s.used_cpu_pct + w1 * 6.5 + w2 * 2.5))
                ram = max(12.0, min(90.0, s.used_ram_pct + w1 * 2.2))
                st_pct = max(20.0, min(95.0, s.storage_usage_pct - (points - idx) * 0.01))
                conn.execute(
                    """
                    INSERT INTO site_samples (
                        ts, collected_at, hosts_connected, hosts_total,
                        used_cpu_pct, used_ram_pct, storage_usage_pct,
                        vms_powered_on, total_snapshots, alert_crit_count, alert_warn_count
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (ts, iso, s.hosts_connected, s.hosts_total, round(cpu, 2), round(ram, 2), round(st_pct, 2), s.vms_powered_on, s.total_snapshots, 1, 5),
                )

                for h in snapshot.hosts:
                    h_cpu = max(3.0, min(92.0, h.cpu_usage_pct + w1 * 5.0))
                    h_ram = max(10.0, min(92.0, h.mem_usage_pct + w2 * 1.8))
                    conn.execute(
                        """
                        INSERT INTO host_samples (ts, collected_at, host, cluster, connection_state, cpu_pct, ram_pct, vm_powered_on)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (ts, iso, h.name, h.cluster, h.connection_state, round(h_cpu, 2), round(h_ram, 2), h.vm_powered_on),
                    )

                for vm in snapshot.vms:
                    if vm.template:
                        continue
                    v_cpu = max(1.0, min(96.0, vm.cpu_usage_pct + w1 * 5.5)) if vm.power_state == "poweredOn" else 0.0
                    v_ram = max(5.0, min(96.0, vm.mem_usage_pct + w2 * 2.0)) if vm.power_state == "poweredOn" else 0.0
                    conn.execute(
                        """
                        INSERT INTO vm_samples (ts, collected_at, mo_id, name, host, power_state, cpu_pct, ram_pct, ballooned_mb, swapped_mb)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (ts, iso, vm.mo_id, vm.name, vm.host, vm.power_state, round(v_cpu, 2), round(v_ram, 2), vm.ballooned_mb, vm.swapped_mb),
                    )

            for day_back in range(10, 0, -1):
                ts = now_ts - day_back * 86400
                for ds in snapshot.datastores:
                    if ds.capacity_bytes <= 0:
                        continue
                    step = 0.45 if ds.usage_pct >= 75 else 0.22
                    hist_pct = max(10.0, ds.usage_pct - day_back * step)
                    conn.execute(
                        "INSERT INTO datastore_samples (ts, datastore, used_bytes, capacity_bytes, usage_pct) VALUES (?, ?, ?, ?, ?)",
                        (ts, ds.name, int(ds.capacity_bytes * hist_pct / 100.0), ds.capacity_bytes, round(hist_pct, 2)),
                    )

    # ── 靜音管理 ──
    def get_muted_alerts(self) -> dict[str, dict[str, str]]:
        now_iso = utc_now_iso()
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT alert_key, reason, muted_at, expires_at FROM muted_alerts").fetchall()
            active: dict[str, dict[str, str]] = {}
            expired: list[str] = []
            for r in rows:
                exp = str(r["expires_at"] or "")
                if exp and exp < now_iso:
                    expired.append(str(r["alert_key"]))
                    continue
                active[str(r["alert_key"])] = {
                    "reason": str(r["reason"]),
                    "muted_at": str(r["muted_at"]),
                    "expires_at": exp,
                }
            for k in expired:
                conn.execute("DELETE FROM muted_alerts WHERE alert_key = ?", (k,))
            return active

    def mute_alert(self, alert_key: str, reason: str = "", duration_hours: int | None = None) -> None:
        now = datetime.now(timezone.utc)
        expires = (now + timedelta(hours=duration_hours)).isoformat(timespec="seconds") if duration_hours else ""
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO muted_alerts (alert_key, reason, muted_at, expires_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(alert_key) DO UPDATE SET
                    reason = excluded.reason,
                    muted_at = excluded.muted_at,
                    expires_at = excluded.expires_at
                """,
                (alert_key, reason, now.isoformat(timespec="seconds"), expires),
            )

    def unmute_alert(self, alert_key: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM muted_alerts WHERE alert_key = ?", (alert_key,))

    # ── Teams 狀態與告警事件紀錄 ──
    def get_teams_notify_states(self) -> dict[str, dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM teams_notify_state").fetchall()
        return {str(r["alert_key"]): dict(r) for r in rows}

    def upsert_teams_notify_state(
        self,
        alert_key: str,
        state: str,
        severity: str,
        last_notified_ts: int,
        last_title: str = "",
        last_target: str = "",
        last_category: str = "",
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO teams_notify_state (
                    alert_key, state, severity, last_notified_ts, last_title, last_target, last_category
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(alert_key) DO UPDATE SET
                    state = excluded.state,
                    severity = excluded.severity,
                    last_notified_ts = excluded.last_notified_ts,
                    last_title = excluded.last_title,
                    last_target = excluded.last_target,
                    last_category = excluded.last_category
                """,
                (alert_key, state, severity, last_notified_ts, last_title, last_target, last_category),
            )

    def record_alert_event(
        self,
        alert_key: str,
        event_type: str,
        severity: str,
        category: str,
        target: str,
        title: str,
        message: str,
        teams_sent: bool = False,
        teams_error: str = "",
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO alert_events (
                    ts, occurred_at, alert_key, event_type, severity, category,
                    target, title, message, teams_sent, teams_error
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    int(time.time()),
                    utc_now_iso(),
                    alert_key,
                    event_type,
                    severity,
                    category,
                    target,
                    title,
                    message,
                    1 if teams_sent else 0,
                    teams_error,
                ),
            )

    def get_alert_events(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM alert_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

    def prune_old_records(self, retention_days: int) -> None:
        cutoff = int(time.time()) - max(1, retention_days) * 86400
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM site_samples WHERE ts < ?", (cutoff,))
            conn.execute("DELETE FROM host_samples WHERE ts < ?", (cutoff,))
            conn.execute("DELETE FROM vm_samples WHERE ts < ?", (cutoff,))
            conn.execute("DELETE FROM datastore_samples WHERE ts < ?", (cutoff,))
            conn.execute("DELETE FROM alert_events WHERE ts < ?", (cutoff,))
            conn.commit()
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")

    def save_external_state(self, key: str, payload: dict[str, Any]) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO external_state (key, updated_at, payload_json)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    updated_at = excluded.updated_at,
                    payload_json = excluded.payload_json
                """,
                (key, utc_now_iso(), json.dumps(payload, ensure_ascii=False)),
            )

    def load_external_state(self, key: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT payload_json FROM external_state WHERE key = ?", (key,)).fetchone()
        if not row:
            return None
        try:
            data = json.loads(str(row["payload_json"]))
            return data if isinstance(data, dict) else None
        except Exception:
            return None
