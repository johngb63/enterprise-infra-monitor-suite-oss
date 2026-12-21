"""SQLite 歷史趨勢、儲存空間預測、告警歷史與 Teams 冷卻狀態儲存模組。"""

from __future__ import annotations

import json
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
                CREATE TABLE IF NOT EXISTS cluster_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    collected_at TEXT NOT NULL,
                    nodes_online INTEGER NOT NULL,
                    nodes_total INTEGER NOT NULL,
                    used_cpu_pct REAL NOT NULL,
                    avg_iowait_pct REAL NOT NULL,
                    used_ram_pct REAL NOT NULL,
                    vms_running INTEGER NOT NULL,
                    disk_read_bps REAL NOT NULL,
                    disk_write_bps REAL NOT NULL,
                    net_in_bps REAL NOT NULL,
                    net_out_bps REAL NOT NULL,
                    alert_crit_count INTEGER NOT NULL DEFAULT 0,
                    alert_warn_count INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_cluster_samples_ts ON cluster_samples(ts);

                CREATE TABLE IF NOT EXISTS node_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    collected_at TEXT NOT NULL,
                    node TEXT NOT NULL,
                    status TEXT NOT NULL,
                    cpu_pct REAL NOT NULL,
                    iowait_pct REAL NOT NULL,
                    ram_pct REAL NOT NULL,
                    swap_pct REAL NOT NULL,
                    load_1m REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_node_samples_node_ts ON node_samples(node, ts);

                CREATE TABLE IF NOT EXISTS vm_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    collected_at TEXT NOT NULL,
                    vmid INTEGER NOT NULL,
                    name TEXT NOT NULL,
                    node TEXT NOT NULL,
                    status TEXT NOT NULL,
                    cpu_pct REAL NOT NULL,
                    ram_pct REAL NOT NULL,
                    disk_read_bps REAL NOT NULL,
                    disk_write_bps REAL NOT NULL,
                    net_in_bps REAL NOT NULL,
                    net_out_bps REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_vm_samples_vmid_ts ON vm_samples(vmid, ts);

                CREATE TABLE IF NOT EXISTS storage_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    storage_key TEXT NOT NULL,
                    used_bytes INTEGER NOT NULL,
                    total_bytes INTEGER NOT NULL,
                    usage_pct REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_storage_samples_key_ts ON storage_samples(storage_key, ts);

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
                """
            )

    def save_snapshot(self, snapshot: PollSnapshot) -> None:
        now_ts = int(time.time())
        c = snapshot.cluster
        crit_cnt = sum(1 for a in snapshot.alerts if a.severity == "critical" and not a.muted)
        warn_cnt = sum(1 for a in snapshot.alerts if a.severity == "warning" and not a.muted)

        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO cluster_samples (
                    ts, collected_at, nodes_online, nodes_total,
                    used_cpu_pct, avg_iowait_pct, used_ram_pct, vms_running,
                    disk_read_bps, disk_write_bps, net_in_bps, net_out_bps,
                    alert_crit_count, alert_warn_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now_ts,
                    snapshot.collected_at,
                    c.nodes_online,
                    c.nodes_total,
                    round(c.used_cpu_pct, 2),
                    round(c.avg_iowait_pct, 2),
                    round(c.used_ram_pct, 2),
                    c.vms_running + c.lxc_running,
                    round(c.total_disk_read_bps, 2),
                    round(c.total_disk_write_bps, 2),
                    round(c.total_net_in_bps, 2),
                    round(c.total_net_out_bps, 2),
                    crit_cnt,
                    warn_cnt,
                ),
            )

            for n in snapshot.nodes:
                conn.execute(
                    """
                    INSERT INTO node_samples (
                        ts, collected_at, node, status, cpu_pct, iowait_pct, ram_pct, swap_pct, load_1m
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        now_ts,
                        snapshot.collected_at,
                        n.name,
                        n.status,
                        round(n.cpu_usage_pct, 2),
                        round(n.iowait_pct, 2),
                        round(n.mem_usage_pct, 2),
                        round(n.swap_usage_pct, 2),
                        round(n.load_1m, 2),
                    ),
                )

            for vm in snapshot.vms:
                if vm.template:
                    continue
                conn.execute(
                    """
                    INSERT INTO vm_samples (
                        ts, collected_at, vmid, name, node, status,
                        cpu_pct, ram_pct, disk_read_bps, disk_write_bps, net_in_bps, net_out_bps
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        now_ts,
                        snapshot.collected_at,
                        vm.vmid,
                        vm.name,
                        vm.node,
                        vm.status,
                        round(vm.cpu_usage_pct, 2),
                        round(vm.mem_usage_pct, 2),
                        round(vm.disk_read_bps, 2),
                        round(vm.disk_write_bps, 2),
                        round(vm.net_in_bps, 2),
                        round(vm.net_out_bps, 2),
                    ),
                )

            seen_storage_keys: set[str] = set()
            for st in snapshot.storages:
                key = f"shared:{st.storage}" if st.shared else f"{st.node}:{st.storage}"
                if key in seen_storage_keys or st.total_bytes <= 0:
                    continue
                seen_storage_keys.add(key)
                conn.execute(
                    """
                    INSERT INTO storage_samples (ts, storage_key, used_bytes, total_bytes, usage_pct)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (now_ts, key, st.used_bytes, st.total_bytes, round(st.usage_pct, 2)),
                )

            for ds in snapshot.pbs_datastores:
                if ds.total_bytes <= 0:
                    continue
                conn.execute(
                    """
                    INSERT INTO storage_samples (ts, storage_key, used_bytes, total_bytes, usage_pct)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (now_ts, f"pbs:{ds.name}", ds.used_bytes, ds.total_bytes, round(ds.usage_pct, 2)),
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

    def estimate_days_to_full(self, storage_key: str, target_pct: float = 90.0) -> float | None:
        """依最近 14 天內的線性增長速率估算距離寫滿 target_pct 還剩幾天。"""
        cutoff = int(time.time()) - 14 * 86400
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT ts, usage_pct FROM storage_samples
                WHERE storage_key = ? AND ts >= ?
                ORDER BY ts ASC
                """,
                (storage_key, cutoff),
            ).fetchall()

        if len(rows) < 4:
            return None
        first_ts, first_pct = int(rows[0]["ts"]), float(rows[0]["usage_pct"])
        last_ts, last_pct = int(rows[-1]["ts"]), float(rows[-1]["usage_pct"])
        span_days = (last_ts - first_ts) / 86400.0
        if span_days < 3.0:  # 至少累積 3 天樣本再做線性預測，避免單日備份波動誤估
            return None
        if last_pct >= target_pct:
            return 0.0
        delta_pct = last_pct - first_pct
        rate_per_day = delta_pct / span_days
        if rate_per_day <= 0.02:
            return None
        days = (target_pct - last_pct) / rate_per_day
        return round(min(days, 999.0), 1)

    def get_cluster_trend(self, hours: int = 24, max_points: int = 120) -> list[dict[str, Any]]:
        cutoff = int(time.time()) - hours * 3600
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT collected_at, used_cpu_pct, avg_iowait_pct, used_ram_pct,
                       vms_running, disk_read_bps, disk_write_bps, net_in_bps, net_out_bps,
                       alert_crit_count, alert_warn_count
                FROM cluster_samples
                WHERE ts >= ?
                ORDER BY ts ASC
                """,
                (cutoff,),
            ).fetchall()
        data = [dict(r) for r in rows]
        return self._downsample(data, max_points)

    def get_node_trend(self, node: str, hours: int = 24, max_points: int = 120) -> list[dict[str, Any]]:
        cutoff = int(time.time()) - hours * 3600
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT collected_at, cpu_pct, iowait_pct, ram_pct, swap_pct, load_1m
                FROM node_samples
                WHERE node = ? AND ts >= ?
                ORDER BY ts ASC
                """,
                (node, cutoff),
            ).fetchall()
        return self._downsample([dict(r) for r in rows], max_points)

    def get_vm_trend(self, vmid: int, hours: int = 24, max_points: int = 120, node: str | None = None) -> list[dict[str, Any]]:
        cutoff = int(time.time()) - hours * 3600
        with self._lock, self._connect() as conn:
            if node:
                rows = conn.execute(
                    """
                    SELECT collected_at, cpu_pct, ram_pct, disk_read_bps, disk_write_bps, net_in_bps, net_out_bps
                    FROM vm_samples
                    WHERE vmid = ? AND node = ? AND ts >= ?
                    ORDER BY ts ASC
                    """,
                    (vmid, node, cutoff),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT collected_at, cpu_pct, ram_pct, disk_read_bps, disk_write_bps, net_in_bps, net_out_bps
                    FROM vm_samples
                    WHERE vmid = ? AND ts >= ?
                    ORDER BY ts ASC
                    """,
                    (vmid, cutoff),
                ).fetchall()
        return self._downsample([dict(r) for r in rows], max_points)

    @staticmethod
    def _downsample(items: list[dict[str, Any]], max_points: int) -> list[dict[str, Any]]:
        if len(items) <= max_points:
            return items
        step = len(items) / max_points
        result = [items[int(i * step)] for i in range(max_points - 1)]
        result.append(items[-1])
        return result

    def seed_demo_history(self, snapshot: PollSnapshot) -> None:
        """若為離線 Demo 模式且資料庫為空，預先補入 24 小時擬真歷史曲線與儲存趨勢。"""
        with self._lock, self._connect() as conn:
            cnt = conn.execute("SELECT COUNT(*) FROM cluster_samples").fetchone()[0]
            if cnt > 0:
                return

        import math

        now_ts = int(time.time())
        points = 48  # 每 30 分鐘一點，共 24 小時
        with self._lock, self._connect() as conn:
            for idx in range(points):
                ts = now_ts - (points - idx) * 1800
                iso = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds")
                wave = math.sin(idx / 5.0)
                wave2 = math.cos(idx / 3.5)
                cpu = max(12.0, min(88.0, snapshot.cluster.used_cpu_pct + wave * 9.5 + wave2 * 3.0))
                iowait = max(1.5, min(28.0, snapshot.cluster.avg_iowait_pct + max(0.0, wave2) * 5.2))
                ram = max(35.0, min(92.0, snapshot.cluster.used_ram_pct + wave * 2.5))
                disk_r = max(5e6, snapshot.cluster.total_disk_read_bps * (0.8 + 0.35 * (wave + 1) / 2))
                disk_w = max(8e6, snapshot.cluster.total_disk_write_bps * (0.75 + 0.5 * (wave2 + 1) / 2))
                net_in = max(4e6, snapshot.cluster.total_net_in_bps * (0.7 + 0.4 * (wave + 1) / 2))
                net_out = max(4e6, snapshot.cluster.total_net_out_bps * (0.7 + 0.4 * (wave2 + 1) / 2))

                conn.execute(
                    """
                    INSERT INTO cluster_samples (
                        ts, collected_at, nodes_online, nodes_total,
                        used_cpu_pct, avg_iowait_pct, used_ram_pct, vms_running,
                        disk_read_bps, disk_write_bps, net_in_bps, net_out_bps,
                        alert_crit_count, alert_warn_count
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ts,
                        iso,
                        snapshot.cluster.nodes_online,
                        snapshot.cluster.nodes_total,
                        round(cpu, 2),
                        round(iowait, 2),
                        round(ram, 2),
                        snapshot.cluster.vms_running + snapshot.cluster.lxc_running,
                        round(disk_r, 2),
                        round(disk_w, 2),
                        round(net_in, 2),
                        round(net_out, 2),
                        1 if idx > 40 else 0,
                        2,
                    ),
                )

                for n in snapshot.nodes:
                    n_cpu = max(8.0, min(95.0, n.cpu_usage_pct + wave * 8.0))
                    n_io = max(0.8, min(32.0, n.iowait_pct + max(0.0, wave2) * 4.5))
                    n_ram = max(25.0, min(95.0, n.mem_usage_pct + wave * 2.0))
                    conn.execute(
                        """
                        INSERT INTO node_samples (
                            ts, collected_at, node, status, cpu_pct, iowait_pct, ram_pct, swap_pct, load_1m
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (ts, iso, n.name, n.status, round(n_cpu, 2), round(n_io, 2), round(n_ram, 2), n.swap_usage_pct, round(max(0.4, n.load_1m + wave * 0.8), 2)),
                    )

                for vm in snapshot.vms:
                    if vm.template:
                        continue
                    v_cpu = max(1.0, min(98.0, vm.cpu_usage_pct + wave * 7.0)) if vm.status == "running" else 0.0
                    v_ram = max(5.0, min(96.0, vm.mem_usage_pct + wave * 1.8)) if vm.status == "running" else 0.0
                    conn.execute(
                        """
                        INSERT INTO vm_samples (
                            ts, collected_at, vmid, name, node, status,
                            cpu_pct, ram_pct, disk_read_bps, disk_write_bps, net_in_bps, net_out_bps
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            ts,
                            iso,
                            vm.vmid,
                            vm.name,
                            vm.node,
                            vm.status,
                            round(v_cpu, 2),
                            round(v_ram, 2),
                            round(vm.disk_read_bps * (0.7 + 0.5 * (wave + 1) / 2), 2),
                            round(vm.disk_write_bps * (0.7 + 0.5 * (wave2 + 1) / 2), 2),
                            round(vm.net_in_bps * (0.8 + 0.4 * (wave + 1) / 2), 2),
                            round(vm.net_out_bps * (0.8 + 0.4 * (wave2 + 1) / 2), 2),
                        ),
                    )

            # 預補 10 天儲存空間緩慢上升樣本以展示「幾天寫滿」預測
            for day_back in range(10, 0, -1):
                ts = now_ts - day_back * 86400
                seen: set[str] = set()
                for st in snapshot.storages:
                    key = f"shared:{st.storage}" if st.shared else f"{st.node}:{st.storage}"
                    if key in seen or st.total_bytes <= 0:
                        continue
                    seen.add(key)
                    hist_pct = max(10.0, st.usage_pct - day_back * (0.55 if st.storage_type in ("lvmthin", "iscsi") else 0.25))
                    conn.execute(
                        "INSERT INTO storage_samples (ts, storage_key, used_bytes, total_bytes, usage_pct) VALUES (?, ?, ?, ?, ?)",
                        (ts, key, int(st.total_bytes * hist_pct / 100.0), st.total_bytes, round(hist_pct, 2)),
                    )
                for ds in snapshot.pbs_datastores:
                    hist_pct = max(10.0, ds.usage_pct - day_back * 0.35)
                    conn.execute(
                        "INSERT INTO storage_samples (ts, storage_key, used_bytes, total_bytes, usage_pct) VALUES (?, ?, ?, ?, ?)",
                        (ts, f"pbs:{ds.name}", int(ds.total_bytes * hist_pct / 100.0), ds.total_bytes, round(hist_pct, 2)),
                    )

    # ── 靜音管理 ──
    def get_muted_alerts(self) -> dict[str, dict[str, str]]:
        now_iso = utc_now_iso()
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT alert_key, reason, muted_at, expires_at FROM muted_alerts").fetchall()
            active: dict[str, dict[str, str]] = {}
            expired_keys: list[str] = []
            for r in rows:
                exp = str(r["expires_at"] or "")
                if exp and exp < now_iso:
                    expired_keys.append(str(r["alert_key"]))
                    continue
                active[str(r["alert_key"])] = {
                    "reason": str(r["reason"]),
                    "muted_at": str(r["muted_at"]),
                    "expires_at": exp,
                }
            for k in expired_keys:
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

    # ── 告警事件與 Teams 推播狀態 ──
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
            rows = conn.execute(
                "SELECT * FROM alert_events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def prune_old_records(self, retention_days: int) -> None:
        cutoff = int(time.time()) - max(1, retention_days) * 86400
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM cluster_samples WHERE ts < ?", (cutoff,))
            conn.execute("DELETE FROM node_samples WHERE ts < ?", (cutoff,))
            conn.execute("DELETE FROM vm_samples WHERE ts < ?", (cutoff,))
            conn.execute("DELETE FROM storage_samples WHERE ts < ?", (cutoff,))
            conn.execute("DELETE FROM alert_events WHERE ts < ?", (cutoff,))
            conn.commit()
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
