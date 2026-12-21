"""SQLite 歷史快照、趨勢與 Syslog 安全情報儲存層。"""

from __future__ import annotations

from contextlib import contextmanager
import json
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from app.models import PollSnapshot, SyslogEvent


class Storage:
    """使用 SQLite (WAL 模式) 持久化 FortiWAN 輪詢快照與 Syslog 事件。"""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._vip_hist_lock = threading.Lock()
        self._vip_hist_cache: dict[str, dict[str, Any]] | None = None
        self._vip_hist_cache_ts: float = 0.0
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=15)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA synchronous=NORMAL;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    @contextmanager
    def _connect_ro(self) -> Iterator[sqlite3.Connection]:
        """WAL 模式唯讀連線：不搶寫鎖，避免查詢阻塞 UDP 514 Syslog 寫入。"""
        uri = f"{self.db_path.resolve().as_uri()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=15)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA query_only=ON;")
            yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    collected_at TEXT NOT NULL,
                    device_name TEXT NOT NULL,
                    device_host TEXT NOT NULL,
                    collector_status TEXT NOT NULL,
                    wan_in_mbps REAL NOT NULL DEFAULT 0,
                    wan_out_mbps REAL NOT NULL DEFAULT 0,
                    connections INTEGER,
                    pps INTEGER,
                    cpu_usage_pct REAL,
                    memory_usage_pct REAL,
                    wan_up_count INTEGER NOT NULL DEFAULT 0,
                    wan_total_count INTEGER NOT NULL DEFAULT 0,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_snapshots_collected_at ON snapshots(collected_at);

                CREATE TABLE IF NOT EXISTS syslog_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    received_at TEXT NOT NULL,
                    device_ip TEXT NOT NULL,
                    log_type TEXT NOT NULL,
                    action TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    source_port INTEGER,
                    dest_ip TEXT NOT NULL,
                    dest_port INTEGER,
                    translated_ip TEXT NOT NULL,
                    wan_index TEXT NOT NULL,
                    packet_bytes INTEGER NOT NULL DEFAULT 0,
                    message TEXT NOT NULL,
                    raw_line TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_syslog_received_at ON syslog_events(received_at);
                CREATE INDEX IF NOT EXISTS idx_syslog_source_ip ON syslog_events(source_ip);
                CREATE INDEX IF NOT EXISTS idx_syslog_dest_ip ON syslog_events(dest_ip);
                CREATE INDEX IF NOT EXISTS idx_syslog_type_action ON syslog_events(log_type, action);

                CREATE TABLE IF NOT EXISTS muted_findings (
                    finding_id TEXT PRIMARY KEY,
                    note TEXT NOT NULL DEFAULT '',
                    muted_at TEXT NOT NULL
                );
                """
            )

    def save_snapshot(self, snapshot: PollSnapshot) -> None:
        wan_in = round(sum(w.in_mbps for w in snapshot.wan_links), 2)
        wan_out = round(sum(w.out_mbps for w in snapshot.wan_links), 2)
        wan_up = sum(1 for w in snapshot.wan_links if w.status == "ok")
        payload = json.dumps(snapshot.to_dict(), ensure_ascii=False)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO snapshots (
                    collected_at, device_name, device_host, collector_status,
                    wan_in_mbps, wan_out_mbps, connections, pps,
                    cpu_usage_pct, memory_usage_pct, wan_up_count, wan_total_count,
                    payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    snapshot.collected_at,
                    snapshot.device_name,
                    snapshot.device_host,
                    snapshot.collector_status,
                    wan_in,
                    wan_out,
                    snapshot.system.connections,
                    snapshot.system.pps,
                    snapshot.system.cpu_usage_pct,
                    snapshot.system.memory_usage_pct,
                    wan_up,
                    len(snapshot.wan_links),
                    payload,
                ),
            )

    def save_syslog_event(self, event: SyslogEvent) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO syslog_events (
                    received_at, device_ip, log_type, action, severity,
                    protocol, source_ip, source_port, dest_ip, dest_port,
                    translated_ip, wan_index, packet_bytes, message, raw_line
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.received_at,
                    event.device_ip,
                    event.log_type,
                    event.action,
                    event.severity,
                    event.protocol,
                    event.source_ip,
                    event.source_port,
                    event.dest_ip,
                    event.dest_port,
                    event.translated_ip,
                    event.wan_index,
                    event.packet_bytes,
                    event.message,
                    event.raw_line,
                ),
            )

    def get_trend(self, hours: int = 24, max_points: int = 180) -> list[dict[str, Any]]:
        since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
        with self._connect_ro() as conn:
            rows = conn.execute(
                """
                SELECT collected_at, wan_in_mbps, wan_out_mbps, connections, pps, cpu_usage_pct, memory_usage_pct
                FROM snapshots
                WHERE collected_at >= ?
                ORDER BY collected_at ASC
                """,
                (since,),
            ).fetchall()

        items = [dict(r) for r in rows]
        if len(items) > max_points:
            step = len(items) / max_points
            items = [items[int(i * step)] for i in range(max_points)]
        return items

    def get_recent_syslog_events(
        self,
        limit: int = 150,
        source_ip: str = "",
        dest_ip: str = "",
        log_type: str = "",
        action: str = "",
        search: str = "",
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if source_ip:
            clauses.append("source_ip = ?")
            params.append(source_ip)
        if dest_ip:
            clauses.append("dest_ip = ?")
            params.append(dest_ip)
        if log_type:
            clauses.append("log_type = ?")
            params.append(log_type.upper())
        if action:
            clauses.append("action = ?")
            params.append(action.upper())
        if search:
            like = f"%{search}%"
            clauses.append("(source_ip LIKE ? OR dest_ip LIKE ? OR translated_ip LIKE ? OR message LIKE ?)")
            params.extend([like, like, like, like])

        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"""
            SELECT id, received_at, device_ip, log_type, action, severity,
                   protocol, source_ip, source_port, dest_ip, dest_port,
                   translated_ip, wan_index, packet_bytes, message
            FROM syslog_events
            {where}
            ORDER BY received_at DESC, id DESC
            LIMIT ?
        """
        params.append(limit)
        with self._connect_ro() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def get_source_ip_intelligence(
        self,
        window_hours: int = 24,
        deny_window_minutes: int = 15,
        deny_threshold: int = 20,
    ) -> list[dict[str, Any]]:
        """彙總 24 小時內所有外部來源 IP 的阻擋／放行統計與高風險掃描標記。"""
        since_24h = (datetime.now(timezone.utc) - timedelta(hours=window_hours)).isoformat()
        since_win = (datetime.now(timezone.utc) - timedelta(minutes=deny_window_minutes)).isoformat()

        with self._connect_ro() as conn:
            rows_24h = conn.execute(
                """
                SELECT source_ip,
                       SUM(CASE WHEN log_type = 'FW' AND action IN ('DENY','DROP','BLOCK','REJECT') THEN 1 ELSE 0 END) AS deny_24h,
                       SUM(CASE WHEN log_type = 'FW' AND action = 'ACCEPT' THEN 1 ELSE 0 END) AS accept_24h,
                       SUM(CASE WHEN log_type = 'AR' THEN 1 ELSE 0 END) AS ar_24h,
                       SUM(CASE WHEN log_type = 'NAT' THEN 1 ELSE 0 END) AS nat_24h,
                       COUNT(*) AS total_events_24h,
                       GROUP_CONCAT(DISTINCT CASE WHEN dest_port IS NOT NULL THEN dest_ip || ':' || dest_port ELSE dest_ip END) AS targets,
                       MAX(received_at) AS last_seen
                FROM syslog_events
                WHERE received_at >= ? AND source_ip != ''
                GROUP BY source_ip
                ORDER BY deny_24h DESC, total_events_24h DESC
                LIMIT 200
                """,
                (since_24h,),
            ).fetchall()

            rows_win = conn.execute(
                """
                SELECT source_ip, COUNT(*) AS deny_recent
                FROM syslog_events
                WHERE received_at >= ?
                  AND source_ip != ''
                  AND log_type = 'FW'
                  AND action IN ('DENY','DROP','BLOCK','REJECT')
                GROUP BY source_ip
                """,
                (since_win,),
            ).fetchall()

        recent_map = {r["source_ip"]: int(r["deny_recent"]) for r in rows_win}
        intel: list[dict[str, Any]] = []
        for r in rows_24h:
            src_ip = r["source_ip"]
            deny_recent = recent_map.get(src_ip, 0)
            targets_list = [t for t in (r["targets"] or "").split(",") if t][:8]
            intel.append(
                {
                    "source_ip": src_ip,
                    "deny_recent": deny_recent,
                    "deny_24h": int(r["deny_24h"] or 0),
                    "accept_24h": int(r["accept_24h"] or 0),
                    "ar_24h": int(r["ar_24h"] or 0),
                    "nat_24h": int(r["nat_24h"] or 0),
                    "total_events_24h": int(r["total_events_24h"] or 0),
                    "targets": targets_list,
                    "last_seen": r["last_seen"],
                    "suspected_scanner": deny_recent >= deny_threshold,
                }
            )
        return intel

    def get_dnat_vip_stats(self, window_hours: int = 24, limit: int = 50) -> list[dict[str, Any]]:
        """統計 24 小時內 FortiWAN NAT/DNAT 公網 VIP 對應內網主機的命中次數。"""
        since_24h = (datetime.now(timezone.utc) - timedelta(hours=window_hours)).isoformat()
        with self._connect_ro() as conn:
            rows = conn.execute(
                """
                SELECT dest_ip AS vip_ip,
                       translated_ip AS internal_ip,
                       COUNT(*) AS hit_count,
                       MAX(received_at) AS last_seen
                FROM syslog_events
                WHERE received_at >= ?
                  AND log_type = 'NAT'
                  AND action = 'DNAT'
                  AND dest_ip != ''
                GROUP BY dest_ip, translated_ip
                ORDER BY hit_count DESC
                LIMIT ?
                """,
                (since_24h, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_vip_access_stats(self, window_hours: int = 24, limit: int = 30) -> list[dict[str, Any]]:
        """統計 24 小時內各對外 VIP / 目的位址與連接埠的命中與阻擋次數。"""
        since_24h = (datetime.now(timezone.utc) - timedelta(hours=window_hours)).isoformat()
        with self._connect_ro() as conn:
            rows = conn.execute(
                """
                SELECT dest_ip,
                       COALESCE(dest_port, 0) AS dest_port,
                       protocol,
                       SUM(CASE WHEN action = 'ACCEPT' THEN 1 ELSE 0 END) AS accept_count,
                       SUM(CASE WHEN action IN ('DENY','DROP','BLOCK','REJECT') THEN 1 ELSE 0 END) AS deny_count,
                       COUNT(DISTINCT source_ip) AS unique_sources,
                       SUM(packet_bytes) AS total_bytes,
                       MAX(received_at) AS last_seen
                FROM syslog_events
                WHERE received_at >= ?
                  AND log_type = 'FW'
                  AND dest_ip != ''
                GROUP BY dest_ip, COALESCE(dest_port, 0), protocol
                ORDER BY (accept_count + deny_count) DESC
                LIMIT ?
                """,
                (since_24h, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_syslog_summary(self, window_hours: int = 24) -> dict[str, Any]:
        """彙總 24 小時內 Syslog 各類型事件計數與嚴重事件數。"""
        since_24h = (datetime.now(timezone.utc) - timedelta(hours=window_hours)).isoformat()
        with self._connect_ro() as conn:
            rows = conn.execute(
                """
                SELECT log_type, action, severity, COUNT(*) AS cnt
                FROM syslog_events
                WHERE received_at >= ?
                GROUP BY log_type, action, severity
                """,
                (since_24h,),
            ).fetchall()

        by_type: dict[str, int] = {}
        deny_total = 0
        accept_total = 0
        critical_total = 0
        ar_fail_total = 0
        total = 0
        for r in rows:
            cnt = int(r["cnt"])
            total += cnt
            lt = r["log_type"]
            by_type[lt] = by_type.get(lt, 0) + cnt
            if lt == "FW" and r["action"] in {"DENY", "DROP", "BLOCK", "REJECT"}:
                deny_total += cnt
            if lt == "FW" and r["action"] == "ACCEPT":
                accept_total += cnt
            if lt == "AR" and r["action"] == "ROUTE_FAIL":
                ar_fail_total += cnt
            if r["severity"] == "critical":
                critical_total += cnt

        return {
            "total_24h": total,
            "by_type": by_type,
            "fw_deny_24h": deny_total,
            "fw_accept_24h": accept_total,
            "ar_route_fail_24h": ar_fail_total,
            "critical_24h": critical_total,
        }

    def get_muted_findings(self) -> dict[str, dict[str, str]]:
        with self._connect_ro() as conn:
            rows = conn.execute("SELECT finding_id, note, muted_at FROM muted_findings").fetchall()
        return {r["finding_id"]: {"note": r["note"], "muted_at": r["muted_at"]} for r in rows}

    def mute_finding(self, finding_id: str, note: str = "") -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO muted_findings (finding_id, note, muted_at)
                VALUES (?, ?, ?)
                ON CONFLICT(finding_id) DO UPDATE SET note = excluded.note, muted_at = excluded.muted_at
                """,
                (finding_id, note.strip(), now),
            )

    def unmute_finding(self, finding_id: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM muted_findings WHERE finding_id = ?", (finding_id,))

    def get_vip_last_seen_all_time(self, cache_ttl_seconds: int = 300) -> dict[str, dict[str, Any]]:
        """查詢整個留存期間內各公網 VIP 的累積 DNAT 命中與最後命中時間（預設快取 5 分鐘，避免每次全表掃描）。"""
        now = time.monotonic()
        with self._vip_hist_lock:
            if self._vip_hist_cache is not None and (now - self._vip_hist_cache_ts) < cache_ttl_seconds:
                return self._vip_hist_cache
        with self._connect_ro() as conn:
            rows = conn.execute(
                """
                SELECT dest_ip AS vip_ip, COUNT(*) AS total_hits, MAX(received_at) AS last_seen
                FROM syslog_events
                WHERE log_type = 'NAT' AND action = 'DNAT' AND dest_ip != ''
                GROUP BY dest_ip
                """
            ).fetchall()
        result = {r["vip_ip"]: {"total_hits": int(r["total_hits"]), "last_seen": r["last_seen"]} for r in rows}
        with self._vip_hist_lock:
            self._vip_hist_cache = result
            self._vip_hist_cache_ts = time.monotonic()
        return result

    def get_events_for_security_analysis(self, window_hours: int = 24, max_rows: int = 50000) -> list[dict[str, Any]]:
        """取出指定時間視窗內用於資安規則分析的 Syslog 紀錄。"""
        since = (datetime.now(timezone.utc) - timedelta(hours=max(1, window_hours))).isoformat()
        with self._connect_ro() as conn:
            rows = conn.execute(
                """
                SELECT id, received_at, device_ip, log_type, action, severity,
                       protocol, source_ip, source_port, dest_ip, dest_port,
                       translated_ip, wan_index, packet_bytes, message
                FROM syslog_events
                WHERE received_at >= ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (since, max_rows),
            ).fetchall()
        return [dict(r) for r in rows]

    def prune_old_records(self, retention_days: int) -> None:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=max(1, retention_days))).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM snapshots WHERE collected_at < ?", (cutoff,))
            conn.execute("DELETE FROM syslog_events WHERE received_at < ?", (cutoff,))
            conn.commit()
            conn.execute("PRAGMA incremental_vacuum(2000);")
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
