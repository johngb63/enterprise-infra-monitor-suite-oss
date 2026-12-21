"""SQLite 歷史資料庫管理：儲存輪詢快照、連線紀錄、來源 IP 統計與 Syslog 安全事件。"""

from __future__ import annotations

import csv
import io
import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from app.models import PollSnapshot, SyslogEvent


class Storage:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        try:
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
                CREATE TABLE IF NOT EXISTS poll_snapshots (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    collected_at TEXT NOT NULL,
                    device_name TEXT NOT NULL,
                    device_host TEXT NOT NULL,
                    collector_status TEXT NOT NULL,
                    error_message TEXT,
                    total_sessions INTEGER NOT NULL,
                    anyconnect_count INTEGER NOT NULL,
                    l2l_count INTEGER NOT NULL,
                    ra_ipsec_count INTEGER NOT NULL,
                    webvpn_count INTEGER NOT NULL,
                    total_bytes_tx INTEGER NOT NULL,
                    total_bytes_rx INTEGER NOT NULL,
                    summary_json TEXT NOT NULL,
                    snmp_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS session_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    snapshot_id INTEGER NOT NULL,
                    collected_at TEXT NOT NULL,
                    session_type TEXT NOT NULL,
                    username TEXT,
                    session_index TEXT,
                    public_ip TEXT,
                    assigned_ip TEXT,
                    protocol TEXT,
                    encryption TEXT,
                    hashing TEXT,
                    bytes_tx INTEGER,
                    bytes_rx INTEGER,
                    group_policy TEXT,
                    tunnel_group TEXT,
                    login_time TEXT,
                    duration TEXT,
                    inactivity TEXT,
                    client_type TEXT,
                    client_os TEXT,
                    client_version TEXT,
                    FOREIGN KEY (snapshot_id) REFERENCES poll_snapshots(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_session_public_ip ON session_history(public_ip);
                CREATE INDEX IF NOT EXISTS idx_session_username ON session_history(username);
                CREATE INDEX IF NOT EXISTS idx_session_collected_at ON session_history(collected_at);

                CREATE TABLE IF NOT EXISTS syslog_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    source_device_ip TEXT,
                    asa_msg_id TEXT,
                    severity TEXT,
                    event_type TEXT,
                    source_ip TEXT,
                    assigned_ip TEXT,
                    username TEXT,
                    tunnel_group TEXT,
                    reason TEXT,
                    bytes_tx INTEGER,
                    bytes_rx INTEGER,
                    duration TEXT,
                    raw_message TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_syslog_ts ON syslog_events(timestamp);
                CREATE INDEX IF NOT EXISTS idx_syslog_src_ip ON syslog_events(source_ip);
                CREATE INDEX IF NOT EXISTS idx_syslog_event_type ON syslog_events(event_type);
                """
            )

    def save_snapshot(self, snapshot: PollSnapshot) -> int:
        anyconnect_cnt = sum(1 for s in snapshot.sessions if s.session_type == "anyconnect")
        l2l_cnt = sum(1 for s in snapshot.sessions if s.session_type == "l2l")
        ra_cnt = sum(1 for s in snapshot.sessions if s.session_type in {"ra-ikev1-ipsec", "ra-ikev2-ipsec"})
        webvpn_cnt = sum(1 for s in snapshot.sessions if s.session_type == "webvpn")
        total_tx = sum(s.bytes_tx for s in snapshot.sessions)
        total_rx = sum(s.bytes_rx for s in snapshot.sessions)

        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO poll_snapshots (
                    collected_at, device_name, device_host, collector_status, error_message,
                    total_sessions, anyconnect_count, l2l_count, ra_ipsec_count, webvpn_count,
                    total_bytes_tx, total_bytes_rx, summary_json, snmp_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    snapshot.collected_at,
                    snapshot.device_name,
                    snapshot.device_host,
                    snapshot.collector_status,
                    snapshot.error_message,
                    len(snapshot.sessions),
                    anyconnect_cnt,
                    l2l_cnt,
                    ra_cnt,
                    webvpn_cnt,
                    total_tx,
                    total_rx,
                    json.dumps([s.to_dict() for s in snapshot.summary], ensure_ascii=False),
                    json.dumps(snapshot.snmp_stats, ensure_ascii=False),
                ),
            )
            snapshot_id = int(cur.lastrowid)

            if snapshot.sessions:
                conn.executemany(
                    """
                    INSERT INTO session_history (
                        snapshot_id, collected_at, session_type, username, session_index,
                        public_ip, assigned_ip, protocol, encryption, hashing,
                        bytes_tx, bytes_rx, group_policy, tunnel_group, login_time,
                        duration, inactivity, client_type, client_os, client_version
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            snapshot_id,
                            snapshot.collected_at,
                            s.session_type,
                            s.username,
                            s.session_index,
                            s.public_ip,
                            s.assigned_ip,
                            s.protocol,
                            s.encryption,
                            s.hashing,
                            s.bytes_tx,
                            s.bytes_rx,
                            s.group_policy,
                            s.tunnel_group,
                            s.login_time,
                            s.duration,
                            s.inactivity,
                            s.client_type,
                            s.client_os,
                            s.client_version,
                        )
                        for s in snapshot.sessions
                    ],
                )
            return snapshot_id

    def save_syslog_event(self, event: SyslogEvent) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO syslog_events (
                    timestamp, source_device_ip, asa_msg_id, severity, event_type,
                    source_ip, assigned_ip, username, tunnel_group, reason,
                    bytes_tx, bytes_rx, duration, raw_message
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.timestamp,
                    event.source_device_ip,
                    event.asa_msg_id,
                    event.severity,
                    event.event_type,
                    event.source_ip,
                    event.assigned_ip,
                    event.username,
                    event.tunnel_group,
                    event.reason,
                    event.bytes_tx,
                    event.bytes_rx,
                    event.duration,
                    event.raw_message,
                ),
            )
            return int(cur.lastrowid)

    def get_recent_syslog_events(
        self,
        limit: int = 200,
        event_type: str | None = None,
        source_ip: str | None = None,
        username: str | None = None,
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM syslog_events WHERE 1=1"
        params: list[Any] = []
        if event_type:
            query += " AND event_type = ?"
            params.append(event_type)
        if source_ip:
            query += " AND source_ip LIKE ?"
            params.append(f"%{source_ip}%")
        if username:
            query += " AND username LIKE ?"
            params.append(f"%{username}%")
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self._lock, self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]

    def get_source_ip_intelligence(self, window_hours: int = 24, brute_window_minutes: int = 15, brute_threshold: int = 5) -> list[dict[str, Any]]:
        """彙整來源 IP 的連線紀錄、使用帳號數、總流量與登入失敗（暴力破解偵測）。"""
        since_24h = (datetime.now(timezone.utc) - timedelta(hours=window_hours)).isoformat()
        since_brute = (datetime.now(timezone.utc) - timedelta(minutes=brute_window_minutes)).isoformat()

        with self._lock, self._connect() as conn:
            # 1) 從 session_history 統計曾經成功連線的來源 IP
            sess_rows = conn.execute(
                """
                SELECT
                    public_ip AS source_ip,
                    COUNT(DISTINCT username) AS unique_users,
                    GROUP_CONCAT(DISTINCT username) AS users,
                    GROUP_CONCAT(DISTINCT session_type) AS vpn_types,
                    MAX(bytes_tx) AS max_bytes_tx,
                    MAX(bytes_rx) AS max_bytes_rx,
                    MAX(collected_at) AS last_seen
                FROM session_history
                WHERE public_ip IS NOT NULL AND public_ip != '' AND collected_at >= ?
                GROUP BY public_ip
                """,
                (since_24h,),
            ).fetchall()

            # 2) 從 syslog_events 統計認證失敗與登入次數
            sys_rows = conn.execute(
                """
                SELECT
                    source_ip,
                    SUM(CASE WHEN event_type IN ('auth_failure', 'ike_failure') THEN 1 ELSE 0 END) AS fail_24h,
                    SUM(CASE WHEN event_type IN ('auth_failure', 'ike_failure') AND timestamp >= ? THEN 1 ELSE 0 END) AS fail_recent,
                    SUM(CASE WHEN event_type IN ('login_success', 'tunnel_up') THEN 1 ELSE 0 END) AS success_24h,
                    GROUP_CONCAT(DISTINCT CASE WHEN username != '' THEN username END) AS attempted_users,
                    MAX(timestamp) AS last_event
                FROM syslog_events
                WHERE source_ip IS NOT NULL AND source_ip != '' AND timestamp >= ?
                GROUP BY source_ip
                """,
                (since_brute, since_24h),
            ).fetchall()

        merged: dict[str, dict[str, Any]] = {}
        for r in sess_rows:
            ip = r["source_ip"]
            merged[ip] = {
                "source_ip": ip,
                "unique_users": r["unique_users"] or 0,
                "users": [u for u in (r["users"] or "").split(",") if u],
                "vpn_types": [t for t in (r["vpn_types"] or "").split(",") if t],
                "max_bytes_tx": r["max_bytes_tx"] or 0,
                "max_bytes_rx": r["max_bytes_rx"] or 0,
                "fail_24h": 0,
                "fail_recent": 0,
                "success_24h": 0,
                "suspected_bruteforce": False,
                "last_seen": r["last_seen"] or "",
            }

        for r in sys_rows:
            ip = r["source_ip"]
            entry = merged.setdefault(
                ip,
                {
                    "source_ip": ip,
                    "unique_users": 0,
                    "users": [],
                    "vpn_types": [],
                    "max_bytes_tx": 0,
                    "max_bytes_rx": 0,
                    "fail_24h": 0,
                    "fail_recent": 0,
                    "success_24h": 0,
                    "suspected_bruteforce": False,
                    "last_seen": "",
                },
            )
            entry["fail_24h"] = r["fail_24h"] or 0
            entry["fail_recent"] = r["fail_recent"] or 0
            entry["success_24h"] = r["success_24h"] or 0
            entry["suspected_bruteforce"] = entry["fail_recent"] >= brute_threshold
            attempted = [u for u in (r["attempted_users"] or "").split(",") if u]
            combined_users = sorted(set(entry["users"]) | set(attempted))
            entry["users"] = combined_users
            entry["unique_users"] = len(combined_users)
            if (r["last_event"] or "") > entry["last_seen"]:
                entry["last_seen"] = r["last_event"] or ""

        # 風險高的排前面（疑似暴力破解 > 失敗次數多 > 最近活動）
        result = list(merged.values())
        result.sort(
            key=lambda x: (x["suspected_bruteforce"], x["fail_recent"], x["fail_24h"], x["last_seen"]),
            reverse=True,
        )
        return result

    def get_trend_history(self, hours: int = 24, limit: int = 288) -> list[dict[str, Any]]:
        since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT collected_at, total_sessions, anyconnect_count, l2l_count,
                       ra_ipsec_count, webvpn_count, total_bytes_tx, total_bytes_rx, collector_status
                FROM poll_snapshots
                WHERE collected_at >= ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (since, limit),
            ).fetchall()
        return list(reversed([dict(r) for r in rows]))

    def export_sessions_csv(self, sessions: list[dict[str, Any]]) -> str:
        output = io.StringIO()
        fieldnames = [
            "session_type",
            "username",
            "public_ip",
            "assigned_ip",
            "protocol",
            "encryption",
            "hashing",
            "bytes_tx",
            "bytes_rx",
            "group_policy",
            "tunnel_group",
            "login_time",
            "duration",
            "inactivity",
            "client_type",
            "client_os",
            "client_version",
            "session_index",
            "collected_at",
        ]
        writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in sessions:
            writer.writerow(row)
        return output.getvalue()

    def prune_old_records(self, retention_days: int) -> None:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM session_history WHERE collected_at < ?", (cutoff,))
            conn.execute("DELETE FROM poll_snapshots WHERE collected_at < ?", (cutoff,))
            conn.execute("DELETE FROM syslog_events WHERE timestamp < ?", (cutoff,))
            conn.commit()
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
