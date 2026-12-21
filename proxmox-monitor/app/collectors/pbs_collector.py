"""Proxmox Backup Server (PBS) REST API 唯讀採集器。"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

import httpx

from app.config import PbsConfig
from app.models import PbsDatastoreMetric

logger = logging.getLogger(__name__)


class PbsCollector:
    """使用 PBS 唯讀 Audit API Token 採集 Datastore 空間、Dedup、GC、Verify 與最新備份清單。"""

    def __init__(self, config: PbsConfig) -> None:
        self.config = config

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"PBSAPIToken={self.config.token_id}:{self.config.token_secret}"}

    async def collect(self) -> tuple[str, str, list[PbsDatastoreMetric], list[dict[str, Any]]]:
        """回傳 (status, error, datastores, raw_backups)。"""
        if not self.config.enabled:
            return "disabled", "", [], []
        if not self.config.endpoint or not self.config.token_secret:
            return "error", "PBS endpoint 或 token_secret 未設定", [], []

        datastores: list[PbsDatastoreMetric] = []
        raw_backups: list[dict[str, Any]] = []

        try:
            ssl_verify: bool | str = self.config.ca_bundle_path.strip() or self.config.verify_ssl
            async with httpx.AsyncClient(
                base_url=self.config.endpoint,
                headers=self._headers(),
                verify=ssl_verify,
                timeout=self.config.timeout_seconds,
            ) as client:
                usage_resp = await client.get("/api2/json/status/datastore-usage")
                usage_resp.raise_for_status()
                usage_items = usage_resp.json().get("data") or []

                target_names = set(self.config.datastores) if self.config.datastores else None
                for item in usage_items:
                    ds_name = str(item.get("store") or "")
                    if not ds_name:
                        continue
                    if target_names is not None and ds_name not in target_names:
                        continue

                    total_b = int(item.get("total") or 0)
                    used_b = int(item.get("used") or 0)
                    avail_b = int(item.get("avail") or max(0, total_b - used_b))
                    usage_pct = round((used_b / total_b * 100.0), 2) if total_b > 0 else 0.0

                    # 優先採用 PBS 原生線性回歸估算的 estimated-full-date（比剛上線 1 天本地斜率準確得多）
                    est_days: float | None = None
                    est_full_ts = item.get("estimated-full-date")
                    if isinstance(est_full_ts, (int, float)) and est_full_ts > 0:
                        now_ts = datetime.now(timezone.utc).timestamp()
                        if est_full_ts > now_ts:
                            est_days = round(min((est_full_ts - now_ts) / 86400.0, 9999.0), 1)

                    ds = PbsDatastoreMetric(
                        name=ds_name,
                        total_bytes=total_b,
                        used_bytes=used_b,
                        avail_bytes=avail_b,
                        usage_pct=usage_pct,
                        days_to_full_90=est_days,
                    )

                    # 查詢詳細 GC / Dedup 狀態（相容 PBS 3.x /status 與 PBS 4.x /gc 端點）
                    try:
                        gc: dict[str, Any] = {}
                        gc_resp = await client.get(f"/api2/json/admin/datastore/{ds_name}/gc")
                        if gc_resp.status_code == 200 and isinstance(gc_resp.json().get("data"), dict):
                            gc = gc_resp.json()["data"]
                        if not gc or not gc.get("disk-bytes"):
                            st_resp = await client.get(f"/api2/json/admin/datastore/{ds_name}/status")
                            if st_resp.status_code == 200:
                                st_data = st_resp.json().get("data") or {}
                                st_gc = st_data.get("gc-status") or {}
                                if isinstance(st_gc, dict) and st_gc:
                                    gc = st_gc
                        if gc:
                            ds.gc_last_status = str(gc.get("last-run-state") or gc.get("status") or "OK")
                            ds.gc_removed_bytes = int(gc.get("removed-bytes") or 0)
                            disk_bytes = int(gc.get("disk-bytes") or 0)
                            index_bytes = int(gc.get("index-data-bytes") or 0)
                            if disk_bytes > 0 and index_bytes > 0:
                                ds.dedup_ratio = round(index_bytes / disk_bytes, 2)
                            upid = str(gc.get("upid") or gc.get("last-run-upid") or "")
                            if upid:
                                ds.gc_last_run = _extract_upid_time(upid)
                            elif gc.get("last-run-endtime"):
                                ds.gc_last_run = datetime.fromtimestamp(
                                    int(gc["last-run-endtime"]), tz=timezone.utc
                                ).isoformat(timespec="seconds")
                    except Exception as exc:
                        logger.debug("查詢 PBS datastore %s 細部狀態略過: %s", ds_name, exc)

                    # 查詢 Datastore 內所有快照以計算每台 VM 的最後備份時間與 Verify 結果
                    try:
                        snap_resp = await client.get(f"/api2/json/admin/datastore/{ds_name}/snapshots")
                        if snap_resp.status_code == 200:
                            snaps = snap_resp.json().get("data") or []
                            ds.snapshot_count = len(snaps)
                            ok_cnt = 0
                            fail_cnt = 0
                            for s in snaps:
                                b_type = str(s.get("backup-type") or "")
                                b_id = str(s.get("backup-id") or "")
                                b_time = int(s.get("backup-time") or 0)
                                b_size = int(s.get("size") or 0)
                                ver = s.get("verification") or {}
                                ver_state = str(ver.get("state") or "none").lower() if isinstance(ver, dict) else "none"
                                if ver_state == "ok":
                                    ok_cnt += 1
                                elif ver_state == "failed":
                                    fail_cnt += 1
                                raw_backups.append(
                                    {
                                        "datastore": ds_name,
                                        "backup_type": b_type,
                                        "backup_id": b_id,
                                        "backup_time": b_time,
                                        "size_bytes": b_size,
                                        "verify_state": ver_state,
                                        "comment": str(s.get("comment") or ""),
                                    }
                                )
                            ds.verify_ok_count = ok_cnt
                            ds.verify_failed_count = fail_cnt
                    except Exception as exc:
                        logger.warning("查詢 PBS datastore %s snapshots 失敗: %s", ds_name, exc)

                    datastores.append(ds)

            return "ok", "", datastores, raw_backups
        except Exception as exc:
            logger.warning("PBS API 採集失敗 (%s): %s", self.config.endpoint, exc)
            return "error", str(exc), datastores, raw_backups


def _extract_upid_time(upid: str) -> str:
    """從 Proxmox UPID 第 5 欄（hex epoch）解析時間。"""
    parts = upid.split(":")
    if len(parts) >= 6:
        try:
            ts = int(parts[5], 16)
            return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds")
        except ValueError:
            pass
    return ""
