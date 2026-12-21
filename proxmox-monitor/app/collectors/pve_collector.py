"""Proxmox VE REST API 唯讀採集器（支援多節點 Failover、VM 深度設定健檢、快照與速率計算）。"""

from __future__ import annotations

import asyncio
import logging
import re
import time
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, urlparse

import httpx

from app.config import ProxmoxConfig
from app.models import (
    ClusterSummary,
    ClusterTaskMetric,
    DiskSmartMetric,
    NodeMetric,
    PollSnapshot,
    StorageMetric,
    VmMetric,
    VmSnapshotItem,
    utc_now_iso,
)

logger = logging.getLogger(__name__)

_DISK_KEY_RE = re.compile(r"^(scsi|virtio|sata|ide)\d+$")


def parse_vm_config_risks(
    vm: VmMetric,
    cfg: dict[str, Any],
    shared_storage_names: set[str],
    critical_keywords: list[str],
) -> None:
    """從 PVE VM config 剖析設定風險（唯讀純函式，方便測試）。"""
    name_upper = vm.name.upper()
    vm.is_critical = any(kw.upper() in name_upper for kw in critical_keywords) or (
        "critical" in [t.lower() for t in vm.tags]
    )

    onboot_val = cfg.get("onboot")
    vm.onboot = bool(int(onboot_val)) if onboot_val is not None else False

    agent_raw = str(cfg.get("agent") or "")
    if agent_raw:
        vm.agent_enabled = agent_raw.strip().startswith("1") or "enabled=1" in agent_raw
    else:
        vm.agent_enabled = False

    vm.cpu_type = str(cfg.get("cpu") or "kvm64 (default)")
    if "balloon" in cfg and cfg["balloon"] is not None:
        try:
            vm.balloon_mb = int(cfg["balloon"])
        except (ValueError, TypeError):
            vm.balloon_mb = None
    else:
        # PVE 預設未填 balloon 時（QEMU）為啟用（自動等同 memory）；0 才代表停用
        vm.balloon_mb = -1

    mounted_isos: list[str] = []
    cache_modes: list[str] = []
    discard_disabled: list[str] = []
    local_disks: list[str] = []
    warnings: list[str] = []

    for key, val in cfg.items():
        if not _DISK_KEY_RE.match(key):
            continue
        val_str = str(val)
        if "media=cdrom" in val_str:
            vol = val_str.split(",")[0].strip()
            if vol and vol.lower() != "none":
                mounted_isos.append(f"{key}:{vol}")
            continue

        # 磁碟設定解析
        vol = val_str.split(",")[0].strip()
        storage_id = vol.split(":")[0] if ":" in vol else ""
        if storage_id and shared_storage_names and storage_id not in shared_storage_names:
            local_disks.append(f"{key}({storage_id})")

        if "discard=on" not in val_str and vm.vm_type == "qemu":
            discard_disabled.append(key)

        m_cache = re.search(r"cache=([^,]+)", val_str)
        if m_cache:
            cm = m_cache.group(1).strip()
            cache_modes.append(f"{key}:{cm}")
            if cm in ("unsafe", "writeback"):
                warnings.append(f"磁碟 {key} 使用 cache={cm}，異常斷電有資料遺失風險")

    vm.mounted_iso = ", ".join(mounted_isos)
    vm.cache_modes = cache_modes
    vm.discard_disabled_disks = discard_disabled
    vm.local_disks = local_disks

    if vm.mounted_iso:
        # 區分是否為共享儲存 ISO（本地 ISO 會直接阻擋 Live Migration；共享 ISO 仍建議退出）
        iso_on_local = any(
            (part.split(":", 2)[1] not in shared_storage_names)
            for part in mounted_isos
            if len(part.split(":", 2)) >= 2
        )
        if iso_on_local and not vm.is_standalone:
            warnings.append(f"掛載本地光碟 ISO（{vm.mounted_iso}），會阻擋線上遷移 (Live Migration)")
        else:
            warnings.append(f"仍掛載光碟 ISO（{vm.mounted_iso}），建議完成安裝後退出光碟")
    if vm.status == "running" and vm.onboot is False:
        warnings.append("未勾選「開機自動啟動 (Start at boot)」，宿主機重開後 VM 不會自動復原")
    if vm.vm_type == "qemu" and vm.status == "running" and not vm.agent_enabled:
        warnings.append("未啟用 qemu-guest-agent，PBS 備份無法執行 fs-freeze 凍結檔案系統")
    if vm.is_critical and vm.balloon_mb != 0 and vm.vm_type == "qemu":
        warnings.append("關鍵/資料庫 VM 未停用 Memory Ballooning（建議設 balloon=0 避免記憶體抖動）")
    if not vm.is_standalone:
        if vm.local_disks and vm.status == "running":
            warnings.append(f"掛載非共享本地磁碟 {', '.join(vm.local_disks)}，將無法執行 HA / 無中斷 Live Migration")
        if vm.cpu_type.strip().lower().startswith("host"):
            warnings.append("CPU 類型為 host，若 3 節點實體 CPU 世代不同將無法線上遷移")
        if vm.is_critical and not vm.ha_state:
            warnings.append("標記為關鍵 VM 但尚未加入 Cluster HA 保護")

    vm.config_warnings = warnings


class ProxmoxApiCollector:
    """透過 PVE REST API（PVEAuditor 唯讀 Token）採集整個 Cluster 狀態。"""

    def __init__(self, config: ProxmoxConfig, is_standalone: bool = False) -> None:
        self.config = config
        self.is_standalone = is_standalone
        self._prev_vm_counters: dict[str, tuple[float, int, int, int, int]] = {}

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"PVEAPIToken={self.config.token_id}={self.config.token_secret}"}

    def _ssl_verify(self) -> bool | str:
        return self.config.ca_bundle_path.strip() or self.config.verify_ssl

    async def _pick_endpoint(self) -> str:
        """依序嘗試 api_endpoints，回傳第一個可正常回應的端點 URL。"""
        errors: list[str] = []
        for ep in self.config.api_endpoints:
            try:
                async with httpx.AsyncClient(
                    base_url=ep,
                    headers=self._headers(),
                    verify=self._ssl_verify(),
                    timeout=self.config.timeout_seconds,
                ) as client:
                    resp = await client.get("/api2/json/version")
                    resp.raise_for_status()
                    return ep
            except Exception as exc:
                errors.append(f"{ep}: {exc}")
        raise RuntimeError("所有 PVE API 端點皆無法連線：" + " | ".join(errors))

    async def _safe_get(self, client: httpx.AsyncClient, path: str, params: dict[str, Any] | None = None) -> Any:
        try:
            resp = await client.get(path, params=params)
            if resp.status_code == 200:
                return resp.json().get("data")
            logger.debug("GET %s -> HTTP %s", path, resp.status_code)
        except Exception as exc:
            logger.debug("GET %s 失敗: %s", path, exc)
        return None

    async def collect(self) -> PollSnapshot:
        collected_at = utc_now_iso()
        now_ts = time.time()
        snap = PollSnapshot(collected_at=collected_at)

        if not self.config.token_secret:
            snap.collector_status = "error"
            snap.error_messages.append("尚未設定 proxmox.token_secret（或環境變數 PVE_TOKEN_SECRET）")
            return snap

        try:
            active_ep = await self._pick_endpoint()
        except Exception as exc:
            snap.collector_status = "error"
            snap.error_messages.append(str(exc))
            return snap

        snap.active_endpoint = active_ep
        try:
            async with httpx.AsyncClient(
                base_url=active_ep,
                headers=self._headers(),
                verify=self._ssl_verify(),
                timeout=self.config.timeout_seconds,
            ) as client:
                cluster_status, resources, ha_status, ha_resources, tasks_raw, backup_jobs_raw = await asyncio.gather(
                    self._safe_get(client, "/api2/json/cluster/status"),
                    self._safe_get(client, "/api2/json/cluster/resources"),
                    self._safe_get(client, "/api2/json/cluster/ha/status/current"),
                    self._safe_get(client, "/api2/json/cluster/ha/resources"),
                    self._safe_get(client, "/api2/json/cluster/tasks"),
                    self._safe_get(client, "/api2/json/cluster/backup"),
                )

                # 1. 解析 Cluster Quorum 與 Node IP 對照
                node_ips: dict[str, str] = {}
                c_summary = ClusterSummary(
                    cluster_name=self.config.cluster_name,
                    expected_nodes=self.config.expected_nodes,
                )
                if isinstance(cluster_status, list):
                    for item in cluster_status:
                        itype = item.get("type")
                        if itype == "cluster":
                            c_summary.cluster_name = str(item.get("name") or self.config.cluster_name)
                            c_summary.quorate = bool(item.get("quorate", 1))
                            c_summary.nodes_total = int(item.get("nodes") or 0)
                            c_summary.expected_votes = int(item.get("nodes") or 0)
                        elif itype == "node":
                            n_name = str(item.get("name") or "")
                            if n_name:
                                node_ips[n_name] = str(item.get("ip") or "")

                # HA 狀態對照
                ha_map: dict[int, tuple[str, str]] = {}
                if isinstance(ha_resources, list):
                    for r in ha_resources:
                        sid = str(r.get("sid") or "")
                        if ":" in sid:
                            _, vmid_s = sid.split(":", 1)
                            if vmid_s.isdigit():
                                ha_map[int(vmid_s)] = (str(r.get("state") or "started"), str(r.get("group") or ""))
                if isinstance(ha_status, list):
                    for hs in ha_status:
                        if hs.get("type") == "quorum":
                            c_summary.quorate = bool(hs.get("quorate", c_summary.quorate))
                        elif hs.get("type") == "master":
                            c_summary.ha_manager_status = f"master: {hs.get('node', '')} ({hs.get('status', '')})"

                # 2. 解析 /cluster/resources 內的 Node / VM / Storage
                nodes_map: dict[str, NodeMetric] = {}
                vms: list[VmMetric] = []
                storages: list[StorageMetric] = []
                shared_storage_names: set[str] = set()

                if isinstance(resources, list):
                    for r in resources:
                        rtype = r.get("type")
                        if rtype == "node":
                            name = str(r.get("node") or "")
                            mem_used = int(r.get("mem") or 0)
                            mem_max = int(r.get("maxmem") or 0)
                            disk_used = int(r.get("disk") or 0)
                            disk_max = int(r.get("maxdisk") or 0)
                            ep_host = urlparse(active_ep).hostname or ""
                            nodes_map[name] = NodeMetric(
                                name=name,
                                status=str(r.get("status") or "unknown"),
                                ip=node_ips.get(name, "") or (ep_host if self.is_standalone else ""),
                                note=self.config.node_notes.get(name, ""),
                                is_standalone=self.is_standalone,
                                cluster_group=c_summary.cluster_name if not self.is_standalone else f"standalone:{self.config.cluster_name}",
                                cpu_cores=int(r.get("maxcpu") or 0),
                                cpu_usage_pct=round(float(r.get("cpu") or 0.0) * 100.0, 2),
                                mem_used_bytes=mem_used,
                                mem_total_bytes=mem_max,
                                mem_usage_pct=round(mem_used / mem_max * 100.0, 2) if mem_max > 0 else 0.0,
                                rootfs_used_bytes=disk_used,
                                rootfs_total_bytes=disk_max,
                                rootfs_usage_pct=round(disk_used / disk_max * 100.0, 2) if disk_max > 0 else 0.0,
                                uptime_seconds=int(r.get("uptime") or 0),
                            )
                        elif rtype in ("qemu", "lxc"):
                            vmid = int(r.get("vmid") or 0)
                            mem_used = int(r.get("mem") or 0)
                            mem_max = int(r.get("maxmem") or 0)
                            dr_cum = int(r.get("diskread") or 0)
                            dw_cum = int(r.get("diskwrite") or 0)
                            ni_cum = int(r.get("netin") or 0)
                            no_cum = int(r.get("netout") or 0)

                            dr_bps, dw_bps, ni_bps, no_bps = self._calc_vm_rates(
                                f"{r.get('node', '')}:{vmid}", now_ts, dr_cum, dw_cum, ni_cum, no_cum
                            )
                            ha_state, ha_group = ha_map.get(vmid, ("", ""))
                            tags_raw = str(r.get("tags") or "")
                            tags = [t.strip() for t in re.split(r"[;,]", tags_raw) if t.strip()]

                            vms.append(
                                VmMetric(
                                    vmid=vmid,
                                    name=str(r.get("name") or f"vm-{vmid}"),
                                    node=str(r.get("node") or ""),
                                    vm_type=rtype,
                                    status=str(r.get("status") or "stopped"),
                                    template=bool(r.get("template")),
                                    is_standalone=self.is_standalone,
                                    ha_state=ha_state,
                                    ha_group=ha_group,
                                    cpus=int(r.get("maxcpu") or 1),
                                    cpu_usage_pct=round(float(r.get("cpu") or 0.0) * 100.0, 2),
                                    mem_used_bytes=mem_used,
                                    mem_max_bytes=mem_max,
                                    mem_usage_pct=round(mem_used / mem_max * 100.0, 2) if mem_max > 0 else 0.0,
                                    disk_max_bytes=int(r.get("maxdisk") or 0),
                                    disk_read_bps=dr_bps,
                                    disk_write_bps=dw_bps,
                                    net_in_bps=ni_bps,
                                    net_out_bps=no_bps,
                                    uptime_seconds=int(r.get("uptime") or 0),
                                    tags=tags,
                                )
                            )
                        elif rtype == "storage":
                            st_name = str(r.get("storage") or "")
                            is_shared = bool(r.get("shared"))
                            if is_shared:
                                shared_storage_names.add(st_name)
                            used_b = int(r.get("disk") or 0)
                            total_b = int(r.get("maxdisk") or 0)
                            storages.append(
                                StorageMetric(
                                    storage=st_name,
                                    node=str(r.get("node") or ""),
                                    storage_type=str(r.get("plugintype") or ""),
                                    shared=is_shared,
                                    status=str(r.get("status") or "unknown"),
                                    active=str(r.get("status") or "") == "available",
                                    content=str(r.get("content") or ""),
                                    used_bytes=used_b,
                                    total_bytes=total_b,
                                    avail_bytes=max(0, total_b - used_b),
                                    usage_pct=round(used_b / total_b * 100.0, 2) if total_b > 0 else 0.0,
                                )
                            )

                # 3. 平行查詢每個線上節點的詳細狀態、磁碟 SMART 與憑證
                online_nodes = [n for n in nodes_map.values() if n.status == "online"]
                node_detail_tasks = [self._enrich_node(client, n, snap.disks) for n in online_nodes]
                if node_detail_tasks:
                    await asyncio.gather(*node_detail_tasks)

                # 4. 平行查詢非範本 VM 的詳細設定、快照與 Guest Agent IP
                if self.config.collect_vm_config:
                    vm_tasks = [
                        self._enrich_vm(client, vm, shared_storage_names)
                        for vm in vms
                        if not vm.template
                    ]
                    if vm_tasks:
                        await asyncio.gather(*vm_tasks)

                # 5. 解析 Cluster Tasks（最近 80 筆）
                if isinstance(tasks_raw, list):
                    sorted_tasks = sorted(tasks_raw, key=lambda x: int(x.get("starttime") or 0), reverse=True)[:80]
                    for t in sorted_tasks:
                        st_ts = int(t.get("starttime") or 0)
                        en_ts = int(t.get("endtime") or 0)
                        status_str = str(t.get("status") or ("RUNNING" if not en_ts else "OK"))
                        is_err = bool(en_ts and status_str.upper() != "OK" and not status_str.upper().startswith("WARNINGS"))
                        snap.tasks.append(
                            ClusterTaskMetric(
                                upid=str(t.get("upid") or ""),
                                node=str(t.get("node") or ""),
                                task_type=str(t.get("type") or ""),
                                vmid=str(t.get("id") or ""),
                                user=str(t.get("user") or ""),
                                status=status_str,
                                starttime=st_ts,
                                endtime=en_ts,
                                duration_seconds=max(0, en_ts - st_ts) if en_ts and st_ts else 0,
                                started_at=datetime.fromtimestamp(st_ts, tz=timezone.utc).isoformat(timespec="seconds") if st_ts else "",
                                is_error=is_err,
                            )
                        )

                # 5.5 解析 Backup Jobs（供批次 vzdump 任務 vmid="" 時精準反查涵蓋 VM 清單）
                if isinstance(backup_jobs_raw, list):
                    for job in backup_jobs_raw:
                        if not isinstance(job, dict) or not int(job.get("enabled", 1)):
                            continue
                        raw_vmids = str(job.get("vmid") or "")
                        vmid_list = [v.strip() for v in raw_vmids.split(",") if v.strip().isdigit()]
                        snap.backup_jobs.append(
                            {
                                "id": str(job.get("id") or ""),
                                "node": str(job.get("node") or ""),
                                "storage": str(job.get("storage") or ""),
                                "schedule": str(job.get("schedule") or ""),
                                "all": bool(job.get("all")),
                                "vmids": vmid_list,
                                "is_standalone": self.is_standalone,
                            }
                        )

                # 5.6 若最近 72h 內有批次 vzdump 標記為 job errors（部分失敗），自動讀取 Task Log 精準撈出實際成功的 VM，避免連坐誤報！
                now_sec = int(time.time())
                partial_vzdumps = [
                    t
                    for t in snap.tasks
                    if t.task_type == "vzdump"
                    and not t.vmid
                    and t.is_error
                    and t.starttime >= now_sec - 72 * 3600
                ][:3]
                if partial_vzdumps:
                    await asyncio.gather(
                        *[self._parse_partial_vzdump_log(client, t, snap) for t in partial_vzdumps]
                    )

                # 6. 彙總 Node 與 Cluster 統計
                snap.nodes = sorted(nodes_map.values(), key=lambda x: x.name)
                snap.vms = sorted(vms, key=lambda x: x.vmid)
                snap.storages = sorted(storages, key=lambda x: (x.node, x.storage))
                self._summarize_cluster(c_summary, snap.nodes, snap.vms)
                snap.cluster = c_summary
                snap.collector_status = "ok"
        except Exception as exc:
            logger.exception("PVE API 採集過程發生例外: %s", exc)
            snap.collector_status = "degraded"
            snap.error_messages.append(str(exc))

        return snap

    async def _parse_partial_vzdump_log(
        self, client: httpx.AsyncClient, task: ClusterTaskMetric, snap: PollSnapshot
    ) -> None:
        """從部分失敗的批次 vzdump Task Log 中精準抓出個別成功備份的 VMID 與目標 storage。"""
        if not task.upid or not task.node:
            return
        log_entries = await self._safe_get(
            client,
            f"/api2/json/nodes/{task.node}/tasks/{quote(task.upid, safe='')}/log",
            params={"limit": 800},
        )
        if not isinstance(log_entries, list):
            return
        storage_name = ""
        ts = task.endtime or task.starttime
        for entry in log_entries:
            line = str(entry.get("t") or "")
            if not storage_name and "--storage " in line:
                m_st = re.search(r"--storage\s+(\S+)", line)
                if m_st:
                    storage_name = m_st.group(1)
            m_ok = re.search(r"Finished Backup of (?:VM|CT)\s+(\d+)", line)
            if m_ok:
                vid = m_ok.group(1)
                key = f"{task.node}:{vid}"
                prev = snap.vzdump_log_success.get(key)
                if prev is None or ts > int(prev[0]):
                    snap.vzdump_log_success[key] = [ts, storage_name]

    def _calc_vm_rates(
        self, vm_key: str, now_ts: float, dr: int, dw: int, ni: int, no: int
    ) -> tuple[float, float, float, float]:
        prev = self._prev_vm_counters.get(vm_key)
        self._prev_vm_counters[vm_key] = (now_ts, dr, dw, ni, no)
        if prev is None:
            return 0.0, 0.0, 0.0, 0.0
        dt = now_ts - prev[0]
        if dt <= 0.5:
            return 0.0, 0.0, 0.0, 0.0
        return (
            round(max(0, dr - prev[1]) / dt, 2),
            round(max(0, dw - prev[2]) / dt, 2),
            round(max(0, ni - prev[3]) / dt, 2),
            round(max(0, no - prev[4]) / dt, 2),
        )

    async def _enrich_node(
        self, client: httpx.AsyncClient, node: NodeMetric, disks_out: list[DiskSmartMetric]
    ) -> None:
        st_data = await self._safe_get(client, f"/api2/json/nodes/{node.name}/status")
        if isinstance(st_data, dict):
            node.pve_version = str(st_data.get("pveversion") or "")
            node.kernel_version = str(st_data.get("kversion") or "")
            node.iowait_pct = round(float(st_data.get("wait") or 0.0) * 100.0, 2)
            loadavg = st_data.get("loadavg") or []
            if len(loadavg) >= 3:
                node.load_1m = round(float(loadavg[0]), 2)
                node.load_5m = round(float(loadavg[1]), 2)
                node.load_15m = round(float(loadavg[2]), 2)
            cpuinfo = st_data.get("cpuinfo") or {}
            node.cpu_model = str(cpuinfo.get("model") or "")
            node.cpu_sockets = int(cpuinfo.get("sockets") or 1)
            if cpuinfo.get("cpus"):
                node.cpu_cores = int(cpuinfo["cpus"])
            swap = st_data.get("swap") or {}
            node.swap_used_bytes = int(swap.get("used") or 0)
            node.swap_total_bytes = int(swap.get("total") or 0)
            node.swap_usage_pct = (
                round(node.swap_used_bytes / node.swap_total_bytes * 100.0, 2)
                if node.swap_total_bytes > 0
                else 0.0
            )
            ksm = st_data.get("ksm") or {}
            node.ksm_shared_bytes = int(ksm.get("shared") or 0)

        if self.config.collect_node_disks:
            disks_raw = await self._safe_get(client, f"/api2/json/nodes/{node.name}/disks/list")
            if isinstance(disks_raw, list):
                for d in disks_raw:
                    wear_raw = d.get("wearout")
                    wear_pct: float | None = None
                    if isinstance(wear_raw, (int, float)) and wear_raw >= 0:
                        # PVE wearout 欄位通常是 0~100 的剩餘壽命或已磨損，依 smartctl 慣例多為「已使用磨損度」或 N/A
                        wear_pct = float(wear_raw)
                    disks_out.append(
                        DiskSmartMetric(
                            node=node.name,
                            devpath=str(d.get("devpath") or ""),
                            model=str(d.get("model") or ""),
                            serial=str(d.get("serial") or ""),
                            disk_type=str(d.get("type") or ""),
                            size_bytes=int(d.get("size") or 0),
                            health=str(d.get("health") or "UNKNOWN"),
                            wearout_pct=wear_pct,
                            used_by=str(d.get("used") or ""),
                        )
                    )

        if self.config.collect_certificates:
            certs = await self._safe_get(client, f"/api2/json/nodes/{node.name}/certificates/info")
            if isinstance(certs, list) and certs:
                now_ts = time.time()
                min_days: int | None = None
                not_after_iso = ""
                for cert in certs:
                    na = cert.get("notafter")
                    if isinstance(na, (int, float)):
                        days = int((na - now_ts) // 86400)
                        if min_days is None or days < min_days:
                            min_days = days
                            not_after_iso = datetime.fromtimestamp(na, tz=timezone.utc).strftime("%Y-%m-%d")
                node.cert_days_remaining = min_days
                node.cert_not_after = not_after_iso

        apt_updates = await self._safe_get(client, f"/api2/json/nodes/{node.name}/apt/update")
        if isinstance(apt_updates, list):
            node.pending_updates = len(apt_updates)

    async def _enrich_vm(
        self, client: httpx.AsyncClient, vm: VmMetric, shared_storage_names: set[str]
    ) -> None:
        base = f"/api2/json/nodes/{vm.node}/{vm.vm_type}/{vm.vmid}"
        cfg, snaps_raw = await asyncio.gather(
            self._safe_get(client, f"{base}/config"),
            self._safe_get(client, f"{base}/snapshot"),
        )
        if isinstance(cfg, dict):
            parse_vm_config_risks(vm, cfg, shared_storage_names, self.config.critical_vm_keywords)

        # 若為運行中的 QEMU 且開啟 Guest Agent，檢查 Agent 回應與內網 IP
        if vm.vm_type == "qemu" and vm.status == "running" and vm.agent_enabled:
            net_ifaces = await self._safe_get(client, f"{base}/agent/network-get-interfaces")
            if isinstance(net_ifaces, dict) and isinstance(net_ifaces.get("result"), list):
                vm.agent_running = True
                ips: list[str] = []
                for iface in net_ifaces["result"]:
                    if str(iface.get("name", "")).lower() in ("lo", "loopback pseudo-interface 1"):
                        continue
                    for ip_info in iface.get("ip-addresses") or []:
                        if ip_info.get("ip-address-type") == "ipv4":
                            ip_addr = str(ip_info.get("ip-address") or "")
                            if ip_addr and not ip_addr.startswith("127.") and not ip_addr.startswith("169.254."):
                                ips.append(ip_addr)
                vm.ip_addresses = ips
            else:
                vm.agent_running = False
                vm.config_warnings.append("qemu-guest-agent 已勾選但目前無回應（請確認 VM 內服務運作正常）")

        # 解析快照
        if isinstance(snaps_raw, list):
            now_ts = time.time()
            for s in snaps_raw:
                s_name = str(s.get("name") or "")
                if not s_name or s_name == "current":
                    continue
                s_time = int(s.get("snaptime") or 0)
                age_days = round(max(0.0, (now_ts - s_time) / 86400.0), 1) if s_time else 0.0
                vm.snapshots.append(
                    VmSnapshotItem(
                        name=s_name,
                        vmid=vm.vmid,
                        vm_name=vm.name,
                        node=vm.node,
                        snaptime=s_time,
                        created_at=datetime.fromtimestamp(s_time, tz=timezone.utc).strftime("%Y-%m-%d %H:%M") if s_time else "",
                        age_days=age_days,
                        vmstate=bool(s.get("vmstate")),
                        description=str(s.get("description") or "").strip(),
                    )
                )

    @staticmethod
    def _summarize_cluster(
        summary: ClusterSummary, nodes: list[NodeMetric], vms: list[VmMetric]
    ) -> None:
        node_idx = {n.name: n for n in nodes}
        for n in nodes:
            n.vm_running = n.vm_stopped = n.lxc_running = n.lxc_stopped = 0
            n.allocated_vcpus = n.allocated_ram_bytes = 0

        for vm in vms:
            if vm.template:
                continue
            node = node_idx.get(vm.node)
            if vm.vm_type == "qemu":
                summary.vms_total += 1
                if vm.status == "running":
                    summary.vms_running += 1
                    if node:
                        node.vm_running += 1
                        node.allocated_vcpus += vm.cpus
                        node.allocated_ram_bytes += vm.mem_max_bytes
                elif node:
                    node.vm_stopped += 1
            else:
                summary.lxc_total += 1
                if vm.status == "running":
                    summary.lxc_running += 1
                    if node:
                        node.lxc_running += 1
                        node.allocated_vcpus += vm.cpus
                        node.allocated_ram_bytes += vm.mem_max_bytes
                elif node:
                    node.lxc_stopped += 1

            summary.total_disk_read_bps += vm.disk_read_bps
            summary.total_disk_write_bps += vm.disk_write_bps
            summary.total_net_in_bps += vm.net_in_bps
            summary.total_net_out_bps += vm.net_out_bps

        online = [n for n in nodes if n.status == "online"]
        summary.nodes_total = max(summary.nodes_total, len(nodes))
        summary.nodes_online = len(online)
        summary.quorum_votes = len(online)
        summary.is_two_node_risk = summary.nodes_total == 2

        total_cores = sum(n.cpu_cores for n in online)
        total_ram = sum(n.mem_total_bytes for n in online)
        used_ram = sum(n.mem_used_bytes for n in online)
        alloc_vcpus = sum(n.allocated_vcpus for n in online)
        alloc_ram = sum(n.allocated_ram_bytes for n in online)

        summary.total_cpu_cores = total_cores
        summary.total_ram_bytes = total_ram
        summary.used_ram_bytes = used_ram
        summary.used_ram_pct = round(used_ram / total_ram * 100.0, 2) if total_ram > 0 else 0.0
        summary.used_cpu_pct = (
            round(sum(n.cpu_usage_pct * max(1, n.cpu_cores) for n in online) / max(1, total_cores), 2)
            if online
            else 0.0
        )
        summary.avg_iowait_pct = (
            round(sum(n.iowait_pct for n in online) / len(online), 2) if online else 0.0
        )
        summary.allocated_vcpus = alloc_vcpus
        summary.vcpu_overcommit_ratio = round(alloc_vcpus / total_cores, 2) if total_cores > 0 else 0.0
        summary.allocated_ram_bytes = alloc_ram
        summary.ram_overcommit_ratio = round(alloc_ram / total_ram, 2) if total_ram > 0 else 0.0


def merge_extra_snapshot(
    main_snap: PollSnapshot,
    extra_snap: PollSnapshot,
    alias: str,
    endpoint: str,
    note: str = "",
) -> None:
    """將額外獨立 PVE 主機快照安全合併進主快照：
    - 若節點名稱與主 Cluster 撞名（例如兩邊都叫 'pve'），自動改用設定的 alias，並同步改寫 VM/Storage/Disk/Task 的 node 名稱
    - 獨立節點不影響主 Cluster 的 Quorum / nodes_online / expected_nodes，但會計入總 CPU/RAM/VM 列表與告警
    """
    if extra_snap.collector_status == "error":
        ep_host = urlparse(endpoint).hostname or endpoint
        main_snap.nodes.append(
            NodeMetric(
                name=alias,
                status="offline",
                ip=ep_host,
                note=note or f"獨立節點 ({ep_host}) 連線失敗",
                is_standalone=True,
                cluster_group=f"standalone:{alias}",
            )
        )
        for msg in extra_snap.error_messages:
            main_snap.error_messages.append(f"[{alias}] {msg}")
        return

    existing_node_names = {n.name for n in main_snap.nodes}
    rename_map: dict[str, str] = {}

    for n in extra_snap.nodes:
        orig = n.name
        new_name = alias if (orig in existing_node_names or len(extra_snap.nodes) == 1 and alias) else orig
        if new_name in existing_node_names:
            new_name = f"{orig}-{alias}"
        rename_map[orig] = new_name
        existing_node_names.add(new_name)
        n.name = new_name
        n.is_standalone = True
        n.cluster_group = f"standalone:{alias}"
        if note and not n.note:
            n.note = note
        main_snap.nodes.append(n)

    for vm in extra_snap.vms:
        vm.node = rename_map.get(vm.node, vm.node)
        vm.is_standalone = True
        for s in vm.snapshots:
            s.node = vm.node
        main_snap.vms.append(vm)

    for st in extra_snap.storages:
        st.node = rename_map.get(st.node, st.node)
        # 獨立節點的儲存一律標為非共享（避免與主 Cluster 同名共享儲存合併）
        st.shared = False
        main_snap.storages.append(st)

    for d in extra_snap.disks:
        d.node = rename_map.get(d.node, d.node)
        main_snap.disks.append(d)

    for t in extra_snap.tasks[:20]:
        t.node = rename_map.get(t.node, t.node)
        main_snap.tasks.append(t)

    for job in extra_snap.backup_jobs:
        j = dict(job)
        if j.get("node"):
            j["node"] = rename_map.get(j["node"], j["node"])
        elif extra_snap.nodes:
            j["node"] = extra_snap.nodes[0].name
        j["is_standalone"] = True
        main_snap.backup_jobs.append(j)

    for k, val in extra_snap.vzdump_log_success.items():
        if ":" in k:
            orig_node, vid = k.split(":", 1)
            new_node = rename_map.get(orig_node, orig_node)
            main_snap.vzdump_log_success[f"{new_node}:{vid}"] = val

    main_snap.tasks.sort(key=lambda x: x.starttime, reverse=True)
    main_snap.tasks = main_snap.tasks[:100]

    # 更新總體 VM 數統計（主 Cluster 節點數與 Quorum 維持只算主 Cluster）
    main_snap.cluster.vms_total = sum(1 for v in main_snap.vms if not v.template and v.vm_type == "qemu")
    main_snap.cluster.vms_running = sum(
        1 for v in main_snap.vms if not v.template and v.vm_type == "qemu" and v.status == "running"
    )
    main_snap.cluster.lxc_total = sum(1 for v in main_snap.vms if not v.template and v.vm_type == "lxc")
    main_snap.cluster.lxc_running = sum(
        1 for v in main_snap.vms if not v.template and v.vm_type == "lxc" and v.status == "running"
    )

