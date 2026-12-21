"""VMware vSphere / vCenter 6.5+ SOAP API 唯讀採集器（基於 pyVmomi）。

設計原則：
1. 全程僅執行唯讀查詢，不異動任何 vCenter / ESXi / VM 設定。
2. 每次輪詢結束在 finally 中明確 Disconnect，避免在 vSphere 6.5 累積閒置 Session。
3. 支援 OpenSSL 3 連線 vSphere 6.5 舊版 TLS Cipher (SECLEVEL=1)。
4. 單一物件屬性缺失不中斷整批採集，確保 6.5 舊版與部分斷線主機也能穩定顯示。
"""

from __future__ import annotations

import logging
import socket
import time
from datetime import datetime, timezone
from typing import Any

from app.collectors.cert_checker import build_ssl_context, check_certificates_batch
from app.config import VsphereConfig
from app.models import (
    ClusterInfo,
    DatastoreMetric,
    FcHbaItem,
    GuestDiskItem,
    HardwareSensorItem,
    HostMetric,
    MultipathLunMetric,
    PollSnapshot,
    RecentTaskItem,
    SiteSummary,
    TriggeredAlarmItem,
    VmDiskConfigItem,
    VmMetric,
    VmSnapshotItem,
    utc_now_iso,
)

logger = logging.getLogger(__name__)


def _to_iso(dt: Any) -> str:
    if dt is None:
        return ""
    if isinstance(dt, datetime):
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat(timespec="seconds")
    return str(dt)


def _normalize_status(raw: Any) -> str:
    s = str(raw or "gray").lower()
    if s in ("green", "yellow", "red", "gray"):
        return s
    return "gray"


def _classify_sensor_type(name: str, raw_type: str = "") -> str:
    text = f"{raw_type} {name}".lower()
    if any(k in text for k in ("power", "psu", "volt", "watt", "current")):
        return "power"
    if any(k in text for k in ("fan", "cool")):
        return "fan"
    if any(k in text for k in ("temp", "thermal")):
        return "temp"
    if any(k in text for k in ("disk", "raid", "drive", "storage", "battery", "nvme", "sas", "sata", "perc", "smart")):
        return "storage"
    if any(k in text for k in ("dimm", "mem", "ecc")):
        return "memory"
    if any(k in text for k in ("cpu", "processor", "board", "system", "chassis", "bmc", "ipmi", "ilo", "idrac")):
        return "system"
    return "other"


def _collect_snapshots_recursive(
    snap_list: Any,
    *,
    vm_name: str,
    vm_id: str,
    host: str,
    cluster: str,
    now_ts: float,
) -> list[VmSnapshotItem]:
    items: list[VmSnapshotItem] = []
    if not snap_list:
        return items
    for s in snap_list:
        try:
            create_dt = getattr(s, "createTime", None)
            created_iso = _to_iso(create_dt)
            age_days = 0.0
            if isinstance(create_dt, datetime):
                if create_dt.tzinfo is None:
                    create_dt = create_dt.replace(tzinfo=timezone.utc)
                age_days = round(max(0.0, (now_ts - create_dt.timestamp()) / 86400.0), 1)
            items.append(
                VmSnapshotItem(
                    name=str(getattr(s, "name", "") or "unnamed"),
                    vm_name=vm_name,
                    vm_id=vm_id,
                    host=host,
                    cluster=cluster,
                    created_at=created_iso,
                    age_days=age_days,
                    quiesced=bool(getattr(s, "quiesced", False)),
                    description=str(getattr(s, "description", "") or "")[:200],
                )
            )
            children = getattr(s, "childSnapshotList", None)
            if children:
                items.extend(
                    _collect_snapshots_recursive(
                        children,
                        vm_name=vm_name,
                        vm_id=vm_id,
                        host=host,
                        cluster=cluster,
                        now_ts=now_ts,
                    )
                )
        except Exception:
            continue
    return items


def _extract_triggered_alarms(entity: Any, entity_type: str, entity_name: str) -> list[TriggeredAlarmItem]:
    alarms: list[TriggeredAlarmItem] = []
    states = getattr(entity, "triggeredAlarmState", None) or []
    entity_moid = str(getattr(entity, "_moId", "") or "")
    for st in states:
        try:
            # 過濾 vCenter 由子節點向上傳播至 Cluster / Datacenter 的重複告警，僅保留真實觸發源頭
            src_entity = getattr(st, "entity", None)
            src_moid = str(getattr(src_entity, "_moId", "") or "")
            if entity_moid and src_moid and src_moid != entity_moid:
                continue
            status = _normalize_status(getattr(st, "overallStatus", "yellow"))
            if status == "green":
                continue
            alarm_obj = getattr(st, "alarm", None)
            alarm_info = getattr(alarm_obj, "info", None) if alarm_obj else None
            alarm_name = str(getattr(alarm_info, "name", "") or getattr(st, "key", "vCenter Alarm"))
            desc = str(getattr(alarm_info, "description", "") or "")[:240]
            alarms.append(
                TriggeredAlarmItem(
                    entity_type=entity_type,
                    entity_name=entity_name,
                    alarm_name=alarm_name,
                    status=status,
                    acknowledged=bool(getattr(st, "acknowledged", False)),
                    triggered_at=_to_iso(getattr(st, "time", None)),
                    description=desc,
                )
            )
        except Exception:
            continue
    return alarms


def _detect_host_ip(host_obj: Any, host_name: str) -> str:
    try:
        vnic_cfg = getattr(getattr(host_obj, "config", None), "network", None)
        vnics = getattr(vnic_cfg, "vnic", None) or []
        for vnic in vnics:
            ip = getattr(getattr(getattr(vnic, "spec", None), "ip", None), "ipAddress", "")
            if ip and not str(ip).startswith("169.254."):
                return str(ip)
    except Exception:
        pass
    return host_name


def _detect_vm_mounted_iso(vm_obj: Any) -> str:
    mounted: list[str] = []
    try:
        devices = getattr(getattr(getattr(vm_obj, "config", None), "hardware", None), "device", None) or []
        for dev in devices:
            if dev.__class__.__name__ == "vim.vm.device.VirtualCdrom" or "VirtualCdrom" in type(dev).__name__:
                connectable = getattr(dev, "connectable", None)
                connected = bool(getattr(connectable, "connected", False))
                backing = getattr(dev, "backing", None)
                fname = str(getattr(backing, "fileName", "") or "")
                if connected and fname:
                    mounted.append(fname)
    except Exception:
        pass
    return ", ".join(mounted)


def _detect_vm_ips(vm_obj: Any) -> list[str]:
    ips: list[str] = []
    try:
        guest = getattr(vm_obj, "guest", None)
        if not guest:
            return ips
        primary = getattr(guest, "ipAddress", None)
        if primary and ":" not in str(primary):
            ips.append(str(primary))
        for nic in getattr(guest, "net", None) or []:
            for ip in getattr(nic, "ipAddress", None) or []:
                s = str(ip)
                if ":" not in s and not s.startswith("127.") and not s.startswith("169.254.") and s not in ips:
                    ips.append(s)
    except Exception:
        pass
    return ips[:6]


def _extract_guest_disks(vm_obj: Any) -> list[GuestDiskItem]:
    """透過 VMware Tools 的 vm.guest.disk 讀取 Guest OS 內各磁碟分割區容量與使用率（免裝 Agent）。"""
    items: list[GuestDiskItem] = []
    try:
        guest = getattr(vm_obj, "guest", None)
        for gd in getattr(guest, "disk", None) or []:
            path = str(getattr(gd, "diskPath", "") or "").strip()
            cap = int(getattr(gd, "capacity", 0) or 0)
            free = int(getattr(gd, "freeSpace", 0) or 0)
            if not path or cap <= 0:
                continue
            # 略過極小系統分區（如 /boot/efi < 256MB）避免雜訊
            if cap < 256 * 1024 * 1024:
                continue
            used = max(0, cap - free)
            pct = round((used / cap) * 100.0, 1)
            items.append(
                GuestDiskItem(
                    disk_path=path,
                    capacity_bytes=cap,
                    free_bytes=free,
                    used_bytes=used,
                    usage_pct=pct,
                )
            )
    except Exception:
        pass
    items.sort(key=lambda x: (-x.usage_pct, x.disk_path))
    return items


def _extract_vm_hardware_details(vm_obj: Any) -> tuple[list[VmDiskConfigItem], list[str], str, str]:
    """擷取 VM 的虛擬磁碟設定 (Thin/Thick/容量)、網路 PortGroup、Firmware 與 GuestId（遷移規劃用）。"""
    disks: list[VmDiskConfigItem] = []
    networks: list[str] = []
    firmware = "bios"
    guest_id = ""
    try:
        cfg = getattr(vm_obj, "config", None)
        if cfg:
            firmware = str(getattr(cfg, "firmware", "bios") or "bios").lower()
            guest_id = str(getattr(cfg, "guestId", "") or "")
            devices = getattr(getattr(cfg, "hardware", None), "device", None) or []
            for dev in devices:
                cls_name = type(dev).__name__
                if "VirtualDisk" in cls_name:
                    cap_kb = int(getattr(dev, "capacityInKB", 0) or 0)
                    cap_bytes = int(getattr(dev, "capacityInBytes", 0) or 0)
                    cap_gb = round((cap_bytes / (1024 ** 3)) if cap_bytes > 0 else (cap_kb / (1024 ** 2)), 1)
                    backing = getattr(dev, "backing", None)
                    thin = getattr(backing, "thinProvisioned", None)
                    fname = str(getattr(backing, "fileName", "") or "")
                    ds_name = ""
                    ds_ref = getattr(backing, "datastore", None)
                    if ds_ref is not None:
                        ds_name = str(getattr(ds_ref, "name", "") or "")
                    if not ds_name and fname.startswith("[") and "]" in fname:
                        ds_name = fname[1 : fname.index("]")]
                    label = str(getattr(getattr(dev, "deviceInfo", None), "label", "") or f"Disk {len(disks)+1}")
                    disks.append(
                        VmDiskConfigItem(
                            label=label,
                            capacity_gb=cap_gb,
                            thin_provisioned=bool(thin) if thin is not None else None,
                            datastore=ds_name,
                            file_name=fname[:160],
                        )
                    )
        for net in getattr(vm_obj, "network", None) or []:
            nname = str(getattr(net, "name", "") or "")
            if nname and nname not in networks:
                networks.append(nname)
    except Exception:
        pass
    return disks, networks, firmware, guest_id


def _collect_perf_metrics(
    content: Any,
    vim_mod: Any,
    host_objs: list[Any],
    ds_objs: list[Any],
    powered_on_vm_objs: list[Any],
    snap: PollSnapshot,
) -> None:
    """透過 vSphere PerfManager 批次查詢 20 秒即時效能：
    - VM: CPU Ready %, Disk Read/Write B/s, Net In/Out B/s
    - Host & Datastore: Storage Read/Write Latency (ms)
    """
    perf_mgr = getattr(content, "perfManager", None)
    if perf_mgr is None:
        return

    try:
        counter_map: dict[str, int] = {}
        for c in getattr(perf_mgr, "perfCounter", None) or []:
            g = str(getattr(getattr(c, "groupInfo", None), "key", "") or "")
            n = str(getattr(getattr(c, "nameInfo", None), "key", "") or "")
            r = str(getattr(c, "rollupType", "") or "")
            if g and n and r:
                counter_map[f"{g}.{n}.{r}"] = int(c.key)
    except Exception as exc:
        logger.debug("讀取 perfCounter 目錄失敗: %s", exc)
        return

    # 1. VM 批次即時效能查詢
    vm_counter_keys = {
        "cpu_ready": counter_map.get("cpu.ready.summation"),
        "disk_read": counter_map.get("disk.read.average") or counter_map.get("virtualDisk.read.average"),
        "disk_write": counter_map.get("disk.write.average") or counter_map.get("virtualDisk.write.average"),
        "net_in": counter_map.get("net.received.average"),
        "net_out": counter_map.get("net.transmitted.average"),
    }
    valid_vm_cids = [
        vim_mod.PerformanceManager.MetricId(counterId=cid, instance="")
        for cid in vm_counter_keys.values()
        if cid is not None
    ]
    if powered_on_vm_objs and valid_vm_cids:
        vm_lookup = {v.mo_id: v for v in snap.vms}
        query_specs = [
            vim_mod.PerformanceManager.QuerySpec(
                entity=vm_obj,
                metricId=valid_vm_cids,
                intervalId=20,
                maxSample=1,
            )
            for vm_obj in powered_on_vm_objs
        ]
        try:
            results = perf_mgr.QueryPerf(querySpec=query_specs) or []
            for res in results:
                ent = getattr(res, "entity", None)
                mo_id = str(getattr(ent, "_moId", "") or "")
                vm_item = vm_lookup.get(mo_id)
                if not vm_item:
                    continue
                for val_series in getattr(res, "value", None) or []:
                    cid = int(getattr(getattr(val_series, "id", None), "counterId", -1))
                    vals = getattr(val_series, "value", None) or []
                    if not vals:
                        continue
                    v_num = float(vals[-1])
                    if v_num < 0:
                        continue
                    if cid == vm_counter_keys["cpu_ready"]:
                        # 20 秒取樣間隔 = 20000 ms，除以 vCPU 數換算成百分比
                        denom = 20000.0 * max(1, vm_item.cpus)
                        vm_item.cpu_ready_pct = round(min(100.0, (v_num / denom) * 100.0), 2)
                    elif cid == vm_counter_keys["disk_read"]:
                        vm_item.disk_read_bps = round(v_num * 1024.0, 1)
                    elif cid == vm_counter_keys["disk_write"]:
                        vm_item.disk_write_bps = round(v_num * 1024.0, 1)
                    elif cid == vm_counter_keys["net_in"]:
                        vm_item.net_in_bps = round(v_num * 1024.0, 1)
                    elif cid == vm_counter_keys["net_out"]:
                        vm_item.net_out_bps = round(v_num * 1024.0, 1)
        except Exception as exc:
            logger.debug("批次查詢 VM PerfManager 略過: %s", exc)

    # 2. Host & Datastore 讀寫延遲 (ms) 批次查詢
    ds_read_cid = counter_map.get("datastore.totalReadLatency.average")
    ds_write_cid = counter_map.get("datastore.totalWriteLatency.average")
    host_mids = [
        vim_mod.PerformanceManager.MetricId(counterId=cid, instance="*")
        for cid in (ds_read_cid, ds_write_cid)
        if cid is not None
    ]
    connected_hosts = [
        h for h in host_objs if str(getattr(getattr(h, "runtime", None), "connectionState", "")) == "connected"
    ]
    if connected_hosts and host_mids:
        # 建立 Datastore instance key -> DatastoreMetric 對照（支援 VMFS UUID 與 URL 尾段）
        ds_by_key: dict[str, DatastoreMetric] = {}
        ds_by_moid = {d.mo_id: d for d in snap.datastores}
        for ds_obj in ds_objs:
            dm = ds_by_moid.get(str(ds_obj._moId))
            if not dm:
                continue
            ds_by_key[dm.name] = dm
            info = getattr(ds_obj, "info", None)
            vmfs_uuid = str(getattr(getattr(info, "vmfs", None), "uuid", "") or "")
            if vmfs_uuid:
                ds_by_key[vmfs_uuid] = dm
            url = str(getattr(info, "url", "") or "").rstrip("/")
            if "/" in url:
                tail = url.rsplit("/", 1)[-1]
                if tail:
                    ds_by_key[tail] = dm

        host_lookup = {h.mo_id: h for h in snap.hosts}
        h_specs = [
            vim_mod.PerformanceManager.QuerySpec(
                entity=h_obj,
                metricId=host_mids,
                intervalId=20,
                maxSample=1,
            )
            for h_obj in connected_hosts
        ]
        try:
            h_results = perf_mgr.QueryPerf(querySpec=h_specs) or []
            ds_read_samples: dict[str, list[float]] = {}
            ds_write_samples: dict[str, list[float]] = {}
            for res in h_results:
                ent = getattr(res, "entity", None)
                h_item = host_lookup.get(str(getattr(ent, "_moId", "") or ""))
                h_r: list[float] = []
                h_w: list[float] = []
                for val_series in getattr(res, "value", None) or []:
                    mid = getattr(val_series, "id", None)
                    cid = int(getattr(mid, "counterId", -1))
                    inst = str(getattr(mid, "instance", "") or "")
                    vals = getattr(val_series, "value", None) or []
                    if not vals:
                        continue
                    ms_val = float(vals[-1])
                    if ms_val < 0:
                        continue
                    dm = ds_by_key.get(inst)
                    if cid == ds_read_cid:
                        if ms_val > 0 or inst:
                            h_r.append(ms_val)
                        if dm:
                            ds_read_samples.setdefault(dm.name, []).append(ms_val)
                    elif cid == ds_write_cid:
                        if ms_val > 0 or inst:
                            h_w.append(ms_val)
                        if dm:
                            ds_write_samples.setdefault(dm.name, []).append(ms_val)
                if h_item:
                    if h_r:
                        h_item.storage_read_latency_ms = round(max(h_r), 1)
                    if h_w:
                        h_item.storage_write_latency_ms = round(max(h_w), 1)

            for dm in snap.datastores:
                if dm.name in ds_read_samples:
                    dm.read_latency_ms = round(max(ds_read_samples[dm.name]), 1)
                if dm.name in ds_write_samples:
                    dm.write_latency_ms = round(max(ds_write_samples[dm.name]), 1)
        except Exception as exc:
            logger.debug("批次查詢 Datastore Latency 略過: %s", exc)


def _extract_multipath_luns(host_obj: Any, host_name: str, cluster_name: str) -> list[MultipathLunMetric]:
    luns: list[MultipathLunMetric] = []
    try:
        st_dev = getattr(getattr(host_obj, "config", None), "storageDevice", None)
        mp_info = getattr(st_dev, "multipathInfo", None)
        mp_luns = getattr(mp_info, "lun", None) or []
        scsi_luns = {
            str(getattr(sl, "key", "")): sl
            for sl in (getattr(st_dev, "scsiLun", None) or [])
        }
        for lun in mp_luns:
            lun_key = str(getattr(lun, "lun", "") or "")
            sl = scsi_luns.get(lun_key)
            display_name = str(getattr(sl, "displayName", "") or getattr(lun, "id", "") or lun_key)
            canonical = str(getattr(sl, "canonicalName", "") or getattr(lun, "id", "") or "")
            # 過濾 CD-ROM 或純本機單路徑小裝置（若只有 1 條路徑且名稱為 Local ATA/CD-ROM 仍視情況保留或標記 Local）
            dev_type = str(getattr(sl, "deviceType", "") or "").lower()
            if "cdrom" in dev_type:
                continue

            raw_paths = getattr(lun, "path", None) or []
            active_cnt = 0
            standby_cnt = 0
            dead_cnt = 0
            transport = "Local"
            path_rows: list[dict[str, Any]] = []
            for p in raw_paths:
                pstate = str(getattr(p, "pathState", "unknown") or "unknown").lower()
                pname = str(getattr(p, "name", "") or "")
                tr_obj = getattr(p, "transport", None)
                tr_cls = type(tr_obj).__name__ if tr_obj else ""
                if "Iscsi" in tr_cls:
                    transport = "iSCSI"
                elif "FibreChannel" in tr_cls:
                    transport = "FC"
                elif "SerialAttachedScsi" in tr_cls:
                    transport = "SAS"

                if pstate == "active":
                    active_cnt += 1
                elif pstate == "standby":
                    standby_cnt += 1
                elif pstate in ("dead", "disabled", "unknown"):
                    dead_cnt += 1

                path_rows.append({"name": pname, "state": pstate, "adapter": str(getattr(p, "adapter", "") or "")})

            total = len(raw_paths)
            # 略過純本機單顆開機盤（無 dead 路徑且為 Local 單路徑），聚焦共享儲存多路徑與異常路徑
            if transport == "Local" and total <= 1 and dead_cnt == 0:
                continue

            if active_cnt == 0 and total > 0:
                status = "critical"
            elif dead_cnt > 0:
                status = "degraded"
            else:
                status = "healthy"

            policy_obj = getattr(lun, "policy", None)
            policy = str(getattr(policy_obj, "policy", "") or "")
            luns.append(
                MultipathLunMetric(
                    host=host_name,
                    cluster=cluster_name,
                    lun_id=canonical or lun_key,
                    display_name=display_name[:80],
                    transport=transport,
                    policy=policy,
                    total_paths=total,
                    active_paths=active_cnt,
                    standby_paths=standby_cnt,
                    dead_paths=dead_cnt,
                    status=status,
                    paths=path_rows,
                )
            )
    except Exception as exc:
        logger.debug("讀取主機 %s Multipath 資訊略過: %s", host_name, exc)
    return luns


def _fmt_wwn(val: Any) -> str:
    if val is None or val == "":
        return ""
    try:
        iv = int(val)
        if iv <= 0:
            return ""
        hx = f"{iv:016x}"
        return ":".join(hx[i : i + 2] for i in range(0, 16, 2))
    except Exception:
        return str(val)


def _extract_fc_hbas(host_obj: Any, host_name: str, cluster_name: str) -> list[FcHbaItem]:
    """透過 vSphere API 讀取 ESXi 光纖通道卡 (FC HBA) 鏈路狀態、速率、WWN 與對端儲存目標。"""
    items: list[FcHbaItem] = []
    try:
        st_dev = getattr(getattr(host_obj, "config", None), "storageDevice", None)
        hbas = getattr(st_dev, "hostBusAdapter", None) or []

        # 建立 adapter key -> 連接的 FC Target Port WWN 對照表
        target_map: dict[str, list[str]] = {}
        topo = getattr(st_dev, "scsiTopology", None)
        for adp in getattr(topo, "adapter", None) or []:
            adp_key = str(getattr(adp, "adapter", "") or "")
            wwns: list[str] = []
            for tgt in getattr(adp, "target", None) or []:
                tr = getattr(tgt, "transport", None)
                if tr is not None and "FibreChannel" in type(tr).__name__:
                    pwwn = _fmt_wwn(getattr(tr, "portWorldWideName", None))
                    if pwwn and pwwn not in wwns:
                        wwns.append(pwwn)
            if adp_key and wwns:
                target_map[adp_key] = wwns

        for hba in hbas:
            if "FibreChannelHba" not in type(hba).__name__:
                continue
            key = str(getattr(hba, "key", "") or "")
            device = str(getattr(hba, "device", "") or "")
            model = str(getattr(hba, "model", "") or "")
            status = str(getattr(hba, "status", "unknown") or "unknown").lower()
            speed_raw = int(getattr(hba, "speed", 0) or 0)
            # ESXi 6.5 FibreChannelHba.speed 單位為 Gbps（部分舊驅動回傳 Mbps，>1000 則換算）
            speed_gb = int(round(speed_raw / 1000)) if speed_raw >= 1000 else speed_raw
            pwwn = _fmt_wwn(getattr(hba, "portWorldWideName", None))
            nwwn = _fmt_wwn(getattr(hba, "nodeWorldWideName", None))
            ptype = str(getattr(hba, "portType", "") or "")
            t_wwns = target_map.get(key, [])

            # 自動識別常見 Dell MD38xx FC Port 編號（20:12 / 20:13 = Ctrl 0, 20:22 / 20:23 = Ctrl 1）
            t_labels: list[str] = []
            for tw in t_wwns:
                prefix = tw[:5].lower()
                if prefix == "20:12":
                    t_labels.append(f"Ctrl 0 Port 1 ({tw})")
                elif prefix == "20:13":
                    t_labels.append(f"Ctrl 0 Port 2 ({tw})")
                elif prefix == "20:22":
                    t_labels.append(f"Ctrl 1 Port 1 ({tw})")
                elif prefix == "20:23":
                    t_labels.append(f"Ctrl 1 Port 2 ({tw})")
                else:
                    t_labels.append(tw)

            items.append(
                FcHbaItem(
                    host=host_name,
                    cluster=cluster_name,
                    device=device,
                    model=model[:80],
                    status=status,
                    speed_gb=speed_gb,
                    port_wwn=pwwn,
                    node_wwn=nwwn,
                    port_type=ptype,
                    target_wwns=t_wwns,
                    target_summary=", ".join(t_labels) if t_labels else ("無對端連線" if status != "online" else "已連線"),
                )
            )
    except Exception as exc:
        logger.debug("讀取主機 %s FC HBA 略過: %s", host_name, exc)
    items.sort(key=lambda x: (x.host, x.device))
    return items


def _extract_hardware_sensors(host_obj: Any, host_name: str) -> tuple[list[HardwareSensorItem], int, int]:
    sensors: list[HardwareSensorItem] = []
    warn_cnt = 0
    err_cnt = 0
    try:
        runtime = getattr(host_obj, "runtime", None)
        hs = getattr(runtime, "healthSystemRuntime", None)
        sys_health = getattr(hs, "systemHealthInfo", None)
        hw_status = getattr(hs, "hardwareStatusInfo", None)

        # 1. Numeric sensors（溫度、風扇、電源等）
        for ns in getattr(sys_health, "numericSensorInfo", None) or []:
            st_obj = getattr(ns, "healthState", None)
            st_key = str(getattr(st_obj, "key", "unknown") or "unknown").lower()
            if st_key in ("green", "unknown"):
                continue
            name = str(getattr(ns, "name", "") or "Sensor")
            stype = _classify_sensor_type(name, str(getattr(ns, "sensorType", "") or ""))
            curr = getattr(ns, "currentReading", None)
            unit_mod = int(getattr(ns, "unitModifier", 0) or 0)
            base_units = str(getattr(ns, "baseUnits", "") or "")
            reading = ""
            if curr is not None:
                val = curr * (10 ** unit_mod)
                reading = f"{val:.1f} {base_units}".strip()
            norm_st = "red" if st_key == "red" else "yellow"
            if norm_st == "red":
                err_cnt += 1
            else:
                warn_cnt += 1
            sensors.append(
                HardwareSensorItem(host=host_name, name=name, sensor_type=stype, status=norm_st, reading=reading)
            )

        # 2. Hardware status groups（CPU / Memory / Storage）
        if hw_status:
            for attr, cat in (
                ("cpuStatusInfo", "system"),
                ("memoryStatusInfo", "memory"),
                ("storageStatusInfo", "storage"),
            ):
                for item in getattr(hw_status, attr, None) or []:
                    st_obj = getattr(item, "status", None)
                    st_key = str(getattr(st_obj, "key", "unknown") or "unknown").lower()
                    if st_key in ("green", "unknown"):
                        continue
                    norm_st = "red" if st_key == "red" else "yellow"
                    if norm_st == "red":
                        err_cnt += 1
                    else:
                        warn_cnt += 1
                    sensors.append(
                        HardwareSensorItem(
                            host=host_name,
                            name=str(getattr(item, "name", "") or cat),
                            sensor_type=cat,
                            status=norm_st,
                            reading=str(getattr(st_obj, "summary", "") or ""),
                        )
                    )
    except Exception as exc:
        logger.debug("讀取主機 %s 硬體感測器略過: %s", host_name, exc)
    return sensors, warn_cnt, err_cnt


class VsphereApiCollector:
    """透過 pyVmomi SOAP API 採集 vCenter 6.5+ 完整唯讀快照。"""

    def __init__(self, config: VsphereConfig) -> None:
        self.config = config

    def collect_sync(self) -> PollSnapshot:
        """同步執行一次完整採集（由主程式透過 asyncio.to_thread 呼叫）。"""
        now_iso = utc_now_iso()
        now_ts = time.time()
        endpoint = f"https://{self.config.host}:{self.config.port}/sdk"
        snap = PollSnapshot(
            collected_at=now_iso,
            collector_status="ok",
            active_endpoint=endpoint,
            summary=SiteSummary(
                site_name=self.config.site_name,
                vcenter_host=self.config.host,
            ),
        )

        if not self.config.host or not self.config.username or not self.config.password:
            snap.collector_status = "error"
            snap.error_messages.append("尚未設定完整的 vsphere.host / username / password（或環境變數 VSPHERE_PASSWORD）。")
            return snap

        try:
            from pyVim.connect import Disconnect, SmartConnect
            from pyVmomi import vim
        except ImportError as exc:
            snap.collector_status = "error"
            snap.error_messages.append(f"缺少 pyvmomi 套件，請執行 pip install pyvmomi：{exc}")
            return snap

        ssl_ctx = build_ssl_context(
            verify_ssl=self.config.verify_ssl,
            ca_bundle_path=self.config.ca_bundle_path,
            allow_legacy_tls=self.config.allow_legacy_tls,
        )

        si = None
        orig_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(self.config.timeout_seconds)
        try:
            si = SmartConnect(
                host=self.config.host,
                port=self.config.port,
                user=self.config.username,
                pwd=self.config.password,
                sslContext=ssl_ctx,
            )
            content = si.RetrieveContent()
            about = content.about
            snap.summary.vcenter_version = str(getattr(about, "version", "") or "")
            snap.summary.vcenter_build = str(getattr(about, "build", "") or "")
            snap.summary.vcenter_api_type = str(getattr(about, "apiType", "") or "")

            # 建立 Entity -> Datacenter / Cluster 對照
            dc_view = content.viewManager.CreateContainerView(content.rootFolder, [vim.Datacenter], True)
            dcs = list(dc_view.view)
            dc_view.Destroy()
            snap.summary.datacenters_count = len(dcs)

            net_view = content.viewManager.CreateContainerView(content.rootFolder, [vim.Network], True)
            snap.summary.networks_count = len(list(net_view.view))
            net_view.Destroy()

            # 收集 Datacenter 層級告警
            for dc in dcs:
                snap.triggered_alarms.extend(_extract_triggered_alarms(dc, "datacenter", str(dc.name)))

            # 1. Clusters
            cluster_view = content.viewManager.CreateContainerView(content.rootFolder, [vim.ClusterComputeResource], True)
            cluster_objs = list(cluster_view.view)
            cluster_view.Destroy()

            host_to_cluster: dict[str, str] = {}
            host_to_dc: dict[str, str] = {}
            cluster_map: dict[str, ClusterInfo] = {}

            def _find_dc_name(obj: Any) -> str:
                cur = obj
                for _ in range(10):
                    if cur is None:
                        break
                    if isinstance(cur, vim.Datacenter):
                        return str(cur.name)
                    cur = getattr(cur, "parent", None)
                return dcs[0].name if dcs else ""

            for cl in cluster_objs:
                cname = str(cl.name)
                dc_name = _find_dc_name(cl)
                cfg = getattr(cl, "configuration", None)
                das = getattr(cfg, "dasConfig", None)
                drs = getattr(cfg, "drsConfig", None)
                ci = ClusterInfo(
                    name=cname,
                    datacenter=dc_name,
                    overall_status=_normalize_status(getattr(cl, "overallStatus", "green")),
                    ha_enabled=bool(getattr(das, "enabled", False)),
                    drs_enabled=bool(getattr(drs, "enabled", False)),
                    drs_behavior=str(getattr(drs, "defaultVmBehavior", "") or ""),
                )
                cluster_map[cname] = ci
                snap.triggered_alarms.extend(_extract_triggered_alarms(cl, "cluster", cname))
                for h in getattr(cl, "host", None) or []:
                    host_to_cluster[str(h._moId)] = cname
                    host_to_dc[str(h._moId)] = dc_name

            # 2. Hosts (ESXi)
            host_view = content.viewManager.CreateContainerView(content.rootFolder, [vim.HostSystem], True)
            host_objs = list(host_view.view)
            host_view.Destroy()

            host_mo_to_name: dict[str, str] = {}
            crit_kws = [k.lower() for k in self.config.critical_vm_keywords]

            for h in host_objs:
                h_name = str(h.name)
                mo_id = str(h._moId)
                host_mo_to_name[mo_id] = h_name
                cname = host_to_cluster.get(mo_id, "(Standalone)")
                dc_name = host_to_dc.get(mo_id, _find_dc_name(h))

                if cname not in cluster_map:
                    cluster_map[cname] = ClusterInfo(name=cname, datacenter=dc_name)

                summary = getattr(h, "summary", None)
                hw = getattr(summary, "hardware", None)
                qs = getattr(summary, "quickStats", None)
                cfg = getattr(summary, "config", None)
                prod = getattr(cfg, "product", None)
                rt = getattr(summary, "runtime", None)

                conn_state = str(getattr(rt, "connectionState", "connected") or "connected")
                pwr_state = str(getattr(rt, "powerState", "poweredOn") or "poweredOn")
                maint = bool(getattr(rt, "inMaintenanceMode", False))
                overall = _normalize_status(getattr(h, "overallStatus", "green"))

                cpu_cores = int(getattr(hw, "numCpuCores", 0) or 0)
                cpu_mhz = int(getattr(hw, "cpuMhz", 0) or 0)
                cpu_total_mhz = cpu_cores * cpu_mhz
                cpu_used_mhz = int(getattr(qs, "overallCpuUsage", 0) or 0)
                cpu_pct = round(min(100.0, (cpu_used_mhz / cpu_total_mhz) * 100.0), 1) if cpu_total_mhz > 0 else 0.0

                mem_total = int(getattr(hw, "memorySize", 0) or 0)
                mem_used_mb = int(getattr(qs, "overallMemoryUsage", 0) or 0)
                mem_used = mem_used_mb * 1024 * 1024
                mem_pct = round(min(100.0, (mem_used / mem_total) * 100.0), 1) if mem_total > 0 else 0.0

                # NTP 服務狀態
                ntp_running: bool | None = None
                ntp_servers: list[str] = []
                try:
                    dt_info = getattr(getattr(h, "config", None), "dateTimeInfo", None)
                    ntp_cfg = getattr(dt_info, "ntpConfig", None)
                    if ntp_cfg:
                        ntp_servers = [str(s) for s in (getattr(ntp_cfg, "server", None) or [])]
                    svc_sys = getattr(getattr(h, "config", None), "service", None)
                    for svc in getattr(svc_sys, "service", None) or []:
                        if str(getattr(svc, "key", "")) == "ntpd":
                            ntp_running = bool(getattr(svc, "running", False))
                            break
                except Exception:
                    pass

                # 實體網卡狀態
                nics_up = 0
                nics_down = 0
                nic_details: list[dict[str, Any]] = []
                try:
                    pnics = getattr(getattr(getattr(h, "config", None), "network", None), "pnic", None) or []
                    for pnic in pnics:
                        link_speed = getattr(pnic, "linkSpeed", None)
                        speed_mb = int(getattr(link_speed, "speedMb", 0) or 0) if link_speed else 0
                        is_up = speed_mb > 0
                        if is_up:
                            nics_up += 1
                        else:
                            nics_down += 1
                        nic_details.append(
                            {
                                "device": str(getattr(pnic, "device", "") or ""),
                                "speed_mb": speed_mb,
                                "up": is_up,
                            }
                        )
                except Exception:
                    pass

                host_alarms = _extract_triggered_alarms(h, "host", h_name)
                snap.triggered_alarms.extend(host_alarms)

                # 擷取 vCenter Host configIssue（例如 SSH 開啟、HA 心跳 Datastore 不足、非永久 Syslog 等非 Alarm 類黃燈原因）
                config_issues: list[str] = []
                for ci in getattr(h, "configIssue", None) or []:
                    msg = str(getattr(ci, "fullFormattedMessage", "") or "").strip()
                    if not msg:
                        msg = type(ci).__name__
                    if msg not in config_issues:
                        config_issues.append(msg[:260])

                hw_warn = 0
                hw_err = 0
                if self.config.collect_hardware_sensors and conn_state == "connected":
                    sensors, hw_warn, hw_err = _extract_hardware_sensors(h, h_name)
                    snap.hardware_sensors.extend(sensors)

                if self.config.collect_multipath and conn_state == "connected":
                    snap.multipath_luns.extend(_extract_multipath_luns(h, h_name, cname))
                    snap.fc_hbas.extend(_extract_fc_hbas(h, h_name, cname))

                ip = _detect_host_ip(h, h_name)
                hm = HostMetric(
                    name=h_name,
                    mo_id=mo_id,
                    cluster=cname,
                    datacenter=dc_name,
                    ip=ip,
                    note=self.config.host_notes.get(h_name, self.config.host_notes.get(ip, "")),
                    connection_state=conn_state,
                    power_state=pwr_state,
                    in_maintenance_mode=maint,
                    overall_status=overall,
                    esxi_version=str(getattr(prod, "version", "") or ""),
                    esxi_build=str(getattr(prod, "build", "") or ""),
                    vendor=str(getattr(hw, "vendor", "") or ""),
                    hardware_model=str(getattr(hw, "model", "") or ""),
                    cpu_model=str(getattr(hw, "cpuModel", "") or "").strip(),
                    cpu_sockets=int(getattr(hw, "numCpuPkgs", 0) or 0),
                    cpu_cores=cpu_cores,
                    cpu_threads=int(getattr(hw, "numCpuThreads", 0) or 0),
                    cpu_total_mhz=cpu_total_mhz,
                    cpu_used_mhz=cpu_used_mhz,
                    cpu_usage_pct=cpu_pct,
                    mem_total_bytes=mem_total,
                    mem_used_bytes=mem_used,
                    mem_usage_pct=mem_pct,
                    uptime_seconds=int(getattr(qs, "uptime", 0) or 0),
                    ntp_running=ntp_running,
                    ntp_servers=ntp_servers,
                    nics_up=nics_up,
                    nics_down=nics_down,
                    nic_details=nic_details,
                    hw_warnings_count=hw_warn,
                    hw_errors_count=hw_err,
                    triggered_alarms=host_alarms,
                    config_issues=config_issues,
                )
                snap.hosts.append(hm)

            # 3. Datastores
            ds_view = content.viewManager.CreateContainerView(content.rootFolder, [vim.Datastore], True)
            ds_objs = list(ds_view.view)
            ds_view.Destroy()

            for ds in ds_objs:
                ds_name = str(ds.name)
                s = getattr(ds, "summary", None)
                cap = int(getattr(s, "capacity", 0) or 0)
                free = int(getattr(s, "freeSpace", 0) or 0)
                used = max(0, cap - free)
                uncommitted = int(getattr(s, "uncommitted", 0) or 0)
                provisioned = used + uncommitted
                usage_pct = round((used / cap) * 100.0, 1) if cap > 0 else 0.0
                overcommit = round((provisioned / cap), 2) if cap > 0 else 0.0

                host_mounts = getattr(ds, "host", None) or []
                total_mounted = len(host_mounts)
                connected_mounted = sum(
                    1
                    for hm in host_mounts
                    if getattr(getattr(hm, "mountInfo", None), "mounted", False)
                    and getattr(getattr(hm, "mountInfo", None), "accessible", True)
                )
                vms_on_ds = getattr(ds, "vm", None) or []
                snap.triggered_alarms.extend(_extract_triggered_alarms(ds, "datastore", ds_name))

                snap.datastores.append(
                    DatastoreMetric(
                        name=ds_name,
                        mo_id=str(ds._moId),
                        datacenter=_find_dc_name(ds),
                        ds_type=str(getattr(s, "type", "VMFS") or "VMFS"),
                        accessible=bool(getattr(s, "accessible", True)),
                        maintenance_mode=str(getattr(s, "maintenanceMode", "normal") or "normal"),
                        multiple_host_access=bool(getattr(s, "multipleHostAccess", False)),
                        connected_hosts=connected_mounted,
                        total_hosts_mounted=total_mounted,
                        vm_count=len(vms_on_ds),
                        capacity_bytes=cap,
                        free_bytes=free,
                        used_bytes=used,
                        uncommitted_bytes=uncommitted,
                        provisioned_bytes=provisioned,
                        usage_pct=usage_pct,
                        overcommit_ratio=overcommit,
                        url=str(getattr(s, "url", "") or ""),
                    )
                )

            # 4. VMs
            vm_view = content.viewManager.CreateContainerView(content.rootFolder, [vim.VirtualMachine], True)
            vm_objs = list(vm_view.view)
            vm_view.Destroy()

            host_lookup = {h.name: h for h in snap.hosts}
            powered_on_vm_objs: list[Any] = []
            for vm in vm_objs:
                try:
                    vm_name = str(vm.name)
                    mo_id = str(vm._moId)
                    summary = getattr(vm, "summary", None)
                    cfg = getattr(summary, "config", None)
                    rt = getattr(summary, "runtime", None)
                    qs = getattr(summary, "quickStats", None)
                    st = getattr(summary, "storage", None)
                    guest_sum = getattr(summary, "guest", None)

                    is_tpl = bool(getattr(cfg, "template", False))
                    pwr = str(getattr(rt, "powerState", "poweredOff") or "poweredOff")
                    host_ref = getattr(rt, "host", None)
                    host_mo = str(host_ref._moId) if host_ref else ""
                    host_name = host_mo_to_name.get(host_mo, str(getattr(host_ref, "name", "") or ""))
                    cname = host_to_cluster.get(host_mo, "(Standalone)")
                    dc_name = host_to_dc.get(host_mo, _find_dc_name(vm))

                    cpus = int(getattr(cfg, "numCpu", 1) or 1)
                    mem_mb = int(getattr(cfg, "memorySizeMB", 0) or 0)
                    mem_max_bytes = mem_mb * 1024 * 1024

                    max_cpu_mhz = int(getattr(rt, "maxCpuUsage", 0) or 0)
                    used_cpu_mhz = int(getattr(qs, "overallCpuUsage", 0) or 0)
                    if max_cpu_mhz <= 0 and host_name in host_lookup and host_lookup[host_name].cpu_cores > 0:
                        per_core_mhz = host_lookup[host_name].cpu_total_mhz / host_lookup[host_name].cpu_cores
                        max_cpu_mhz = int(per_core_mhz * cpus)
                    cpu_pct = round(min(100.0, (used_cpu_mhz / max_cpu_mhz) * 100.0), 1) if (pwr == "poweredOn" and max_cpu_mhz > 0) else 0.0

                    host_mem_mb = int(getattr(qs, "hostMemoryUsage", 0) or 0)
                    guest_mem_mb = int(getattr(qs, "guestMemoryUsage", 0) or 0)
                    # 主顯示採 Guest Active 與 Host Consumed 較具代表性值
                    mem_pct = round(min(100.0, (guest_mem_mb / mem_mb) * 100.0), 1) if (pwr == "poweredOn" and mem_mb > 0 and guest_mem_mb > 0) else (
                        round(min(100.0, (host_mem_mb / mem_mb) * 100.0), 1) if (pwr == "poweredOn" and mem_mb > 0) else 0.0
                    )

                    balloon_mb = int(getattr(qs, "balloonedMemory", 0) or 0)
                    swapped_mb = int(getattr(qs, "swappedMemory", 0) or 0)
                    uptime = int(getattr(qs, "uptimeSeconds", 0) or 0)

                    tools_st = str(getattr(guest_sum, "toolsStatus", "toolsNotInstalled") or "toolsNotInstalled")
                    tools_run = str(getattr(guest_sum, "toolsRunningStatus", "guestToolsNotRunning") or "guestToolsNotRunning")
                    consolidation = bool(getattr(rt, "consolidationNeeded", False))
                    mounted_iso = _detect_vm_mounted_iso(vm)
                    ips = _detect_vm_ips(vm)
                    ds_names = [str(getattr(d, "name", "")) for d in (getattr(vm, "datastore", None) or []) if getattr(d, "name", "")]

                    snap_info = getattr(vm, "snapshot", None)
                    vm_snaps = _collect_snapshots_recursive(
                        getattr(snap_info, "rootSnapshotList", None) if snap_info else None,
                        vm_name=vm_name,
                        vm_id=mo_id,
                        host=host_name,
                        cluster=cname,
                        now_ts=now_ts,
                    )

                    is_critical = any(kw in vm_name.lower() for kw in crit_kws)
                    snap.triggered_alarms.extend(_extract_triggered_alarms(vm, "vm", vm_name))

                    guest_disks = _extract_guest_disks(vm) if (self.config.collect_guest_disks and pwr == "poweredOn") else []
                    virtual_disks, vm_networks, firmware, guest_id = _extract_vm_hardware_details(vm)

                    if not is_tpl and pwr == "poweredOn":
                        powered_on_vm_objs.append(vm)

                    vm_item = VmMetric(
                        mo_id=mo_id,
                        name=vm_name,
                        host=host_name,
                        cluster=cname,
                        datacenter=dc_name,
                        power_state=pwr,
                        overall_status=_normalize_status(getattr(vm, "overallStatus", "green")),
                        template=is_tpl,
                        guest_os=str(getattr(cfg, "guestFullName", "") or ""),
                        guest_id=guest_id,
                        firmware=firmware,
                        ip_addresses=ips,
                        networks=vm_networks,
                        cpus=cpus,
                        cpu_used_mhz=used_cpu_mhz,
                        cpu_max_mhz=max_cpu_mhz,
                        cpu_usage_pct=cpu_pct,
                        mem_max_bytes=mem_max_bytes,
                        mem_host_consumed_bytes=host_mem_mb * 1024 * 1024,
                        mem_guest_active_bytes=guest_mem_mb * 1024 * 1024,
                        mem_usage_pct=mem_pct,
                        ballooned_mb=balloon_mb,
                        swapped_mb=swapped_mb,
                        storage_committed_bytes=int(getattr(st, "committed", 0) or 0),
                        storage_uncommitted_bytes=int(getattr(st, "uncommitted", 0) or 0),
                        uptime_seconds=uptime,
                        tools_status=tools_st,
                        tools_running_status=tools_run,
                        consolidation_needed=consolidation,
                        mounted_iso=mounted_iso,
                        datastores=ds_names,
                        guest_disks=guest_disks,
                        virtual_disks=virtual_disks,
                        is_critical=is_critical,
                        snapshots=vm_snaps,
                    )
                    snap.vms.append(vm_item)

                    if not is_tpl and host_name in host_lookup:
                        h_obj = host_lookup[host_name]
                        if pwr == "poweredOn":
                            h_obj.vm_powered_on += 1
                            h_obj.allocated_vcpus += cpus
                            h_obj.allocated_ram_bytes += mem_max_bytes
                        else:
                            h_obj.vm_powered_off += 1
                except Exception as exc:
                    logger.debug("採集單一 VM 發生略過錯誤: %s", exc)

            # 4.5 批次採集 PerfManager 即時效能（CPU Ready %, Disk/Net 吞吐, Datastore Latency ms）
            if self.config.collect_perf_metrics:
                _collect_perf_metrics(content, vim, host_objs, ds_objs, powered_on_vm_objs, snap)

            # 5. Recent Tasks
            if self.config.collect_recent_tasks:
                try:
                    task_mgr = content.taskManager
                    recent = getattr(task_mgr, "recentTask", None) or []
                    for t in reversed(recent[-30:]):
                        info = getattr(t, "info", None)
                        if not info:
                            continue
                        state = str(getattr(info, "state", "success") or "success")
                        err = getattr(info, "error", None)
                        err_msg = str(getattr(err, "localizedMessage", "") or "") if err else ""
                        start_dt = getattr(info, "startTime", None)
                        comp_dt = getattr(info, "completeTime", None)
                        dur = 0
                        if isinstance(start_dt, datetime) and isinstance(comp_dt, datetime):
                            dur = max(0, int((comp_dt - start_dt).total_seconds()))
                        reason = getattr(info, "reason", None)
                        uname = str(getattr(reason, "userName", "") or "")
                        snap.recent_tasks.append(
                            RecentTaskItem(
                                key=str(getattr(info, "key", "") or ""),
                                name=str(getattr(info, "descriptionId", "") or getattr(info, "name", "") or "Task"),
                                entity_name=str(getattr(info, "entityName", "") or ""),
                                state=state,
                                username=uname,
                                started_at=_to_iso(start_dt),
                                completed_at=_to_iso(comp_dt),
                                duration_seconds=dur,
                                error_message=err_msg[:220],
                                is_error=(state == "error"),
                            )
                        )
                except Exception as exc:
                    logger.debug("讀取 recentTask 略過: %s", exc)

            # 6. 彙總 Cluster 統計
            for h in snap.hosts:
                ci = cluster_map.get(h.cluster)
                if not ci:
                    continue
                ci.hosts_total += 1
                if h.connection_state == "connected":
                    ci.hosts_connected += 1
                if h.in_maintenance_mode:
                    ci.hosts_maintenance += 1
                ci.total_cpu_mhz += h.cpu_total_mhz
                ci.used_cpu_mhz += h.cpu_used_mhz
                ci.total_cpu_cores += h.cpu_cores
                ci.total_ram_bytes += h.mem_total_bytes
                ci.used_ram_bytes += h.mem_used_bytes
                ci.allocated_vcpus += h.allocated_vcpus
                ci.allocated_ram_bytes += h.allocated_ram_bytes
                ci.vms_powered_on += h.vm_powered_on
                ci.vms_total += h.vm_powered_on + h.vm_powered_off

            for ci in cluster_map.values():
                ci.cpu_usage_pct = round((ci.used_cpu_mhz / ci.total_cpu_mhz) * 100.0, 1) if ci.total_cpu_mhz > 0 else 0.0
                ci.ram_usage_pct = round((ci.used_ram_bytes / ci.total_ram_bytes) * 100.0, 1) if ci.total_ram_bytes > 0 else 0.0
                ci.vcpu_overcommit_ratio = round(ci.allocated_vcpus / ci.total_cpu_cores, 2) if ci.total_cpu_cores > 0 else 0.0
                ci.ram_overcommit_ratio = round(ci.allocated_ram_bytes / ci.total_ram_bytes, 2) if ci.total_ram_bytes > 0 else 0.0
            snap.clusters = sorted(cluster_map.values(), key=lambda x: x.name)

            # 7. 彙總 Site Summary
            s = snap.summary
            s.clusters_count = len(snap.clusters)
            s.hosts_total = len(snap.hosts)
            s.hosts_connected = sum(1 for h in snap.hosts if h.connection_state == "connected")
            s.hosts_warning_or_error = sum(1 for h in snap.hosts if h.overall_status in ("yellow", "red"))
            s.hosts_maintenance = sum(1 for h in snap.hosts if h.in_maintenance_mode)
            real_vms = [v for v in snap.vms if not v.template]
            s.vms_total = len(real_vms)
            s.vms_powered_on = sum(1 for v in real_vms if v.power_state == "poweredOn")
            s.vms_powered_off = sum(1 for v in real_vms if v.power_state != "poweredOn")
            s.datastores_total = len(snap.datastores)
            s.datastores_accessible = sum(1 for d in snap.datastores if d.accessible)

            tot_mhz = sum(h.cpu_total_mhz for h in snap.hosts)
            used_mhz = sum(h.cpu_used_mhz for h in snap.hosts)
            s.total_cpu_ghz = round(tot_mhz / 1000.0, 2)
            s.used_cpu_ghz = round(used_mhz / 1000.0, 2)
            s.used_cpu_pct = round((used_mhz / tot_mhz) * 100.0, 1) if tot_mhz > 0 else 0.0
            s.total_cpu_cores = sum(h.cpu_cores for h in snap.hosts)

            s.total_ram_bytes = sum(h.mem_total_bytes for h in snap.hosts)
            s.used_ram_bytes = sum(h.mem_used_bytes for h in snap.hosts)
            s.used_ram_pct = round((s.used_ram_bytes / s.total_ram_bytes) * 100.0, 1) if s.total_ram_bytes > 0 else 0.0
            s.allocated_vcpus = sum(h.allocated_vcpus for h in snap.hosts)
            s.vcpu_overcommit_ratio = round(s.allocated_vcpus / s.total_cpu_cores, 2) if s.total_cpu_cores > 0 else 0.0
            s.allocated_ram_bytes = sum(h.allocated_ram_bytes for h in snap.hosts)
            s.ram_overcommit_ratio = round(s.allocated_ram_bytes / s.total_ram_bytes, 2) if s.total_ram_bytes > 0 else 0.0

            s.total_storage_bytes = sum(d.capacity_bytes for d in snap.datastores)
            s.used_storage_bytes = sum(d.used_bytes for d in snap.datastores)
            s.storage_usage_pct = round((s.used_storage_bytes / s.total_storage_bytes) * 100.0, 1) if s.total_storage_bytes > 0 else 0.0

            s.total_snapshots = sum(len(v.snapshots) for v in real_vms)
            s.consolidation_needed_count = sum(1 for v in real_vms if v.consolidation_needed)
            s.vcenter_alarms_red = sum(1 for a in snap.triggered_alarms if a.status == "red")
            s.vcenter_alarms_yellow = sum(1 for a in snap.triggered_alarms if a.status == "yellow")

        except Exception as exc:
            logger.error("連線或採集 vCenter (%s) 失敗: %s", endpoint, exc)
            snap.collector_status = "error"
            snap.error_messages.append(f"無法連線或採集 vCenter ({endpoint})：{exc}")
            return snap
        finally:
            socket.setdefaulttimeout(orig_timeout)
            if si is not None:
                try:
                    Disconnect(si)
                except Exception:
                    pass

        # 8. 憑證到期日檢查（vCenter + 所有在線 ESXi）
        if self.config.collect_certificates:
            cert_targets = [(self.config.host, self.config.port)]
            for h in snap.hosts:
                if h.connection_state == "connected" and h.ip:
                    cert_targets.append((h.ip, 443))
            cert_map = check_certificates_batch(
                cert_targets,
                timeout=4.0,
                allow_legacy_tls=self.config.allow_legacy_tls,
            )
            vc_cert = cert_map.get(self.config.host)
            if vc_cert and vc_cert.get("ok"):
                snap.summary.vcenter_cert_days_remaining = int(vc_cert["days_remaining"])
                snap.summary.vcenter_cert_not_after = str(vc_cert["not_after"])
            for h in snap.hosts:
                hc = cert_map.get(h.ip)
                if hc and hc.get("ok"):
                    h.cert_days_remaining = int(hc["days_remaining"])
                    h.cert_not_after = str(hc["not_after"])
                    h.cert_subject = str(hc.get("subject", ""))

        snap.hosts.sort(key=lambda x: (x.cluster, x.name))
        snap.vms.sort(key=lambda x: (x.power_state != "poweredOn", not x.is_critical, x.name.lower()))
        snap.datastores.sort(key=lambda x: (-x.usage_pct, x.name.lower()))
        return snap
