"""Synology NAS 唯讀採集器：優先支援 SNMP v2c / v3（100% 唯讀，不需關閉 2FA），亦相容 DSM WebAPI。

Synology 官方企業 MIB OID (1.3.6.1.4.1.6574)：
- .1 (SYNOLOGY-SYSTEM-MIB): 系統狀態、溫度、電源、系統風扇、CPU 風扇、型號、序號、DSM 版本
- .2 (SYNOLOGY-DISK-MIB): 每顆硬碟位置、型號、類型、狀態、溫度、角色、壞軌與健康度
- .3 (SYNOLOGY-RAID-MIB): 每組 Storage Pool / Volume 狀態、剩餘與總容量
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import httpx

from app.collectors.redfish_collector import build_legacy_ssl_context
from app.config import SynologyTarget
from app.models import SynologyNasStatus, utc_now_iso

logger = logging.getLogger(__name__)

_SYNO_DISK_STATUS = {
    1: "normal",
    2: "initialized",
    3: "not_initialized",
    4: "system_partition_failed",
    5: "crashed",
}

_SYNO_DISK_HEALTH = {
    1: "normal",
    2: "warning",
    3: "critical",
    4: "failing",
}

_SYNO_RAID_STATUS = {
    1: "normal",
    2: "repairing",
    3: "migrating",
    4: "expanding",
    5: "deleting",
    6: "creating",
    7: "raid_syncing",
    8: "raid_parity_checking",
    9: "raid_assembling",
    10: "canceling",
    11: "degraded",
    12: "crashed",
    13: "data_scrubbing",
    14: "raid_deploying",
    15: "raid_undeploying",
    16: "raid_mount_cache",
    17: "raid_unmount_cache",
    18: "raid_expanding_unallocated",
    19: "raid_converting",
    20: "raid_migrating",
    21: "raid_status_unknown",
}


def parse_synology_snmp(
    target: SynologyTarget,
    oid_map: dict[str, str],
    collected_at: str | None = None,
) -> SynologyNasStatus:
    """將 Synology MIB SNMP Walk 的 OID->Value 字典解析為 SynologyNasStatus（純函式，便於單元測試）。"""
    st = SynologyNasStatus(
        ip=target.ip,
        name=target.name,
        port=target.snmp_port,
        reachable=True,
        collected_at=collected_at or utc_now_iso(),
    )

    def _int(oid: str, default: int | None = None) -> int | None:
        v = oid_map.get(oid)
        if v is None:
            return default
        try:
            return int(str(v).strip())
        except ValueError:
            return default

    # 1. System MIB (1.3.6.1.4.1.6574.1.*)
    st.model = str(oid_map.get("1.3.6.1.4.1.6574.1.5.1.0") or "")
    st.serial = str(oid_map.get("1.3.6.1.4.1.6574.1.5.2.0") or "")
    st.dsm_version = str(oid_map.get("1.3.6.1.4.1.6574.1.5.3.0") or "")
    st.sys_temp_c = _int("1.3.6.1.4.1.6574.1.2.0")

    sys_st = _int("1.3.6.1.4.1.6574.1.1.0", 1)
    pwr_st = _int("1.3.6.1.4.1.6574.1.3.0", 1)
    sfan_st = _int("1.3.6.1.4.1.6574.1.4.1.0", 1)
    cfan_st = _int("1.3.6.1.4.1.6574.1.4.2.0", 1)

    st.power_status = "normal" if pwr_st == 1 else "failed"
    st.fan_status = "normal" if (sfan_st == 1 and cfan_st == 1) else "failed"
    if sys_st != 1:
        st.issues.append(f"NAS 系統狀態異常 (systemStatus={sys_st})")
    if pwr_st != 1:
        st.issues.append(f"NAS 電源供應器異常 (powerStatus={pwr_st})")
    if sfan_st != 1:
        st.issues.append(f"NAS 系統風扇異常 (systemFanStatus={sfan_st})")
    if cfan_st != 1:
        st.issues.append(f"NAS CPU 風扇異常 (cpuFanStatus={cfan_st})")

    # UCD CPU idle -> CPU% 與 UCD Memory -> RAM%
    cpu_idle = _int("1.3.6.1.4.1.2021.11.11.0")
    if cpu_idle is not None:
        st.cpu_pct = round(max(0.0, min(100.0, 100.0 - float(cpu_idle))), 1)
    mem_tot = _int("1.3.6.1.4.1.2021.4.5.0")
    mem_avail = _int("1.3.6.1.4.1.2021.4.6.0")
    mem_buf = _int("1.3.6.1.4.1.2021.4.14.0", 0) or 0
    mem_cache = _int("1.3.6.1.4.1.2021.4.15.0", 0) or 0
    if mem_tot and mem_tot > 0 and mem_avail is not None:
        real_used = max(0, mem_tot - mem_avail - mem_buf - mem_cache)
        st.ram_pct = round(min(100.0, (real_used / mem_tot) * 100.0), 1)

    # 2. Disk MIB (1.3.6.1.4.1.6574.2.1.1.<col>.<idx>)
    disk_rows: dict[str, dict[str, str]] = {}
    d_prefix = "1.3.6.1.4.1.6574.2.1.1."
    for oid, val in oid_map.items():
        if oid.startswith(d_prefix):
            rest = oid[len(d_prefix) :].split(".", 1)
            if len(rest) == 2:
                col, idx = rest
                disk_rows.setdefault(idx, {})[col] = val

    for idx in sorted(disk_rows.keys(), key=lambda x: int(x) if x.isdigit() else 999):
        r = disk_rows[idx]
        dname = str(r.get("12") or r.get("2") or f"Disk {idx}").strip()
        model = str(r.get("3") or "").strip()
        dtype = str(r.get("4") or "").strip()
        dst_code = int(r.get("5") or 1) if str(r.get("5") or "").lstrip("-").isdigit() else 1
        dstatus = _SYNO_DISK_STATUS.get(dst_code, f"code_{dst_code}")
        temp = int(r["6"]) if str(r.get("6") or "").lstrip("-").isdigit() else None
        role = str(r.get("7") or "").strip()
        bad_cnt = int(r["10"]) if str(r.get("10") or "").lstrip("-").isdigit() else 0
        hlth_code = int(r["13"]) if str(r.get("13") or "").lstrip("-").isdigit() else 1
        smart_st = _SYNO_DISK_HEALTH.get(hlth_code, "normal")

        item = {
            "id": f"disk_{idx}",
            "name": dname,
            "slot": idx,
            "model": model,
            "vendor": dtype,
            "status": dstatus,
            "smart_status": smart_st,
            "temp_c": temp,
            "size_tb": 0.0,
            "exceed_bad_sector": bad_cnt > 0,
            "unc": bad_cnt,
            "role": role,
            "is_ssd": "ssd" in model.lower() or "ssd" in dtype.lower(),
        }
        st.disks.append(item)
        if dstatus not in ("normal", "initialized", "not_initialized"):
            st.issues.append(f"硬碟 {dname} ({model}) 狀態異常：{dstatus}")
        elif smart_st != "normal":
            st.issues.append(f"硬碟 {dname} ({model}) 健康度異常：{smart_st}")
        elif bad_cnt > 0:
            st.issues.append(f"硬碟 {dname} ({model}) 偵測到 {bad_cnt} 個壞軌！")

    # 依 Drive 編號排序更好讀
    def _disk_sort_key(d: dict[str, Any]) -> tuple[int, str]:
        parts = str(d.get("name", "")).split()
        num = int(parts[-1]) if parts and parts[-1].isdigit() else 999
        return (num, str(d.get("name", "")))

    st.disks.sort(key=_disk_sort_key)

    # 3. RAID / Storage Pool / Volume MIB (1.3.6.1.4.1.6574.3.1.1.<col>.<idx>)
    raid_rows: dict[str, dict[str, str]] = {}
    r_prefix = "1.3.6.1.4.1.6574.3.1.1."
    for oid, val in oid_map.items():
        if oid.startswith(r_prefix):
            rest = oid[len(r_prefix) :].split(".", 1)
            if len(rest) == 2:
                col, idx = rest
                raid_rows.setdefault(idx, {})[col] = val

    for idx in sorted(raid_rows.keys(), key=lambda x: int(x) if x.isdigit() else 999):
        r = raid_rows[idx]
        rname = str(r.get("2") or f"RAID {idx}").strip()
        rst_code = int(r["3"]) if str(r.get("3") or "").isdigit() else 1
        rstatus = _SYNO_RAID_STATUS.get(rst_code, f"code_{rst_code}")
        free_b = int(r["4"]) if str(r.get("4") or "").isdigit() else 0
        tot_b = int(r["5"]) if str(r.get("5") or "").isdigit() else 0
        used_b = max(0, tot_b - free_b)
        pct = round((used_b / tot_b) * 100.0, 1) if tot_b > 0 else 0.0
        vid = rname.lower().replace(" ", "_")
        lbl = target.volume_labels.get(vid) or target.volume_labels.get(rname.lower()) or ""
        ignore_cap = vid in target.ignore_capacity_volumes or rname.lower() in target.ignore_capacity_volumes
        entry = {
            "id": vid,
            "display_name": f"{rname} ({lbl})" if lbl else rname,
            "raid_type": "Pool" if "pool" in rname.lower() else "Volume",
            "fs_type": "Thick LUN" if ignore_cap else "SNMP",
            "status": rstatus,
            "total_tb": round(tot_b / (1024 ** 4), 2),
            "used_tb": round(used_b / (1024 ** 4), 2),
            "usage_pct": pct,
            "ignore_capacity_alert": ignore_cap,
        }
        if "pool" in rname.lower():
            st.pools.append(entry)
        else:
            st.volumes.append(entry)
        if rstatus != "normal":
            st.issues.append(f"{rname} 狀態異常：{rstatus}")

    st.volumes.sort(key=lambda v: v["display_name"])
    st.pools.sort(key=lambda p: p["display_name"])

    # 綜合健康度
    has_crit = (
        sys_st != 1
        or pwr_st != 1
        or sfan_st != 1
        or cfan_st != 1
        or any(p["status"] in ("degraded", "crashed") for p in st.pools)
        or any(v["status"] in ("degraded", "crashed") for v in st.volumes)
        or any(d["status"] in ("crashed", "system_partition_failed") or d["smart_status"] in ("critical", "failing") or d["exceed_bad_sector"] for d in st.disks)
    )
    if has_crit:
        st.overall_health = "critical"
    elif st.issues:
        st.overall_health = "warning"
    else:
        st.overall_health = "ok"

    return st


def parse_synology_storage(
    target: SynologyTarget,
    sys_data: dict[str, Any],
    util_data: dict[str, Any],
    storage_data: dict[str, Any],
    collected_at: str | None = None,
) -> SynologyNasStatus:
    """將 Synology DSM API 回應解析為標準化 SynologyNasStatus（純函式，便於單元測試）。"""
    st = SynologyNasStatus(
        ip=target.ip,
        name=target.name,
        port=target.port,
        reachable=True,
        collected_at=collected_at or utc_now_iso(),
    )

    st.model = str(sys_data.get("model") or "")
    st.serial = str(sys_data.get("serial") or "")
    st.dsm_version = str(sys_data.get("firmware_ver") or "")
    st.uptime_seconds = int(sys_data.get("up_time_sec") or 0)
    if sys_data.get("sys_temp") is not None:
        try:
            st.sys_temp_c = int(sys_data["sys_temp"])
        except (ValueError, TypeError):
            pass

    sys_status = str(sys_data.get("sys_status") or "").lower()
    if sys_data.get("sys_temp_warn"):
        st.issues.append(f"系統過熱警告 ({st.sys_temp_c}°C)")

    cpu_obj = util_data.get("cpu") or {}
    if cpu_obj:
        u = float(cpu_obj.get("user_load") or 0)
        sy = float(cpu_obj.get("system_load") or 0)
        st.cpu_pct = round(min(100.0, u + sy), 1)
    mem_obj = util_data.get("memory") or {}
    if mem_obj and mem_obj.get("real_usage") is not None:
        st.ram_pct = round(float(mem_obj["real_usage"]), 1)

    for pool in storage_data.get("storagePools") or []:
        p_st = str(pool.get("status") or "unknown").lower()
        sz = pool.get("size") or {}
        tot_b = int(sz.get("total") or 0)
        used_b = int(sz.get("used") or 0)
        pct = round((used_b / tot_b) * 100.0, 1) if tot_b > 0 else 0.0
        item = {
            "id": str(pool.get("id") or ""),
            "display_name": str(pool.get("id") or ""),
            "raid_type": str(pool.get("raidType") or pool.get("device_type") or ""),
            "status": p_st,
            "total_tb": round(tot_b / (1024 ** 4), 2),
            "used_tb": round(used_b / (1024 ** 4), 2),
            "usage_pct": pct,
        }
        st.pools.append(item)
        if p_st not in ("normal", "healthy", "ok"):
            st.issues.append(f"儲存集區 {item['id']} ({item['raid_type']}) 狀態異常：{p_st}")

    for vol in storage_data.get("volumes") or []:
        v_st = str(vol.get("status") or "unknown").lower()
        sz = vol.get("size") or {}
        tot_b = int(sz.get("total") or 0)
        used_b = int(sz.get("used") or 0)
        pct = round((used_b / tot_b) * 100.0, 1) if tot_b > 0 else 0.0
        item = {
            "id": str(vol.get("id") or ""),
            "display_name": str(vol.get("display_name") or vol.get("id") or ""),
            "fs_type": str(vol.get("fs_type") or ""),
            "status": v_st,
            "total_tb": round(tot_b / (1024 ** 4), 2),
            "used_tb": round(used_b / (1024 ** 4), 2),
            "usage_pct": pct,
        }
        st.volumes.append(item)
        if v_st not in ("normal", "healthy", "ok"):
            st.issues.append(f"儲存空間 {item['display_name']} 狀態異常：{v_st}")

    for d in storage_data.get("disks") or []:
        d_st = str(d.get("status") or "unknown").lower()
        smart = str(d.get("smart_status") or "unknown").lower()
        temp = d.get("temp")
        bad_thr = bool(d.get("exceed_bad_sector_thr", False))
        unc = int(d.get("unc") or 0)
        size_b = int(d.get("size_total") or 0)
        item = {
            "id": str(d.get("id") or ""),
            "name": str(d.get("name") or d.get("longName") or d.get("id") or "Disk"),
            "slot": str(d.get("slot_id") or d.get("num_id") or ""),
            "model": str(d.get("model") or "").strip(),
            "vendor": str(d.get("vendor") or "").strip(),
            "status": d_st,
            "smart_status": smart,
            "temp_c": int(temp) if isinstance(temp, (int, float)) else None,
            "size_tb": round(size_b / (1000 ** 4), 2) if size_b > 0 else 0.0,
            "exceed_bad_sector": bad_thr,
            "unc": unc,
            "is_ssd": bool(d.get("isSsd", False)),
        }
        st.disks.append(item)
        if d_st not in ("normal", "initialized", "not_initialized", "hotspare", "standby"):
            st.issues.append(f"硬碟 {item['name']} 狀態異常：{d_st} (SMART: {smart})")
        elif smart not in ("normal", "safe", "unknown", ""):
            st.issues.append(f"硬碟 {item['name']} S.M.A.R.T. 異常：{smart}")
        elif bad_thr:
            st.issues.append(f"硬碟 {item['name']} 壞軌數超過門檻！")

    has_crit = (
        any(p["status"] in ("degraded", "crashed", "error") for p in st.pools)
        or any(v["status"] in ("degraded", "crashed", "error") for v in st.volumes)
        or any(d["status"] in ("crashed", "failing", "system_partition_normal_but_crashed") or d["smart_status"] in ("failing", "critical") or d["exceed_bad_sector"] for d in st.disks)
        or sys_status in ("crashed", "error", "critical")
    )
    if has_crit:
        st.overall_health = "critical"
    elif st.issues:
        st.overall_health = "warning"
    else:
        st.overall_health = "ok"

    return st


async def _walk_synology_snmp_async(target: SynologyTarget, timeout: int) -> dict[str, str]:
    from pysnmp.hlapi.v3arch.asyncio import (
        CommunityData,
        ContextData,
        ObjectIdentity,
        ObjectType,
        SnmpEngine,
        UdpTransportTarget,
        UsmUserData,
        bulk_walk_cmd,
        get_cmd,
        usmAesCfb128Protocol,
        usmHMACSHAAuthProtocol,
    )

    eng = SnmpEngine()
    try:
        transport = await UdpTransportTarget.create((target.ip, target.snmp_port), timeout=timeout, retries=1)
        if target.snmp_version == "3" and target.snmp_v3_user:
            auth = UsmUserData(
                target.snmp_v3_user,
                authKey=target.snmp_v3_auth_key or None,
                privKey=target.snmp_v3_priv_key or None,
                authProtocol=usmHMACSHAAuthProtocol if target.snmp_v3_auth_key else None,
                privProtocol=usmAesCfb128Protocol if target.snmp_v3_priv_key else None,
            )
        else:
            auth = CommunityData(target.snmp_community, mpModel=1)

        oid_map: dict[str, str] = {}
        for root_oid in ("1.3.6.1.4.1.6574.1", "1.3.6.1.4.1.6574.2", "1.3.6.1.4.1.6574.3"):
            async for (err_ind, err_stat, _err_idx, var_binds) in bulk_walk_cmd(
                eng, auth, transport, ContextData(), 0, 25, ObjectType(ObjectIdentity(root_oid)), lexicographicMode=False
            ):
                if err_ind:
                    raise ConnectionError(str(err_ind))
                if err_stat:
                    raise RuntimeError(err_stat.prettyPrint())
                for vb in var_binds:
                    oid_map[str(vb[0])] = vb[1].prettyPrint()

        # 順便查 UCD CPU Idle 與 Memory
        for extra_oid in (
            "1.3.6.1.4.1.2021.11.11.0",
            "1.3.6.1.4.1.2021.4.5.0",
            "1.3.6.1.4.1.2021.4.6.0",
            "1.3.6.1.4.1.2021.4.14.0",
            "1.3.6.1.4.1.2021.4.15.0",
        ):
            try:
                err_ind, err_stat, _, var_binds = await get_cmd(
                    eng, auth, transport, ContextData(), ObjectType(ObjectIdentity(extra_oid))
                )
                if not err_ind and not err_stat and var_binds:
                    oid_map[str(var_binds[0][0])] = var_binds[0][1].prettyPrint()
            except Exception:
                pass
        return oid_map
    finally:
        eng.close_dispatcher()


class SynologyCollector:
    """Synology NAS 唯讀採集器（支援 SNMP v2c/v3 與 DSM API）。"""

    def __init__(self, targets: list[SynologyTarget], timeout_seconds: int = 12) -> None:
        self.targets = targets
        self.timeout = timeout_seconds

    def _poll_snmp(self, target: SynologyTarget) -> SynologyNasStatus:
        now_iso = utc_now_iso()
        if target.snmp_version != "3" and not target.snmp_community:
            return SynologyNasStatus(
                ip=target.ip, name=target.name, port=target.snmp_port, reachable=False,
                overall_health="error", error="尚未設定 Synology SNMP Community（SYNO_SNMP_COMMUNITY）。",
                collected_at=now_iso,
            )
        try:
            oid_map = asyncio.run(_walk_synology_snmp_async(target, timeout=min(self.timeout, 8)))
            if not oid_map:
                return SynologyNasStatus(
                    ip=target.ip, name=target.name, port=target.snmp_port, reachable=False,
                    overall_health="error", error="SNMP 無回應資料（請確認 Community 與來源防火牆白名單）。",
                    collected_at=now_iso,
                )
            return parse_synology_snmp(target, oid_map, collected_at=now_iso)
        except Exception as exc:
            return SynologyNasStatus(
                ip=target.ip, name=target.name, port=target.snmp_port, reachable=False,
                overall_health="error", error=f"SNMP 採集失敗：{type(exc).__name__}: {exc}"[:220],
                collected_at=now_iso,
            )

    def _poll_dsm_api(self, target: SynologyTarget) -> SynologyNasStatus:
        now_iso = utc_now_iso()
        if not target.username or not target.password:
            return SynologyNasStatus(
                ip=target.ip, name=target.name, port=target.port, reachable=False,
                overall_health="error", error="尚未設定 Synology DSM 帳號或密碼。",
                collected_at=now_iso,
            )
        scheme = "https" if target.use_https else "http"
        entry = f"{scheme}://{target.ip}:{target.port}/webapi/entry.cgi"
        ssl_ctx = build_legacy_ssl_context()
        sid = ""
        try:
            with httpx.Client(verify=ssl_ctx if target.use_https else True, timeout=self.timeout) as client:
                r_auth = client.get(
                    entry,
                    params={
                        "api": "SYNO.API.Auth", "version": "3", "method": "login",
                        "account": target.username, "passwd": target.password,
                        "session": "HardwareMonitor", "format": "sid",
                    },
                )
                r_auth.raise_for_status()
                auth_j = r_auth.json()
                if not auth_j.get("success"):
                    code = (auth_j.get("error") or {}).get("code", "?")
                    return SynologyNasStatus(
                        ip=target.ip, name=target.name, port=target.port, reachable=False,
                        overall_health="error", error=f"Synology DSM 登入失敗 (error code={code})",
                        collected_at=now_iso,
                    )
                sid = str((auth_j.get("data") or {}).get("sid") or "")
                try:
                    def _dsm_get(api_name: str, version: str, method: str) -> dict[str, Any]:
                        rr = client.get(entry, params={"api": api_name, "version": version, "method": method, "_sid": sid})
                        rr.raise_for_status()
                        jj = rr.json()
                        return (jj.get("data") or {}) if jj.get("success") else {}

                    return parse_synology_storage(
                        target,
                        _dsm_get("SYNO.Core.System", "1", "info"),
                        _dsm_get("SYNO.Core.System.Utilization", "1", "get"),
                        _dsm_get("SYNO.Storage.CGI.Storage", "1", "load_info"),
                        collected_at=now_iso,
                    )
                finally:
                    if sid:
                        try:
                            client.get(entry, params={"api": "SYNO.API.Auth", "version": "1", "method": "logout", "session": "HardwareMonitor", "_sid": sid})
                        except Exception:
                            pass
        except Exception as exc:
            return SynologyNasStatus(
                ip=target.ip, name=target.name, port=target.port, reachable=False,
                overall_health="error", error=f"{type(exc).__name__}: {exc}"[:220],
                collected_at=now_iso,
            )

    def _poll_one(self, target: SynologyTarget) -> SynologyNasStatus:
        if target.mode == "snmp":
            return self._poll_snmp(target)
        return self._poll_dsm_api(target)

    def collect_all_sync(self) -> list[SynologyNasStatus]:
        return [self._poll_one(t) for t in self.targets]
