"""通用 DMTF Redfish (/redfish/v1) 唯讀硬體健康採集器。

原生相容所有支援 Redfish 標準之伺服器帶外管理卡：
- Dell PowerEdge iDRAC 7 / 8 / 9
- Fujitsu PRIMERGY iRMC S4 / S5 / S6
- HPE ProLiant iLO 5 / 6、Lenovo XCC、Supermicro BMC
"""

from __future__ import annotations

import logging
import ssl
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

import httpx

from app.config import RedfishTarget
from app.models import RedfishHostStatus, utc_now_iso

logger = logging.getLogger(__name__)


def build_legacy_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
    except ssl.SSLError:
        pass
    return ctx


def _norm_health(val: Any) -> str:
    s = str(val or "").strip().lower()
    if s in ("ok", "good", "healthy", "normal"):
        return "ok"
    if s in ("warning", "degraded", "minor"):
        return "warning"
    if s in ("critical", "failed", "major", "fatal", "error"):
        return "critical"
    return s or "unknown"


def _worst_health(items: list[str]) -> str:
    rank = {"critical": 3, "warning": 2, "ok": 1, "unknown": 0}
    best = "ok"
    for it in items:
        nh = _norm_health(it)
        if rank.get(nh, 0) > rank.get(best, 0):
            best = nh
    return best


def _get_json(client: httpx.Client, base: str, path: str) -> dict[str, Any]:
    if not path:
        return {}
    url = path if path.startswith("http") else f"{base}{path}"
    r = client.get(url)
    if r.status_code == 401 or r.status_code == 403:
        raise PermissionError(f"HTTP {r.status_code} 驗證失敗（請確認帳號密碼與 Redfish 權限）")
    r.raise_for_status()
    data = r.json()
    return data if isinstance(data, dict) else {}


def _member_ids(collection: dict[str, Any], limit: int = 32) -> list[str]:
    out: list[str] = []
    for m in (collection.get("Members") or [])[:limit]:
        if isinstance(m, dict) and m.get("@odata.id"):
            out.append(str(m["@odata.id"]))
    return out


def parse_redfish_drive(drv: dict[str, Any]) -> dict[str, Any]:
    st = drv.get("Status") or {}
    cap_b = int(drv.get("CapacityBytes") or 0)
    cap_gb = round(cap_b / (1000 ** 3), 1) if cap_b > 0 else 0.0
    health = _norm_health(st.get("Health") or st.get("HealthRollup"))
    state = str(st.get("State") or "")
    pred_fail = bool(drv.get("FailurePredicted", False))
    if pred_fail and health == "ok":
        health = "warning"
    return {
        "id": str(drv.get("Id") or drv.get("Name") or ""),
        "name": str(drv.get("Name") or drv.get("Id") or "Drive"),
        "health": health,
        "state": state,
        "capacity_gb": cap_gb,
        "media_type": str(drv.get("MediaType") or ""),
        "protocol": str(drv.get("Protocol") or ""),
        "model": str(drv.get("Model") or "").strip(),
        "serial": str(drv.get("SerialNumber") or "").strip(),
        "failure_predicted": pred_fail,
        "wear_left_pct": drv.get("PredictedMediaLifeLeftPercent"),
    }


def parse_redfish_volume(vol: dict[str, Any]) -> dict[str, Any]:
    st = vol.get("Status") or {}
    cap_b = int(vol.get("CapacityBytes") or 0)
    cap_gb = round(cap_b / (1000 ** 3), 1) if cap_b > 0 else 0.0
    return {
        "id": str(vol.get("Id") or ""),
        "name": str(vol.get("Name") or vol.get("Id") or "Volume"),
        "raid_type": str(vol.get("RAIDType") or vol.get("VolumeType") or ""),
        "capacity_gb": cap_gb,
        "health": _norm_health(st.get("Health") or st.get("HealthRollup")),
        "state": str(st.get("State") or ""),
    }


class RedfishCollector:
    """多廠牌 Redfish 唯讀硬體採集器。"""

    def __init__(self, targets: list[RedfishTarget], timeout_seconds: int = 12) -> None:
        self.targets = targets
        self.timeout = timeout_seconds

    def _poll_one(self, target: RedfishTarget) -> RedfishHostStatus:
        now_iso = utc_now_iso()
        st = RedfishHostStatus(
            ip=target.ip,
            name=target.name,
            vendor_hint=target.vendor_hint,
            role=target.role,
            collected_at=now_iso,
        )
        if not target.username or not target.password:
            st.reachable = False
            st.overall_health = "error"
            st.error = "尚未設定 Redfish 帳號或密碼（環境變數未配置）。"
            return st

        base = f"https://{target.ip}"
        ssl_ctx = build_legacy_ssl_context()
        health_signals: list[str] = []

        try:
            with httpx.Client(
                verify=ssl_ctx,
                auth=(target.username, target.password),
                headers={"Accept": "application/json"},
                timeout=self.timeout,
            ) as client:
                root = _get_json(client, base, "/redfish/v1")
                st.reachable = True
                st.redfish_version = str(root.get("RedfishVersion") or "")
                vendor = str(root.get("Vendor") or "")
                if not vendor:
                    oems = list((root.get("Oem") or {}).keys())
                    if any("fujitsu" in o.lower() for o in oems):
                        vendor = "Fujitsu"
                    elif any("dell" in o.lower() for o in oems):
                        vendor = "Dell"
                    elif any("hpe" in o.lower() or "hp" in o.lower() for o in oems):
                        vendor = "HPE"
                st.vendor = vendor or target.vendor_hint

                # 1. Managers (BMC Firmware)
                try:
                    mgrs = _get_json(client, base, "/redfish/v1/Managers")
                    m_ids = _member_ids(mgrs, limit=2)
                    if m_ids:
                        m_obj = _get_json(client, base, m_ids[0])
                        st.bmc_firmware = str(m_obj.get("FirmwareVersion") or "")
                except Exception as exc:
                    logger.debug("Redfish %s Managers 略過: %s", target.ip, exc)

                # 2. Systems (Model / Serial / BIOS / CPU / RAM / Storage)
                sys_col = _get_json(client, base, "/redfish/v1/Systems")
                sys_ids = _member_ids(sys_col, limit=2)
                if sys_ids:
                    sys_obj = _get_json(client, base, sys_ids[0])
                    st.model = str(sys_obj.get("Model") or "")
                    st.serial = str(sys_obj.get("SerialNumber") or sys_obj.get("SKU") or "")
                    if not st.vendor:
                        st.vendor = str(sys_obj.get("Manufacturer") or target.vendor_hint)
                    st.bios_version = str(sys_obj.get("BiosVersion") or "")
                    st.power_state = str(sys_obj.get("PowerState") or "unknown")

                    ps = sys_obj.get("ProcessorSummary") or {}
                    st.cpu_count = int(ps.get("Count") or 0)
                    st.cpu_model = str(ps.get("Model") or "").strip()
                    ms = sys_obj.get("MemorySummary") or {}
                    st.memory_gib = float(ms.get("TotalSystemMemoryGiB") or 0.0)

                    s_stat = sys_obj.get("Status") or {}
                    sys_h = _norm_health(s_stat.get("HealthRollup") or s_stat.get("Health"))
                    if sys_h != "unknown":
                        health_signals.append(sys_h)

                    # Storage -> Controllers -> Drives & Volumes
                    stor_ref = (sys_obj.get("Storage") or {}).get("@odata.id")
                    if stor_ref:
                        try:
                            stor_col = _get_json(client, base, str(stor_ref))
                            for sid in _member_ids(stor_col, limit=8):
                                try:
                                    ctrl = _get_json(client, base, sid)
                                except Exception:
                                    continue
                                # Drives
                                for d_ref in (ctrl.get("Drives") or [])[:32]:
                                    d_url = d_ref.get("@odata.id") if isinstance(d_ref, dict) else None
                                    if not d_url:
                                        continue
                                    try:
                                        drv = parse_redfish_drive(_get_json(client, base, str(d_url)))
                                        st.physical_disks.append(drv)
                                        health_signals.append(drv["health"])
                                        if drv["health"] != "ok":
                                            st.issues.append(
                                                f"硬碟異常 {drv['name']} ({drv['health']}/{drv['state']}, {drv['capacity_gb']}GB {drv['model']})"
                                            )
                                    except Exception:
                                        continue
                                # Volumes
                                vol_ref = (ctrl.get("Volumes") or {}).get("@odata.id")
                                if vol_ref:
                                    try:
                                        v_col = _get_json(client, base, str(vol_ref))
                                        for vid in _member_ids(v_col, limit=16):
                                            try:
                                                vol = parse_redfish_volume(_get_json(client, base, vid))
                                                st.virtual_drives.append(vol)
                                                health_signals.append(vol["health"])
                                                if vol["health"] != "ok":
                                                    st.issues.append(
                                                        f"RAID Volume 異常 {vol['name']} ({vol['raid_type']}, {vol['health']})"
                                                    )
                                            except Exception:
                                                continue
                                    except Exception:
                                        continue
                        except Exception as exc:
                            logger.debug("Redfish %s Storage 略過: %s", target.ip, exc)

                # 3. Chassis -> Power & Thermal
                try:
                    ch_col = _get_json(client, base, "/redfish/v1/Chassis")
                    ch_ids = _member_ids(ch_col, limit=2)
                    if ch_ids:
                        ch_obj = _get_json(client, base, ch_ids[0])
                        pwr_ref = (ch_obj.get("Power") or {}).get("@odata.id")
                        if pwr_ref:
                            try:
                                pwr = _get_json(client, base, str(pwr_ref))
                                for psu in (pwr.get("PowerSupplies") or [])[:8]:
                                    pst = psu.get("Status") or {}
                                    state_s = str(pst.get("State") or "")
                                    if state_s.lower() == "absent":
                                        continue
                                    ph = _norm_health(pst.get("Health"))
                                    health_signals.append(ph)
                                    p_item = {
                                        "name": str(psu.get("Name") or psu.get("MemberId") or "PSU"),
                                        "health": ph,
                                        "state": state_s,
                                        "output_w": psu.get("LastPowerOutputWatts") or psu.get("PowerOutputWatts"),
                                    }
                                    st.psus.append(p_item)
                                    if ph != "ok":
                                        st.issues.append(f"電源異常 {p_item['name']} ({ph}/{state_s})")
                            except Exception:
                                pass

                        th_ref = (ch_obj.get("Thermal") or {}).get("@odata.id")
                        if th_ref:
                            try:
                                th = _get_json(client, base, str(th_ref))
                                for fn in (th.get("Fans") or [])[:16]:
                                    fst = fn.get("Status") or {}
                                    if str(fst.get("State") or "").lower() == "absent":
                                        continue
                                    fh = _norm_health(fst.get("Health"))
                                    health_signals.append(fh)
                                    f_item = {
                                        "name": str(fn.get("Name") or fn.get("FanName") or "Fan"),
                                        "health": fh,
                                        "reading": fn.get("Reading"),
                                        "units": str(fn.get("ReadingUnits") or ""),
                                    }
                                    st.fans.append(f_item)
                                    if fh != "ok":
                                        st.issues.append(f"風扇異常 {f_item['name']} ({fh})")

                                for tp in (th.get("Temperatures") or [])[:20]:
                                    tst = tp.get("Status") or {}
                                    if str(tst.get("State") or "").lower() == "absent":
                                        continue
                                    rc = tp.get("ReadingCelsius")
                                    if rc is None:
                                        continue
                                    tname = str(tp.get("Name") or "Temp")
                                    th_h = _norm_health(tst.get("Health"))
                                    if any(k in tname.lower() for k in ("inlet", "ambient", "cpu", "exhaust", "system", "board")) or th_h != "ok":
                                        st.temps.append({"name": tname, "celsius": rc, "health": th_h})
                                    if th_h != "ok":
                                        health_signals.append(th_h)
                                        st.issues.append(f"溫度異常 {tname}: {rc}°C ({th_h})")
                            except Exception:
                                pass
                except Exception as exc:
                    logger.debug("Redfish %s Chassis 略過: %s", target.ip, exc)

                st.overall_health = _worst_health(health_signals)
                return st
        except Exception as exc:
            st.reachable = False
            st.overall_health = "error"
            st.error = f"{type(exc).__name__}: {exc}"[:220]
            return st

    def collect_all_sync(self) -> list[RedfishHostStatus]:
        if not self.targets:
            return []
        results: list[RedfishHostStatus] = []
        with ThreadPoolExecutor(max_workers=min(6, len(self.targets))) as pool:
            futs = {pool.submit(self._poll_one, t): t for t in self.targets}
            for fut in as_completed(futs):
                try:
                    results.append(fut.result())
                except Exception as exc:
                    t = futs[fut]
                    results.append(
                        RedfishHostStatus(
                            ip=t.ip,
                            name=t.name,
                            vendor_hint=t.vendor_hint,
                            role=t.role,
                            reachable=False,
                            overall_health="error",
                            error=str(exc)[:220],
                            collected_at=utc_now_iso(),
                        )
                    )
        order = {t.ip: idx for idx, t in enumerate(self.targets)}
        results.sort(key=lambda x: order.get(x.ip, 999))
        return results
