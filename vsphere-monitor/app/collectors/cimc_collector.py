"""Cisco UCS C-Series IMC (CIMC) XML API (/nuova) 唯讀硬體健康採集器。

設計原則：
1. 全程僅執行 configResolveClass 唯讀查詢，不異動任何伺服器 / RAID / 電源設定。
2. 每次查詢結束必在 finally 呼叫 aaaLogout 釋放 CIMC Session（避免 3.0 舊版 Session 數上限耗盡）。
3. 支援 OpenSSL 3 連線 CIMC 3.0(3c) 舊版 TLS Cipher (SECLEVEL=1) 與自簽憑證。
4. 單台離線或單一 Class 不支援時不中斷其他主機採集。
"""

from __future__ import annotations

import logging
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any
from xml.sax.saxutils import quoteattr

import httpx

from app.collectors.cert_checker import build_ssl_context
from app.config import CimcConfig, CimcHostConfig
from app.models import CimcHostStatus, utc_now_iso

logger = logging.getLogger(__name__)

_QUERY_CLASSES = (
    "computeRackUnit",
    "storageController",
    "storageLocalDisk",
    "storageVirtualDrive",
    "storageRaidBattery",
    "equipmentPsu",
    "equipmentFan",
)


def _xml_elements(xml_text: str) -> list[dict[str, str]]:
    """解析 configResolveClass 回傳的 <outConfigs> 子節點屬性字典清單。"""
    if not xml_text.strip():
        return []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []
    out_configs = root.find("outConfigs")
    if out_configs is None:
        return []
    return [dict(child.attrib) for child in list(out_configs)]


def parse_cimc_classes(
    host_cfg: CimcHostConfig,
    class_xmls: dict[str, str],
    collected_at: str | None = None,
    login_version: str = "",
) -> CimcHostStatus:
    """將一組 CIMC XML API 回應文字解析為標準化的 CimcHostStatus（純函式，便於單元測試）。"""
    st = CimcHostStatus(
        ip=host_cfg.ip,
        name=host_cfg.name or host_cfg.ip,
        esxi_host=host_cfg.esxi_host,
        reachable=True,
        collected_at=collected_at or utc_now_iso(),
        firmware=login_version,
    )

    # 1. Rack Unit 基本資訊
    racks = _xml_elements(class_xmls.get("computeRackUnit", ""))
    if racks:
        r = racks[0]
        st.model = r.get("model", "")
        st.serial = r.get("serial", "")
        st.power_state = (r.get("operPower") or "unknown").lower()

    # 2. Firmware 版本（優先 aaaLogin outVersion，否則從 firmwareRunning 補齊）
    if not st.firmware:
        for fw in _xml_elements(class_xmls.get("firmwareRunning", "")):
            dn = (fw.get("dn") or "").lower()
            if "mgmt/fw-system" in dn or fw.get("deployment") == "system":
                st.firmware = fw.get("version", "")
                break

    # 3. 活動中硬體告警 (faultInst)
    faults: list[dict[str, Any]] = []
    for f in _xml_elements(class_xmls.get("faultInst", "")):
        sev = (f.get("severity") or "info").lower()
        if sev == "cleared":
            continue
        if sev == "critical":
            st.faults_critical += 1
        elif sev == "major":
            st.faults_major += 1
        elif sev == "minor":
            st.faults_minor += 1
        elif sev == "warning":
            st.faults_warning += 1
        faults.append(
            {
                "severity": sev,
                "code": f.get("code", ""),
                "cause": f.get("cause", ""),
                "dn": f.get("dn", ""),
                "descr": (f.get("descr") or "")[:240],
                "created": f.get("created", ""),
            }
        )
    sev_rank = {"critical": 0, "major": 1, "minor": 2, "warning": 3, "info": 4}
    faults.sort(key=lambda x: (sev_rank.get(x["severity"], 9), x["dn"]))
    st.faults = faults[:30]

    # 4. RAID Controllers
    for ctrl in _xml_elements(class_xmls.get("storageController", "")):
        st.raid_controllers.append(
            {
                "id": ctrl.get("id", ""),
                "model": ctrl.get("model", ""),
                "pci_slot": ctrl.get("pciSlot", ""),
                "status": ctrl.get("controllerStatus") or ctrl.get("operability") or "Unknown",
                "health": ctrl.get("health") or "Good",
                "serial": ctrl.get("serial", ""),
            }
        )

    # 5. Physical Disks
    disks: list[dict[str, Any]] = []
    for d in _xml_elements(class_xmls.get("storageLocalDisk", "")):
        pd_st = d.get("pdStatus") or d.get("driveState") or "Unknown"
        health = d.get("health") or "Good"
        pfc = int(d.get("predictiveFailureCount") or 0) if str(d.get("predictiveFailureCount") or "").isdigit() else 0
        disks.append(
            {
                "slot": d.get("id", ""),
                "status": pd_st,
                "state": d.get("driveState") or pd_st,
                "health": health,
                "size": d.get("coercedSize") or "",
                "vendor": (d.get("vendor") or "").strip(),
                "model": (d.get("model") or "").strip(),
                "serial": (d.get("driveSerialNumber") or "").strip(),
                "media_type": d.get("mediaType") or "",
                "link_speed": d.get("linkSpeed") or "",
                "predictive_failure_count": pfc,
            }
        )
    disks.sort(key=lambda x: (int(x["slot"]) if str(x["slot"]).isdigit() else 999, str(x["slot"])))
    st.physical_disks = disks

    # 6. Virtual Drives (RAID VD)
    for vd in _xml_elements(class_xmls.get("storageVirtualDrive", "")):
        st.virtual_drives.append(
            {
                "id": vd.get("id", ""),
                "name": vd.get("name", ""),
                "raid_level": vd.get("raidLevel", ""),
                "size": vd.get("size", ""),
                "status": vd.get("vdStatus") or "Unknown",
                "health": vd.get("health") or "Good",
                "write_policy": vd.get("writeCachePolicy") or vd.get("currentWriteCachePolicy") or "",
            }
        )

    # 7. RAID BBU / SuperCap
    for bat in _xml_elements(class_xmls.get("storageRaidBattery", "")):
        pres = (bat.get("batteryPresent") or "").lower()
        btype = (bat.get("batteryType") or "").strip()
        bhealth = (bat.get("health") or "").strip()
        if pres in ("false", "no", "missing", "absent", "not-present") or btype.lower() == "no battery":
            continue
        st.batteries.append(
            {
                "present": bat.get("batteryPresent", "true"),
                "type": btype,
                "status": bat.get("batteryStatus") or bhealth or "Unknown",
                "health": bhealth,
                "temp_c": bat.get("temperature") or "",
                "learn_cycle": bat.get("learnCycleStatus") or "",
            }
        )

    # 8. Power Supplies
    for psu in _xml_elements(class_xmls.get("equipmentPsu", "")):
        st.psus.append(
            {
                "id": psu.get("id", ""),
                "presence": psu.get("presence", ""),
                "operability": psu.get("operability", ""),
                "power": psu.get("power", ""),
                "thermal": psu.get("thermal", ""),
                "input_w": psu.get("input", ""),
                "output_w": psu.get("output", ""),
            }
        )

    # 9. Fans
    for fan in _xml_elements(class_xmls.get("equipmentFan", "")):
        st.fans.append(
            {
                "id": fan.get("id", ""),
                "name": fan.get("name") or f"Fan {fan.get('id', '')}",
                "presence": fan.get("presence", ""),
                "operability": fan.get("operability", ""),
            }
        )

    # 10. Temperatures
    temps_list = _xml_elements(class_xmls.get("computeMbTempStats", ""))
    if temps_list:
        t = temps_list[0]
        st.temps = {
            "ambient_c": t.get("ambientTemp") or "",
            "front_c": t.get("frontTemp") or "",
            "rear_c": t.get("rearTemp") or "",
            "ioh1_c": t.get("ioh1Temp") or "",
        }

    # 綜合健康等級評估
    has_bad_disk = any(is_cimc_disk_bad(d) for d in st.physical_disks)
    has_bad_vd = any("optimal" not in str(v.get("status", "")).lower() for v in st.virtual_drives)
    has_bad_psu = any(
        str(p.get("presence", "")).lower() == "equipped"
        and str(p.get("operability", "")).lower() not in ("operable", "ok", "good", "")
        for p in st.psus
    )
    has_bad_fan = any(
        str(fn.get("presence", "")).lower() == "equipped"
        and str(fn.get("operability", "")).lower() not in ("operable", "ok", "good", "")
        for fn in st.fans
    )
    if st.faults_critical > 0 or st.faults_major > 0 or has_bad_disk or has_bad_vd or has_bad_psu or has_bad_fan:
        st.overall_health = "critical"
    elif st.faults_minor > 0 or st.faults_warning > 0:
        st.overall_health = "warning"
    else:
        st.overall_health = "ok"

    return st


def is_cimc_disk_bad(disk: dict[str, Any]) -> bool:
    st_txt = f"{disk.get('status', '')} {disk.get('state', '')} {disk.get('health', '')}".lower()
    if int(disk.get("predictive_failure_count") or 0) > 0:
        return True
    bad_tokens = (
        "unconfigured bad",
        "failed",
        "offline",
        "bad",
        "fault",
        "missing",
        "predictive",
        "degraded",
        "critical",
        "inoperable",
    )
    return any(tok in st_txt for tok in bad_tokens)


class CimcCollector:
    """多主機 Cisco IMC XML API 唯讀採集器。"""

    def __init__(self, config: CimcConfig) -> None:
        self.config = config

    def _poll_one(self, host_cfg: CimcHostConfig) -> CimcHostStatus:
        user = host_cfg.username or self.config.default_username
        pwd = host_cfg.password or self.config.default_password
        now_iso = utc_now_iso()

        if not user or not pwd:
            return CimcHostStatus(
                ip=host_cfg.ip,
                name=host_cfg.name or host_cfg.ip,
                esxi_host=host_cfg.esxi_host,
                reachable=False,
                error="尚未設定 Cisco IMC 帳號或密碼（CIMC_PASSWORD）。",
                collected_at=now_iso,
                overall_health="error",
            )

        url = f"https://{host_cfg.ip}/nuova"
        ssl_ctx = build_ssl_context(verify_ssl=False, allow_legacy_tls=self.config.allow_legacy_tls)
        cookie = ""

        try:
            headers = {"Content-Type": "application/x-www-form-urlencoded"}
            with httpx.Client(verify=ssl_ctx, timeout=self.config.timeout_seconds) as client:
                login_xml = f"<aaaLogin inName={quoteattr(user)} inPassword={quoteattr(pwd)}></aaaLogin>"
                resp = client.post(url, content=login_xml.encode("utf-8"), headers=headers)
                resp.raise_for_status()
                root = ET.fromstring(resp.text)
                err_code = root.attrib.get("errorCode")
                if err_code:
                    err_descr = root.attrib.get("errorDescr") or f"errorCode={err_code}"
                    return CimcHostStatus(
                        ip=host_cfg.ip,
                        name=host_cfg.name or host_cfg.ip,
                        esxi_host=host_cfg.esxi_host,
                        reachable=False,
                        error=f"CIMC 登入失敗：{err_descr}",
                        collected_at=now_iso,
                        overall_health="error",
                    )
                cookie = root.attrib.get("outCookie", "")
                login_ver = root.attrib.get("outVersion", "")
                if not cookie:
                    return CimcHostStatus(
                        ip=host_cfg.ip,
                        name=host_cfg.name or host_cfg.ip,
                        esxi_host=host_cfg.esxi_host,
                        reachable=False,
                        error="CIMC 未回傳 outCookie（可能 Session 數已達上限）",
                        collected_at=now_iso,
                        overall_health="error",
                    )

                class_xmls: dict[str, str] = {}
                try:
                    for cls_id in _QUERY_CLASSES:
                        # 舊版 CIMC 2.0/3.0 XML 解析器必須使用明確結束標籤 </configResolveClass>
                        q_xml = (
                            f"<configResolveClass cookie={quoteattr(cookie)} "
                            f'inHierarchical="false" classId={quoteattr(cls_id)}></configResolveClass>'
                        )
                        try:
                            qr = client.post(url, content=q_xml.encode("utf-8"), headers=headers)
                            if qr.status_code == 200:
                                class_xmls[cls_id] = qr.text
                        except Exception as q_exc:
                            logger.debug("CIMC %s 查詢 %s 略過: %s", host_cfg.ip, cls_id, q_exc)
                finally:
                    try:
                        logout_xml = f"<aaaLogout cookie={quoteattr(cookie)} inCookie={quoteattr(cookie)}></aaaLogout>"
                        client.post(url, content=logout_xml.encode("utf-8"), headers=headers)
                    except Exception:
                        pass

                return parse_cimc_classes(host_cfg, class_xmls, collected_at=now_iso, login_version=login_ver)
        except Exception as exc:
            return CimcHostStatus(
                ip=host_cfg.ip,
                name=host_cfg.name or host_cfg.ip,
                esxi_host=host_cfg.esxi_host,
                reachable=False,
                error=f"{type(exc).__name__}: {exc}"[:220],
                collected_at=now_iso,
                overall_health="error",
            )

    def collect_all_sync(self) -> list[CimcHostStatus]:
        if not self.config.enabled or not self.config.hosts:
            return []
        results: list[CimcHostStatus] = []
        max_workers = min(8, len(self.config.hosts))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futs = {pool.submit(self._poll_one, h): h for h in self.config.hosts}
            for fut in as_completed(futs):
                try:
                    results.append(fut.result())
                except Exception as exc:
                    h = futs[fut]
                    results.append(
                        CimcHostStatus(
                            ip=h.ip,
                            name=h.name or h.ip,
                            esxi_host=h.esxi_host,
                            reachable=False,
                            error=str(exc)[:220],
                            collected_at=utc_now_iso(),
                            overall_health="error",
                        )
                    )
        order = {h.ip: idx for idx, h in enumerate(self.config.hosts)}
        results.sort(key=lambda x: order.get(x.ip, 999))
        return results
