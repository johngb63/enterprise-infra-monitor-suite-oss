"""Dell PowerVault MD3820f (SMcli) 唯讀輸出解析模組。

支援由 192.168.10.7 (Windows MDSM / SMcli.exe) 或 Linux SMcli 推送上來的原始文字：
- health_raw:  SMcli 192.168.100.10 -c "show storageArray healthStatus;"
- summary_raw: SMcli 192.168.100.10 -c "show storageArray summary;"
- disks_raw:   SMcli 192.168.100.10 -c "show physicalDisks;"
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from app.models import Md3820fDiskItem, Md3820fStatus, utc_now_iso

_BAD_STATUS_WORDS = (
    "failed",
    "degraded",
    "offline",
    "bypassed",
    "impending",
    "predictive",
    "unresponsive",
    "incompatible",
    "over-temperature",
    "over temperature",
    "needs attention",
    "fault",
    "critical",
    "missing",
    "removed",
    "expired",
)

_WARN_STATUS_WORDS = (
    "learning",
    "reconstructing",
    "copyback",
    "initializing",
    "near expiration",
    "warning",
    "replaced",
)


def _parse_smcli_clock(ts_str: str) -> datetime | None:
    """解析 SMcli 輸出的時間格式，例如：Sat Dec 19 06:52:08 CST 2026。"""
    cleaned = re.sub(r"\s+[A-Z]{2,5}\s+(\d{4})$", r" \1", ts_str.strip())
    for fmt in ("%a %b %d %H:%M:%S %Y", "%b %d %H:%M:%S %Y", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(cleaned, fmt)
        except ValueError:
            continue
    return None


def _parse_clock_drift(text: str) -> tuple[int | None, dict[str, str]]:
    clocks: dict[str, str] = {}
    mgmt_dt: datetime | None = None
    ctrl_dts: list[datetime] = []

    for line in text.splitlines():
        m_ctrl = re.match(r"^\s*RAID Controller Module in Slot\s+(\S+)\s*:\s*(.+)$", line, re.IGNORECASE)
        if m_ctrl:
            slot = f"Slot {m_ctrl.group(1)}"
            val = m_ctrl.group(2).strip()
            clocks[slot] = val
            dt = _parse_smcli_clock(val)
            if dt is not None:
                ctrl_dts.append(dt)
            continue
        m_mgmt = re.match(r"^\s*Storage Management Station\s*:\s*(.+)$", line, re.IGNORECASE)
        if m_mgmt:
            val = m_mgmt.group(1).strip()
            clocks["Management Station"] = val
            mgmt_dt = _parse_smcli_clock(val)

    if mgmt_dt is not None and ctrl_dts:
        drifts = [int((dt - mgmt_dt).total_seconds()) for dt in ctrl_dts]
        worst = max(drifts, key=lambda x: abs(x))
        return worst, clocks
    return None, clocks


def _parse_physical_disks(text: str) -> list[Md3820fDiskItem]:
    """解析 show physicalDisks; 或 show allPhysicalDisks summary; 的硬碟清單。"""
    disks: list[Md3820fDiskItem] = []
    if not text.strip():
        return disks

    # 1. 嘗試解析詳細區塊格式："Physical Disk at Enclosure 0, Slot 1" 或 "Drive at Tray 0, Slot 1"
    block_re = re.compile(
        r"(?:Physical Disk|Drive)\s+at\s+(?:Enclosure|Tray)\s+(\d+),\s*(?:Drawer\s+\d+,\s*)?Slot\s+(\d+)",
        re.IGNORECASE,
    )
    matches = list(block_re.finditer(text))
    if matches:
        for idx, m in enumerate(matches):
            start = m.end()
            end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
            chunk = text[start:end]
            enc = m.group(1)
            slot = m.group(2)

            def _field(pattern: str) -> str:
                fm = re.search(pattern, chunk, re.IGNORECASE | re.MULTILINE)
                return fm.group(1).strip() if fm else ""

            status = _field(r"^\s*Status\s*:\s*(.+)$") or "Unknown"
            cap = _field(r"^\s*(?:Raw capacity|Usable capacity|Capacity)\s*:\s*(.+)$")
            media = _field(r"^\s*Media type\s*:\s*(.+)$")
            iface = _field(r"^\s*Interface type\s*:\s*(.+)$")
            prod = _field(r"^\s*Product ID\s*:\s*(.+)$")
            role = _field(r"^\s*(?:Mode|Drive role|Assigned to)\s*:\s*(.+)$")
            if not role and re.search(r"Hot\s*spare\s*:\s*True", chunk, re.IGNORECASE):
                role = "Hot Spare"
            elif not role and re.search(r"Disk\s*group\s*:", chunk, re.IGNORECASE):
                role = "Assigned"

            disks.append(
                Md3820fDiskItem(
                    enclosure=enc,
                    slot=slot,
                    status=status,
                    capacity=cap,
                    media_type=media,
                    interface_type=iface,
                    product_id=prod,
                    role=role,
                )
            )
        return disks

    # 2. 嘗試解析表格格式（例如：0, 1   Optimal   558.911 GB   SAS   ...）
    row_re = re.compile(
        r"^\s*(\d+)\s*,\s*(\d+)\s+(Optimal|Failed|Degraded|Bypassed|Offline|Removed|Incompatible|Impending Failure|Replaced)\s+([\d.,]+\s*(?:GB|TB|MB))(.*)$",
        re.IGNORECASE | re.MULTILINE,
    )
    for rm in row_re.finditer(text):
        cap = rm.group(4).strip()
        rest = rm.group(5).strip()
        parts = [p.strip() for p in re.split(r"\s{2,}", rest) if p.strip()]
        prod_clean = parts[-1] if parts else rest[:60]
        speed_txt = next((p for p in parts if "gbps" in p.lower()), "")
        disks.append(
            Md3820fDiskItem(
                enclosure=rm.group(1),
                slot=rm.group(2),
                status=rm.group(3).strip(),
                capacity=cap,
                media_type="SSD" if "ssd" in rest.lower() else ("HDD" if ("physical disk" in rest.lower() or "hdd" in rest.lower()) else ""),
                interface_type=(f"SAS {speed_txt}".strip() if "sas" in rest.lower() else ("SATA" if "sata" in rest.lower() else "")),
                product_id=prod_clean[:60],
                role="Hot Spare" if "hot spare" in rest.lower() else ("Assigned" if "optimal" in rm.group(3).lower() else ""),
            )
        )
    if disks:
        return disks

    # 3. 嘗試解析 Dell MD3820f "show storageArray summary;" 的 FIRMWARE INVENTORY -> Physical Disk 清單
    #    格式：Enclosure 0, Slot 0   HGST   HUC156060CSS204   Serial Attached SCSI (SAS)   553.412 GB
    inv_re = re.compile(
        r"^\s*Enclosure\s+(\d+),\s*Slot\s+(\d+)\s+(\S+)\s+(\S+)\s+(.+?)\s+([\d.,]+\s*(?:GB|TB|MB))\s*$",
        re.IGNORECASE | re.MULTILINE,
    )
    for im in inv_re.finditer(text):
        iface_raw = im.group(5).strip()
        iface = "SAS" if "sas" in iface_raw.lower() else ("SATA" if "sata" in iface_raw.lower() else iface_raw[:24])
        disks.append(
            Md3820fDiskItem(
                enclosure=im.group(1),
                slot=im.group(2),
                status="Optimal",
                capacity=im.group(6).strip(),
                media_type="SSD" if "ssd" in iface_raw.lower() else "HDD",
                interface_type=iface,
                product_id=f"{im.group(3)} {im.group(4)}".strip(),
                role="",
            )
        )
    return disks


def _parse_controllers_and_components(summary_raw: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str], dict[str, int]]:
    """從 show storageArray summary; 解析控制器、機箱元件、Virtual Disk 統計與異常清單。"""
    controllers: list[dict[str, Any]] = []
    enclosures: list[dict[str, Any]] = []
    issues: list[str] = []
    counts = {
        "vd_total": 0,
        "vd_optimal": 0,
        "vd_degraded": 0,
        "disks_total_hint": 0,
        "disks_hot_spare_hint": 0,
        "hot_spare_in_use": 0,
    }
    if not summary_raw.strip():
        return controllers, enclosures, issues, counts

    lines = summary_raw.splitlines()
    current_section = ""
    current_ctrl: dict[str, Any] | None = None
    in_fw_controllers = False
    in_fw_psus = False
    in_hot_spare_block = False

    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue

        # 偵測 Dell MD3820f FIRMWARE INVENTORY 子區塊
        if re.match(r"^RAID Controller Modules$", line, re.IGNORECASE):
            in_fw_controllers = True
            in_fw_psus = False
            current_ctrl = None
            continue
        if re.match(r"^Power Supplies$", line, re.IGNORECASE):
            in_fw_controllers = False
            in_fw_psus = True
            current_ctrl = None
            continue
        if re.match(r"^(Physical Disk|SNMP SUMMARY|SNMP DETAILS)$", line, re.IGNORECASE):
            in_fw_controllers = False
            in_fw_psus = False
            current_ctrl = None

        if in_fw_controllers:
            m_loc = re.match(r"^Location\s*:\s*Enclosure\s+\d+,\s*Slot\s+(\S+)$", line, re.IGNORECASE)
            if m_loc:
                current_ctrl = {
                    "slot": f"Slot {m_loc.group(1)}",
                    "status": "Optimal",
                    "ip": "",
                    "firmware": "",
                    "battery": "",
                }
                controllers.append(current_ctrl)
                continue
            m_pkg = re.match(r"^Current Package Version\s*:\s*(.+)$", line, re.IGNORECASE)
            if m_pkg and current_ctrl is not None:
                current_ctrl["firmware"] = m_pkg.group(1).strip()
                continue

        if in_fw_psus:
            m_ploc = re.match(r"^Location\s*:\s*(.+)$", line, re.IGNORECASE)
            if m_ploc:
                enclosures.append({"component": f"PSU ({m_ploc.group(1).strip()})", "status": "Optimal"})
                continue

        # 偵測控制器段落（一般 SMcli 格式，排除 "RAID Controller Module in Slot 0: Sat Dec 19..." 時間差提示行）
        m_ctrl = re.match(r"^RAID Controller Module in Slot\s+(\d+)\s*$", line, re.IGNORECASE)
        if m_ctrl:
            current_ctrl = {
                "slot": f"Slot {m_ctrl.group(1)}",
                "status": "Unknown",
                "ip": "",
                "firmware": "",
                "battery": "",
            }
            controllers.append(current_ctrl)
            current_section = f"Controller Slot {m_ctrl.group(1)}"
            continue

        # 偵測大段落標題（不含冒號的全大寫或已知標題）
        if re.match(r"^(CONTROLLERS|PHYSICAL DISKS|DRIVES|VIRTUAL DISKS|DISK GROUPS|ENCLOSURES|POWER SUPPLIES|FANS|BATTERIES|TEMPERATURE SENSORS|SUMMARY)", line, re.IGNORECASE) and ":" not in line:
            current_section = line
            current_ctrl = None
            continue

        # 控制器內屬性
        if current_ctrl is not None:
            m_st = re.match(r"^Status\s*:\s*(.+)$", line, re.IGNORECASE)
            if m_st and current_ctrl["status"] == "Unknown":
                current_ctrl["status"] = m_st.group(1).strip()
            m_ip = re.match(r"^IPv4 address\s*:\s*([\d.]+)", line, re.IGNORECASE)
            if m_ip and not current_ctrl["ip"]:
                current_ctrl["ip"] = m_ip.group(1).strip()
            m_fw = re.match(r"^(?:Firmware version|Current Package Version)\s*:\s*(.+)$", line, re.IGNORECASE)
            if m_fw and not current_ctrl["firmware"]:
                current_ctrl["firmware"] = m_fw.group(1).strip()
            m_bat = re.match(r"^Battery status\s*:\s*(.+)$", line, re.IGNORECASE)
            if m_bat:
                current_ctrl["battery"] = m_bat.group(1).strip()

        # 統計關鍵字（涵蓋 MD3820f 11.25 與通用 SMcli 格式）
        m_pd_tot = re.match(r"^(?:Total\s+)?(?:physical\s+disks|drives)\s*:\s*(\d+)$", line, re.IGNORECASE)
        if m_pd_tot:
            counts["disks_total_hint"] = int(m_pd_tot.group(1))
        m_hs = re.match(r"^(?:Total\s+hot\s+spare\s+physical\s+disks|Hot\s+spares?|Standby\s+hot\s+spares?)\s*:\s*(\d+)$", line, re.IGNORECASE)
        if m_hs:
            counts["disks_hot_spare_hint"] = int(m_hs.group(1))
            in_hot_spare_block = True
            continue
        if in_hot_spare_block:
            m_inuse = re.match(r"^In\s+use\s*:\s*(\d+)$", line, re.IGNORECASE)
            if m_inuse:
                counts["hot_spare_in_use"] = int(m_inuse.group(1))
                in_hot_spare_block = False
                if counts["hot_spare_in_use"] > 0:
                    issues.append(f"偵測到 {counts['hot_spare_in_use']} 顆 Hot Spare 正在接手使用中（代表原有硬碟異常！）")
                continue
            if not re.match(r"^Standby\s*:", line, re.IGNORECASE):
                in_hot_spare_block = False

        m_vd_tot = re.match(r"^(?:Total\s+(?:virtual\s+disks|volumes)|Standard\s+Virtual\s+Disks\s*\(Used/Allowed\))\s*:\s*(\d+)", line, re.IGNORECASE)
        if m_vd_tot:
            counts["vd_total"] = int(m_vd_tot.group(1))
        m_dg_raid = re.match(r"^(RAID\s+\d+\s+Disk\s+Groups)\s*:\s*(\d+)\s+Virtual\s+Disks\s*:\s*(\d+)", line, re.IGNORECASE)
        if m_dg_raid:
            enclosures.append({"component": m_dg_raid.group(1), "status": f"Optimal ({m_dg_raid.group(2)} 群組 / {m_dg_raid.group(3)} VD)"})
            if counts["vd_total"] == 0:
                counts["vd_total"] = int(m_dg_raid.group(3))
        m_sn = re.match(r"^Chassis\s+Serial\s+Number\s*:\s*(.+)$", line, re.IGNORECASE)
        if m_sn:
            enclosures.append({"component": "Chassis SN", "status": f"Optimal ({m_sn.group(1).strip()})"})
        m_mode = re.match(r"^Consistency\s+mode\s*:\s*(.+)$", line, re.IGNORECASE)
        if m_mode:
            enclosures.append({"component": "Controller Mode", "status": f"Optimal ({m_mode.group(1).strip()})"})
        m_bat_cfg = re.match(r"^System\s+configured\s+to\s+use\s+batteries\s*:\s*(.+)$", line, re.IGNORECASE)
        if m_bat_cfg:
            enclosures.append({"component": "BBU Batteries", "status": f"Optimal (Configured: {m_bat_cfg.group(1).strip()})"})

        # 機箱元件關鍵行收集（Power Supply / Fan / Battery / Thermal / EMM，排除純數量的總數行）
        m_comp = re.match(
            r"^(Power\s+Supply|Power-Fan\s+Canister|Cooling\s+Fan|Fan|Battery|Temperature\s+Sensor|Thermal\s+Sensor|ESM|EMM)[^:]*:\s*(.+)$",
            line,
            re.IGNORECASE,
        )
        if m_comp and not m_comp.group(2).strip().isdigit():
            comp_label = line.split(":", 1)[0].strip()
            comp_val = m_comp.group(2).strip()
            enclosures.append({"component": comp_label, "status": comp_val})

        # Virtual Disk 狀態行
        if "virtual disk" in current_section.lower() or "volume" in current_section.lower():
            m_vd_st = re.match(r"^Status\s*:\s*(.+)$", line, re.IGNORECASE)
            if m_vd_st:
                st_val = m_vd_st.group(1).strip().lower()
                if "optimal" in st_val:
                    counts["vd_optimal"] += 1
                else:
                    counts["vd_degraded"] += 1
                    issues.append(f"Virtual Disk 異常：{m_vd_st.group(1).strip()}")

        # 任何明確標示非 Optimal 的 Status 行都收進 issues
        m_any_st = re.match(r"^(?:Status|Battery status|Health status|Power supply status|Fan status)\s*:\s*(.+)$", line, re.IGNORECASE)
        if m_any_st:
            st_txt = m_any_st.group(1).strip()
            st_low = st_txt.lower()
            if any(w in st_low for w in _BAD_STATUS_WORDS) or any(w in st_low for w in _WARN_STATUS_WORDS):
                prefix = f"[{current_section}] " if current_section else ""
                item_txt = f"{prefix}{line}"
                if item_txt not in issues:
                    issues.append(item_txt[:220])

    if counts["vd_total"] == 0 and (counts["vd_optimal"] + counts["vd_degraded"]) > 0:
        counts["vd_total"] = counts["vd_optimal"] + counts["vd_degraded"]
    elif counts["vd_total"] > 0 and counts["vd_optimal"] == 0 and counts["vd_degraded"] == 0:
        counts["vd_optimal"] = counts["vd_total"]

    return controllers, enclosures, issues, counts


def parse_md3820f_payload(payload: dict[str, Any], default_name: str = "Dell-MD3820f", default_ip: str = "192.168.100.10") -> Md3820fStatus:
    """將 POST /api/ingest/md3820f 的 JSON payload 解析為標準化的 Md3820fStatus。"""
    now_iso = utc_now_iso()
    array_name = str(payload.get("array_name") or default_name).strip()
    controller_ip = str(payload.get("controller_ip") or default_ip).strip()
    source_host = str(payload.get("source_host") or "").strip()
    collected_at = str(payload.get("collected_at") or now_iso).strip()

    health_raw = str(payload.get("health_raw") or "")
    summary_raw = str(payload.get("summary_raw") or "")
    disks_raw = str(payload.get("disks_raw") or "")
    combined = "\n".join(x for x in (health_raw, summary_raw, disks_raw) if x)

    # 1. 整體健康度
    health_status = "unknown"
    m_h = re.search(r"Storage\s+array\s+health\s+status\s*=\s*([A-Za-z0-9 _-]+)", combined, re.IGNORECASE)
    if m_h:
        raw_h = m_h.group(1).strip().rstrip(".").lower()
        if "optimal" in raw_h:
            health_status = "optimal"
        elif "needs attention" in raw_h or "attention" in raw_h:
            health_status = "needs_attention"
        elif "degraded" in raw_h:
            health_status = "degraded"
        elif "failed" in raw_h or "unresponsive" in raw_h or "critical" in raw_h:
            health_status = "failed"
        else:
            health_status = raw_h
    elif payload.get("health_status"):
        health_status = str(payload["health_status"]).strip().lower()

    # 2. 時間漂移
    drift_sec, ctrl_clocks = _parse_clock_drift(combined)

    # 3. 控制器 / 機箱 / Virtual Disk / 異常
    controllers, enclosures, issues, counts = _parse_controllers_and_components(summary_raw)

    # 4. 實體硬碟解析（優先 disks_raw，若空則從 summary_raw 嘗試合併解析）
    disks = _parse_physical_disks(disks_raw) if disks_raw.strip() else []
    if not disks:
        disks = _parse_physical_disks(summary_raw)
    disks_total = len(disks) if disks else counts["disks_total_hint"]
    disks_optimal = sum(1 for d in disks if "optimal" in d.status.lower()) if disks else counts["disks_total_hint"]
    hs_from_disks = sum(1 for d in disks if "hot spare" in d.role.lower() or "standby" in d.role.lower())
    disks_hot_spare = hs_from_disks if hs_from_disks > 0 else counts["disks_hot_spare_hint"]
    disks_failed = 0
    for d in disks:
        st_low = d.status.lower()
        if "optimal" not in st_low and "standby" not in st_low:
            disks_failed += 1
            msg = f"硬碟 Enc {d.enclosure} Slot {d.slot} 狀態異常：{d.status} ({d.capacity} {d.product_id})".strip()
            if msg not in issues:
                issues.append(msg)

    # 若控制器沒帶 IP（如 FIRMWARE INVENTORY 段落），將 Slot 0 補上 controller_ip 方便顯示
    if controllers and not any(c.get("ip") for c in controllers):
        controllers[0]["ip"] = controller_ip
    # 若整體非 optimal，標註控制器待查
    if health_status not in ("optimal", "unknown", "pending"):
        for c in controllers:
            if c.get("status") == "Optimal":
                c["status"] = "Check MDSM"

    # 若硬碟或控制器回報異常但 health_status 沒抓到，自動降級
    if health_status == "unknown" and combined.strip():
        if disks_failed > 0 or issues:
            health_status = "needs_attention"
        elif "completed successfully" in combined.lower():
            health_status = "optimal"

    # 若回傳有明確錯誤（例如 SMcli 無法連上 192.168.100.10）
    if payload.get("error"):
        err_s = str(payload["error"]).strip()
        if err_s:
            issues.insert(0, f"SMcli 執行錯誤：{err_s[:220]}")
            if health_status in ("unknown", "optimal"):
                health_status = "failed"

    excerpt_src = (summary_raw or health_raw).strip()
    raw_excerpt = excerpt_src[:3500] if excerpt_src else ""

    return Md3820fStatus(
        enabled=True,
        connected=bool(combined.strip()) and not bool(payload.get("error")),
        array_name=array_name,
        controller_ip=controller_ip,
        source_host=source_host,
        received_at=now_iso,
        collected_at=collected_at,
        age_seconds=0,
        health_status=health_status,
        clock_drift_seconds=drift_sec,
        controller_clocks=ctrl_clocks,
        controllers=controllers,
        enclosures=enclosures[:24],
        disks_total=disks_total,
        disks_optimal=disks_optimal,
        disks_hot_spare=disks_hot_spare,
        disks_failed=disks_failed,
        disks=disks,
        virtual_disks_total=counts["vd_total"],
        virtual_disks_optimal=counts["vd_optimal"],
        virtual_disks_degraded=counts["vd_degraded"],
        issues=issues[:30],
        raw_excerpt=raw_excerpt,
    )


def md3820f_from_dict(data: dict[str, Any] | None) -> Md3820fStatus | None:
    if not data or not isinstance(data, dict):
        return None
    disks = [Md3820fDiskItem(**d) for d in (data.get("disks") or []) if isinstance(d, dict)]
    kwargs = {k: v for k, v in data.items() if k != "disks"}
    kwargs["disks"] = disks
    st = Md3820fStatus(**kwargs)
    return refresh_md3820f_age(st)


def refresh_md3820f_age(status: Md3820fStatus) -> Md3820fStatus:
    """根據 received_at 重新計算距離上次推送的秒數。"""
    if status.received_at:
        try:
            dt = datetime.fromisoformat(status.received_at.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            status.age_seconds = max(0, int((datetime.now(timezone.utc) - dt).total_seconds()))
        except Exception:
            status.age_seconds = None
    return status
