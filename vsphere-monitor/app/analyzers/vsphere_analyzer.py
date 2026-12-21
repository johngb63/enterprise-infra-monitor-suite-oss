"""VMware vSphere 6.5+ 深度分析引擎：
- Datastore 空間耗盡天數預測
- VM 設定與健康體檢（Consolidation / ISO / Tools / Balloon / Swap / 快照）
- 依 Cluster 分組的 N-1 容災承載模擬
- vSphere 6.5 健康與治理檢核清單
- 全維度維運告警評估（含建議處置與靜音標記）
"""

from __future__ import annotations

from typing import Any

from app.collectors.cimc_collector import is_cimc_disk_bad
from app.config import AppSettings
from app.models import AlertItem, PollSnapshot
from app.storage import Storage


def analyze_snapshot(snapshot: PollSnapshot, settings: AppSettings, storage: Storage | None = None) -> None:
    """對 PollSnapshot 執行所有衍生分析並原地寫回結果。"""
    if storage is not None:
        for ds in snapshot.datastores:
            ds.days_to_full_90 = storage.estimate_days_to_full(ds.name, target_pct=90.0)

    _annotate_vm_warnings(snapshot, settings)
    snapshot.failover_simulation = simulate_n_minus_1_failover(snapshot)
    snapshot.health_checklist = evaluate_health_checklist(snapshot, settings)
    snapshot.waste_audit = build_waste_audit(snapshot)
    snapshot.migration_plan = build_migration_plan(snapshot)
    muted_map = storage.get_muted_alerts() if storage is not None else {}
    snapshot.alerts = evaluate_alerts(snapshot, settings, muted_map)


def _annotate_vm_warnings(snapshot: PollSnapshot, settings: AppSettings) -> None:
    ds_shared_map = {ds.name: ds.multiple_host_access for ds in snapshot.datastores}
    ignore_tools_kws = [k.lower() for k in settings.vsphere.ignore_tools_vm_keywords]
    a_cfg = settings.alerts

    for vm in snapshot.vms:
        if vm.template:
            continue
        warns: list[str] = []
        if vm.consolidation_needed:
            warns.append("需要合併磁碟 (Consolidation Needed)")
        if vm.mounted_iso:
            warns.append(f"掛載 ISO（可能阻擋 vMotion）：{vm.mounted_iso}")

        if vm.power_state == "poweredOn":
            ignore_tools = any(kw in vm.name.lower() for kw in ignore_tools_kws)
            if not ignore_tools:
                if vm.tools_status in ("toolsNotInstalled", "toolsNotRunning"):
                    warns.append(f"VMware Tools 異常 ({vm.tools_status})")
                elif vm.tools_status == "toolsOld":
                    warns.append("VMware Tools 版本過舊 (toolsOld)")
            if vm.ballooned_mb >= a_cfg.vm_balloon_warn_mb:
                warns.append(f"記憶體氣球回收偏高 ({vm.ballooned_mb} MB)")
            if vm.swapped_mb >= a_cfg.vm_swap_warn_mb:
                warns.append(f"VM 記憶體已 Swap 至磁碟 ({vm.swapped_mb} MB)")

        old_snaps = [s for s in vm.snapshots if s.age_days >= a_cfg.snapshot_max_age_days]
        if old_snaps:
            max_age = max(s.age_days for s in old_snaps)
            warns.append(f"有 {len(old_snaps)} 顆遺忘快照（最久 {max_age:.0f} 天）")

        local_ds = [d for d in vm.datastores if d in ds_shared_map and not ds_shared_map[d]]
        if local_ds and vm.power_state == "poweredOn":
            warns.append(f"位於本機儲存 ({', '.join(local_ds)})，無法直接 HA/vMotion")

        if vm.power_state == "poweredOn":
            if vm.cpu_ready_pct is not None and vm.cpu_ready_pct >= a_cfg.vm_cpu_ready_warn_pct:
                warns.append(f"CPU Ready 偏高 ({vm.cpu_ready_pct}%)")
            for gd in vm.guest_disks:
                if gd.usage_pct >= a_cfg.guest_disk_warn_pct:
                    warns.append(f"磁碟 {gd.disk_path} 達 {gd.usage_pct}% (剩 {gd.free_bytes / (1024**3):.1f}GB)")

        vm.config_warnings = warns


def build_waste_audit(snapshot: PollSnapshot) -> dict[str, Any]:
    """統計關機 VM 空間佔用排行與各 Datastore 的開機/關機空間拆解。"""
    real_vms = [v for v in snapshot.vms if not v.template]
    off_vms = [v for v in real_vms if v.power_state != "poweredOn"]
    off_total_bytes = sum(v.storage_committed_bytes for v in off_vms)
    site_used = max(1, snapshot.summary.used_storage_bytes)

    off_list = [
        {
            "mo_id": v.mo_id,
            "name": v.name,
            "cluster": v.cluster,
            "host": v.host,
            "datastores": v.datastores,
            "committed_bytes": v.storage_committed_bytes,
            "committed_gb": round(v.storage_committed_bytes / (1024 ** 3), 1),
            "snapshot_count": len(v.snapshots),
            "guest_os": v.guest_os,
        }
        for v in sorted(off_vms, key=lambda x: -x.storage_committed_bytes)
    ]

    ds_breakdown: list[dict[str, Any]] = []
    for ds in snapshot.datastores:
        ds_vms = [v for v in real_vms if ds.name in v.datastores]
        on_b = sum(v.storage_committed_bytes for v in ds_vms if v.power_state == "poweredOn")
        off_b = sum(v.storage_committed_bytes for v in ds_vms if v.power_state != "poweredOn")
        top_vms = [
            f"{v.name} ({'開' if v.power_state == 'poweredOn' else '關'}, {v.storage_committed_bytes / (1024**3):.0f}GB)"
            for v in sorted(ds_vms, key=lambda x: -x.storage_committed_bytes)[:4]
        ]
        # 未歸屬到已註冊 VM 的空間差額（可能是 ISO / 範本 / 孤兒 VMDK / 備份暫存檔）
        registered_b = on_b + off_b
        unaccounted_gb = round(max(0, ds.used_bytes - registered_b) / (1024 ** 3), 1)
        ds_breakdown.append(
            {
                "datastore": ds.name,
                "ds_type": ds.ds_type,
                "usage_pct": ds.usage_pct,
                "used_gb": round(ds.used_bytes / (1024 ** 3), 1),
                "free_gb": round(ds.free_bytes / (1024 ** 3), 1),
                "powered_on_vm_count": sum(1 for v in ds_vms if v.power_state == "poweredOn"),
                "powered_off_vm_count": sum(1 for v in ds_vms if v.power_state != "poweredOn"),
                "powered_on_gb": round(on_b / (1024 ** 3), 1),
                "powered_off_gb": round(off_b / (1024 ** 3), 1),
                "unaccounted_gb": unaccounted_gb,
                "top_vms": top_vms,
            }
        )
    ds_breakdown.sort(key=lambda x: (-x["usage_pct"], -x["powered_off_gb"]))

    return {
        "powered_off_count": len(off_vms),
        "powered_off_total_bytes": off_total_bytes,
        "powered_off_total_gb": round(off_total_bytes / (1024 ** 3), 1),
        "powered_off_share_pct": round((off_total_bytes / site_used) * 100.0, 1),
        "powered_off_vms": off_list,
        "datastore_breakdown": ds_breakdown,
    }


def build_migration_plan(snapshot: PollSnapshot) -> list[dict[str, Any]]:
    """評估每台 VM 從 vSphere 6.5 遷移至 Proxmox VE 的準備度、磁碟/網路規格與阻礙項。"""
    ds_shared = {ds.name: ds.multiple_host_access for ds in snapshot.datastores}
    rows: list[dict[str, Any]] = []

    for vm in snapshot.vms:
        if vm.template:
            continue
        is_windows = "windows" in (vm.guest_os or "").lower() or "win" in (vm.guest_id or "").lower()
        disk_cnt = len(vm.virtual_disks)
        total_disk_gb = round(sum(d.capacity_gb for d in vm.virtual_disks), 1)
        if total_disk_gb <= 0:
            total_disk_gb = round(vm.storage_committed_bytes / (1024 ** 3), 1)
        has_thick = any(d.thin_provisioned is False for d in vm.virtual_disks)
        has_local_ds = any(d in ds_shared and not ds_shared[d] for d in vm.datastores)

        blockers: list[str] = []
        notes: list[str] = []
        if vm.consolidation_needed:
            blockers.append("需先合併磁碟 (Consolidate)")
        if vm.snapshots:
            # 複寫還原點另外標註，其餘快照提醒先合併
            if "replica" in vm.name.lower():
                notes.append(f"含 {len(vm.snapshots)} 顆複寫還原點（通常免遷移）")
            else:
                blockers.append(f"有 {len(vm.snapshots)} 顆快照，遷移前建議先刪除合併")
        if vm.mounted_iso:
            blockers.append("掛載 ISO，匯入前建議先退出")

        if is_windows:
            notes.append("Windows：建議於匯入前預先安裝 VirtIO 驅動，匯入後再切 SCSI/VirtIO")
        if vm.firmware == "efi":
            notes.append("UEFI 開機：PVE 需建立 EFI Disk（關閉 Secure Boot）")
        if has_thick:
            notes.append("含 Thick 磁碟：轉入 PVE Thin/QCOW2 可回收未用空間")
        if has_local_ds:
            notes.append("位於本機 Datastore：需透過 ESXi 匯入或 Clonezilla/Veeam 跨網搬移")
        if vm.is_critical and vm.power_state == "poweredOn":
            notes.append("關鍵線上服務：建議排定停機維護窗口並先做完整備份")

        if blockers:
            readiness = "blocker"
        elif notes:
            readiness = "attention"
        else:
            readiness = "ready"

        rows.append(
            {
                "mo_id": vm.mo_id,
                "name": vm.name,
                "cluster": vm.cluster,
                "host": vm.host,
                "power_state": vm.power_state,
                "is_critical": vm.is_critical,
                "guest_os": vm.guest_os or "-",
                "is_windows": is_windows,
                "firmware": vm.firmware.upper(),
                "cpus": vm.cpus,
                "ram_gb": round(vm.mem_max_bytes / (1024 ** 3), 1),
                "disk_count": disk_cnt,
                "total_disk_gb": total_disk_gb,
                "committed_gb": round(vm.storage_committed_bytes / (1024 ** 3), 1),
                "has_thick": has_thick,
                "datastores": vm.datastores,
                "networks": vm.networks,
                "readiness": readiness,
                "blockers": blockers,
                "notes": notes,
            }
        )

    order = {"blocker": 0, "attention": 1, "ready": 2}
    rows.sort(key=lambda x: (x["power_state"] != "poweredOn", not x["is_critical"], order.get(x["readiness"], 9), x["name"].lower()))
    return rows


def simulate_n_minus_1_failover(snapshot: PollSnapshot) -> list[dict[str, Any]]:
    """針對每個 Cluster 模擬任一台在線 ESXi 斷電時，同 Cluster 其餘主機的承載狀況。"""
    ds_shared = {ds.name for ds in snapshot.datastores if ds.multiple_host_access}
    results: list[dict[str, Any]] = []

    hosts_by_cluster: dict[str, list[Any]] = {}
    for h in snapshot.hosts:
        if h.connection_state == "connected" and not h.in_maintenance_mode:
            hosts_by_cluster.setdefault(h.cluster or "(Standalone)", []).append(h)

    for cluster_name, c_hosts in sorted(hosts_by_cluster.items()):
        for failed in c_hosts:
            survivors = [h for h in c_hosts if h.name != failed.name]
            affected_vms = [
                vm
                for vm in snapshot.vms
                if not vm.template and vm.power_state == "poweredOn" and vm.host == failed.name
            ]
            migrating_ram = sum(
                max(vm.mem_host_consumed_bytes, int(vm.mem_max_bytes * 0.8)) for vm in affected_vms
            )
            migrating_vcpus = sum(vm.cpus for vm in affected_vms)

            blocking_vms: list[str] = []
            for vm in affected_vms:
                has_local_ds = any(d not in ds_shared for d in vm.datastores) if vm.datastores else False
                if vm.mounted_iso or has_local_ds:
                    blocking_vms.append(vm.name)

            if not survivors:
                results.append(
                    {
                        "cluster": cluster_name,
                        "failed_host": failed.name,
                        "survivor_hosts": [],
                        "affected_vm_count": len(affected_vms),
                        "migrating_ram_bytes": migrating_ram,
                        "migrating_vcpus": migrating_vcpus,
                        "post_ram_pct": 100.0,
                        "post_vcpu_ratio": 0.0,
                        "blocking_vms": blocking_vms,
                        "status": "critical",
                        "summary": "此叢集無其他備援主機可承接故障轉移！",
                    }
                )
                continue

            surv_tot_ram = sum(h.mem_total_bytes for h in survivors)
            surv_used_ram = sum(h.mem_used_bytes for h in survivors)
            post_ram_pct = round(((surv_used_ram + migrating_ram) / surv_tot_ram) * 100.0, 1) if surv_tot_ram > 0 else 100.0

            surv_cores = sum(h.cpu_cores for h in survivors)
            surv_alloc_vcpus = sum(h.allocated_vcpus for h in survivors)
            post_vcpu_ratio = round((surv_alloc_vcpus + migrating_vcpus) / surv_cores, 2) if surv_cores > 0 else 0.0

            if post_ram_pct >= 92.0:
                st = "critical"
                summary = f"剩餘 {len(survivors)} 台主機記憶體將飆升至 {post_ram_pct}%，高機率觸發 Balloon/Swap 或 HA 啟動失敗！"
            elif post_ram_pct >= 80.0 or blocking_vms:
                st = "warning"
                note_b = f"；另有 {len(blocking_vms)} 台 VM 掛載 ISO/本機儲存可能影響遷移" if blocking_vms else ""
                summary = f"可承接但記憶體偏緊 ({post_ram_pct}%){note_b}"
            else:
                st = "ok"
                summary = f"N-1 容災充裕：剩餘 {len(survivors)} 台主機 RAM 僅約 {post_ram_pct}%，vCPU 比 {post_vcpu_ratio}:1"

            results.append(
                {
                    "cluster": cluster_name,
                    "failed_host": failed.name,
                    "survivor_hosts": [h.name for h in survivors],
                    "affected_vm_count": len(affected_vms),
                    "migrating_ram_bytes": migrating_ram,
                    "migrating_vcpus": migrating_vcpus,
                    "post_ram_pct": post_ram_pct,
                    "post_vcpu_ratio": post_vcpu_ratio,
                    "blocking_vms": blocking_vms,
                    "status": st,
                    "summary": summary,
                }
            )

    return results


def evaluate_health_checklist(snapshot: PollSnapshot, settings: AppSettings) -> list[dict[str, Any]]:
    """vSphere 6.5 維運健康與治理檢核清單。"""
    checks: list[dict[str, Any]] = []

    # 1. ESXi 版本 / Build 一致性
    builds_by_cluster: dict[str, set[str]] = {}
    for h in snapshot.hosts:
        if h.esxi_version:
            builds_by_cluster.setdefault(h.cluster, set()).add(f"{h.esxi_version} ({h.esxi_build})")
    mismatch = [f"{cl}: {', '.join(sorted(bs))}" for cl, bs in builds_by_cluster.items() if len(bs) > 1]
    all_builds = {f"{h.esxi_version} ({h.esxi_build})" for h in snapshot.hosts if h.esxi_version}
    if mismatch:
        checks.append(
            {
                "item": "同叢集 ESXi Build 版本一致性",
                "status": "warning",
                "detail": "；".join(mismatch),
                "advice": "建議同叢集對齊相同 ESXi Patch Build，避免 EVC/vMotion 相容性異常。",
            }
        )
    else:
        checks.append(
            {
                "item": "同叢集 ESXi Build 版本一致性",
                "status": "ok" if len(all_builds) <= 1 else "info",
                "detail": f"共偵測到 {len(all_builds)} 種 Build：{', '.join(sorted(all_builds)) or '未知'}",
                "advice": "各叢集內部主機 Build 已對齊。" if len(all_builds) <= 1 else "不同叢集間版本略有差異，跨叢集遷移前請確認 EVC 模式。",
            }
        )

    # 2. vCenter & ESXi TLS 憑證有效期
    cert_issues: list[str] = []
    vc_days = snapshot.summary.vcenter_cert_days_remaining
    if vc_days is not None and vc_days <= settings.alerts.cert_expire_warn_days:
        cert_issues.append(f"vCenter({snapshot.summary.vcenter_host}): 剩 {vc_days} 天")
    for h in snapshot.hosts:
        if h.cert_days_remaining is not None and h.cert_days_remaining <= settings.alerts.cert_expire_warn_days:
            cert_issues.append(f"{h.name}: 剩 {h.cert_days_remaining} 天")
    if cert_issues:
        checks.append(
            {
                "item": "vCenter / ESXi TLS 憑證有效期",
                "status": "critical" if any((h.cert_days_remaining or 999) <= settings.alerts.cert_expire_crit_days for h in snapshot.hosts) or (vc_days is not None and vc_days <= settings.alerts.cert_expire_crit_days) else "warning",
                "detail": "、".join(cert_issues),
                "advice": "vSphere 6.5 憑證過期會導致主機失聯或 SSO 異常，請提早透過 Certificate Manager 續簽。",
            }
        )
    else:
        checks.append(
            {
                "item": "vCenter / ESXi TLS 憑證有效期",
                "status": "ok",
                "detail": f"vCenter 憑證剩餘 {vc_days if vc_days is not None else '未檢測'} 天，所有 ESXi 皆在安全期內。",
                "advice": "維持定期監控，低於 30 天將自動推播提醒。",
            }
        )

    # 3. Cluster HA / DRS 設定
    ha_off = [c.name for c in snapshot.clusters if c.hosts_total >= 2 and not c.ha_enabled]
    if ha_off:
        checks.append(
            {
                "item": "Cluster vSphere HA 高可用性",
                "status": "warning",
                "detail": f"未啟用 HA 的多節點叢集：{', '.join(ha_off)}",
                "advice": "若授權允許，建議對正式多節點叢集啟用 vSphere HA。",
            }
        )
    else:
        checks.append(
            {
                "item": "Cluster vSphere HA 高可用性",
                "status": "ok",
                "detail": f"全站 {len(snapshot.clusters)} 個多節點叢集均已啟用 HA。",
                "advice": "定期檢查 HA Admission Control 預留容量。",
            }
        )

    # 4. ESXi NTP 同步狀態
    ntp_bad = [h.name for h in snapshot.hosts if h.connection_state == "connected" and h.ntp_running is False]
    checks.append(
        {
            "item": "ESXi NTP 時間同步服務 (ntpd)",
            "status": "warning" if ntp_bad else "ok",
            "detail": f"未執行 ntpd 主機：{', '.join(ntp_bad)}" if ntp_bad else "所有在線 ESXi 的 ntpd 均正常執行。",
            "advice": "vSphere 6.5 SSO / Kerberos 對時間偏移極敏感，請確保所有 ESXi 與 vCenter 同步相同 NTP 伺服器。",
        }
    )

    # 5. 儲存多路徑冗餘
    mp_bad = [m for m in snapshot.multipath_luns if m.status != "healthy"]
    checks.append(
        {
            "item": "共享儲存多路徑 (Multipath) 冗餘",
            "status": "critical" if any(m.status == "critical" for m in mp_bad) else ("warning" if mp_bad else "ok"),
            "detail": f"共 {len(mp_bad)} 個 LUN 路徑降級/異常" if mp_bad else f"已檢測 {len(snapshot.multipath_luns)} 條共享 LUN 多路徑皆正常。",
            "advice": "檢查 iSCSI/FC 雙線網卡、交換器埠口與儲存雙控狀態。",
        }
    )

    # 6. 遺忘快照 & 磁碟合併 (Consolidation)
    old_snaps = [s for v in snapshot.vms for s in v.snapshots if s.age_days >= settings.alerts.snapshot_max_age_days]
    cons_vms = [v.name for v in snapshot.vms if v.consolidation_needed]
    checks.append(
        {
            "item": "快照衛生與磁碟合併 (Consolidation)",
            "status": "warning" if (old_snaps or cons_vms) else "ok",
            "detail": f"超過 {settings.alerts.snapshot_max_age_days} 天快照 {len(old_snaps)} 顆；需合併磁碟 VM {len(cons_vms)} 台",
            "advice": "儘早於離峰時段刪除過期快照並執行 Consolidate，避免備份失敗與 I/O 劣化。",
        }
    )

    # 7. FC SAN / Dell MD3820f 健康檢核
    if snapshot.fc_hbas or snapshot.san_md3820f:
        fc_online = sum(1 for f in snapshot.fc_hbas if f.status == "online")
        md = snapshot.san_md3820f
        if md and md.connected:
            md_st = "ok" if md.health_status == "optimal" and md.disks_failed == 0 else "critical"
            detail = (
                f"{md.array_name} ({md.controller_ip})：{md.health_status} ｜ "
                f"硬碟 {md.disks_optimal}/{md.disks_total} 正常 (壞碟 {md.disks_failed}) ｜ "
                f"FC HBA 在線 {fc_online}/{len(snapshot.fc_hbas)} 埠"
            )
            advice = "MD3820f 硬體與光纖鏈路正常。" if md_st == "ok" else "請立即檢視「FC SAN 與 Cisco IMC 硬體」分頁與 MDSM！"
        else:
            md_st = "info"
            detail = f"ESXi FC HBA 在線 {fc_online}/{len(snapshot.fc_hbas)} 埠；MD3820f 尚未收到 192.168.10.7 SMcli 推送資料"
            advice = "在 192.168.10.7 設定 push_md3820f_to_monitor.ps1 排程後即可自動顯示陣列硬碟、雙控與 BBU 狀態。"
        checks.append({"item": "Dell MD3820f FC SAN 儲存與光纖鏈路", "status": md_st, "detail": detail, "advice": advice})

    # 8. Cisco IMC 伺服器實體硬體檢核
    if snapshot.cimc_hosts:
        cimc_crit = [c.name for c in snapshot.cimc_hosts if c.overall_health == "critical"]
        cimc_err = [c.name for c in snapshot.cimc_hosts if not c.reachable]
        if cimc_crit:
            c_st = "critical"
            c_det = f"偵測到實體硬體異常主機：{', '.join(cimc_crit)}"
            c_adv = "請至「FC SAN 與 Cisco IMC 硬體」分頁檢查損毀硬碟 Slot、RAID 或電源/風扇 Fault。"
        elif cimc_err:
            c_st = "warning"
            c_det = f"部分 CIMC 無法連線：{', '.join(cimc_err)}"
            c_adv = "請檢查 CIMC 443 連通性與唯讀帳號密碼。"
        else:
            c_st = "ok"
            c_det = f"已納管 {len(snapshot.cimc_hosts)} 台 Cisco UCS 伺服器，硬碟/RAID/電源/風扇全數健康。"
            c_adv = "持續透過 CIMC XML API 自動輪詢監控。"
        checks.append({"item": "Cisco IMC (CIMC) 伺服器實體硬體健康", "status": c_st, "detail": c_det, "advice": c_adv})

    return checks


def evaluate_alerts(
    snapshot: PollSnapshot,
    settings: AppSettings,
    muted_map: dict[str, dict[str, str]],
) -> list[AlertItem]:
    """評估所有告警條件並標記靜音狀態。"""
    a_cfg = settings.alerts
    alerts: list[AlertItem] = []

    def add(
        key: str,
        severity: str,
        category: str,
        target: str,
        title: str,
        message: str,
        recommendation: str = "",
        value: float | None = None,
        threshold: float | None = None,
    ) -> None:
        m = muted_map.get(key)
        alerts.append(
            AlertItem(
                alert_key=key,
                severity=severity,
                category=category,
                target=target,
                title=title,
                message=message,
                recommendation=recommendation,
                value=value,
                threshold=threshold,
                muted=m is not None,
                mute_reason=str(m.get("reason", "")) if m else "",
            )
        )

    # 0. 採集器連線錯誤
    if snapshot.collector_status == "error":
        add(
            "vcenter:collector_error",
            "critical",
            "vcenter",
            settings.vsphere.host,
            "無法連線或採集 vCenter API",
            "；".join(snapshot.error_messages) or "SOAP API 採集失敗",
            "請先執行 python scripts/probe_vsphere.py 驗證 443 連通性、TLS 相容性與唯讀帳號權限。",
        )
        return alerts

    # 1. vCenter 憑證到期
    vc_days = snapshot.summary.vcenter_cert_days_remaining
    if vc_days is not None:
        if vc_days <= a_cfg.cert_expire_crit_days:
            add(
                f"cert:vcenter:{settings.vsphere.host}",
                "critical",
                "cert",
                settings.vsphere.host,
                f"vCenter 憑證即將到期（剩 {vc_days} 天）",
                f"vCenter ({settings.vsphere.host}) SSL 憑證將於 {snapshot.summary.vcenter_cert_not_after} 到期。",
                "請立即排程於維護窗口透過 certificate-manager 更新 vCenter 憑證，避免服務全面中斷。",
                float(vc_days),
                float(a_cfg.cert_expire_crit_days),
            )
        elif vc_days <= a_cfg.cert_expire_warn_days:
            add(
                f"cert:vcenter:{settings.vsphere.host}",
                "warning",
                "cert",
                settings.vsphere.host,
                f"vCenter 憑證將於 {vc_days} 天後到期",
                f"到期時間：{snapshot.summary.vcenter_cert_not_after}",
                "建議提早規劃 vCenter 憑證更新與備份。",
                float(vc_days),
                float(a_cfg.cert_expire_warn_days),
            )

    # 2. ESXi 主機狀態、資源、NTP、憑證、硬體與觸發告警
    for h in snapshot.hosts:
        if h.connection_state != "connected":
            add(
                f"host:down:{h.name}",
                "critical",
                "host",
                h.name,
                f"ESXi 主機連線異常 ({h.connection_state})",
                f"所屬叢集 {h.cluster}，電源狀態 {h.power_state}。",
                "立即檢查主機管理網卡、iDRAC/iLO 與 hostd/vpxa 服務狀態。",
            )
            continue

        if h.overall_status == "red":
            reasons = [f"[Alarm] {a.alarm_name}" for a in h.triggered_alarms[:3]] + [
                f"[設定] {ci}" for ci in h.config_issues[:3]
            ]
            alarm_txt = "；".join(reasons) or "vCenter 狀態為紅燈"
            add(
                f"host:status_red:{h.name}",
                "critical",
                "host",
                h.name,
                f"ESXi 主機紅燈告警 ({h.name})",
                alarm_txt,
                "請檢查 vCenter Triggered Alarms 與主機硬體健康頁籤。",
            )
        elif h.overall_status == "yellow":
            reasons = [f"[Alarm] {a.alarm_name}" for a in h.triggered_alarms[:3]] + [
                f"[設定] {ci}" for ci in h.config_issues[:4]
            ]
            alarm_txt = "；".join(reasons) or "vCenter 狀態為黃燈警告"
            add(
                f"host:status_yellow:{h.name}",
                "warning",
                "host",
                h.name,
                f"ESXi 主機黃燈警告 ({h.name})",
                alarm_txt,
                "若為已知設定提醒（如單一 HA 心跳儲存或非永久日誌），確認無風險後可靜音；若為 SSH 開啟建議平時關閉。",
            )

        if h.cpu_usage_pct >= a_cfg.host_cpu_crit_pct:
            add(
                f"host:cpu:{h.name}",
                "critical",
                "host",
                h.name,
                f"ESXi CPU 使用率過高 ({h.cpu_usage_pct}%)",
                f"{h.name} 已使用 {h.cpu_used_mhz}/{h.cpu_total_mhz} MHz。",
                "請檢查同主機高負載 VM，考慮透過 vMotion 分散負載。",
                h.cpu_usage_pct,
                a_cfg.host_cpu_crit_pct,
            )
        elif h.cpu_usage_pct >= a_cfg.host_cpu_warn_pct:
            add(
                f"host:cpu:{h.name}",
                "warning",
                "host",
                h.name,
                f"ESXi CPU 使用率偏高 ({h.cpu_usage_pct}%)",
                f"{h.name} 已使用 {h.cpu_used_mhz}/{h.cpu_total_mhz} MHz。",
                "持續觀察並留意 VM CPU Ready 延遲。",
                h.cpu_usage_pct,
                a_cfg.host_cpu_warn_pct,
            )

        if h.mem_usage_pct >= a_cfg.host_ram_crit_pct:
            add(
                f"host:ram:{h.name}",
                "critical",
                "host",
                h.name,
                f"ESXi 記憶體即將耗盡 ({h.mem_usage_pct}%)",
                f"{h.name} 記憶體使用達 {h.mem_usage_pct}%，高風險觸發 Ballooning/Swapping。",
                "立即遷移部分 VM 至同叢集低負載主機。",
                h.mem_usage_pct,
                a_cfg.host_ram_crit_pct,
            )
        elif h.mem_usage_pct >= a_cfg.host_ram_warn_pct:
            add(
                f"host:ram:{h.name}",
                "warning",
                "host",
                h.name,
                f"ESXi 記憶體使用率偏高 ({h.mem_usage_pct}%)",
                f"{h.name} 記憶體使用達 {h.mem_usage_pct}%。",
                "留意叢集 N-1 容災餘裕。",
                h.mem_usage_pct,
                a_cfg.host_ram_warn_pct,
            )

        if h.ntp_running is False:
            add(
                f"host:ntp:{h.name}",
                "warning",
                "host",
                h.name,
                f"ESXi NTP 服務未啟動 ({h.name})",
                f"主機 {h.name} 的 ntpd 目前處於停止狀態。",
                "請於 vSphere Client → Configure → Time Configuration 啟動 ntpd 並設為隨主機啟動。",
            )

        if h.cert_days_remaining is not None:
            if h.cert_days_remaining <= a_cfg.cert_expire_crit_days:
                add(
                    f"cert:host:{h.name}",
                    "critical",
                    "cert",
                    h.name,
                    f"ESXi 憑證即將過期（剩 {h.cert_days_remaining} 天）",
                    f"{h.name} 憑證到期日：{h.cert_not_after}",
                    "請在 vSphere Client 右鍵主機 → Certificates → Renew Certificate 立即續簽。",
                    float(h.cert_days_remaining),
                    float(a_cfg.cert_expire_crit_days),
                )
            elif h.cert_days_remaining <= a_cfg.cert_expire_warn_days:
                add(
                    f"cert:host:{h.name}",
                    "warning",
                    "cert",
                    h.name,
                    f"ESXi 憑證將於 {h.cert_days_remaining} 天後到期",
                    f"{h.name} 憑證到期日：{h.cert_not_after}",
                    "請提前透過 vCenter Renew Certificate 續簽。",
                    float(h.cert_days_remaining),
                    float(a_cfg.cert_expire_warn_days),
                )

    # 3. 硬體感測器異常
    for hs in snapshot.hardware_sensors:
        sev = "critical" if hs.status == "red" else "warning"
        add(
            f"hw:{hs.host}:{hs.name}",
            sev,
            "hardware",
            hs.host,
            f"硬體感測器異常：{hs.name}",
            f"類型 {hs.sensor_type}，狀態 {hs.status}，讀值/說明：{hs.reading or '無'}",
            "請登入該主機的 iDRAC / iLO / IPMI 確認實體硬體健康紀錄。",
        )

    # 4. Datastore 容量、可存取性與超配
    for ds in snapshot.datastores:
        if not ds.accessible:
            add(
                f"ds:inaccessible:{ds.name}",
                "critical",
                "datastore",
                ds.name,
                f"Datastore 無法存取 ({ds.name})",
                f"類型 {ds.ds_type}，掛載主機 {ds.connected_hosts}/{ds.total_hosts_mounted}。",
                "立即檢查儲存陣列、iSCSI/NFS 網路連線與主機 Rescan Storage。",
            )
            continue

        if ds.usage_pct >= a_cfg.datastore_crit_pct:
            add(
                f"ds:space:{ds.name}",
                "critical",
                "datastore",
                ds.name,
                f"Datastore 空間嚴重不足 ({ds.usage_pct}%)",
                f"{ds.name} ({ds.ds_type}) 剩餘僅 {ds.free_bytes / (1024**3):.1f} GB。",
                "空間達 100% 將導致 Thin VM 暫停當機，請立即清理遺忘快照或 Storage vMotion 騰出空間。",
                ds.usage_pct,
                a_cfg.datastore_crit_pct,
            )
        elif ds.usage_pct >= a_cfg.datastore_warn_pct:
            eta_txt = f"，預估約 {ds.days_to_full_90} 天達 90%" if ds.days_to_full_90 is not None else ""
            add(
                f"ds:space:{ds.name}",
                "warning",
                "datastore",
                ds.name,
                f"Datastore 空間水位偏高 ({ds.usage_pct}%)",
                f"{ds.name} ({ds.ds_type}) 剩餘 {ds.free_bytes / (1024**3):.1f} GB{eta_txt}。",
                "建議檢視大型快照與閒置關機 VM，提前規劃擴充或搬移。",
                ds.usage_pct,
                a_cfg.datastore_warn_pct,
            )

        if ds.overcommit_ratio >= a_cfg.datastore_overcommit_warn_ratio:
            add(
                f"ds:overcommit:{ds.name}",
                "warning",
                "datastore",
                ds.name,
                f"Datastore Thin 超配比偏高 ({ds.overcommit_ratio}x)",
                f"{ds.name} 已承諾容量為實體空間的 {ds.overcommit_ratio} 倍。",
                "密切關注磁碟實際增長速率，防止多台 Thin VM 同時大量寫入撐爆儲存。",
                ds.overcommit_ratio,
                a_cfg.datastore_overcommit_warn_ratio,
            )

        if ds.multiple_host_access and ds.connected_hosts < ds.total_hosts_mounted:
            add(
                f"ds:partial_mount:{ds.name}",
                "warning",
                "datastore",
                ds.name,
                f"共享 Datastore 部分主機掉掛載 ({ds.connected_hosts}/{ds.total_hosts_mounted})",
                f"共享儲存 {ds.name} 有部分 ESXi 主機未能正常存取。",
                "檢查異常主機的 iSCSI/NFS 網路與儲存路徑，以免影響 HA/vMotion。",
            )

        max_lat = max(ds.read_latency_ms or 0.0, ds.write_latency_ms or 0.0)
        if max_lat >= a_cfg.datastore_latency_crit_ms:
            add(
                f"ds:latency:{ds.name}",
                "critical",
                "datastore",
                ds.name,
                f"Datastore 讀寫延遲過高 ({max_lat:.1f} ms)",
                f"{ds.name} 讀取 {ds.read_latency_ms or 0:.1f} ms / 寫入 {ds.write_latency_ms or 0:.1f} ms，恐造成 VM 明顯卡頓。",
                "檢查儲存陣列 IOPS 負載、備份任務或網路壅塞。",
                max_lat,
                a_cfg.datastore_latency_crit_ms,
            )
        elif max_lat >= a_cfg.datastore_latency_warn_ms:
            add(
                f"ds:latency:{ds.name}",
                "warning",
                "datastore",
                ds.name,
                f"Datastore 讀寫延遲偏高 ({max_lat:.1f} ms)",
                f"{ds.name} 讀取 {ds.read_latency_ms or 0:.1f} ms / 寫入 {ds.write_latency_ms or 0:.1f} ms。",
                "持續觀察是否與特定 VM 大量寫入或備份重疊。",
                max_lat,
                a_cfg.datastore_latency_warn_ms,
            )

    # 5. Multipath LUN 降級
    for lun in snapshot.multipath_luns:
        if lun.status == "critical":
            add(
                f"mp:{lun.host}:{lun.lun_id}",
                "critical",
                "multipath",
                f"{lun.host} / {lun.display_name}",
                "儲存多路徑全部失效 (0 Active)",
                f"{lun.transport} LUN {lun.lun_id} 目前無可用路徑（dead={lun.dead_paths}）。",
                "立即檢查儲存雙控與交換器鏈路！",
            )
        elif lun.status == "degraded" or (lun.transport in ("iSCSI", "FC") and (lun.active_paths + lun.standby_paths) < a_cfg.expected_multipath_paths):
            add(
                f"mp:{lun.host}:{lun.lun_id}",
                "warning",
                "multipath",
                f"{lun.host} / {lun.display_name}",
                f"儲存多路徑降級 ({lun.active_paths} Active / {lun.dead_paths} Dead)",
                f"{lun.transport} LUN {lun.lun_id} 可用路徑低於預期 {a_cfg.expected_multipath_paths} 條。",
                "請檢查該主機對應的 iSCSI/FC 網卡、光纖/10G 線路與 NAS/SAN 控制器。",
            )

    # 6. VM 關鍵異常（Consolidation、遺忘快照、Swap/Balloon、資源滿載）
    for vm in snapshot.vms:
        if vm.template:
            continue
        if vm.consolidation_needed:
            add(
                f"vm:consolidate:{vm.mo_id}",
                "critical" if vm.is_critical else "warning",
                "snapshot",
                vm.name,
                f"VM 需要合併磁碟 ({vm.name})",
                f"位於 {vm.host}，偵測到殘留未合併的快照 Delta 磁碟（Consolidation Needed）。",
                "請於離峰時段在 vSphere Client 右鍵 VM → Snapshots → Consolidate 合併磁碟。",
            )

        for s in vm.snapshots:
            if s.age_days >= a_cfg.snapshot_crit_age_days:
                add(
                    f"vm:snap:{vm.mo_id}:{s.name}",
                    "critical" if vm.is_critical else "warning",
                    "snapshot",
                    vm.name,
                    f"嚴重過期快照：{vm.name} ({s.age_days:.0f} 天)",
                    f"快照「{s.name}」建立於 {s.created_at}（所在主機 {vm.host}）。",
                    "長期保留快照會造成嚴重磁碟膨脹與 I/O 延遲，請確認後於離峰刪除。",
                    s.age_days,
                    float(a_cfg.snapshot_crit_age_days),
                )
            elif s.age_days >= a_cfg.snapshot_max_age_days:
                add(
                    f"vm:snap:{vm.mo_id}:{s.name}",
                    "warning",
                    "snapshot",
                    vm.name,
                    f"遺忘快照提醒：{vm.name} ({s.age_days:.0f} 天)",
                    f"快照「{s.name}」建立於 {s.created_at}。",
                    "若維護或測試已完成，建議儘速刪除快照釋放空間。",
                    s.age_days,
                    float(a_cfg.snapshot_max_age_days),
                )

        if vm.power_state == "poweredOn":
            if vm.swapped_mb >= a_cfg.vm_swap_warn_mb:
                add(
                    f"vm:swap:{vm.mo_id}",
                    "warning",
                    "vm",
                    vm.name,
                    f"VM 發生記憶體 Swapping ({vm.swapped_mb} MB)",
                    f"{vm.name} ({vm.host}) 已有 {vm.swapped_mb} MB 被換出至磁碟，會顯著拖慢效能。",
                    "請檢查主機記憶體壓力或調整該 VM Memory Reservation / 遷移主機。",
                    float(vm.swapped_mb),
                    a_cfg.vm_swap_warn_mb,
                )
            elif vm.ballooned_mb >= a_cfg.vm_balloon_warn_mb:
                add(
                    f"vm:balloon:{vm.mo_id}",
                    "warning",
                    "vm",
                    vm.name,
                    f"VM 發生記憶體 Ballooning ({vm.ballooned_mb} MB)",
                    f"{vm.name} ({vm.host}) 正在被 ESXi 回收 {vm.ballooned_mb} MB 記憶體。",
                    "檢查所在 ESXi 主機總記憶體水位，評估是否需要 vMotion 負載平衡。",
                    float(vm.ballooned_mb),
                    a_cfg.vm_balloon_warn_mb,
                )

            if vm.cpu_usage_pct >= a_cfg.vm_cpu_warn_pct:
                add(
                    f"vm:cpu:{vm.mo_id}",
                    "warning",
                    "vm",
                    vm.name,
                    f"VM CPU 使用率偏高 ({vm.cpu_usage_pct}%)",
                    f"{vm.name} ({vm.cpus} vCPU, 主機 {vm.host}) 目前 CPU 負載達 {vm.cpu_usage_pct}%。",
                    "確認是否為批次作業或異常程式佔用。",
                    vm.cpu_usage_pct,
                    a_cfg.vm_cpu_warn_pct,
                )

            if vm.cpu_ready_pct is not None:
                if vm.cpu_ready_pct >= a_cfg.vm_cpu_ready_crit_pct:
                    add(
                        f"vm:cpuready:{vm.mo_id}",
                        "critical",
                        "vm",
                        vm.name,
                        f"VM CPU Ready 嚴重過高 ({vm.cpu_ready_pct}%)",
                        f"{vm.name} ({vm.cpus} vCPU, 主機 {vm.host}) 等待排程時間達 {vm.cpu_ready_pct}%，會造成明顯延遲。",
                        "檢查主機 vCPU 超配比或該 VM 是否分配過多 vCPU，考慮調降核心數或 vMotion 分散負載。",
                        vm.cpu_ready_pct,
                        a_cfg.vm_cpu_ready_crit_pct,
                    )
                elif vm.cpu_ready_pct >= a_cfg.vm_cpu_ready_warn_pct:
                    add(
                        f"vm:cpuready:{vm.mo_id}",
                        "warning",
                        "vm",
                        vm.name,
                        f"VM CPU Ready 偏高 ({vm.cpu_ready_pct}%)",
                        f"{vm.name} ({vm.cpus} vCPU, 主機 {vm.host}) CPU Ready 達 {vm.cpu_ready_pct}%。",
                        "留意同主機 CPU 競爭狀況。",
                        vm.cpu_ready_pct,
                        a_cfg.vm_cpu_ready_warn_pct,
                    )

            for gd in vm.guest_disks:
                if gd.usage_pct >= a_cfg.guest_disk_crit_pct:
                    add(
                        f"vm:gdisk:{vm.mo_id}:{gd.disk_path}",
                        "critical",
                        "vm",
                        f"{vm.name} ({gd.disk_path})",
                        f"VM 系統磁碟空間即將耗盡 ({gd.usage_pct}%)",
                        f"{vm.name} 的 {gd.disk_path} 剩餘僅 {gd.free_bytes / (1024**3):.1f} GB / {gd.capacity_bytes / (1024**3):.1f} GB。",
                        "請立即清理日誌/暫存檔或擴充虛擬磁碟，避免資料庫或服務因磁碟爆滿當機。",
                        gd.usage_pct,
                        a_cfg.guest_disk_crit_pct,
                    )
                elif gd.usage_pct >= a_cfg.guest_disk_warn_pct:
                    add(
                        f"vm:gdisk:{vm.mo_id}:{gd.disk_path}",
                        "warning",
                        "vm",
                        f"{vm.name} ({gd.disk_path})",
                        f"VM 系統磁碟水位偏高 ({gd.usage_pct}%)",
                        f"{vm.name} 的 {gd.disk_path} 剩餘 {gd.free_bytes / (1024**3):.1f} GB / {gd.capacity_bytes / (1024**3):.1f} GB。",
                        "建議檢視磁碟增長來源並提前規劃擴容。",
                        gd.usage_pct,
                        a_cfg.guest_disk_warn_pct,
                    )

    # 7. 近期失敗任務
    failed_tasks = [t for t in snapshot.recent_tasks if t.is_error]
    if failed_tasks:
        top = failed_tasks[0]
        add(
            f"task:failed:{top.key or top.name}",
            "warning",
            "vcenter",
            top.entity_name or "vCenter",
            f"近期 vCenter 任務失敗（共 {len(failed_tasks)} 筆）",
            f"最新失敗：{top.name} ({top.entity_name}) - {top.error_message or '請查看任務明細'}",
            "請至「告警中心與任務」分頁檢視完整錯誤訊息。",
        )

    # 8. ESXi FC HBA 光纖鏈路監控
    if snapshot.fc_hbas:
        fc_by_host: dict[str, list[Any]] = {}
        for f in snapshot.fc_hbas:
            fc_by_host.setdefault(f.host, []).append(f)
        for h_name, h_fcs in fc_by_host.items():
            online_ports = [f for f in h_fcs if f.status == "online"]
            if len(online_ports) < a_cfg.fc_expected_online_ports:
                add(
                    f"fc:link_down:{h_name}",
                    "critical",
                    "fc_san",
                    h_name,
                    f"ESXi 光纖通道 (FC HBA) 連線不足 ({len(online_ports)}/{a_cfg.fc_expected_online_ports})",
                    f"{h_name} 目前僅 {len(online_ports)} 個 FC 埠在線（共 {len(h_fcs)} 埠），恐導致 Dell MD3820f 共享儲存中斷！",
                    "立即檢查光纖跳線、SFP 光模組與 MD3820f 控制器 FC Port 燈號。",
                    float(len(online_ports)),
                    float(a_cfg.fc_expected_online_ports),
                )
            for f in online_ports:
                if f.speed_gb > 0 and f.speed_gb < a_cfg.fc_min_speed_gb:
                    add(
                        f"fc:speed:{h_name}:{f.device}",
                        "warning",
                        "fc_san",
                        f"{h_name} ({f.device})",
                        f"FC 光纖鏈路降速 ({f.speed_gb} Gbps < {a_cfg.fc_min_speed_gb} Gbps)",
                        f"{h_name} {f.device} ({f.port_wwn}) 目前協商速率為 {f.speed_gb} Gbps。",
                        "檢查 SFP 光模組衰減度與光纖跳線清潔狀況。",
                        float(f.speed_gb),
                        float(a_cfg.fc_min_speed_gb),
                    )

    # 9. Dell PowerVault MD3820f 硬體與資料時效告警
    md = snapshot.san_md3820f
    if md and md.enabled:
        if md.connected:
            if md.health_status not in ("optimal", "pending"):
                detail_txt = "；".join(md.issues[:3]) or f"陣列回報狀態為 {md.health_status}"
                sev_md = "warning" if md.health_status == "unknown" else "critical"
                add(
                    f"san:health:{md.array_name}",
                    sev_md,
                    "san",
                    f"{md.array_name} ({md.controller_ip})",
                    f"Dell MD3820f 儲存陣列異常 ({md.health_status})",
                    detail_txt,
                    "立即開啟 192.168.10.7 的 MDSM 或檢查機櫃硬碟/控制器/電源故障燈號！",
                )
            if md.disks_failed > 0:
                bad_list = [f"Enc{d.enclosure}-Slot{d.slot}:{d.status}" for d in md.disks if "optimal" not in d.status.lower() and "standby" not in d.status.lower()]
                add(
                    f"san:disks:{md.array_name}",
                    "critical",
                    "san",
                    f"{md.array_name} ({md.controller_ip})",
                    f"Dell MD3820f 偵測到 {md.disks_failed} 顆異常硬碟",
                    "；".join(bad_list[:5]) or f"共有 {md.disks_failed} 顆硬碟非 Optimal 狀態。",
                    "確認 Hot Spare 是否已接手重建，並立即安排備品硬碟更換。",
                    float(md.disks_failed),
                    0.0,
                )
            if md.virtual_disks_degraded > 0:
                add(
                    f"san:vd:{md.array_name}",
                    "critical",
                    "san",
                    f"{md.array_name} ({md.controller_ip})",
                    f"Dell MD3820f 有 {md.virtual_disks_degraded} 個 Virtual Disk 降級/異常",
                    "共享 FC LUN 冗餘已下降，請立即檢查 MDSM。",
                    "檢查對應 Disk Group 與壞碟重建進度，避免再損毀硬碟造成資料遺失。",
                )
            if md.age_seconds is not None and md.age_seconds > settings.md3820f.stale_warn_minutes * 60:
                mins = round(md.age_seconds / 60.0, 1)
                add(
                    f"san:stale:{md.array_name}",
                    "warning",
                    "san",
                    f"{md.array_name} ({md.source_host or '192.168.10.7'})",
                    f"Dell MD3820f 監控資料逾期未回傳（已 {mins} 分鐘）",
                    f"上次收到推送時間：{md.received_at}。",
                    "請檢查 192.168.10.7 的工作排程器與 push_md3820f_to_monitor.ps1 執行紀錄。",
                    mins,
                    float(settings.md3820f.stale_warn_minutes),
                )
            if md.clock_drift_seconds is not None and abs(md.clock_drift_seconds) >= settings.md3820f.clock_drift_warn_seconds:
                drift_min = round(md.clock_drift_seconds / 60.0, 1)
                add(
                    f"san:clock:{md.array_name}",
                    "warning",
                    "san",
                    f"{md.array_name} ({md.controller_ip})",
                    f"Dell MD3820f 控制器時間偏移（{drift_min:+.1f} 分鐘）",
                    f"控制器與管理機時間差達 {abs(md.clock_drift_seconds)} 秒，可能影響故障日誌時間對照。",
                    "可於 MDSM 陣列管理介面執行 Set Storage Array Time 校時。",
                    float(abs(md.clock_drift_seconds)),
                    float(settings.md3820f.clock_drift_warn_seconds),
                )
        elif md.issues:
            add(
                f"san:error:{md.array_name}",
                "warning",
                "san",
                f"{md.array_name} ({md.controller_ip})",
                "Dell MD3820f 採集腳本回報錯誤",
                "；".join(md.issues[:2]),
                "請確認 192.168.10.7 可連通 192.168.100.10:2463 且 SMcli.exe 路徑正確。",
            )

    # 10. Cisco IMC (CIMC) 伺服器實體硬體告警
    for c in snapshot.cimc_hosts:
        if not c.reachable:
            add(
                f"cimc:unreachable:{c.ip}",
                "warning",
                "cimc",
                f"{c.name} ({c.ip})",
                f"Cisco IMC 無法連線或驗證失敗 ({c.name})",
                c.error or "CIMC XML API 連線異常",
                "請確認監控主機至 OOB 網段 :443 連通性與 CIMC 帳號密碼設定。",
            )
            continue

        bad_disks = [d for d in c.physical_disks if is_cimc_disk_bad(d)]
        for d in bad_disks:
            add(
                f"cimc:disk:{c.ip}:slot{d['slot']}",
                "critical",
                "cimc",
                f"{c.name} (Slot {d['slot']})",
                f"Cisco UCS 硬碟故障：{c.name} Slot {d['slot']} ({d['status']})",
                f"型號 {d.get('vendor', '')} {d.get('model', '')} ({d.get('size', '')})，健康狀態 {d.get('health', '')}，預測失敗計數 {d.get('predictive_failure_count', 0)}。",
                "請確認 RAID 狀態與 Hot Spare 重建進度，並盡快備料更換該 Slot 硬碟。",
            )

        for vd in c.virtual_drives:
            if "optimal" not in str(vd.get("status", "")).lower():
                add(
                    f"cimc:vd:{c.ip}:vd{vd['id']}",
                    "critical",
                    "cimc",
                    f"{c.name} (VD-{vd['id']})",
                    f"Cisco UCS RAID Virtual Drive 異常 ({vd.get('status', '')})",
                    f"VD-{vd['id']} ({vd.get('raid_level', '')}, {vd.get('size', '')}) 目前狀態為 {vd.get('status', '')}。",
                    "立即登入 CIMC 檢查實體硬碟與 RAID 重建狀況！",
                )

        for psu in c.psus:
            if str(psu.get("presence", "")).lower() == "equipped" and str(psu.get("operability", "")).lower() not in ("operable", "ok", "good", ""):
                add(
                    f"cimc:psu:{c.ip}:psu{psu['id']}",
                    "critical",
                    "cimc",
                    f"{c.name} (PSU {psu['id']})",
                    f"Cisco UCS 電源供應器異常 (PSU {psu['id']})",
                    f"operability={psu.get('operability', '')}, power={psu.get('power', '')}, thermal={psu.get('thermal', '')}",
                    "請檢查該主機電源線、UPS 插座與備援 PSU 模組。",
                )

        for fn in c.fans:
            if str(fn.get("presence", "")).lower() == "equipped" and str(fn.get("operability", "")).lower() not in ("operable", "ok", "good", ""):
                add(
                    f"cimc:fan:{c.ip}:fan{fn['id']}",
                    "critical",
                    "cimc",
                    f"{c.name} ({fn.get('name', fn['id'])})",
                    f"Cisco UCS 散熱風扇異常 ({fn.get('name', fn['id'])})",
                    f"operability={fn.get('operability', '')}",
                    "請檢查伺服器風扇模組與機房散熱溫度。",
                )

        for bat in c.batteries:
            bst = f"{bat.get('status', '')} {bat.get('health', '')}".lower()
            if any(w in bst for w in ("fail", "fault", "bad", "critical", "dead", "missing", "replace")):
                add(
                    f"cimc:bbu:{c.ip}",
                    "warning",
                    "cimc",
                    f"{c.name} (RAID BBU)",
                    f"Cisco UCS RAID 電池/SuperCap 異常 ({bat.get('status', '')})",
                    f"類型 {bat.get('type', '')}，健康度 {bat.get('health', '')}，溫度 {bat.get('temp_c', '')}。",
                    "確認 RAID 快取策略是否已安全切至 Write Through，並評估更換 BBU。",
                )

        crit_faults = [f for f in c.faults if f["severity"] in ("critical", "major")]
        if crit_faults:
            top_f = crit_faults[0]
            add(
                f"cimc:faults:{c.ip}",
                "critical",
                "cimc",
                f"{c.name} ({c.ip})",
                f"Cisco IMC 回報 {len(crit_faults)} 筆嚴重硬體 Fault",
                f"[{top_f['severity'].upper()}] {top_f['descr'] or top_f['dn']}" + (f"（另 {len(crit_faults)-1} 筆）" if len(crit_faults) > 1 else ""),
                "請至「FC SAN 與 Cisco IMC 硬體」分頁或登入 CIMC 檢視完整 Fault 與 SEL 日誌。",
                float(len(crit_faults)),
                0.0,
            )
        elif c.faults_minor > 0:
            top_m = next((f for f in c.faults if f["severity"] == "minor"), c.faults[0])
            add(
                f"cimc:faults_minor:{c.ip}",
                "warning",
                "cimc",
                f"{c.name} ({c.ip})",
                f"Cisco IMC 回報 {c.faults_minor} 筆次要硬體警告",
                f"[MINOR] {top_m['descr'] or top_m['dn']}",
                "建議擇期登入 CIMC 檢視確認。",
            )

    sev_order = {"critical": 0, "warning": 1, "info": 2}
    alerts.sort(key=lambda x: (x.muted, sev_order.get(x.severity, 9), x.category, x.target))
    return alerts
