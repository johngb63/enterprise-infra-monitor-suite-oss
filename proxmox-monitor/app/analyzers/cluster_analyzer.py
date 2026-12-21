"""Proxmox VE Cluster 深度分析引擎：
- N-1 節點容災承載試算（Failover Capacity Simulation）
- 2->3 節點 Cluster 擴充就緒度檢核（Readiness Audit）
- PBS + vzdump 備份 RPO 覆蓋率矩陣
- 儲存空間耗盡天數預測補齊
- 全維度維運告警評估（含改善建議與靜音標記）
"""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any

from app.config import AppSettings
from app.models import AlertItem, BackupCoverageItem, PollSnapshot
from app.storage import Storage


def analyze_snapshot(snapshot: PollSnapshot, settings: AppSettings, storage: Storage | None = None) -> None:
    """對 PollSnapshot 執行所有衍生分析並原地寫回結果。"""
    if storage is not None:
        _attach_days_to_full(snapshot, storage)

    snapshot.backup_coverage = build_backup_coverage(snapshot, settings)
    snapshot.pbs_orphan_backups = find_pbs_orphan_backups(snapshot)
    snapshot.failover_simulation = simulate_n_minus_1_failover(snapshot)
    snapshot.cluster_readiness = evaluate_cluster_readiness(snapshot, settings)
    muted_map = storage.get_muted_alerts() if storage is not None else {}
    snapshot.alerts = evaluate_alerts(snapshot, settings, muted_map)


def _attach_days_to_full(snapshot: PollSnapshot, storage: Storage) -> None:
    cache: dict[str, float | None] = {}
    pbs_est_map = {ds.name: ds.days_to_full_90 for ds in snapshot.pbs_datastores if ds.days_to_full_90 is not None}
    for st in snapshot.storages:
        # 若為 PBS 儲存且 PBS API 已回傳原生 estimated-full-date，直接優先使用
        if st.storage_type == "pbs" and pbs_est_map:
            est = pbs_est_map.get(st.storage) or next(iter(pbs_est_map.values()), None)
            if est is not None:
                st.days_to_full_90 = est
                continue
        key = f"shared:{st.storage}" if st.shared else f"{st.node}:{st.storage}"
        if key not in cache:
            cache[key] = storage.estimate_days_to_full(key, target_pct=90.0)
        st.days_to_full_90 = cache[key]
    for ds in snapshot.pbs_datastores:
        if ds.days_to_full_90 is None:
            ds.days_to_full_90 = storage.estimate_days_to_full(f"pbs:{ds.name}", target_pct=90.0)


def build_backup_coverage(snapshot: PollSnapshot, settings: AppSettings) -> list[BackupCoverageItem]:
    """交叉比對所有非範本 VM/LXC 與 PBS 最新快照 / PVE vzdump 成功紀錄，產出 RPO 覆蓋矩陣。"""
    now_ts = int(time.time())
    warn_h = settings.alerts.backup_rpo_warn_hours
    crit_h = settings.alerts.backup_rpo_crit_hours

    # 1. 從 PBS raw backups 找出每台 VMID 最新一筆
    latest_pbs: dict[str, dict[str, Any]] = {}
    for b in snapshot.pbs_raw_backups:
        bid = str(b.get("backup_id") or "")
        btime = int(b.get("backup_time") or 0)
        if not bid:
            continue
        prev = latest_pbs.get(bid)
        if prev is None or btime > int(prev.get("backup_time") or 0):
            latest_pbs[bid] = b

    # 2. 從 PVE cluster tasks 找出每台 (node, vmid) 最後一次成功的 vzdump（含批次排程 id="" 自動反查 backup_jobs）
    latest_vzdump: dict[tuple[str, str], tuple[int, str]] = {}
    # 預先整理各節點啟用中的批次備份排程（(node, vmid) -> storage）
    node_batch_jobs: dict[str, list[dict[str, Any]]] = {}
    all_cluster_jobs: list[dict[str, Any]] = []
    for job in snapshot.backup_jobs:
        jnode = str(job.get("node") or "")
        if jnode:
            node_batch_jobs.setdefault(jnode, []).append(job)
        else:
            all_cluster_jobs.append(job)

    for t in snapshot.tasks:
        if t.task_type != "vzdump" or t.is_error:
            continue
        ts = t.endtime or t.starttime
        if t.vmid:
            k = (t.node, t.vmid)
            if ts > latest_vzdump.get(k, (0, ""))[0]:
                latest_vzdump[k] = (ts, "")
        else:
            # 批次排程 vzdump（id=""）：對應該節點啟用中的 backup_jobs 涵蓋之所有 VMID
            matched_jobs = list(node_batch_jobs.get(t.node, []))
            node_obj = next((n for n in snapshot.nodes if n.name == t.node), None)
            if node_obj and not node_obj.is_standalone:
                matched_jobs.extend(all_cluster_jobs)
            for job in matched_jobs:
                st_name = str(job.get("storage") or "")
                target_vmids = (
                    [str(v.vmid) for v in snapshot.vms if not v.template and v.node == t.node]
                    if job.get("all")
                    else [str(x) for x in job.get("vmids") or []]
                )
                for vid in target_vmids:
                    k = (t.node, vid)
                    if ts > latest_vzdump.get(k, (0, ""))[0]:
                        latest_vzdump[k] = (ts, st_name)

    # 合併由部分失敗批次 vzdump Task Log 精準解析出的個別成功 VM（避免 1 台失敗連坐誤報其他成功 VM）
    for key_str, val in (snapshot.vzdump_log_success or {}).items():
        if ":" not in key_str or not isinstance(val, (list, tuple)) or len(val) < 2:
            continue
        nd, vid = key_str.split(":", 1)
        ts, st_name = int(val[0]), str(val[1] or "")
        k = (nd, vid)
        if ts > latest_vzdump.get(k, (0, ""))[0]:
            latest_vzdump[k] = (ts, st_name)

    items: list[BackupCoverageItem] = []
    exclude_kws = [k.upper() for k in settings.proxmox.backup_exclude_vm_keywords]
    for vm in snapshot.vms:
        if vm.template:
            continue
        is_excluded = any(kw in vm.name.upper() for kw in exclude_kws)
        vid_str = str(vm.vmid)
        # 主 Cluster VM 直接以 VMID 對應主 PBS；獨立單機僅當 PBS comment 名稱吻合時才關聯，避免同號 VMID 串台
        raw_pbs = latest_pbs.get(vid_str)
        if vm.is_standalone and raw_pbs is not None:
            comment = str(raw_pbs.get("comment") or "").strip().lower()
            pbs_rec = raw_pbs if (comment and comment == vm.name.strip().lower()) else None
        else:
            pbs_rec = raw_pbs
        vz_ts, vz_storage = latest_vzdump.get((vm.node, vid_str), (0, ""))

        source = "none"
        ds_name = ""
        last_ts = 0
        size_b = 0
        verify_state = "none"
        note = ""

        # 修正：vzdump 任務 endtime 通常比 PBS 快照 starttime 晚幾分鐘，
        # 若 PBS 快照在 vzdump 結束前 6 小時內，優先採用含完整大小/Verify/Datastore 的 PBS 紀錄！
        pbs_ts = int(pbs_rec.get("backup_time") or 0) if pbs_rec else 0
        if pbs_rec and pbs_ts > 0 and (vz_ts == 0 or pbs_ts >= vz_ts - 6 * 3600):
            source = "pbs"
            ds_name = str(pbs_rec.get("datastore") or "")
            last_ts = pbs_ts
            size_b = int(pbs_rec.get("size_bytes") or 0)
            verify_state = str(pbs_rec.get("verify_state") or "none")
        elif vz_ts > 0:
            source = "vzdump-job" if vz_storage else "vzdump"
            ds_name = vz_storage
            last_ts = vz_ts
            verify_state = "unknown"

        age_h: float | None = None
        last_at = ""
        rpo_status = "missing"
        if is_excluded and last_ts == 0:
            rpo_status = "ok"
            note = "已排除自我備份（例如 PBS 本身 VM，建議另外備份設定檔至外部 NAS）"
        elif last_ts > 0:
            age_h = round(max(0.0, (now_ts - last_ts) / 3600.0), 1)
            last_at = datetime.fromtimestamp(last_ts, tz=timezone.utc).isoformat(timespec="seconds")
            if verify_state == "failed":
                rpo_status = "critical"
                note = "最新備份檔 PBS Verify 驗證失敗！"
            elif age_h >= crit_h:
                rpo_status = "critical"
                note = f"已超過 {crit_h:g} 小時未完成備份"
            elif age_h >= warn_h:
                rpo_status = "warn"
                note = f"距離上次備份已達 {age_h} 小時"
            else:
                rpo_status = "ok"
                note = "RPO 達標"
        else:
            rpo_status = "missing"
            note = "未查到 PBS 或近期 vzdump 備份（疑似裸奔 VM）"

        items.append(
            BackupCoverageItem(
                vmid=vm.vmid,
                vm_name=vm.name,
                node=vm.node,
                vm_type=vm.vm_type,
                vm_status=vm.status,
                is_critical=vm.is_critical,
                source=source,
                datastore=ds_name,
                last_backup_time=last_ts,
                last_backup_at=last_at,
                age_hours=age_h,
                backup_size_bytes=size_b,
                verify_state=verify_state,
                rpo_status=rpo_status,
                note=note,
            )
        )

    # 依風險排序：missing/critical 在前
    order = {"missing": 0, "critical": 1, "warn": 2, "ok": 3}
    items.sort(key=lambda x: (order.get(x.rpo_status, 9), not x.is_critical, x.vmid))
    return items


def find_pbs_orphan_backups(snapshot: PollSnapshot) -> list[dict[str, Any]]:
    """找出 PBS 上存在、但目前主 Cluster 已無對應 VMID 的孤兒備份，或 size=0 的異常殘缺快照。"""
    existing_vmids = {str(vm.vmid) for vm in snapshot.vms if not vm.is_standalone}
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    for b in snapshot.pbs_raw_backups:
        bid = str(b.get("backup_id") or "")
        ds = str(b.get("datastore") or "")
        btime = int(b.get("backup_time") or 0)
        size_b = int(b.get("size_bytes") or 0)
        is_orphan = bool(bid and bid not in existing_vmids)
        is_zero = size_b == 0
        if not (is_orphan or is_zero):
            continue
        key = (ds, bid)
        rec = grouped.get(key)
        if rec is None:
            rec = {
                "datastore": ds,
                "backup_id": bid,
                "comment": str(b.get("comment") or ""),
                "snapshot_count": 0,
                "zero_size_count": 0,
                "latest_time": 0,
                "latest_at": "",
                "max_size_bytes": 0,
                "issue": "孤兒備份（PVE 已無此 VMID）" if is_orphan else "含 0 Bytes 異常殘缺快照",
            }
            grouped[key] = rec
        rec["snapshot_count"] += 1
        if is_zero:
            rec["zero_size_count"] += 1
        if size_b > rec["max_size_bytes"]:
            rec["max_size_bytes"] = size_b
        if btime > rec["latest_time"]:
            rec["latest_time"] = btime
            rec["latest_at"] = datetime.fromtimestamp(btime, tz=timezone.utc).isoformat(timespec="seconds")
        if b.get("comment") and not rec["comment"]:
            rec["comment"] = str(b.get("comment"))
    return sorted(grouped.values(), key=lambda x: (x["datastore"], x["backup_id"]))


def simulate_n_minus_1_failover(snapshot: PollSnapshot) -> list[dict[str, Any]]:
    """模擬主 Cluster 每台線上節點突然斷電時，剩餘主 Cluster 節點是否扛得住所有運行中 VM 的記憶體與 vCPU。"""
    online_nodes = [n for n in snapshot.nodes if n.status == "online" and not n.is_standalone]
    shared_storages = {st.storage for st in snapshot.storages if st.shared}
    results: list[dict[str, Any]] = []
    if not online_nodes:
        return results

    for failed in online_nodes:
        survivors = [n for n in online_nodes if n.name != failed.name]
        affected_vms = [
            vm for vm in snapshot.vms if not vm.template and vm.status == "running" and vm.node == failed.name
        ]
        # 需轉移的記憶體採用 max(已用, 分配的 85%) 保守估算，避免剛開機低佔用造成誤判
        migrating_ram = sum(max(vm.mem_used_bytes, int(vm.mem_max_bytes * 0.85)) for vm in affected_vms)
        migrating_vcpus = sum(vm.cpus for vm in affected_vms)

        def _has_local_iso(mounted: str) -> bool:
            if not mounted:
                return False
            for part in mounted.split(","):
                segs = part.strip().split(":", 2)
                if len(segs) >= 2 and segs[1] not in shared_storages:
                    return True
            return False

        blocking_vms = [
            f"{vm.vmid}-{vm.name}"
            for vm in affected_vms
            if _has_local_iso(vm.mounted_iso) or vm.local_disks
        ]

        if not survivors:
            results.append(
                {
                    "failed_node": failed.name,
                    "survivor_nodes": [],
                    "affected_vm_count": len(affected_vms),
                    "migrating_ram_bytes": migrating_ram,
                    "migrating_vcpus": migrating_vcpus,
                    "post_ram_pct": 100.0,
                    "post_vcpu_ratio": 0.0,
                    "quorum_survives": False,
                    "blocking_vms": blocking_vms,
                    "status": "critical",
                    "summary": "僅剩單節點，無任何備援主機可承接容災！",
                }
            )
            continue

        surv_total_ram = sum(n.mem_total_bytes for n in survivors)
        surv_used_ram = sum(n.mem_used_bytes for n in survivors)
        surv_total_cores = sum(n.cpu_cores for n in survivors)
        surv_alloc_vcpus = sum(n.allocated_vcpus for n in survivors)

        post_ram_pct = round((surv_used_ram + migrating_ram) / surv_total_ram * 100.0, 1) if surv_total_ram > 0 else 100.0
        post_vcpu_ratio = round((surv_alloc_vcpus + migrating_vcpus) / surv_total_cores, 2) if surv_total_cores > 0 else 0.0

        # Quorum 法定票數：僅計主 Cluster 總節點 N（不含獨立單機）
        cluster_nodes_cnt = sum(1 for n in snapshot.nodes if not n.is_standalone)
        total_cluster_nodes = max(cluster_nodes_cnt, snapshot.cluster.nodes_total)
        quorum_survives = (len(survivors) * 2) > total_cluster_nodes

        if not quorum_survives:
            if post_ram_pct >= 95.0:
                status = "critical"
                summary = (
                    f"剩餘節點記憶體嚴重不足（接手後將達 {post_ram_pct}%，單機扛不住全部 VM），"
                    f"且目前僅 {total_cluster_nodes} 節點斷 1 台亦將失去 Quorum（建議月底擴充第 3 台節點）"
                )
            else:
                status = "warning"
                summary = (
                    f"實體資源可承接（接手後 RAM {post_ram_pct}%），但目前僅 {total_cluster_nodes} 節點，"
                    "斷線 1 台將失去 Quorum 無法自動觸發 HA（建議月底第 3 台上線或暫加 QDevice）"
                )
        elif post_ram_pct >= 95.0:
            status = "critical"
            summary = f"剩餘節點記憶體不足（接手後將達 {post_ram_pct}%，恐觸發 OOM Killer）"
        elif post_ram_pct >= 85.0 or blocking_vms:
            status = "warning"
            extra = f"；另有 {len(blocking_vms)} 台 VM 掛載本地 ISO/磁碟恐影響遷移" if blocking_vms else ""
            summary = f"可承接但記憶體偏緊（接手後 RAM {post_ram_pct}%）{extra}"
        else:
            status = "ok"
            summary = f"N-1 容災充裕：剩餘 {len(survivors)} 台節點接手後 RAM 僅 {post_ram_pct}%、vCPU {post_vcpu_ratio}x"

        results.append(
            {
                "failed_node": failed.name,
                "survivor_nodes": [n.name for n in survivors],
                "affected_vm_count": len(affected_vms),
                "migrating_ram_bytes": migrating_ram,
                "migrating_vcpus": migrating_vcpus,
                "post_ram_pct": post_ram_pct,
                "post_vcpu_ratio": post_vcpu_ratio,
                "quorum_survives": quorum_survives,
                "blocking_vms": blocking_vms,
                "status": status,
                "summary": summary,
            }
        )

    return results


def evaluate_cluster_readiness(snapshot: PollSnapshot, settings: AppSettings) -> list[dict[str, Any]]:
    """針對主 Cluster 2->3 節點擴充與 HA 穩定性做檢核（自動排除獨立單機節點）。"""
    checks: list[dict[str, Any]] = []
    online_nodes = [n for n in snapshot.nodes if n.status == "online" and not n.is_standalone]
    c = snapshot.cluster

    # 1. 節點數與 Quorum
    if c.nodes_online >= settings.proxmox.expected_nodes and c.nodes_online >= 3 and c.quorate:
        checks.append({
            "item": "Cluster 節點數與 Quorum 仲裁",
            "status": "ok",
            "detail": f"目前 {c.nodes_online}/{settings.proxmox.expected_nodes} 台在線且 Quorum 正常，具備 N-1 自動 HA 容錯能力。",
        })
    elif c.nodes_online == 2:
        checks.append({
            "item": "Cluster 節點數與 Quorum 仲裁",
            "status": "warning",
            "detail": f"目前為雙節點（目標 {settings.proxmox.expected_nodes} 台）；月底第 3 台加入前，單機斷線將喪失 Quorum，切勿在 2 節點狀態誤啟無 QDevice 的自動 Fencing。",
        })
    else:
        checks.append({
            "item": "Cluster 節點數與 Quorum 仲裁",
            "status": "critical",
            "detail": f"在線節點 {c.nodes_online}/{c.nodes_total}，Quorum={'正常' if c.quorate else '遺失'}。",
        })

    # 2. PVE / Kernel 版本一致性
    pve_versions = {n.pve_version for n in online_nodes if n.pve_version}
    kernels = {n.kernel_version for n in online_nodes if n.kernel_version}
    if len(pve_versions) <= 1 and len(kernels) <= 1:
        ver_text = next(iter(pve_versions), "未知")
        checks.append({
            "item": "PVE 與 Kernel 版本一致性",
            "status": "ok",
            "detail": f"所有在線節點版本一致（{ver_text}）。月底加入第 3 台前請先更新至同版。",
        })
    else:
        checks.append({
            "item": "PVE 與 Kernel 版本一致性",
            "status": "warning",
            "detail": f"偵測到節點版本不一致：PVE={list(pve_versions)}，Kernel={list(kernels)}，恐影響 Live Migration。",
        })

    # 3. 共享儲存掛載一致性（iSCSI / NFS / PBS）
    shared_map: dict[str, set[str]] = {}
    for st in snapshot.storages:
        if st.shared and st.active:
            shared_map.setdefault(st.storage, set()).add(st.node)
    online_names = {n.name for n in online_nodes}
    inconsistent = [s for s, ns in shared_map.items() if ns != online_names]
    if not shared_map:
        checks.append({
            "item": "共享儲存掛載一致性 (iSCSI/NFS/PBS)",
            "status": "warning",
            "detail": "尚未偵測到標記為 Shared 的共享儲存，無法進行線上遷移與 HA。",
        })
    elif not inconsistent:
        checks.append({
            "item": "共享儲存掛載一致性 (iSCSI/NFS/PBS)",
            "status": "ok",
            "detail": f"共享儲存 {', '.join(sorted(shared_map.keys()))} 已於全部 {len(online_names)} 台節點正常掛載。",
        })
    else:
        checks.append({
            "item": "共享儲存掛載一致性 (iSCSI/NFS/PBS)",
            "status": "critical",
            "detail": f"以下共享儲存未在全部節點可用：{', '.join(inconsistent)}，HA 切換將失敗！",
        })

    # 4. NTP 時間同步
    ntp_known = [n for n in online_nodes if n.ntp_synced is not None]
    if not ntp_known:
        checks.append({
            "item": "節點 NTP 時間同步",
            "status": "info",
            "detail": "需啟用 SSH 唯讀採集以驗證 chrony/NTP 同步狀態與毫秒偏移。",
        })
    else:
        bad_ntp = [
            n.name
            for n in ntp_known
            if not n.ntp_synced
            or (n.ntp_offset_seconds is not None and abs(n.ntp_offset_seconds) > settings.alerts.ntp_offset_warn_seconds)
        ]
        if not bad_ntp:
            max_off = max((abs(n.ntp_offset_seconds or 0.0) for n in ntp_known), default=0.0)
            checks.append({
                "item": "節點 NTP 時間同步",
                "status": "ok",
                "detail": f"全部節點已同步，最大偏移 {max_off * 1000:.1f} ms。",
            })
        else:
            checks.append({
                "item": "節點 NTP 時間同步",
                "status": "critical",
                "detail": f"節點 {', '.join(bad_ntp)} NTP 未同步或偏移過大，將影響 Cluster Corosync 與 AD/DB 驗證！",
            })

    # 5. Corosync 雙網卡冗餘
    coro_nodes = [n for n in online_nodes if n.corosync_links]
    if not coro_nodes:
        checks.append({
            "item": "Corosync Cluster 網路冗餘",
            "status": "info",
            "detail": "啟用 SSH 唯讀採集後可檢查 Corosync Link 0/1 雙鏈路狀態。",
        })
    else:
        single_link = [n.name for n in coro_nodes if len(n.corosync_links) < 2]
        broken_link = [
            n.name for n in coro_nodes if any(not lnk.get("connected", True) for lnk in n.corosync_links)
        ]
        if broken_link:
            checks.append({
                "item": "Corosync Cluster 網路冗餘",
                "status": "critical",
                "detail": f"節點 {', '.join(broken_link)} 有 Corosync Link 斷線！",
            })
        elif single_link:
            checks.append({
                "item": "Corosync Cluster 網路冗餘",
                "status": "warning",
                "detail": f"節點 {', '.join(single_link)} 僅設定 1 條 Corosync Link，建議規劃獨立備援 Ring 避免與 iSCSI 搶頻寬。",
            })
        else:
            checks.append({
                "item": "Corosync Cluster 網路冗餘",
                "status": "ok",
                "detail": "所有節點皆具備雙 Corosync Link 且全數連線正常。",
            })

    # 6. VM Live Migration 阻礙項（僅檢查主 Cluster 內運行中 VM，排除獨立單機）
    mig_blockers = [
        f"{vm.vmid}-{vm.name}"
        for vm in snapshot.vms
        if not vm.template and not vm.is_standalone and vm.status == "running" and (vm.mounted_iso or vm.local_disks or vm.cpu_type.lower().startswith("host"))
    ]
    if not mig_blockers:
        checks.append({
            "item": "VM 線上遷移 (Live Migration) 就緒度",
            "status": "ok",
            "detail": "所有運行中 VM 皆無掛載本地 ISO、無本地磁碟鎖定且 CPU Type 相容。",
        })
    else:
        checks.append({
            "item": "VM 線上遷移 (Live Migration) 就緒度",
            "status": "warning",
            "detail": f"以下 {len(mig_blockers)} 台 VM 存在遷移風險（掛載 ISO / 本地磁碟 / host CPU）：{', '.join(mig_blockers)}。",
        })

    # 7. PBS 寄宿於 Cluster 內部 VM 檢查
    pbs_vms = [vm for vm in snapshot.vms if not vm.template and "PBS" in vm.name.upper()]
    if pbs_vms:
        pv = pbs_vms[0]
        checks.append({
            "item": "PBS 備份主機架構風險檢查",
            "status": "warning" if not pv.ha_state else "info",
            "detail": (
                f"偵測到 PBS 以 VM 形式執行於 {pv.node}（VM {pv.vmid} {pv.name}）；"
                "請勿將其納入自我備份，並確保底層 Datastore 位於獨立 NAS/共享儲存，月底 3 節點完成後建議將其加入 HA。"
            ),
        })

    return checks


def evaluate_alerts(
    snapshot: PollSnapshot,
    settings: AppSettings,
    muted_map: dict[str, dict[str, str]],
) -> list[AlertItem]:
    """評估所有維度的維運告警，回傳依嚴重度排序的告警清單。"""
    alerts: list[AlertItem] = []
    th = settings.alerts
    c = snapshot.cluster

    def add(
        alert_key: str,
        severity: str,
        category: str,
        target: str,
        title: str,
        message: str,
        recommendation: str = "",
        value: float | None = None,
        threshold: float | None = None,
    ) -> None:
        m_info = muted_map.get(alert_key)
        alerts.append(
            AlertItem(
                alert_key=alert_key,
                severity=severity,
                category=category,
                target=target,
                title=title,
                message=message,
                recommendation=recommendation,
                value=value,
                threshold=threshold,
                muted=m_info is not None,
                mute_reason=m_info.get("reason", "") if m_info else "",
            )
        )

    # 1. 採集器與 Cluster 層級
    if snapshot.collector_status == "error":
        add(
            "collector:pve_api",
            "critical",
            "cluster",
            c.cluster_name or "PVE",
            "Proxmox API 連線失敗",
            "；".join(snapshot.error_messages) or "無法連線至任何 PVE API 端點",
            "請確認 PVE 節點網路連通性、Port 8006 與 API Token 權限。",
        )
    if not c.quorate and c.nodes_total > 0:
        add(
            "cluster:quorum_lost",
            "critical",
            "cluster",
            c.cluster_name,
            "Cluster 喪失 Quorum 法定票數",
            f"目前在線節點 {c.nodes_online}/{c.nodes_total}，Cluster 進入唯讀保護狀態，無法啟動或遷移 VM！",
            "立即檢查離線節點與 Corosync 網路連線。",
        )
    if c.is_two_node_risk:
        add(
            "cluster:two_node_quorum_risk",
            "warning",
            "cluster",
            c.cluster_name,
            "雙節點 Cluster 尚無第 3 票仲裁（預計月底擴充）",
            f"目前僅 {c.nodes_online} 台節點（目標 {c.expected_nodes} 台），任一台斷線將失去 Quorum。",
            "月底第 3 台節點加入後即可解除；期間若暫時需要仲裁可於 PBS 或監控主機加裝 corosync-qnetd。",
        )

    # 2. Node 節點層級
    for n in snapshot.nodes:
        if n.status != "online":
            add(
                f"node:{n.name}:offline",
                "critical",
                "node",
                n.name,
                f"節點 {n.name} 離線",
                f"節點目前狀態為 {n.status}，請確認主機電源、IPMI/iDRAC 與管理網路。",
                "登入伺服器 IPMI 檢查硬體與開機畫面，確認 HA VM 是否正常轉移。",
            )
            continue

        if n.cpu_usage_pct >= th.node_cpu_crit_pct:
            add(
                f"node:{n.name}:cpu",
                "critical",
                "node",
                n.name,
                f"節點 {n.name} CPU 嚴重過載 ({n.cpu_usage_pct:.1f}%)",
                f"CPU 使用率達 {n.cpu_usage_pct:.1f}%，Load 1m={n.load_1m}。",
                "檢視 Top 資源排行，將高負載 VM 線上遷移至其他節點平衡負載。",
                n.cpu_usage_pct,
                th.node_cpu_crit_pct,
            )
        elif n.cpu_usage_pct >= th.node_cpu_warn_pct:
            add(
                f"node:{n.name}:cpu",
                "warning",
                "node",
                n.name,
                f"節點 {n.name} CPU 偏高 ({n.cpu_usage_pct:.1f}%)",
                f"CPU 使用率達 {n.cpu_usage_pct:.1f}%，Load 1m={n.load_1m}。",
                "留意高耗能 VM 趨勢，必要時調整 vCPU 配置或分散節點。",
                n.cpu_usage_pct,
                th.node_cpu_warn_pct,
            )

        if n.iowait_pct >= th.node_iowait_crit_pct:
            add(
                f"node:{n.name}:iowait",
                "critical",
                "node",
                n.name,
                f"節點 {n.name} 磁碟 I/O Wait 嚴重飆高 ({n.iowait_pct:.1f}%)",
                f"iowait 達 {n.iowait_pct:.1f}%（門檻 {th.node_iowait_crit_pct:g}%），底層 iSCSI/NFS 儲存正在卡頓，DB/AP VM 可能已出現明顯延遲！",
                "立即檢查 SA3400D iSCSI 10G 頻寬、Multipath 路徑狀態與高 Disk Write VM。",
                n.iowait_pct,
                th.node_iowait_crit_pct,
            )
        elif n.iowait_pct >= th.node_iowait_warn_pct:
            add(
                f"node:{n.name}:iowait",
                "warning",
                "node",
                n.name,
                f"節點 {n.name} 磁碟 I/O Wait 偏高 ({n.iowait_pct:.1f}%)",
                f"iowait 達 {n.iowait_pct:.1f}%（門檻 {th.node_iowait_warn_pct:g}%），請注意儲存 I/O 排隊延遲。",
                "檢查是否正在執行 PBS 備份、SQL 批次寫入，或有 VM 遺留過久快照導致寫入放大。",
                n.iowait_pct,
                th.node_iowait_warn_pct,
            )

        if n.mem_usage_pct >= th.node_ram_crit_pct:
            add(
                f"node:{n.name}:ram",
                "critical",
                "node",
                n.name,
                f"節點 {n.name} 實體記憶體瀕臨耗盡 ({n.mem_usage_pct:.1f}%)",
                f"實體記憶體已使用 {n.mem_usage_pct:.1f}%，極高風險觸發 Linux OOM Killer 強制中止 VM！",
                "立即遷移部分 VM 至其他節點，或檢討非關鍵 VM 的記憶體配置。",
                n.mem_usage_pct,
                th.node_ram_crit_pct,
            )
        elif n.mem_usage_pct >= th.node_ram_warn_pct:
            add(
                f"node:{n.name}:ram",
                "warning",
                "node",
                n.name,
                f"節點 {n.name} 記憶體使用率偏高 ({n.mem_usage_pct:.1f}%)",
                f"實體記憶體已使用 {n.mem_usage_pct:.1f}%。",
                "檢視 N-1 容災試算，保留足夠餘裕給第 3 節點加入或節點維護遷移。",
                n.mem_usage_pct,
                th.node_ram_warn_pct,
            )

        if n.swap_usage_pct >= th.node_swap_warn_pct:
            add(
                f"node:{n.name}:swap",
                "warning",
                "node",
                n.name,
                f"節點 {n.name} 開始大量使用 Swap ({n.swap_usage_pct:.1f}%)",
                f"Swap 使用率達 {n.swap_usage_pct:.1f}%，會造成 VM 效能劇烈下降。",
                "檢查是否記憶體超配過高，建議將 vm.swappiness 調整為 1~10 並平衡 VM 負載。",
                n.swap_usage_pct,
                th.node_swap_warn_pct,
            )

        if n.oom_kills_24h > 0:
            add(
                f"node:{n.name}:oom",
                "critical",
                "node",
                n.name,
                f"節點 {n.name} 過去 24 小時觸發 OOM Killer ({n.oom_kills_24h} 次)",
                f"核心日誌出現記憶體不足強殺事件：{n.oom_messages[-1] if n.oom_messages else ''}",
                "立刻核對是否有 VM 異常當機，並降低該節點記憶體總配額。",
                float(n.oom_kills_24h),
                0.0,
            )

        if n.cert_days_remaining is not None and n.cert_days_remaining <= th.cert_expire_warn_days:
            sev = "critical" if n.cert_days_remaining <= 7 else "warning"
            add(
                f"node:{n.name}:cert",
                sev,
                "cert",
                n.name,
                f"節點 {n.name} TLS 憑證將於 {n.cert_days_remaining} 天後到期",
                f"憑證到期日為 {n.cert_not_after}，過期後可能影響 Web UI、API 與 PBS 連線。",
                "請於維護時段更新憑證（或執行 pvecm updatecerts / ACME 續簽）。",
                float(n.cert_days_remaining),
                float(th.cert_expire_warn_days),
            )

        if n.ntp_synced is False or (
            n.ntp_offset_seconds is not None and abs(n.ntp_offset_seconds) > th.ntp_offset_warn_seconds
        ):
            add(
                f"node:{n.name}:ntp",
                "critical",
                "node",
                n.name,
                f"節點 {n.name} NTP 時間同步異常",
                f"NTP synced={n.ntp_synced}，偏移量={n.ntp_offset_seconds}s。",
                "確認 chrony 服務狀態與公司內部 NTP 伺服器連線。",
            )

    # 3. 儲存池（去重共享儲存，並略過設定排除的遷移類型如 esxi）
    ignored_types = {t.lower() for t in settings.proxmox.ignore_storage_types}
    seen_shared: set[str] = set()
    for st in snapshot.storages:
        if st.storage_type.lower() in ignored_types:
            continue
        if not st.active:
            add(
                f"storage:{st.node}:{st.storage}:down",
                "critical",
                "storage",
                f"{st.node}/{st.storage}",
                f"儲存池 {st.storage} 在 {st.node} 離線不可用",
                f"儲存類型 {st.storage_type} 狀態為 {st.status}。",
                "立即檢查 iSCSI/NFS 網路連線與 NAS 服務狀態。",
            )
            continue

        # Raw iSCSI target (plugintype=iscsi) 容量通常為 0，實際使用率由上層 LVM (vg-iscsi / sas-ssd) 計算
        if st.total_bytes <= 0:
            continue

        if st.shared:
            if st.storage in seen_shared:
                continue
            seen_shared.add(st.storage)
            target_label = f"Shared/{st.storage}"
            key_prefix = f"storage:shared:{st.storage}"
        else:
            target_label = f"{st.node}/{st.storage}"
            key_prefix = f"storage:{st.node}:{st.storage}"

        eta_txt = f"（依近期增長預估約 {st.days_to_full_90} 天達 90%）" if st.days_to_full_90 is not None else ""
        if st.usage_pct >= th.storage_crit_pct:
            add(
                f"{key_prefix}:usage",
                "critical",
                "storage",
                target_label,
                f"儲存池 {target_label} 空間嚴重不足 ({st.usage_pct:.1f}%)",
                f"已達 {st.usage_pct:.1f}%（門檻 {th.storage_crit_pct:g}%）{eta_txt}，寫滿會造成所有 VM 暫停 I/O！",
                "立即清理遺忘快照、無用 ISO 或於 SA3400D 擴充 LUN 容量。",
                st.usage_pct,
                th.storage_crit_pct,
            )
        elif st.usage_pct >= th.storage_warn_pct:
            add(
                f"{key_prefix}:usage",
                "warning",
                "storage",
                target_label,
                f"儲存池 {target_label} 空間偏高 ({st.usage_pct:.1f}%)",
                f"已達 {st.usage_pct:.1f}%（門檻 {th.storage_warn_pct:g}%）{eta_txt}。",
                "檢視遺忘快照並規劃擴容，確認 VM 磁碟已啟用 discard=on 回收空間。",
                st.usage_pct,
                th.storage_warn_pct,
            )

    # 4. iSCSI Multipath 路徑健康
    for lun in snapshot.multipath_luns:
        if lun.status == "critical":
            add(
                f"iscsi:{lun.node}:{lun.alias}:down",
                "critical",
                "iscsi",
                f"{lun.node}/{lun.alias}",
                f"iSCSI Multipath {lun.alias} 全部路徑中斷！",
                f"節點 {lun.node} LUN {lun.wwid} Active 路徑 = 0/{lun.total_paths}！",
                "緊急檢查 10G iSCSI Switch、光纖模組與 SA3400D 雙控狀態！",
                0.0,
                float(settings.ssh.expected_multipath_paths),
            )
        elif lun.status == "degraded":
            add(
                f"iscsi:{lun.node}:{lun.alias}:degraded",
                "warning",
                "iscsi",
                f"{lun.node}/{lun.alias}",
                f"iSCSI Multipath {lun.alias} 路徑降級 ({lun.active_paths}/{lun.total_paths} 可用)",
                f"節點 {lun.node} 偵測到 {lun.failed_paths} 條 iSCSI 路徑故障（預期至少 {settings.ssh.expected_multipath_paths} 條健康）。",
                "趁仍有冗餘路徑在線時，儘速排查故障網卡、10G SFP+ 線材或 NAS 單側控制器連接埠。",
                float(lun.active_paths),
                float(lun.total_paths),
            )

    # 5. LVM-Thin Metadata（最經典隱藏炸彈）
    for pool in snapshot.lvm_thin_pools:
        if pool.metadata_pct >= th.lvm_thin_meta_crit_pct:
            add(
                f"lvmthin:{pool.node}:{pool.vg_name}/{pool.lv_name}:meta",
                "critical",
                "storage",
                f"{pool.node}/{pool.vg_name}/{pool.lv_name}",
                f"LVM-Thin Metadata 瀕臨爆滿 ({pool.metadata_pct:.1f}%)",
                f"Data={pool.data_pct:.1f}%、Metadata={pool.metadata_pct:.1f}%；Metadata 一旦 100% 整座 Thin Pool 會鎖死成唯讀！",
                "立即於維護窗口執行 lvextend --poolmetadatasize 擴充 Metadata 空間並清理多餘快照。",
                pool.metadata_pct,
                th.lvm_thin_meta_crit_pct,
            )
        elif pool.metadata_pct >= th.lvm_thin_meta_warn_pct:
            add(
                f"lvmthin:{pool.node}:{pool.vg_name}/{pool.lv_name}:meta",
                "warning",
                "storage",
                f"{pool.node}/{pool.vg_name}/{pool.lv_name}",
                f"LVM-Thin Metadata 偏高 ({pool.metadata_pct:.1f}%)",
                f"Data={pool.data_pct:.1f}%、Metadata={pool.metadata_pct:.1f}%（門檻 {th.lvm_thin_meta_warn_pct:g}%）。",
                "檢查是否累積過多快照，必要時預先擴充 Thin Pool Metadata。",
                pool.metadata_pct,
                th.lvm_thin_meta_warn_pct,
            )

    # 6. NFS 掛載健康與延遲
    for nfs in snapshot.nfs_mounts:
        if not nfs.responsive:
            add(
                f"nfs:{nfs.node}:{nfs.mountpoint}:hang",
                "critical",
                "nfs",
                f"{nfs.node}:{nfs.mountpoint}",
                f"NFS 掛載點無回應 / Stale ({nfs.mountpoint})",
                f"來源 {nfs.source} 探測逾時或發生 Stale File Handle（{nfs.error}）。",
                "立即檢查 NAS NFS 服務與內網連線，避免 PVE pvestatd 進程卡死。",
            )
        elif nfs.latency_ms >= th.nfs_latency_crit_ms:
            add(
                f"nfs:{nfs.node}:{nfs.mountpoint}:latency",
                "critical",
                "nfs",
                f"{nfs.node}:{nfs.mountpoint}",
                f"NFS 回應延遲嚴重過高 ({nfs.latency_ms:.0f} ms)",
                f"節點 {nfs.node} 存取 {nfs.mountpoint} 延遲達 {nfs.latency_ms:.0f} ms。",
                "檢查 NAS I/O 負載與網路封包遺失／重傳狀況。",
                nfs.latency_ms,
                th.nfs_latency_crit_ms,
            )
        elif nfs.latency_ms >= th.nfs_latency_warn_ms:
            add(
                f"nfs:{nfs.node}:{nfs.mountpoint}:latency",
                "warning",
                "nfs",
                f"{nfs.node}:{nfs.mountpoint}",
                f"NFS 回應延遲偏高 ({nfs.latency_ms:.0f} ms)",
                f"節點 {nfs.node} 存取 {nfs.mountpoint} 延遲達 {nfs.latency_ms:.0f} ms。",
                "觀察是否與大型備份或檔案傳輸重疊。",
                nfs.latency_ms,
                th.nfs_latency_warn_ms,
            )

    # 7. 實體磁碟 SMART & SSD Wearout
    for d in snapshot.disks:
        if d.health.upper() not in ("PASSED", "OK", "UNKNOWN", ""):
            add(
                f"disk:{d.node}:{d.devpath}:smart",
                "critical",
                "hardware",
                f"{d.node}:{d.devpath}",
                f"實體磁碟 SMART 異常 ({d.health})",
                f"{d.model} (S/N: {d.serial}) 健康狀態回報 {d.health}。",
                "儘速備料安排更換實體硬碟並確認 RAID / ZFS 冗餘狀態。",
            )
        if d.wearout_pct is not None:
            if d.wearout_pct >= th.ssd_wearout_crit_pct:
                add(
                    f"disk:{d.node}:{d.devpath}:wearout",
                    "critical",
                    "hardware",
                    f"{d.node}:{d.devpath}",
                    f"SSD 磨損度嚴重偏高 ({d.wearout_pct:.0f}%)",
                    f"{d.model} ({d.used_by}) 已磨損 {d.wearout_pct:.0f}%，接近寫入壽命上限。",
                    "儘速排程更換該顆企業級 SSD，避免系統碟或快取碟無預警損毀。",
                    d.wearout_pct,
                    th.ssd_wearout_crit_pct,
                )
            elif d.wearout_pct >= th.ssd_wearout_warn_pct:
                add(
                    f"disk:{d.node}:{d.devpath}:wearout",
                    "warning",
                    "hardware",
                    f"{d.node}:{d.devpath}",
                    f"SSD 磨損度達預警 ({d.wearout_pct:.0f}%)",
                    f"{d.model} ({d.used_by}) 已磨損 {d.wearout_pct:.0f}%。",
                    "納入硬體備品採購清單並持續觀察月增長率。",
                    d.wearout_pct,
                    th.ssd_wearout_warn_pct,
                )

    # 8. PBS 狀態與 Verify 異常
    if snapshot.pbs_enabled:
        if snapshot.pbs_status == "error":
            add(
                "pbs:connection",
                "critical",
                "pbs",
                settings.pbs.name,
                "PBS 備份伺服器 API 連線失敗",
                snapshot.pbs_error or "無法連線至 PBS REST API。",
                "請確認 PBS 主機開機狀態、Port 8007 與 Audit API Token。",
            )
        for ds in snapshot.pbs_datastores:
            if ds.verify_failed_count > 0:
                add(
                    f"pbs:{ds.name}:verify",
                    "critical",
                    "pbs",
                    f"PBS/{ds.name}",
                    f"PBS Datastore {ds.name} 有 {ds.verify_failed_count} 筆備份檔驗證損壞！",
                    "Verify 檢查發現損壞 Chunk，可能無法正常還原！",
                    "立即登入 PBS 檢查硬碟陣列與 Verify Job 日誌，並對受影響 VM 補跑完整備份。",
                    float(ds.verify_failed_count),
                    0.0,
                )
            elif ds.snapshot_count > 0 and ds.verify_ok_count == 0:
                add(
                    f"pbs:{ds.name}:no_verify_job",
                    "info",
                    "pbs",
                    f"PBS/{ds.name}",
                    f"PBS Datastore {ds.name} 全部 {ds.snapshot_count} 筆備份尚未執行過 Verify 驗證",
                    "目前未偵測到任何已通過 Verify 的備份快照，無法提早發現磁碟靜默位元損壞。",
                    "建議至 PBS 左側 Datastore > Verify Jobs 建立每週自動驗證排程。",
                )
            if ds.usage_pct >= th.storage_crit_pct:
                add(
                    f"pbs:{ds.name}:usage",
                    "critical",
                    "pbs",
                    f"PBS/{ds.name}",
                    f"PBS Datastore {ds.name} 空間即將寫滿 ({ds.usage_pct:.1f}%)",
                    f"已使用 {ds.usage_pct:.1f}%（Dedup {ds.dedup_ratio or '-'}x）。",
                    "檢查 Prune 保留策略與 Garbage Collection 排程是否正常回收空間。",
                    ds.usage_pct,
                    th.storage_crit_pct,
                )
            elif ds.usage_pct >= th.storage_warn_pct:
                add(
                    f"pbs:{ds.name}:usage",
                    "warning",
                    "pbs",
                    f"PBS/{ds.name}",
                    f"PBS Datastore {ds.name} 空間偏高 ({ds.usage_pct:.1f}%)",
                    f"已使用 {ds.usage_pct:.1f}%（Dedup {ds.dedup_ratio or '-'}x）。",
                    "確認 Prune / GC 排程並評估備份儲存擴充。",
                    ds.usage_pct,
                    th.storage_warn_pct,
                )

    # 9. 備份 RPO 與裸奔 VM 稽核（key 含 node 防止主 Cluster 與獨立單機同 VMID 撞號）
    for b in snapshot.backup_coverage:
        if b.vm_status != "running":
            continue
        b_key_prefix = f"backup:{b.node}:{b.vmid}"
        b_target = f"{b.node}/{b.vmid}-{b.vm_name}"
        if b.rpo_status == "missing":
            sev = "critical" if b.is_critical else "warning"
            add(
                f"{b_key_prefix}:missing",
                sev,
                "backup",
                b_target,
                f"執行中 VM {b.vmid} ({b.vm_name} @ {b.node}) 尚未納入備份！",
                b.note,
                "請將該 VM 加入 Datacenter > Backup 排程（建議備份至 PBS 並啟用 Verify）。",
            )
        elif b.rpo_status == "critical":
            add(
                f"{b_key_prefix}:rpo",
                "critical",
                "backup",
                b_target,
                f"VM {b.vmid} ({b.vm_name} @ {b.node}) 備份 RPO 嚴重逾時",
                b.note,
                "檢視該 VM 的 vzdump 失敗日誌或 PBS 連線狀況，儘速手動補備份。",
                b.age_hours,
                th.backup_rpo_crit_hours,
            )
        elif b.rpo_status == "warn":
            add(
                f"{b_key_prefix}:rpo",
                "warning",
                "backup",
                b_target,
                f"VM {b.vmid} ({b.vm_name} @ {b.node}) 備份超過 {th.backup_rpo_warn_hours:g} 小時未更新",
                b.note,
                "確認昨晚排程備份是否因 guest-agent 逾時或維護而略過。",
                b.age_hours,
                th.backup_rpo_warn_hours,
            )

    # 10. 遺忘快照稽核
    for vm in snapshot.vms:
        for s in vm.snapshots:
            if s.age_days >= th.snapshot_max_age_days:
                sev = "warning" if s.age_days < th.snapshot_max_age_days * 3 else "critical"
                add(
                    f"snapshot:{vm.vmid}:{s.name}",
                    sev,
                    "snapshot",
                    f"{vm.vmid}-{vm.name}",
                    f"遺忘快照：{vm.vmid} ({vm.name}) 快照「{s.name}」已留存 {s.age_days:.0f} 天",
                    f"建立於 {s.created_at}（門檻 {th.snapshot_max_age_days} 天）。長期保留快照會膨脹 iSCSI/Thin 空間並拖慢 DB 寫入 IOPS！",
                    "確認無須回溯後，於 PVE 介面刪除該舊快照（快照不是正式備份，請改以 PBS 保留歷史版本）。",
                    s.age_days,
                    float(th.snapshot_max_age_days),
                )

    # 11. 近期 24h 內失敗的 Cluster Task（例如備份失敗）
    now_ts = int(time.time())
    for t in snapshot.tasks:
        if t.is_error and t.starttime >= now_ts - 86400:
            add(
                f"task:{t.upid}",
                "warning",
                "cluster",
                f"{t.node}/{t.task_type}/{t.vmid or '-'}",
                f"24h 內任務失敗：{t.task_type} (VM {t.vmid or '-'})",
                t.status,
                "開啟 PVE Task History 檢視完整錯誤輸出；若為 guest-fsfreeze timeout 請確認 VM 內 QEMU Guest Agent 服務。",
            )

    # 12. 運行中 VM 記憶體回報 0%（缺少 VirtIO Balloon Driver / Guest Agent）
    for vm in snapshot.vms:
        if not vm.template and vm.vm_type == "qemu" and vm.status == "running" and vm.mem_max_bytes > 0 and vm.mem_usage_pct <= 0.01:
            add(
                f"vm:{vm.vmid}:zero_mem_report",
                "warning",
                "vm",
                f"{vm.vmid}-{vm.name}",
                f"VM {vm.vmid} ({vm.name}) 記憶體使用率回報為 0%",
                "PVE 無法讀取該 VM 的實際記憶體佔用，常見原因為未安裝 VirtIO Balloon Driver 或未啟用 qemu-guest-agent。",
                "請確認 VM 內已安裝 virtio-win-guest-tools（Windows）或 qemu-guest-agent（Linux）並於 PVE 選項啟用 QEMU Guest Agent。",
            )

    # 13. N-1 容災記憶體不足警告
    for sim in snapshot.failover_simulation:
        if sim["status"] == "critical" and sim["quorum_survives"]:
            add(
                f"failover:{sim['failed_node']}:ram",
                "critical",
                "cluster",
                sim["failed_node"],
                f"N-1 容災風險：{sim['failed_node']} 若斷線，剩餘節點記憶體不足",
                sim["summary"],
                "請重新分配 VM 或等月底第 3 台節點加入以確保完整 N-1 容錯。",
                float(sim["post_ram_pct"]),
                95.0,
            )

    sev_rank = {"critical": 0, "warning": 1, "info": 2}
    alerts.sort(key=lambda a: (a.muted, sev_rank.get(a.severity, 9), a.category, a.target))
    return alerts
