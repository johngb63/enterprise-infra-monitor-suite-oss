"""上線前唯讀探測工具：驗證 PVE API Token、PBS API Token 與 SSH 唯讀指令權限。

全程唯讀，不會異動任何 Proxmox / PBS / 儲存設定。
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.collectors.pbs_collector import PbsCollector
from app.collectors.pve_collector import ProxmoxApiCollector, merge_extra_snapshot
from app.collectors.ssh_collector import ProxmoxSshCollector
from app.config import ProxmoxConfig, load_config


async def run_probe(config_path: str | None) -> int:
    settings = load_config(config_path)
    print(f"=== Proxmox VE 上線前唯讀探測 ({settings.proxmox.cluster_name}) ===")

    # 1. 探測 PVE REST API（含額外獨立單機節點）
    print("\n[1/3] 測試 Proxmox VE REST API...")
    pve = ProxmoxApiCollector(settings.proxmox)
    snap = await pve.collect()
    if snap.collector_status == "error":
        print(f"  ❌ PVE API 失敗：{'; '.join(snap.error_messages)}")
        return 1
    for en in settings.proxmox.extra_nodes:
        if not en.enabled or not en.endpoint:
            continue
        ec = ProxmoxApiCollector(
            ProxmoxConfig(
                cluster_name=en.name,
                api_endpoints=[en.endpoint],
                expected_nodes=1,
                token_id=en.token_id,
                token_secret=en.token_secret,
                verify_ssl=en.verify_ssl,
                ca_bundle_path=en.ca_bundle_path,
                timeout_seconds=settings.proxmox.timeout_seconds,
                collect_vm_config=settings.proxmox.collect_vm_config,
                collect_node_disks=settings.proxmox.collect_node_disks,
                collect_certificates=settings.proxmox.collect_certificates,
                critical_vm_keywords=settings.proxmox.critical_vm_keywords,
                ignore_storage_types=settings.proxmox.ignore_storage_types,
                backup_exclude_vm_keywords=settings.proxmox.backup_exclude_vm_keywords,
            ),
            is_standalone=True,
        )
        e_snap = await ec.collect()
        merge_extra_snapshot(snap, e_snap, alias=en.name, endpoint=en.endpoint, note=en.note)
        print(f"  • 獨立節點 {en.name} ({en.endpoint}): 狀態={e_snap.collector_status}" + (f" ({'; '.join(e_snap.error_messages)})" if e_snap.error_messages else ""))
    print(f"  ✅ 連線成功：{snap.active_endpoint} (狀態: {snap.collector_status})")
    print(f"  • Cluster：{snap.cluster.cluster_name} | Quorate={snap.cluster.quorate} | 節點 {snap.cluster.nodes_online}/{snap.cluster.nodes_total}")
    for n in snap.nodes:
        print(
            f"     - Node {n.name} ({n.ip or '-'}): status={n.status}, CPU={n.cpu_usage_pct}%, "
            f"iowait={n.iowait_pct}%, RAM={n.mem_usage_pct}%, cert={n.cert_days_remaining}d, ver={n.pve_version}"
        )
    print(f"  • VM：{snap.cluster.vms_running}/{snap.cluster.vms_total} 運行中 | LXC：{snap.cluster.lxc_running}/{snap.cluster.lxc_total}")
    for vm in snap.vms:
        if vm.template:
            continue
        warn_str = f" | 警示: {'; '.join(vm.config_warnings)}" if vm.config_warnings else ""
        snap_str = f" | 快照={len(vm.snapshots)}" if vm.snapshots else ""
        print(f"     - [{vm.status}] {vm.vmid} {vm.name} ({vm.node}): CPU={vm.cpu_usage_pct}%, RAM={vm.mem_usage_pct}%, IP={vm.ip_addresses or '-'}{snap_str}{warn_str}")
    print(f"  • 儲存池：共 {len(snap.storages)} 筆掛載紀錄 | 磁碟 SMART：{len(snap.disks)} 顆")
    seen_st: set[str] = set()
    for st in snap.storages:
        key = f"shared:{st.storage}" if st.shared else f"{st.node}:{st.storage}"
        if key in seen_st:
            continue
        seen_st.add(key)
        print(f"     - Storage {st.storage} ({st.storage_type}, {'shared' if st.shared else st.node}): {st.status}, {st.usage_pct}%")
    for d in snap.disks:
        print(f"     - Disk {d.node}:{d.devpath} {d.model} ({d.disk_type}): health={d.health}, wearout={d.wearout_pct}")

    # 2. 探測 PBS REST API
    print("\n[2/3] 測試 Proxmox Backup Server (PBS) API...")
    if not settings.pbs.enabled:
        print("  ⏭️ pbs.enabled=false，略過")
    else:
        pbs = PbsCollector(settings.pbs)
        st, err, dss, raw = await pbs.collect()
        if st == "ok":
            print(f"  ✅ PBS 連線成功：{settings.pbs.endpoint} | Datastore {len(dss)} 個 | 快照 {len(raw)} 筆")
            for d in dss:
                print(f"     - {d.name}: {d.usage_pct}% used, Dedup={d.dedup_ratio}x, Verify Failed={d.verify_failed_count}")
        else:
            print(f"  ❌ PBS 失敗：{err}")

    # 3. 探測 SSH 唯讀底層採集
    print("\n[3/3] 測試 SSH 唯讀深層採集 (Multipath / iSCSI / LVM-Thin / NFS / NTP / OOM)...")
    if not settings.ssh.enabled:
        print("  ⏭️ ssh.enabled=false，略過")
    else:
        ssh = ProxmoxSshCollector(settings.ssh)
        for n in snap.nodes:
            if n.status != "online":
                continue
            res = await asyncio.to_thread(ssh.collect_node, n.name, n.ip)
            if res["ok"]:
                print(
                    f"  ✅ {n.name}: Multipath LUN={len(res['multipath_luns'])}, "
                    f"iSCSI Session={len(res['iscsi_sessions'])}, ThinPool={len(res['lvm_thin_pools'])}, "
                    f"NFS={len(res['nfs_mounts'])}, NTP synced={res['ntp_synced']}, OOM(24h)={len(res['oom_messages'])}"
                )
            else:
                print(f"  ❌ {n.name} SSH 失敗：{res['error']}")

    print("\n探測完成（全程唯讀）。")
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Proxmox VE / PBS / SSH 上線前唯讀探測工具")
    parser.add_argument("--config", type=str, default="config.yaml", help="設定檔路徑（預設 config.yaml）")
    args = parser.parse_args()
    raise SystemExit(asyncio.run(run_probe(args.config)))


if __name__ == "__main__":
    main()
