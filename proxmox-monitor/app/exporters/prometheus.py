"""Prometheus 指標匯出器（/metrics，可直接接 Grafana / Alertmanager）。"""

from __future__ import annotations

from prometheus_client import CollectorRegistry, Gauge, generate_latest

from app.models import PollSnapshot


def render_prometheus_metrics(snapshot: PollSnapshot | None) -> bytes:
    registry = CollectorRegistry()
    if snapshot is None:
        return generate_latest(registry)

    c = snapshot.cluster
    cname = c.cluster_name or "proxmox"

    g_quorate = Gauge("pve_cluster_quorate", "Cluster 是否具備 Quorum (1=正常, 0=失聯)", ["cluster"], registry=registry)
    g_nodes_on = Gauge("pve_cluster_nodes_online", "在線節點數", ["cluster"], registry=registry)
    g_nodes_tot = Gauge("pve_cluster_nodes_total", "總節點數", ["cluster"], registry=registry)
    g_c_cpu = Gauge("pve_cluster_cpu_usage_percent", "Cluster 加權 CPU 使用率 (%)", ["cluster"], registry=registry)
    g_c_iowait = Gauge("pve_cluster_iowait_percent", "Cluster 平均 iowait (%)", ["cluster"], registry=registry)
    g_c_ram = Gauge("pve_cluster_ram_usage_percent", "Cluster 記憶體使用率 (%)", ["cluster"], registry=registry)
    g_c_vcpu_oc = Gauge("pve_cluster_vcpu_overcommit_ratio", "vCPU 超配比", ["cluster"], registry=registry)
    g_c_ram_oc = Gauge("pve_cluster_ram_overcommit_ratio", "RAM 超配比", ["cluster"], registry=registry)

    g_quorate.labels(cluster=cname).set(1 if c.quorate else 0)
    g_nodes_on.labels(cluster=cname).set(c.nodes_online)
    g_nodes_tot.labels(cluster=cname).set(c.nodes_total)
    g_c_cpu.labels(cluster=cname).set(c.used_cpu_pct)
    g_c_iowait.labels(cluster=cname).set(c.avg_iowait_pct)
    g_c_ram.labels(cluster=cname).set(c.used_ram_pct)
    g_c_vcpu_oc.labels(cluster=cname).set(c.vcpu_overcommit_ratio)
    g_c_ram_oc.labels(cluster=cname).set(c.ram_overcommit_ratio)

    # Nodes
    g_n_up = Gauge("pve_node_up", "節點在線狀態 (1=online, 0=offline)", ["node"], registry=registry)
    g_n_cpu = Gauge("pve_node_cpu_usage_percent", "節點 CPU 使用率 (%)", ["node"], registry=registry)
    g_n_io = Gauge("pve_node_iowait_percent", "節點 CPU iowait (%)", ["node"], registry=registry)
    g_n_ram = Gauge("pve_node_ram_usage_percent", "節點記憶體使用率 (%)", ["node"], registry=registry)
    g_n_swap = Gauge("pve_node_swap_usage_percent", "節點 Swap 使用率 (%)", ["node"], registry=registry)
    g_n_load = Gauge("pve_node_load_1m", "節點 1 分鐘 Load Average", ["node"], registry=registry)
    g_n_cert = Gauge("pve_node_cert_days_remaining", "節點 TLS 憑證剩餘天數", ["node"], registry=registry)
    g_n_oom = Gauge("pve_node_oom_kills_24h", "節點 24h OOM Killer 次數", ["node"], registry=registry)

    for n in snapshot.nodes:
        g_n_up.labels(node=n.name).set(1 if n.status == "online" else 0)
        g_n_cpu.labels(node=n.name).set(n.cpu_usage_pct)
        g_n_io.labels(node=n.name).set(n.iowait_pct)
        g_n_ram.labels(node=n.name).set(n.mem_usage_pct)
        g_n_swap.labels(node=n.name).set(n.swap_usage_pct)
        g_n_load.labels(node=n.name).set(n.load_1m)
        g_n_oom.labels(node=n.name).set(n.oom_kills_24h)
        if n.cert_days_remaining is not None:
            g_n_cert.labels(node=n.name).set(n.cert_days_remaining)

    # VMs
    g_v_up = Gauge("pve_vm_running", "VM 執行狀態 (1=running, 0=stopped)", ["vmid", "name", "node", "type"], registry=registry)
    g_v_cpu = Gauge("pve_vm_cpu_usage_percent", "VM CPU 使用率 (%)", ["vmid", "name", "node"], registry=registry)
    g_v_ram = Gauge("pve_vm_ram_usage_percent", "VM 記憶體使用率 (%)", ["vmid", "name", "node"], registry=registry)
    g_v_dr = Gauge("pve_vm_disk_read_bytes_per_sec", "VM 磁碟讀取速率 (B/s)", ["vmid", "name", "node"], registry=registry)
    g_v_dw = Gauge("pve_vm_disk_write_bytes_per_sec", "VM 磁碟寫入速率 (B/s)", ["vmid", "name", "node"], registry=registry)
    g_v_ni = Gauge("pve_vm_net_in_bytes_per_sec", "VM 網路接收速率 (B/s)", ["vmid", "name", "node"], registry=registry)
    g_v_no = Gauge("pve_vm_net_out_bytes_per_sec", "VM 網路傳送速率 (B/s)", ["vmid", "name", "node"], registry=registry)
    g_v_snaps = Gauge("pve_vm_snapshot_count", "VM 快照數量", ["vmid", "name", "node"], registry=registry)

    for vm in snapshot.vms:
        if vm.template:
            continue
        vid = str(vm.vmid)
        g_v_up.labels(vmid=vid, name=vm.name, node=vm.node, type=vm.vm_type).set(1 if vm.status == "running" else 0)
        g_v_cpu.labels(vmid=vid, name=vm.name, node=vm.node).set(vm.cpu_usage_pct)
        g_v_ram.labels(vmid=vid, name=vm.name, node=vm.node).set(vm.mem_usage_pct)
        g_v_dr.labels(vmid=vid, name=vm.name, node=vm.node).set(vm.disk_read_bps)
        g_v_dw.labels(vmid=vid, name=vm.name, node=vm.node).set(vm.disk_write_bps)
        g_v_ni.labels(vmid=vid, name=vm.name, node=vm.node).set(vm.net_in_bps)
        g_v_no.labels(vmid=vid, name=vm.name, node=vm.node).set(vm.net_out_bps)
        g_v_snaps.labels(vmid=vid, name=vm.name, node=vm.node).set(len(vm.snapshots))

    # Storages
    g_st_up = Gauge("pve_storage_active", "儲存池可用狀態 (1=available)", ["node", "storage", "type"], registry=registry)
    g_st_pct = Gauge("pve_storage_usage_percent", "儲存池空間使用率 (%)", ["node", "storage", "type"], registry=registry)
    g_st_eta = Gauge("pve_storage_days_to_full_90", "預估距離 90% 寫滿天數", ["node", "storage"], registry=registry)
    for st in snapshot.storages:
        g_st_up.labels(node=st.node, storage=st.storage, type=st.storage_type).set(1 if st.active else 0)
        g_st_pct.labels(node=st.node, storage=st.storage, type=st.storage_type).set(st.usage_pct)
        if st.days_to_full_90 is not None:
            g_st_eta.labels(node=st.node, storage=st.storage).set(st.days_to_full_90)

    # Multipath / LVM-Thin / NFS
    g_mp_act = Gauge("pve_iscsi_multipath_active_paths", "iSCSI Multipath 可用路徑數", ["node", "alias"], registry=registry)
    g_mp_fail = Gauge("pve_iscsi_multipath_failed_paths", "iSCSI Multipath 異常路徑數", ["node", "alias"], registry=registry)
    for lun in snapshot.multipath_luns:
        g_mp_act.labels(node=lun.node, alias=lun.alias).set(lun.active_paths)
        g_mp_fail.labels(node=lun.node, alias=lun.alias).set(lun.failed_paths)

    g_thin_meta = Gauge("pve_lvmthin_metadata_percent", "LVM-Thin Metadata 使用率 (%)", ["node", "vg", "lv"], registry=registry)
    g_thin_data = Gauge("pve_lvmthin_data_percent", "LVM-Thin Data 使用率 (%)", ["node", "vg", "lv"], registry=registry)
    for p in snapshot.lvm_thin_pools:
        g_thin_meta.labels(node=p.node, vg=p.vg_name, lv=p.lv_name).set(p.metadata_pct)
        g_thin_data.labels(node=p.node, vg=p.vg_name, lv=p.lv_name).set(p.data_pct)

    g_nfs_ok = Gauge("pve_nfs_mount_responsive", "NFS 掛載回應狀態 (1=OK)", ["node", "mountpoint"], registry=registry)
    g_nfs_lat = Gauge("pve_nfs_mount_latency_ms", "NFS 掛載回應延遲 (ms)", ["node", "mountpoint"], registry=registry)
    for nfs in snapshot.nfs_mounts:
        g_nfs_ok.labels(node=nfs.node, mountpoint=nfs.mountpoint).set(1 if nfs.responsive else 0)
        g_nfs_lat.labels(node=nfs.node, mountpoint=nfs.mountpoint).set(nfs.latency_ms)

    # PBS & Backup RPO
    g_pbs_pct = Gauge("pbs_datastore_usage_percent", "PBS Datastore 使用率 (%)", ["datastore"], registry=registry)
    g_pbs_dedup = Gauge("pbs_datastore_dedup_ratio", "PBS 重複資料刪除比", ["datastore"], registry=registry)
    g_pbs_vfail = Gauge("pbs_datastore_verify_failed", "PBS Verify 失敗快照數", ["datastore"], registry=registry)
    for ds in snapshot.pbs_datastores:
        g_pbs_pct.labels(datastore=ds.name).set(ds.usage_pct)
        g_pbs_vfail.labels(datastore=ds.name).set(ds.verify_failed_count)
        if ds.dedup_ratio is not None:
            g_pbs_dedup.labels(datastore=ds.name).set(ds.dedup_ratio)

    g_bkp_age = Gauge("pve_vm_last_backup_age_hours", "VM 距離最後一次成功備份小時數 (-1=無備份)", ["node", "vmid", "name"], registry=registry)
    for b in snapshot.backup_coverage:
        g_bkp_age.labels(node=b.node, vmid=str(b.vmid), name=b.vm_name).set(b.age_hours if b.age_hours is not None else -1)

    # Alerts
    g_alerts = Gauge("pve_active_alerts_total", "目前未靜音告警數量", ["severity"], registry=registry)
    for sev in ("critical", "warning", "info"):
        g_alerts.labels(severity=sev).set(sum(1 for a in snapshot.alerts if a.severity == sev and not a.muted))

    return generate_latest(registry)
