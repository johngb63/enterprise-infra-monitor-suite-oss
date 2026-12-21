"""Prometheus 指標匯出器（/metrics，可直接接 Grafana / Alertmanager）。"""

from __future__ import annotations

from prometheus_client import CollectorRegistry, Gauge, generate_latest

from app.models import PollSnapshot


def render_prometheus_metrics(snapshot: PollSnapshot | None) -> bytes:
    registry = CollectorRegistry()
    if snapshot is None:
        return generate_latest(registry)

    s = snapshot.summary
    site = s.site_name or "vsphere"

    # Site Summary
    Gauge("vsphere_site_hosts_total", "ESXi 總主機數", ["site"], registry=registry).labels(site=site).set(s.hosts_total)
    Gauge("vsphere_site_hosts_connected", "在線 ESXi 主機數", ["site"], registry=registry).labels(site=site).set(s.hosts_connected)
    Gauge("vsphere_site_vms_powered_on", "開機中 VM 數量", ["site"], registry=registry).labels(site=site).set(s.vms_powered_on)
    Gauge("vsphere_site_cpu_usage_percent", "全站 CPU 使用率 (%)", ["site"], registry=registry).labels(site=site).set(s.used_cpu_pct)
    Gauge("vsphere_site_ram_usage_percent", "全站記憶體使用率 (%)", ["site"], registry=registry).labels(site=site).set(s.used_ram_pct)
    Gauge("vsphere_site_storage_usage_percent", "全站儲存使用率 (%)", ["site"], registry=registry).labels(site=site).set(s.storage_usage_pct)
    Gauge("vsphere_site_snapshots_total", "全站 VM 快照總數", ["site"], registry=registry).labels(site=site).set(s.total_snapshots)
    if s.vcenter_cert_days_remaining is not None:
        Gauge("vsphere_vcenter_cert_days_remaining", "vCenter TLS 憑證剩餘天數", ["vcenter"], registry=registry).labels(
            vcenter=s.vcenter_host
        ).set(s.vcenter_cert_days_remaining)

    # Clusters
    g_cl_cpu = Gauge("vsphere_cluster_cpu_usage_percent", "Cluster CPU 使用率 (%)", ["cluster"], registry=registry)
    g_cl_ram = Gauge("vsphere_cluster_ram_usage_percent", "Cluster RAM 使用率 (%)", ["cluster"], registry=registry)
    g_cl_vcpu_oc = Gauge("vsphere_cluster_vcpu_overcommit_ratio", "Cluster vCPU 超配比", ["cluster"], registry=registry)
    for cl in snapshot.clusters:
        g_cl_cpu.labels(cluster=cl.name).set(cl.cpu_usage_pct)
        g_cl_ram.labels(cluster=cl.name).set(cl.ram_usage_pct)
        g_cl_vcpu_oc.labels(cluster=cl.name).set(cl.vcpu_overcommit_ratio)

    # Hosts
    g_h_up = Gauge("vsphere_host_connected", "ESXi 連線狀態 (1=connected)", ["host", "cluster"], registry=registry)
    g_h_cpu = Gauge("vsphere_host_cpu_usage_percent", "ESXi CPU 使用率 (%)", ["host", "cluster"], registry=registry)
    g_h_ram = Gauge("vsphere_host_ram_usage_percent", "ESXi RAM 使用率 (%)", ["host", "cluster"], registry=registry)
    g_h_cert = Gauge("vsphere_host_cert_days_remaining", "ESXi TLS 憑證剩餘天數", ["host", "cluster"], registry=registry)
    g_h_alarms = Gauge("vsphere_host_triggered_alarms", "ESXi 觸發告警數", ["host", "cluster"], registry=registry)
    for h in snapshot.hosts:
        g_h_up.labels(host=h.name, cluster=h.cluster).set(1 if h.connection_state == "connected" else 0)
        g_h_cpu.labels(host=h.name, cluster=h.cluster).set(h.cpu_usage_pct)
        g_h_ram.labels(host=h.name, cluster=h.cluster).set(h.mem_usage_pct)
        g_h_alarms.labels(host=h.name, cluster=h.cluster).set(len(h.triggered_alarms))
        if h.cert_days_remaining is not None:
            g_h_cert.labels(host=h.name, cluster=h.cluster).set(h.cert_days_remaining)

    # VMs
    g_v_on = Gauge("vsphere_vm_powered_on", "VM 電源狀態 (1=poweredOn)", ["mo_id", "name", "host", "cluster"], registry=registry)
    g_v_cpu = Gauge("vsphere_vm_cpu_usage_percent", "VM CPU 使用率 (%)", ["mo_id", "name", "host"], registry=registry)
    g_v_ram = Gauge("vsphere_vm_ram_usage_percent", "VM RAM 使用率 (%)", ["mo_id", "name", "host"], registry=registry)
    g_v_bal = Gauge("vsphere_vm_ballooned_mb", "VM 記憶體 Ballooning (MB)", ["mo_id", "name", "host"], registry=registry)
    g_v_swp = Gauge("vsphere_vm_swapped_mb", "VM 記憶體 Swapped (MB)", ["mo_id", "name", "host"], registry=registry)
    g_v_snaps = Gauge("vsphere_vm_snapshot_count", "VM 快照數", ["mo_id", "name", "host"], registry=registry)
    g_v_cons = Gauge("vsphere_vm_consolidation_needed", "VM 是否需要合併磁碟 (1=需要)", ["mo_id", "name", "host"], registry=registry)
    g_v_ready = Gauge("vsphere_vm_cpu_ready_percent", "VM CPU Ready 百分比 (%)", ["mo_id", "name", "host"], registry=registry)
    g_v_gdisk = Gauge("vsphere_vm_guest_disk_usage_percent", "VM Guest OS 磁碟分割區使用率 (%)", ["mo_id", "name", "disk_path"], registry=registry)
    for v in snapshot.vms:
        if v.template:
            continue
        g_v_on.labels(mo_id=v.mo_id, name=v.name, host=v.host, cluster=v.cluster).set(1 if v.power_state == "poweredOn" else 0)
        g_v_cpu.labels(mo_id=v.mo_id, name=v.name, host=v.host).set(v.cpu_usage_pct)
        g_v_ram.labels(mo_id=v.mo_id, name=v.name, host=v.host).set(v.mem_usage_pct)
        g_v_bal.labels(mo_id=v.mo_id, name=v.name, host=v.host).set(v.ballooned_mb)
        g_v_swp.labels(mo_id=v.mo_id, name=v.name, host=v.host).set(v.swapped_mb)
        g_v_snaps.labels(mo_id=v.mo_id, name=v.name, host=v.host).set(len(v.snapshots))
        g_v_cons.labels(mo_id=v.mo_id, name=v.name, host=v.host).set(1 if v.consolidation_needed else 0)
        if v.cpu_ready_pct is not None:
            g_v_ready.labels(mo_id=v.mo_id, name=v.name, host=v.host).set(v.cpu_ready_pct)
        for gd in v.guest_disks:
            g_v_gdisk.labels(mo_id=v.mo_id, name=v.name, disk_path=gd.disk_path).set(gd.usage_pct)

    # Datastores
    g_ds_acc = Gauge("vsphere_datastore_accessible", "Datastore 可存取 (1=accessible)", ["datastore", "type"], registry=registry)
    g_ds_pct = Gauge("vsphere_datastore_usage_percent", "Datastore 使用率 (%)", ["datastore", "type"], registry=registry)
    g_ds_oc = Gauge("vsphere_datastore_overcommit_ratio", "Datastore Thin 超配比", ["datastore", "type"], registry=registry)
    g_ds_eta = Gauge("vsphere_datastore_days_to_full_90", "預估距離 90% 寫滿天數", ["datastore"], registry=registry)
    g_ds_rlat = Gauge("vsphere_datastore_read_latency_ms", "Datastore 讀取延遲 (ms)", ["datastore"], registry=registry)
    g_ds_wlat = Gauge("vsphere_datastore_write_latency_ms", "Datastore 寫入延遲 (ms)", ["datastore"], registry=registry)
    for ds in snapshot.datastores:
        g_ds_acc.labels(datastore=ds.name, type=ds.ds_type).set(1 if ds.accessible else 0)
        g_ds_pct.labels(datastore=ds.name, type=ds.ds_type).set(ds.usage_pct)
        g_ds_oc.labels(datastore=ds.name, type=ds.ds_type).set(ds.overcommit_ratio)
        if ds.days_to_full_90 is not None:
            g_ds_eta.labels(datastore=ds.name).set(ds.days_to_full_90)
        if ds.read_latency_ms is not None:
            g_ds_rlat.labels(datastore=ds.name).set(ds.read_latency_ms)
        if ds.write_latency_ms is not None:
            g_ds_wlat.labels(datastore=ds.name).set(ds.write_latency_ms)

    # Multipath
    g_mp_act = Gauge("vsphere_multipath_active_paths", "儲存多路徑 Active 數", ["host", "lun_id"], registry=registry)
    g_mp_dead = Gauge("vsphere_multipath_dead_paths", "儲存多路徑 Dead 數", ["host", "lun_id"], registry=registry)
    for lun in snapshot.multipath_luns:
        g_mp_act.labels(host=lun.host, lun_id=lun.lun_id).set(lun.active_paths)
        g_mp_dead.labels(host=lun.host, lun_id=lun.lun_id).set(lun.dead_paths)

    # FC HBA
    g_fc_up = Gauge("vsphere_fc_hba_online", "FC HBA 在線狀態 (1=online)", ["host", "device", "port_wwn"], registry=registry)
    g_fc_spd = Gauge("vsphere_fc_hba_speed_gbps", "FC HBA 連線速率 (Gbps)", ["host", "device", "port_wwn"], registry=registry)
    for fc in snapshot.fc_hbas:
        g_fc_up.labels(host=fc.host, device=fc.device, port_wwn=fc.port_wwn).set(1 if fc.status == "online" else 0)
        g_fc_spd.labels(host=fc.host, device=fc.device, port_wwn=fc.port_wwn).set(fc.speed_gb)

    # Dell MD3820f
    md = snapshot.san_md3820f
    if md and md.connected:
        Gauge("vsphere_san_md3820f_optimal", "Dell MD3820f 健康狀態 (1=optimal)", ["array", "ip"], registry=registry).labels(
            array=md.array_name, ip=md.controller_ip
        ).set(1 if md.health_status == "optimal" else 0)
        Gauge("vsphere_san_md3820f_disks_failed", "Dell MD3820f 異常硬碟數", ["array", "ip"], registry=registry).labels(
            array=md.array_name, ip=md.controller_ip
        ).set(md.disks_failed)
        Gauge("vsphere_san_md3820f_disks_total", "Dell MD3820f 硬碟總數", ["array", "ip"], registry=registry).labels(
            array=md.array_name, ip=md.controller_ip
        ).set(md.disks_total)

    # Cisco IMC
    if snapshot.cimc_hosts:
        g_cimc_up = Gauge("vsphere_cimc_reachable", "Cisco IMC 可連線 (1=up)", ["name", "ip"], registry=registry)
        g_cimc_crit = Gauge("vsphere_cimc_faults_critical_major", "Cisco IMC Critical/Major Fault 數", ["name", "ip"], registry=registry)
        for c in snapshot.cimc_hosts:
            g_cimc_up.labels(name=c.name, ip=c.ip).set(1 if c.reachable else 0)
            g_cimc_crit.labels(name=c.name, ip=c.ip).set(c.faults_critical + c.faults_major)

    # Alerts
    g_alerts = Gauge("vsphere_active_alerts_total", "目前未靜音告警數量", ["severity"], registry=registry)
    for sev in ("critical", "warning", "info"):
        g_alerts.labels(severity=sev).set(sum(1 for a in snapshot.alerts if a.severity == sev and not a.muted))

    return generate_latest(registry)
