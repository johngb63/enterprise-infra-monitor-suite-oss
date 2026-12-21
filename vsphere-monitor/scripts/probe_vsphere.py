"""上線前唯讀探測工具：驗證 vCenter 6.5 (192.168.10.21) 的 443 連通性、TLS 憑證與唯讀帳號權限。

用法：
  # 僅測試網路與 TLS 憑證（免帳密）：
  python scripts/probe_vsphere.py --host 192.168.10.21 --tls-only

  # 依 config.yaml 執行完整唯讀 API 探測：
  python scripts/probe_vsphere.py --config config.yaml

  # 直接指定帳密測試（建議用環境變數 VSPHERE_PASSWORD 避免密碼留在 shell 紀錄）：
  python scripts/probe_vsphere.py --host 192.168.10.21 --username monitor@vsphere.local
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.collectors.cert_checker import check_tls_certificate
from app.collectors.vsphere_collector import VsphereApiCollector
from app.config import load_config


def main() -> int:
    parser = argparse.ArgumentParser(description="VMware vSphere 6.5+ 唯讀連線與權限探測工具")
    parser.add_argument("--config", type=str, default=None, help="設定檔路徑（預設尋找 config.yaml）")
    parser.add_argument("--host", type=str, default=None, help="覆寫 vCenter IP/FQDN")
    parser.add_argument("--port", type=int, default=None, help="覆寫連接埠（預設 443）")
    parser.add_argument("--username", type=str, default=None, help="覆寫唯讀帳號（例如 monitor@vsphere.local）")
    parser.add_argument("--tls-only", action="store_true", help="僅檢測 TCP/TLS 握手與憑證到期日，不登入 API")
    args = parser.parse_args()

    settings = load_config(args.config)
    vs = settings.vsphere
    if args.host:
        vs.host = args.host
    if args.port:
        vs.port = args.port
    if args.username:
        vs.username = args.username

    print(f"=== [1/2] TCP/TLS 握手與憑證檢查：{vs.host}:{vs.port} ===")
    cert = check_tls_certificate(vs.host, vs.port, timeout=6.0, allow_legacy_tls=vs.allow_legacy_tls)
    if cert.get("ok"):
        print(f"  [OK] TLS 版本：{cert.get('tls_version')} ｜ Cipher：{cert.get('cipher')}")
        print(f"  [OK] 憑證到期：{cert.get('not_after')}（剩餘 {cert.get('days_remaining')} 天）")
        print(f"  [OK] Subject：{cert.get('subject')}")
    else:
        print(f"  [FAIL] TLS 握手或憑證解析失敗：{cert.get('error')}")
        if args.tls_only:
            return 1

    if args.tls_only:
        return 0

    if not vs.password or vs.password == "CHANGE_ME":
        env_pwd = os.environ.get("VSPHERE_PASSWORD", "")
        if env_pwd:
            vs.password = env_pwd
        else:
            vs.password = getpass.getpass(f"請輸入 {vs.username}@{vs.host} 密碼（輸入不會顯示）：")

    print(f"\n=== [2/2] vSphere SOAP API 唯讀採集測試（帳號：{vs.username}） ===")
    collector = VsphereApiCollector(vs)
    snap = collector.collect_sync()
    if snap.collector_status == "error":
        print("  [FAIL] 採集失敗：")
        for msg in snap.error_messages:
            print(f"    - {msg}")
        return 2

    s = snap.summary
    print(f"  [OK] vCenter 版本：{s.vcenter_version} (Build {s.vcenter_build}, {s.vcenter_api_type})")
    print(f"  [OK] Datacenter：{s.datacenters_count} ｜ Cluster：{s.clusters_count} ｜ Network：{s.networks_count}")
    print(f"  [OK] ESXi 主機：{s.hosts_connected}/{s.hosts_total} 在線（黃/紅燈：{s.hosts_warning_or_error} 台）")
    print(f"  [OK] 虛擬機：{s.vms_powered_on} 開機 / {s.vms_total} 總數（快照：{s.total_snapshots}，需合併：{s.consolidation_needed_count}）")
    print(f"  [OK] Datastore：{s.datastores_accessible}/{s.datastores_total} 可存取（總使用率 {s.storage_usage_pct}%）")
    print(f"  [OK] Multipath LUN：{len(snap.multipath_luns)} 筆 ｜ 異常硬體感測器：{len(snap.hardware_sensors)} 筆")
    print(f"  [OK] vCenter 原生觸發告警：紅燈 {s.vcenter_alarms_red} / 黃燈 {s.vcenter_alarms_yellow}")

    if snap.triggered_alarms:
        print("\n  ── 目前 vCenter 觸發告警明細（前 10 筆）──")
        for al in snap.triggered_alarms[:10]:
            print(f"    [{al.status.upper()}] ({al.entity_type}) {al.entity_name}: {al.alarm_name}")

    print("\n探測完成！可安心啟動監控戰情室服務。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
