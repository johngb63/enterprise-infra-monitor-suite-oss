"""FortiWAN 唯讀 SNMP OID 探測工具。

部署到公司內網主機後執行一次，即可確認目標 FortiWAN（例如 192.168.20.253, V4.01.1）
實際開放哪些標準 MIB（IF-MIB / HOST-RESOURCES / UCD）與私有 MIB（1.3.6.1.4.1.12356.118），
全程純唯讀 SNMP GET / WALK，不會修改任何設備設定。

使用範例：
  python scripts/probe_fortiwan_snmp.py --host 192.168.20.253 --community <COMMUNITY>
"""

from __future__ import annotations

import argparse
import asyncio

from pysnmp.hlapi.v3arch.asyncio import (
    CommunityData,
    ContextData,
    ObjectIdentity,
    ObjectType,
    SnmpEngine,
    UdpTransportTarget,
    bulk_walk_cmd,
    get_cmd,
)

PROBE_SCALARS = [
    ("sysDescr", "1.3.6.1.2.1.1.1.0"),
    ("sysObjectID", "1.3.6.1.2.1.1.2.0"),
    ("sysUpTime", "1.3.6.1.2.1.1.3.0"),
    ("sysName", "1.3.6.1.2.1.1.5.0"),
    ("ucdCpuIdle", "1.3.6.1.4.1.2021.11.11.0"),
    ("ucdMemTotal", "1.3.6.1.4.1.2021.4.5.0"),
    ("ucdMemAvail", "1.3.6.1.4.1.2021.4.6.0"),
]

PROBE_WALKS = [
    ("IF-MIB ifDescr", "1.3.6.1.2.1.2.2.1.2", 20),
    ("IF-MIB ifOperStatus", "1.3.6.1.2.1.2.2.1.8", 20),
    ("FORTINET-FORTIWAN-MIB (.12356.118)", "1.3.6.1.4.1.12356.118", 40),
    ("Fortinet Enterprise (.12356) 前 30 筆", "1.3.6.1.4.1.12356", 30),
]


async def run_probe(host: str, community: str, port: int) -> None:
    engine = SnmpEngine()
    creds = CommunityData(community, mpModel=1)
    try:
        transport = await UdpTransportTarget.create((host, port), timeout=5, retries=1)
        print(f"=== 唯讀 SNMPv2c 探測目標: {host}:{port} ===\n")

        print("[1] 基本 Scalar OIDs:")
        err_ind, err_stat, _, var_binds = await get_cmd(
            engine,
            creds,
            transport,
            ContextData(),
            *[ObjectType(ObjectIdentity(oid)) for _, oid in PROBE_SCALARS],
        )
        if err_ind or err_stat:
            print(f"  失敗: {err_ind or err_stat.prettyPrint()}")
            return
        for (label, oid), vb in zip(PROBE_SCALARS, var_binds):
            print(f"  {label:14s} ({oid}) = {vb[1]}")

        for title, base_oid, limit in PROBE_WALKS:
            print(f"\n[*] Walk {title} ({base_oid}):")
            count = 0
            async for w_err, w_stat, _, w_vbs in bulk_walk_cmd(
                engine,
                creds,
                transport,
                ContextData(),
                0,
                20,
                ObjectType(ObjectIdentity(base_oid)),
                lexicographicMode=False,
            ):
                if w_err or w_stat:
                    print(f"  停止/錯誤: {w_err or w_stat.prettyPrint()}")
                    break
                for oid_obj, val in w_vbs:
                    print(f"  {oid_obj} = {val}")
                    count += 1
                    if count >= limit:
                        break
                if count >= limit:
                    print(f"  ...（已達顯示上限 {limit} 筆）")
                    break
            if count == 0:
                print("  （無回應或此韌體未實作該分支）")
    finally:
        engine.close_dispatcher()


def main() -> None:
    parser = argparse.ArgumentParser(description="FortiWAN 唯讀 SNMP 探測工具")
    parser.add_argument("--host", required=True, help="FortiWAN 管理 IP（例如 192.168.20.253）")
    parser.add_argument("--community", required=True, help="SNMPv2c Community 字串")
    parser.add_argument("--port", type=int, default=161, help="SNMP UDP 埠（預設 161）")
    args = parser.parse_args()
    asyncio.run(run_probe(args.host, args.community, args.port))


if __name__ == "__main__":
    main()
