"""Cisco ASA 5525-X SNMP 輪詢器（可選啟用）。

查詢標準 Cisco VPN MIB：
- CISCO-REMOTE-ACCESS-MONITOR-MIB (1.3.6.1.4.1.9.9.392.1.3):
  - crasEmailNumSessions / crasIPSecNumSessions / crasSVCNumSessions / crasWebvpnNumSessions
  - crasGlobalInOctets / crasGlobalOutOctets
- CISCO-IPSEC-FLOW-MONITOR-MIB (1.3.6.1.4.1.9.9.171.1.3.1):
  - cipSecGlobalActiveTunnels / cipSecGlobalInOctets / cipSecGlobalOutOctets / cipSecGlobalInDrops / cipSecGlobalOutDrops
"""

from __future__ import annotations

import logging
from typing import Any

from app.config import AsaConfig

logger = logging.getLogger(__name__)

# Cisco ASA 5525-X 關鍵 VPN Scalar OIDs
ASA_VPN_OIDS: dict[str, str] = {
    "ipsec_ra_active_sessions": "1.3.6.1.4.1.9.9.392.1.3.26.0",
    "svc_anyconnect_active_sessions": "1.3.6.1.4.1.9.9.392.1.3.35.0",
    "webvpn_active_sessions": "1.3.6.1.4.1.9.9.392.1.3.38.0",
    "l2l_active_sessions": "1.3.6.1.4.1.9.9.392.1.3.29.0",
    "ipsec_global_active_tunnels": "1.3.6.1.4.1.9.9.171.1.3.1.1.0",
    "ipsec_global_in_octets": "1.3.6.1.4.1.9.9.171.1.3.1.4.0",
    "ipsec_global_out_octets": "1.3.6.1.4.1.9.9.171.1.3.1.17.0",
    "ipsec_global_in_drops": "1.3.6.1.4.1.9.9.171.1.3.1.10.0",
    "ipsec_global_out_drops": "1.3.6.1.4.1.9.9.171.1.3.1.23.0",
}


class AsaSnmpCollector:
    """透過 SNMPv2c / SNMPv3 輪詢 ASA 5525-X VPN 統計計數。"""

    def __init__(self, asa_config: AsaConfig) -> None:
        self.asa_config = asa_config

    async def collect(self) -> dict[str, Any]:
        cfg = self.asa_config.snmp
        if not cfg.enabled:
            return {"enabled": False}

        try:
            from pysnmp.hlapi.v3arch.asyncio import (
                CommunityData,
                ContextData,
                ObjectIdentity,
                ObjectType,
                SnmpEngine,
                UdpTransportTarget,
                UsmUserData,
                get_cmd,
                usmAesCfb128Protocol,
                usmAesCfb256Protocol,
                usmDESPrivProtocol,
                usmHMAC192SHA256AuthProtocol,
                usmHMACMD5AuthProtocol,
                usmHMACSHAAuthProtocol,
            )
        except ImportError:
            return {
                "enabled": True,
                "status": "error",
                "error": "尚未安裝 pysnmp>=7.1.0，請執行 pip install pysnmp",
            }

        auth_map = {
            "MD5": usmHMACMD5AuthProtocol,
            "SHA": usmHMACSHAAuthProtocol,
            "SHA256": usmHMAC192SHA256AuthProtocol,
        }
        priv_map = {
            "DES": usmDESPrivProtocol,
            "AES": usmAesCfb128Protocol,
            "AES256": usmAesCfb256Protocol,
        }

        if cfg.version == "3":
            creds = UsmUserData(
                cfg.v3_user,
                authKey=cfg.v3_auth_key or None,
                privKey=cfg.v3_priv_key or None,
                authProtocol=auth_map.get(cfg.v3_auth_protocol.upper(), usmHMACSHAAuthProtocol),
                privProtocol=priv_map.get(cfg.v3_priv_protocol.upper(), usmAesCfb128Protocol),
            )
        else:
            creds = CommunityData(cfg.community, mpModel=1)

        engine = SnmpEngine()
        results: dict[str, Any] = {"enabled": True, "status": "ok", "metrics": {}}
        try:
            transport = await UdpTransportTarget.create((self.asa_config.host, cfg.port), timeout=5, retries=1)
            obj_types = [ObjectType(ObjectIdentity(oid)) for oid in ASA_VPN_OIDS.values()]
            err_ind, err_stat, _, var_binds = await get_cmd(engine, creds, transport, ContextData(), *obj_types)
            if err_ind or err_stat:
                results["status"] = "error"
                results["error"] = str(err_ind or err_stat.prettyPrint())
            else:
                names = list(ASA_VPN_OIDS.keys())
                for name, vb in zip(names, var_binds):
                    try:
                        results["metrics"][name] = int(vb[1])
                    except (ValueError, TypeError):
                        results["metrics"][name] = str(vb[1])
        except Exception as exc:
            logger.warning("SNMP 輪詢 ASA 失敗: %s", exc)
            results["status"] = "error"
            results["error"] = str(exc)
        finally:
            engine.close_dispatcher()

        return results
