"""SSH 唯讀深層採集器與解析器（iSCSI / Multipath / LVM-Thin / NFS 延遲 / OOM / NTP / Corosync）。

全程僅執行唯讀查詢指令，不修改任何主機或儲存設定。
"""

from __future__ import annotations

import logging
import re
from typing import Any

from app.config import SshConfig
from app.models import (
    IscsiSessionMetric,
    LvmThinPoolMetric,
    MultipathLunMetric,
    NfsMountMetric,
)

logger = logging.getLogger(__name__)

# ── 純函式解析器（方便單元測試與除錯） ──

_MPATH_HEADER_RE = re.compile(
    r"^(?P<alias>[^\s(]+)(?:\s+\((?P<wwid>[^)]+)\))?\s+(?P<dm>dm-\d+)\s+(?P<vendor>.+)$"
)
_MPATH_SIZE_RE = re.compile(r"size=(?P<size>[^\s]+)")
_MPATH_PATH_RE = re.compile(
    r"[|`\\-]+\s*(?P<hctl>\d+:\d+:\d+:\d+)\s+(?P<dev>\S+)\s+(?P<majmin>\d+:\d+)\s+(?P<dmstate>\S+)\s+(?P<chkstate>\S+)\s+(?P<status>\S+)"
)


def parse_multipath_output(node: str, text: str, expected_paths: int = 2) -> list[MultipathLunMetric]:
    """解析 `multipath -ll` 輸出。"""
    luns: list[MultipathLunMetric] = []
    current: MultipathLunMetric | None = None

    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        if not line.strip():
            continue

        header = _MPATH_HEADER_RE.match(line.strip())
        if header and not line.startswith((" ", "\t", "|", "`", "\\")):
            if current is not None:
                _finalize_multipath_lun(current, expected_paths)
                luns.append(current)
            alias = header.group("alias")
            wwid = header.group("wwid") or alias
            vendor = header.group("vendor").strip()
            current = MultipathLunMetric(
                node=node,
                alias=alias,
                wwid=wwid,
                vendor_product=vendor,
            )
            continue

        if current is None:
            continue

        size_match = _MPATH_SIZE_RE.search(line)
        if size_match and not current.size_str:
            current.size_str = size_match.group("size")

        path_match = _MPATH_PATH_RE.search(line)
        if path_match:
            dm_state = path_match.group("dmstate").lower()
            chk_state = path_match.group("chkstate").lower()
            op_status = path_match.group("status").lower()
            is_healthy = dm_state == "active" and chk_state in ("ready", "ghost") and op_status == "running"
            current.paths.append(
                {
                    "hctl": path_match.group("hctl"),
                    "device": path_match.group("dev"),
                    "dm_state": dm_state,
                    "chk_state": chk_state,
                    "op_status": op_status,
                    "healthy": is_healthy,
                }
            )

    if current is not None:
        _finalize_multipath_lun(current, expected_paths)
        luns.append(current)

    return luns


def _finalize_multipath_lun(lun: MultipathLunMetric, expected_paths: int) -> None:
    lun.total_paths = len(lun.paths)
    lun.active_paths = sum(1 for p in lun.paths if p["healthy"])
    lun.failed_paths = lun.total_paths - lun.active_paths
    if lun.active_paths == 0:
        lun.status = "critical"
    elif lun.failed_paths > 0 or lun.active_paths < expected_paths:
        lun.status = "degraded"
    else:
        lun.status = "healthy"


_ISCSI_RE = re.compile(
    r"^tcp:\s+\[(?P<sid>[^\]]+)\]\s+(?P<portal>\S+)\s+(?P<iqn>iqn\.\S+|eui\.\S+)(?:\s+\((?P<state>[^)]+)\))?"
)


def parse_iscsi_sessions(node: str, text: str) -> list[IscsiSessionMetric]:
    """解析 `iscsiadm -m session` 輸出。"""
    sessions: list[IscsiSessionMetric] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        m = _ISCSI_RE.match(line)
        if not m:
            continue
        portal = m.group("portal").split(",")[0]
        raw_tag = (m.group("state") or "").strip().lower()
        # iscsiadm 輸出括號內常見為 (non-flash)/(flash) 屬 HBA 類型而非連線狀態；列在 active session 即為 LOGGED_IN
        state = "LOGGED_IN" if raw_tag in ("", "non-flash", "flash") else raw_tag.upper()
        sessions.append(
            IscsiSessionMetric(
                node=node,
                portal=portal,
                target_iqn=m.group("iqn"),
                session_id=m.group("sid"),
                state=state,
            )
        )
    return sessions


def parse_lvs_thin_pools(node: str, text: str) -> list[LvmThinPoolMetric]:
    """解析 `lvs --units b --nosuffix --noheadings --separator '|' -o vg_name,lv_name,lv_attr,lv_size,data_percent,metadata_percent`。"""
    pools: list[LvmThinPoolMetric] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or "|" not in line:
            continue
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 6:
            continue
        vg_name, lv_name, lv_attr, lv_size, data_pct, meta_pct = parts[:6]
        if not lv_attr.startswith("t"):  # 只取 Thin Pool
            continue
        try:
            size_b = int(float(lv_size)) if lv_size else 0
            d_pct = float(data_pct) if data_pct else 0.0
            m_pct = float(meta_pct) if meta_pct else 0.0
        except ValueError:
            continue
        pools.append(
            LvmThinPoolMetric(
                node=node,
                vg_name=vg_name,
                lv_name=lv_name,
                size_bytes=size_b,
                data_pct=round(d_pct, 2),
                metadata_pct=round(m_pct, 2),
            )
        )
    return pools


def parse_nfs_probe_output(node: str, text: str) -> list[NfsMountMetric]:
    """解析自訂唯讀 NFS 探測輸出（每行: source|mountpoint|fstype|ok_or_err|latency_ms|usage_pct）。"""
    mounts: list[NfsMountMetric] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or "|" not in line:
            continue
        parts = line.split("|")
        if len(parts) < 5:
            continue
        source, mnt, fstype, status_str, latency_str = parts[:5]
        usage_str = parts[5] if len(parts) > 5 else ""
        ok = status_str.upper() == "OK"
        try:
            latency_ms = round(float(latency_str), 2)
        except ValueError:
            latency_ms = 0.0
        usage_pct: float | None = None
        if usage_str and usage_str.rstrip("%").replace(".", "", 1).isdigit():
            usage_pct = float(usage_str.rstrip("%"))
        mounts.append(
            NfsMountMetric(
                node=node,
                source=source,
                mountpoint=mnt,
                fstype=fstype,
                responsive=ok,
                latency_ms=latency_ms,
                usage_pct=usage_pct,
                error="" if ok else status_str,
            )
        )
    return mounts


def parse_chrony_output(text: str) -> tuple[bool | None, float | None]:
    """解析 `chronyc tracking` 或 `timedatectl` 輸出，回傳 (synced, offset_seconds)。"""
    if not text.strip():
        return None, None
    synced: bool | None = None
    offset: float | None = None
    for line in text.splitlines():
        low = line.lower().strip()
        if low.startswith("leap status"):
            synced = "not synchronised" not in low
        elif low.startswith("ntpsynchronized="):
            synced = low.endswith("yes")
        elif low.startswith("system time"):
            m = re.search(r"([0-9.]+)\s+seconds\s+(fast|slow)", low)
            if m:
                val = float(m.group(1))
                offset = val if m.group(2) == "fast" else -val
        elif low.startswith("last offset"):
            m = re.search(r"([+-]?[0-9.]+)\s+seconds", low)
            if m and offset is None:
                offset = float(m.group(1))
    return synced, offset


def parse_corosync_links(text: str) -> list[dict[str, Any]]:
    """解析 `corosync-cfgtool -s` 輸出中的 Link 狀態。"""
    links: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        m_link = re.match(r"^LINK ID\s+(\d+)", line, re.IGNORECASE)
        if m_link:
            if cur:
                links.append(cur)
            cur = {"link_id": int(m_link.group(1)), "addr": "", "connected": True, "raw": []}
            continue
        if cur is None:
            continue
        if line.startswith("addr"):
            cur["addr"] = line.split("=", 1)[-1].strip()
        elif "connected" in line.lower() or "status" in line.lower():
            cur["raw"].append(line)
            if "not connected" in line.lower() or "faulty" in line.lower() or "= n" in line.lower():
                cur["connected"] = False
    if cur:
        links.append(cur)
    return links


# ── SSH 唯讀採集器 ──

# 單一連線批次執行的唯讀探測腳本（使用明確分隔標記，一次 RTT 取回所有底層健康資訊）
_READONLY_PROBE_SCRIPT = r"""
echo "===MULTIPATH==="
if command -v multipath >/dev/null 2>&1; then
  multipath -ll 2>/dev/null || sudo -n multipath -ll 2>/dev/null || true
fi
echo "===ISCSI==="
if command -v iscsiadm >/dev/null 2>&1; then
  iscsiadm -m session 2>/dev/null || sudo -n iscsiadm -m session 2>/dev/null || true
fi
echo "===LVMTHIN==="
if command -v lvs >/dev/null 2>&1; then
  lvs --units b --nosuffix --noheadings --separator '|' -o vg_name,lv_name,lv_attr,lv_size,data_percent,metadata_percent 2>/dev/null || sudo -n lvs --units b --nosuffix --noheadings --separator '|' -o vg_name,lv_name,lv_attr,lv_size,data_percent,metadata_percent 2>/dev/null || true
fi
echo "===NFS==="
while read -r src mnt fstype rest; do
  case "$fstype" in
    nfs|nfs4)
      t0=$(date +%s%3N)
      if timeout 3 stat "$mnt" >/dev/null 2>&1; then
        t1=$(date +%s%3N)
        lat=$((t1 - t0))
        pct=$(df -P "$mnt" 2>/dev/null | awk 'NR==2{print $5}')
        echo "${src}|${mnt}|${fstype}|OK|${lat}|${pct}"
      else
        t1=$(date +%s%3N)
        lat=$((t1 - t0))
        echo "${src}|${mnt}|${fstype}|TIMEOUT_OR_STALE|${lat}|"
      fi
      ;;
  esac
done < /proc/mounts
echo "===NTP==="
if command -v chronyc >/dev/null 2>&1; then
  chronyc tracking 2>/dev/null || true
fi
timedatectl show -p NTPSynchronized 2>/dev/null || true
echo "===OOM==="
journalctl -k --since "24 hours ago" --no-pager 2>/dev/null | grep -E "Out of memory|Killed process" | tail -n 10 || true
echo "===COROSYNC==="
if command -v corosync-cfgtool >/dev/null 2>&1; then
  corosync-cfgtool -s 2>/dev/null || sudo -n corosync-cfgtool -s 2>/dev/null || true
fi
echo "===END==="
"""


def _split_sections(raw: str) -> dict[str, str]:
    sections: dict[str, list[str]] = {}
    current = ""
    for line in raw.splitlines():
        m = re.match(r"^===([A-Z]+)===$", line.strip())
        if m:
            current = m.group(1)
            sections.setdefault(current, [])
            continue
        if current:
            sections[current].append(line)
    return {k: "\n".join(v) for k, v in sections.items()}


class ProxmoxSshCollector:
    """透過 SSH 唯讀採集 PVE 節點底層 iSCSI / Multipath / LVM-Thin / NFS / NTP / OOM / Corosync。"""

    def __init__(self, config: SshConfig) -> None:
        self.config = config

    def collect_node(self, node_name: str, host_ip: str) -> dict[str, Any]:
        result: dict[str, Any] = {
            "ok": False,
            "error": "",
            "multipath_luns": [],
            "iscsi_sessions": [],
            "lvm_thin_pools": [],
            "nfs_mounts": [],
            "ntp_synced": None,
            "ntp_offset_seconds": None,
            "oom_messages": [],
            "corosync_links": [],
        }
        try:
            import paramiko
        except ImportError:
            result["error"] = "未安裝 paramiko，請執行 pip install paramiko"
            return result

        target_host = self.config.node_hosts.get(node_name) or host_ip or node_name
        client = paramiko.SSHClient()
        if self.config.strict_host_key_checking:
            if self.config.known_hosts_path:
                client.load_host_keys(self.config.known_hosts_path)
            else:
                client.load_system_host_keys()
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
        else:
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            connect_kwargs: dict[str, Any] = {
                "hostname": target_host,
                "port": self.config.port,
                "username": self.config.username,
                "timeout": self.config.timeout_seconds,
                "look_for_keys": not bool(self.config.password and not self.config.key_path),
                "allow_agent": True,
            }
            if self.config.key_path:
                connect_kwargs["key_filename"] = self.config.key_path
            if self.config.password:
                connect_kwargs["password"] = self.config.password

            client.connect(**connect_kwargs)
            remote_cmd = (
                "probe"
                if self.config.forced_command_mode
                else f"sh -c {self._shell_quote(_READONLY_PROBE_SCRIPT)}"
            )
            _, stdout, stderr = client.exec_command(
                remote_cmd,
                timeout=self.config.timeout_seconds + 8,
            )
            out_text = stdout.read().decode("utf-8", errors="replace")
            err_text = stderr.read().decode("utf-8", errors="replace").strip()

            sections = _split_sections(out_text)
            result["multipath_luns"] = parse_multipath_output(
                node_name,
                sections.get("MULTIPATH", ""),
                expected_paths=self.config.expected_multipath_paths,
            )
            result["iscsi_sessions"] = parse_iscsi_sessions(node_name, sections.get("ISCSI", ""))
            result["lvm_thin_pools"] = parse_lvs_thin_pools(node_name, sections.get("LVMTHIN", ""))
            result["nfs_mounts"] = parse_nfs_probe_output(node_name, sections.get("NFS", ""))
            synced, offset = parse_chrony_output(sections.get("NTP", ""))
            result["ntp_synced"] = synced
            result["ntp_offset_seconds"] = offset
            oom_lines = [ln.strip() for ln in sections.get("OOM", "").splitlines() if ln.strip()]
            result["oom_messages"] = oom_lines
            result["corosync_links"] = parse_corosync_links(sections.get("COROSYNC", ""))
            result["ok"] = True
            if err_text and not out_text.strip():
                result["error"] = err_text
        except Exception as exc:
            logger.warning("SSH 唯讀採集節點 %s (%s) 失敗: %s", node_name, target_host, exc)
            result["error"] = str(exc)
        finally:
            try:
                client.close()
            except Exception:
                pass
        return result

    @staticmethod
    def _shell_quote(script: str) -> str:
        return "'" + script.replace("'", "'\"'\"'") + "'"
