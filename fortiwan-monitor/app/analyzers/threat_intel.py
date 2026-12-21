"""威脅情資（C2 / 勒索軟體 / 惡意網段）、台灣 ISP 網段識別、Guest VM 資產真名串接與 Nginx Web 攻擊偵測模組。"""

from __future__ import annotations

import base64
import bisect
import ipaddress
import json
import logging
import re
import time
import urllib.request
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger("fortiwan_monitor.threat_intel")

# ── 1. 預設權威免費開源惡意 IP / C2 情資來源（純文字清單，每日背景更新快取） ──
DEFAULT_THREAT_FEEDS: list[dict[str, str]] = [
    {
        "id": "feodo_c2",
        "name": "abuse.ch Feodo Tracker (Botnet C2)",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
        "kind": "ip",
    },
    {
        "id": "spamhaus_drop",
        "name": "Spamhaus DROP (Hijacked/Malicious Netblocks)",
        "url": "https://www.spamhaus.org/drop/drop.txt",
        "kind": "cidr",
    },
    {
        "id": "et_compromised",
        "name": "Emerging Threats Compromised IPs",
        "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        "kind": "ip",
    },
]

# ── 2. 常見台灣四大電信與學術／政府網段快速離線辨識（零外部 API 依賴，秒級標註本國 vs 境外/雲端） ──
_TW_CIDR_RAW: list[tuple[str, str]] = [
    ("1.160.0.0/12", "TW 中華電信"),
    ("1.34.0.0/15", "TW 中華電信"),
    ("36.224.0.0/12", "TW 中華電信"),
    ("59.115.0.0/16", "TW 中華電信"),
    ("59.120.0.0/13", "TW 中華電信"),
    ("60.248.0.0/14", "TW 中華電信"),
    ("61.216.0.0/13", "TW 中華電信"),
    ("61.224.0.0/13", "TW 中華電信"),
    ("111.240.0.0/12", "TW 中華電信"),
    ("114.24.0.0/13", "TW 中華電信"),
    ("114.32.0.0/12", "TW 中華電信"),
    ("118.160.0.0/13", "TW 中華電信"),
    ("118.168.0.0/14", "TW 中華電信"),
    ("122.116.0.0/15", "TW 中華電信"),
    ("125.224.0.0/13", "TW 中華電信"),
    ("210.59.0.0/16", "TW 中華電信"),
    ("210.61.0.0/16", "TW 中華電信"),
    ("211.20.0.0/14", "TW 中華電信"),
    ("211.72.0.0/14", "TW 中華電信"),
    ("220.128.0.0/12", "TW 中華電信"),
    ("49.158.0.0/15", "TW 台灣大/凱擘"),
    ("49.214.0.0/15", "TW 台灣大哥大"),
    ("49.216.0.0/14", "TW 台灣大哥大"),
    ("101.8.0.0/13", "TW 台灣大哥大"),
    ("112.104.0.0/14", "TW 台灣固網"),
    ("123.192.0.0/14", "TW 凱擘/大台灣"),
    ("175.96.0.0/14", "TW 台灣固網"),
    ("27.240.0.0/13", "TW 遠傳電信"),
    ("27.51.0.0/16", "TW 遠傳電信"),
    ("27.52.0.0/15", "TW 遠傳電信"),
    ("39.8.0.0/13", "TW 遠傳電信"),
    ("110.24.0.0/13", "TW 遠傳電信"),
    ("218.32.0.0/15", "TW 遠傳/速博"),
    ("219.84.0.0/14", "TW 遠傳/Seednet"),
    ("140.96.0.0/11", "TW TANet 台灣學術網路"),
    ("140.128.0.0/13", "TW TANet 台灣學術網路"),
    ("163.13.0.0/16", "TW 教育/學術網"),
    ("163.29.0.0/16", "TW 政府機關 GSN"),
]

_CLOUD_CDN_RAW: list[tuple[str, str]] = [
    ("104.16.0.0/12", "Cloudflare CDN"),
    ("172.64.0.0/13", "Cloudflare CDN"),
    ("8.8.8.0/24", "Google DNS"),
    ("8.8.4.0/24", "Google DNS"),
    ("1.1.1.0/24", "Cloudflare DNS"),
    ("142.250.0.0/15", "Google Cloud/Services"),
    ("20.0.0.0/11", "Microsoft Azure"),
    ("52.96.0.0/12", "Microsoft 365"),
]

TW_RANGES = sorted((int(ipaddress.ip_network(c)[0]), int(ipaddress.ip_network(c)[-1]), lbl) for c, lbl in _TW_CIDR_RAW)
TW_STARTS = [r[0] for r in TW_RANGES]
CLOUD_RANGES = sorted((int(ipaddress.ip_network(c)[0]), int(ipaddress.ip_network(c)[-1]), lbl) for c, lbl in _CLOUD_CDN_RAW)
CLOUD_STARTS = [r[0] for r in CLOUD_RANGES]

_ORIGIN_MEMO: dict[str, dict[str, Any]] = {}

# ── 3. Nginx Web Access Log 常見惡意探測與漏洞利用特徵（唯讀分析，零誤傷正常瀏覽） ──
WEB_ATTACK_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "ENV_GIT_CONFIG",
        "敏感設定檔與原始碼竊取 (.env / .git / config)",
        re.compile(r"(?:/\.env\b|/\.git/|/wp-config\.php|/config\.php\.bak|/\.aws/|/id_rsa|/etc/passwd)", re.IGNORECASE),
    ),
    (
        "ADMIN_SHELL_SCAN",
        "後台與 WebShell 掃描 (phpMyAdmin / wp-login / shell)",
        re.compile(r"(?:/phpmyadmin|/pma/|/wp-login\.php|/xmlrpc\.php|/vendor/phpunit|/boaform/|/actuator/env|shell\.php|cmd\.php|eval-stdin\.php)", re.IGNORECASE),
    ),
    (
        "SQLI_XSS_TRAVERSAL",
        "SQL 注入 / 目錄穿越 / 遠端指令執行 (CVE/RCE)",
        re.compile(r"(?:union[\s+]+select|select.+from.+information_schema|\.\./\.\./|%2e%2e%2f|\$\{jndi:|/cgi-bin/.*(?:sh|bash|wget|curl))", re.IGNORECASE),
    ),
]

NGINX_COMBINED_RE = re.compile(
    r'^(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<uri>\S+)[^"]*"\s+(?P<status>\d{3})\s+(?P<bytes>\d+|-)'
)


def classify_ip_origin(ip_str: str) -> dict[str, Any]:
    """離線 O(log N) 二分搜尋分類公網 IP 屬性（台灣電信 / 知名雲端 CDN / 境外或未知公網 / 內網）。"""
    cached = _ORIGIN_MEMO.get(ip_str)
    if cached is not None:
        return cached
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        res = {"code": "UNK", "tag": "未知", "is_tw": False, "is_private": False}
        return res

    if not isinstance(ip_obj, ipaddress.IPv4Address):
        return {"code": "IPv6", "tag": "IPv6", "is_tw": False, "is_private": ip_obj.is_private}

    ip_int = int(ip_obj)
    # RFC1918 + Loopback + Link-Local
    if (
        (0x0A000000 <= ip_int <= 0x0AFFFFFF)
        or (0xAC100000 <= ip_int <= 0xAC1FFFFF)
        or (0xC0A80000 <= ip_int <= 0xC0A8FFFF)
        or (0x7F000000 <= ip_int <= 0x7FFFFFFF)
        or (0xA9FE0000 <= ip_int <= 0xA9FEFFFF)
    ):
        res = {"code": "LAN", "tag": "內網", "is_tw": True, "is_private": True}
    else:
        idx = bisect.bisect_right(TW_STARTS, ip_int) - 1
        if idx >= 0 and ip_int <= TW_RANGES[idx][1]:
            res = {"code": "TW", "tag": f"🇹🇼 {TW_RANGES[idx][2]}", "is_tw": True, "is_private": False}
        else:
            cidx = bisect.bisect_right(CLOUD_STARTS, ip_int) - 1
            if cidx >= 0 and ip_int <= CLOUD_RANGES[cidx][1]:
                res = {"code": "CDN", "tag": f"☁️ {CLOUD_RANGES[cidx][2]}", "is_tw": False, "is_private": False}
            else:
                res = {"code": "EXT", "tag": "🌐 境外/外部網段", "is_tw": False, "is_private": False}

    if len(_ORIGIN_MEMO) < 20000:
        _ORIGIN_MEMO[ip_str] = res
    return res


class ThreatIntelManager:
    """管理開源惡意 IP / C2 情資清單快取，支援完全離線運作與每日自動背景更新。"""

    def __init__(
        self,
        cache_dir: str | Path,
        enabled: bool = True,
        refresh_hours: int = 12,
        custom_bad_ips: list[str] | None = None,
    ) -> None:
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.cache_file = self.cache_dir / "threat_intel_cache.json"
        self.enabled = enabled
        self.refresh_seconds = max(1, refresh_hours) * 3600
        self.bad_ips: dict[str, str] = {}
        self.bad_nets: list[tuple[ipaddress.IPv4Network, str]] = []
        self._net_ranges: list[tuple[int, int, str]] = []
        self._net_starts: list[int] = []
        self._lookup_memo: dict[str, str | None] = {}
        self.last_updated_ts: float = 0.0
        self.feed_stats: dict[str, int] = {}

        for ip in custom_bad_ips or []:
            s = ip.strip()
            if s:
                self.bad_ips[s] = "自訂黑名單"
        self._load_disk_cache()

    def _rebuild_net_index(self) -> None:
        ranges = sorted((int(net[0]), int(net[-1]), src) for net, src in self.bad_nets)
        self._net_ranges = ranges
        self._net_starts = [r[0] for r in ranges]
        self._lookup_memo.clear()

    def _load_disk_cache(self) -> None:
        if not self.cache_file.exists():
            return
        try:
            data = json.loads(self.cache_file.read_text(encoding="utf-8"))
            self.last_updated_ts = float(data.get("updated_ts") or 0.0)
            self.feed_stats = dict(data.get("feed_stats") or {})
            for ip, src in (data.get("ips") or {}).items():
                self.bad_ips[str(ip)] = str(src)
            nets: list[tuple[ipaddress.IPv4Network, str]] = []
            for cidr, src in (data.get("cidrs") or {}).items():
                try:
                    net = ipaddress.ip_network(cidr, strict=False)
                    if isinstance(net, ipaddress.IPv4Network):
                        nets.append((net, str(src)))
                except ValueError:
                    pass
            self.bad_nets = nets
            self._rebuild_net_index()
        except Exception as exc:
            logger.debug("讀取本地威脅情資快取略過: %s", exc)

    def refresh_sync(self, force: bool = False) -> dict[str, Any]:
        if not self.enabled:
            return {"enabled": False, "ip_count": len(self.bad_ips), "cidr_count": len(self.bad_nets)}
        now = time.time()
        if not force and self.last_updated_ts > 0 and (now - self.last_updated_ts) < self.refresh_seconds:
            return {"enabled": True, "cached": True, "ip_count": len(self.bad_ips), "cidr_count": len(self.bad_nets)}

        new_ips: dict[str, str] = {}
        new_cidrs: dict[str, str] = {}
        stats: dict[str, int] = {}

        for feed in DEFAULT_THREAT_FEEDS:
            cnt = 0
            try:
                req = urllib.request.Request(
                    feed["url"],
                    headers={"User-Agent": "Enterprise-Infra-Security-Monitor/1.0"},
                )
                raw = urllib.request.urlopen(req, timeout=10).read().decode("utf-8", errors="ignore")
                for line in raw.splitlines():
                    ln = line.split(";", 1)[0].split("#", 1)[0].strip()
                    if not ln:
                        continue
                    token = ln.split()[0]
                    if "/" in token:
                        try:
                            net = ipaddress.ip_network(token, strict=False)
                            if isinstance(net, ipaddress.IPv4Network) and not net.is_private:
                                new_cidrs[str(net)] = feed["name"]
                                cnt += 1
                        except ValueError:
                            pass
                    else:
                        try:
                            ip_o = ipaddress.ip_address(token)
                            if isinstance(ip_o, ipaddress.IPv4Address) and not ip_o.is_private:
                                new_ips[str(ip_o)] = feed["name"]
                                cnt += 1
                        except ValueError:
                            pass
                stats[feed["id"]] = cnt
            except Exception as exc:
                logger.debug("更新威脅情資來源 %s 略過: %s", feed["id"], exc)

        if new_ips or new_cidrs:
            self.bad_ips.update(new_ips)
            parsed_nets: list[tuple[ipaddress.IPv4Network, str]] = []
            for cidr, src in new_cidrs.items():
                try:
                    n = ipaddress.ip_network(cidr, strict=False)
                    if isinstance(n, ipaddress.IPv4Network):
                        parsed_nets.append((n, src))
                except ValueError:
                    pass
            self.bad_nets = parsed_nets
            self._rebuild_net_index()
            self.last_updated_ts = now
            self.feed_stats = stats
            try:
                self.cache_file.write_text(
                    json.dumps(
                        {
                            "updated_ts": now,
                            "feed_stats": stats,
                            "ips": new_ips,
                            "cidrs": new_cidrs,
                        },
                        ensure_ascii=False,
                    ),
                    encoding="utf-8",
                )
            except Exception as exc:
                logger.debug("寫入威脅情資快取略過: %s", exc)

        return {
            "enabled": True,
            "ip_count": len(self.bad_ips),
            "cidr_count": len(self.bad_nets),
            "feed_stats": self.feed_stats,
        }

    def lookup(self, ip_str: str) -> str | None:
        """O(log N) 二分搜尋 + 快取：若命中已知 C2 / 殭屍網路 / 惡意網段，回傳情資來源名稱。"""
        if not ip_str:
            return None
        if ip_str in self._lookup_memo:
            return self._lookup_memo[ip_str]
        if ip_str in self.bad_ips:
            res = self.bad_ips[ip_str]
            self._lookup_memo[ip_str] = res
            return res
        if not self._net_ranges:
            self._lookup_memo[ip_str] = None
            return None
        res = None
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            if isinstance(ip_obj, ipaddress.IPv4Address):
                ip_int = int(ip_obj)
                idx = bisect.bisect_right(self._net_starts, ip_int) - 1
                if idx >= 0 and ip_int <= self._net_ranges[idx][1]:
                    res = self._net_ranges[idx][2]
        except ValueError:
            res = None
        if len(self._lookup_memo) < 30000:
            self._lookup_memo[ip_str] = res
        return res


def fetch_guest_inventory_map(url: str, username: str = "admin", password: str = "") -> dict[str, dict[str, Any]]:
    """從同機 guest-service-monitor (:8085) 讀取 27 台 Guest VM 的 IP -> 真名/宿主機/平台/存活狀態對照表。"""
    if not url:
        return {}
    headers: dict[str, str] = {}
    if username and password:
        tok = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {tok}"
    try:
        req = urllib.request.Request(f"{url.rstrip('/')}/api/overview", headers=headers)
        data = json.loads(urllib.request.urlopen(req, timeout=4).read())
        snap = data.get("snapshot") or {}
        ip_map: dict[str, dict[str, Any]] = {}
        for g in snap.get("guests") or []:
            ip = str(g.get("ip") or "").strip()
            if ip:
                ip_map[ip] = {
                    "name": str(g.get("name") or ""),
                    "platform": str(g.get("platform") or ""),
                    "host": str(g.get("host") or ""),
                    "power_state": str(g.get("power_state") or ""),
                    "overall_health": str(g.get("overall_health") or ""),
                }
        return ip_map
    except Exception as exc:
        logger.debug("讀取 guest-service-monitor 資產對照略過: %s", exc)
        return {}


def scan_nginx_access_logs(log_paths: list[str], window_hours: int = 24, max_tail_bytes: int = 4 * 1024 * 1024) -> list[dict[str, Any]]:
    """唯讀掃描本機 Nginx Access Log 尾端內容，抓出針對官網發動漏洞掃描（.env / SQLi / 後台爆破）的公網 IP。"""
    if not log_paths:
        return []
    cutoff = datetime.now(timezone.utc) - timedelta(hours=max(1, window_hours))
    hits_by_src: dict[str, dict[str, Any]] = {}

    for p_str in log_paths:
        path = Path(p_str)
        if not path.is_file():
            continue
        try:
            size = path.stat().st_size
            with path.open("rb") as fh:
                if size > max_tail_bytes:
                    fh.seek(size - max_tail_bytes)
                    fh.readline()  # 丟棄半截行
                raw_text = fh.read().decode("utf-8", errors="replace")
        except Exception as exc:
            logger.debug("無法讀取 Nginx 日誌 %s (略過): %s", p_str, exc)
            continue

        for line in raw_text.splitlines():
            m = NGINX_COMBINED_RE.match(line)
            if not m:
                continue
            src_ip = m.group("ip")
            uri = m.group("uri")
            status_code = int(m.group("status"))

            # 檢查是否命中 Web 漏洞掃描樣式
            matched_cat = ""
            matched_title = ""
            for code, title, pat in WEB_ATTACK_PATTERNS:
                if pat.search(uri):
                    matched_cat = code
                    matched_title = title
                    break
            if not matched_cat:
                continue

            # 解析時間 [20/Dec/2026:10:15:30 +0800]
            ts_raw = m.group("ts")
            iso_ts = ""
            try:
                dt = datetime.strptime(ts_raw, "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
                if dt < cutoff:
                    continue
                iso_ts = dt.strftime("%Y-%m-%dT%H:%M:%S+00:00")
            except Exception:
                iso_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")

            origin = classify_ip_origin(src_ip)
            if origin["is_private"]:
                continue

            rec = hits_by_src.setdefault(
                src_ip,
                {
                    "source_ip": src_ip,
                    "origin_tag": origin["tag"],
                    "count": 0,
                    "accepted_2xx": 0,
                    "categories": set(),
                    "uris": [],
                    "first_seen": iso_ts,
                    "last_seen": iso_ts,
                    "evidence": [],
                },
            )
            rec["count"] += 1
            if 200 <= status_code < 300:
                rec["accepted_2xx"] += 1
            rec["categories"].add(matched_title)
            if uri not in rec["uris"] and len(rec["uris"]) < 6:
                rec["uris"].append(uri)
            if iso_ts < rec["first_seen"]:
                rec["first_seen"] = iso_ts
            if iso_ts > rec["last_seen"]:
                rec["last_seen"] = iso_ts
            if len(rec["evidence"]) < 8:
                rec["evidence"].append(
                    {
                        "received_at": iso_ts,
                        "log_type": "WEB",
                        "action": f"HTTP_{status_code}",
                        "protocol": "HTTPS",
                        "source": src_ip,
                        "dest": path.name,
                        "message": f"{m.group('method')} {uri[:120]} -> {status_code}",
                    }
                )

    results: list[dict[str, Any]] = []
    for rec in hits_by_src.values():
        if rec["count"] < 3 and rec["accepted_2xx"] == 0:
            continue
        rec["categories"] = sorted(rec["categories"])
        results.append(rec)
    results.sort(key=lambda x: (-x["accepted_2xx"], -x["count"]))
    return results
