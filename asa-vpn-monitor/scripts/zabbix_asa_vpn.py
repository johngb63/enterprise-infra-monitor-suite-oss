#!/usr/bin/env python3
"""Zabbix External Check / UserParameter 查詢腳本。

用法：
  python scripts/zabbix_asa_vpn.py --url http://127.0.0.1:8080 --mode stats
  python scripts/zabbix_asa_vpn.py --url http://127.0.0.1:8080 --mode lld
"""

from __future__ import annotations

import argparse
import base64
import sys
import urllib.request


def main() -> int:
    parser = argparse.ArgumentParser(description="從 ASA 5525 VPN 監控服務擷取 Zabbix JSON")
    parser.add_argument("--url", default="http://127.0.0.1:8080", help="監控服務基底 URL")
    parser.add_argument("--mode", choices=["stats", "lld"], default="stats", help="輸出模式")
    parser.add_argument("--user", default="", help="若開啟 Basic Auth 的帳號")
    parser.add_argument("--password", default="", help="若開啟 Basic Auth 的密碼")
    parser.add_argument("--timeout", type=int, default=10, help="HTTP 逾時秒數")
    args = parser.parse_args()

    endpoint = "/api/zabbix/stats" if args.mode == "stats" else "/api/zabbix/lld"
    url = args.url.rstrip("/") + endpoint
    req = urllib.request.Request(url)
    if args.user:
        token = base64.b64encode(f"{args.user}:{args.password}".encode("utf-8")).decode("ascii")
        req.add_header("Authorization", f"Basic {token}")

    try:
        with urllib.request.urlopen(req, timeout=args.timeout) as resp:
            sys.stdout.write(resp.read().decode("utf-8"))
        return 0
    except Exception as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
