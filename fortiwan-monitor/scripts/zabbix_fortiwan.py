"""Zabbix External Check 輔助腳本（可選，若無法使用 HTTP Agent 時可用）。"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request


def main() -> None:
    parser = argparse.ArgumentParser(description="查詢 FortiWAN Monitor API 供 Zabbix 使用")
    parser.add_argument("--url", default="http://127.0.0.1:8081", help="監控服務基底 URL")
    parser.add_argument("mode", choices=["lld", "stats"], help="lld 或 stats")
    args = parser.parse_args()

    endpoint = f"{args.url.rstrip('/')}/api/zabbix/{args.mode}"
    try:
        with urllib.request.urlopen(endpoint, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        print(json.dumps(data, ensure_ascii=False))
    except Exception as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
