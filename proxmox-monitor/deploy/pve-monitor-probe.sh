#!/bin/sh
# Proxmox VE 唯讀底層探測腳本（安裝於 /usr/local/sbin/pve-monitor-probe，root:root 755）
# 搭配 authorized_keys 的 restrict,from="<監控主機IP>",command="sudo -n /usr/local/sbin/pve-monitor-probe"
# 全程僅執行唯讀查詢，不修改任何主機、儲存或 VM 設定。
set -u

echo "===MULTIPATH==="
if command -v multipath >/dev/null 2>&1; then
  multipath -ll 2>/dev/null || true
fi

echo "===ISCSI==="
if command -v iscsiadm >/dev/null 2>&1; then
  iscsiadm -m session 2>/dev/null || true
fi

echo "===LVMTHIN==="
if command -v lvs >/dev/null 2>&1; then
  lvs --units b --nosuffix --noheadings --separator '|' -o vg_name,lv_name,lv_attr,lv_size,data_percent,metadata_percent 2>/dev/null || true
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
  corosync-cfgtool -s 2>/dev/null || true
fi

echo "===END==="
