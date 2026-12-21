# 企業網路交換器監控戰情室（network-monitor / `:8086`）

整合 **SNMPv2c / v3（唯讀）**、**ICMP 存活與延遲**、**Cisco IOS / IOS-XE / Catalyst 1300 RADLAN MIB** 與 **CDP / LLDP 自動拓樸探索**，提供即時流量監控、Port-Channel 聚合健康、硬體感測器與智慧防吵告警，並可無縫接入 `:8088` SSO Portal 與 Telegram Notifier。

## 核心功能
- **多型號實機對位**：
  - Cisco Catalyst **IOS / IOS-XE**（`WS-C3850-48P`、`WS-C3750X-48`、`C9200L`）：CPU / Memory / PSU / Fan / Temp / Stack / `ifStackStatus` Port-Channel
  - Cisco Catalyst **1300 / SMB**（`C1300-12XT-2X`、`C1300-48T-4G`；RADLAN MIB `1.3.6.1.4.1.9.6.1.101.*`）
  - 尚未開通 SNMP 的交換器支援 **ICMP 存活監控**（例如 `10.0.10.240`）
- **智慧防吵設計**：
  - 自動排除未安裝電源槽（`notPresent(5)`，如 `3850 PSU B` 與 `C1300 PSU 2`）
  - 僅對 **Uplink / Core / Port-Channel / 關鍵埠** 斷線告警，一般 Access 埠插拔不洗版
  - 錯誤／丟包以「本輪增量 (Δ)」判斷，避免歷史累積值誤報
- **互動式 CDP/LLDP 拓樸圖**：自動合併雙向與多條 Port-Channel 連線（例如 `Po ×4 (1G)`），點選節點即可展開健康與鄰居明細
- **標準 API 與整合**：`/api/health`、`/api/overview`、`/api/history`、`/api/poll-now`、`/api/alerts/mute`、`/api/alerts/unmute`、`/metrics`（Prometheus）

## 快速啟動
```bash
# 1. 離線 Demo 模式
python -m app.main --demo --port 8086

# 2. 實機唯讀啟動（透過環境變數注入 Community，避免明文存檔）
export NETWORK_SNMP_COMMUNITY="<COMMUNITY>"
python -m app.main --config config.yaml
```

## 測試
```bash
pytest -v
```

## Linux 正式機 systemd 部署
1. 建立 `/etc/network-monitor.env`（權限 `chmod 640`）：
   ```env
   NETWORK_SNMP_COMMUNITY=<COMMUNITY>
   ```
2. 複製 [deploy/network-monitor.service](deploy/network-monitor.service) 到 `/etc/systemd/system/` 並執行：
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now network-monitor
   ```
