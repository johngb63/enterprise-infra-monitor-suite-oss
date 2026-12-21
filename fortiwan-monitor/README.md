# Fortinet FortiWAN (FWN1000B) 全方位即時監控系統（Web 儀表板版）

專為部署在**公司內網監控主機**（Linux VM / Proxmox VM / Windows Server / Docker）設計的 Fortinet FortiWAN 監控系統，針對 `FWN1000B (V4.01.1)` 實機架構打造，與 `asa5525-vpn-monitor` 採相同維運體驗。

---

## 功能總覽

| 模組 | 說明 |
|---|---|
| **SNMP v2c/v3 唯讀輪詢（主軸）** | 查詢 `SNMPv2-MIB`、`IF-MIB`（自動優先 64-bit counter，向下相容 32-bit）、`FORTINET-FORTIWAN-MIB (1.3.6.1.4.1.12356.118)` 與 `HOST-RESOURCES / UCD-SNMP-MIB`，即時計算各 WAN 與實體 Port 的進出頻寬 (Mbps)、PPS、封包錯誤與丟包、CPU / 記憶體 / 硬碟 / Uptime。**FortiWAN 若已開啟 SNMP，完全免改設備設定即可上線。** |
| **UDP Syslog 即時監聽（主軸）** | 即時解析 FortiWAN `FW`、`NAT`、`AR`、`VS`、`BM`、`CL`、`SYS` 日誌，統計**高風險被擋掃描來源公網 IP**、**對外 VIP / 服務埠存取分布**、**Auto Routing 選路失敗 (`AR=NONE`)** 與 WAN 健康／管理登入事件。 |
| **SSH 唯讀輔助（可選）** | 預設關閉；必要時可啟用唯讀執行 `get sys status`、`sysinfo` 補齊韌體／序號／系統資源。 |
| **Web 即時儀表板** | 繁體中文深色網管介面，**零外部 CDN 相依**，內建 24 小時 SVG 趨勢圖、點選來源 IP／VIP 直接連動篩選 Syslog、可選 HTTP Basic Auth 登入保護、一鍵匯出 CSV / JSON。 |
| **Prometheus + Zabbix** | 原生提供 `/metrics`（接 Grafana）與 `/api/zabbix/lld`、`/api/zabbix/stats`（接 Zabbix HTTP Agent）。 |
| **唯讀 SNMP 探測工具** | 隨附 `scripts/probe_fortiwan_snmp.py`，上線前先探測 `192.168.20.253` 實際開放的 OID 清單，零猜測。 |

---

## 一、先用「離線模擬模式」看網頁（不需連線 FortiWAN）

```powershell
# Windows
.\.venv\Scripts\python -m app.main --demo
```
```bash
# Linux / macOS
.venv/bin/python -m app.main --demo
```
啟動後開啟瀏覽器：`http://127.0.0.1:8081`

---

## 二、上線前唯讀探測 `192.168.20.253`（建議先跑一次）

在可連線至 `192.168.20.253` 的公司內網主機上執行（全程唯讀，不會異動 FortiWAN）：

```bash
python scripts/probe_fortiwan_snmp.py --host 192.168.20.253 --community <你的SNMP_COMMUNITY>
```

可立即確認：
1. `IF-MIB` 實際回傳的介面名稱（例如 `port1`、`port7`）與 64-bit 計數器支援度。
2. `V4.01.1` 實際暴露的 `1.3.6.1.4.1.12356.118`（`FORTINET-FORTIWAN-MIB`）OID 清單；若該韌體額外有 Connections / PPS 的 Scalar OID，直接填入 `config.yaml` 的 `custom_oids` 即可立即生效。

---

## 三、部署方式（選一種即可）

### 方式 A：Docker Compose（Linux / Proxmox VM 推薦）

```bash
cp config.example.yaml config.yaml
# 編輯 config.yaml（建議搭配 FORTIWAN_SNMP_COMMUNITY 與 WEB_AUTH_PASSWORD 環境變數）
docker compose up -d
```

### 方式 B：Linux + systemd 常駐

```bash
sudo mkdir -p /opt/fortiwan-monitor
# 複製專案檔案至 /opt/fortiwan-monitor 後：
cd /opt/fortiwan-monitor
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp config.example.yaml config.yaml
# 編輯 config.yaml

sudo cp deploy/fortiwan-monitor.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now fortiwan-monitor
sudo systemctl status fortiwan-monitor
```

### 方式 C：Windows Server

```powershell
cd C:\opt\fortiwan-monitor
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
copy config.example.yaml config.yaml
# 編輯 config.yaml

# 開放防火牆埠（Web 8081/TCP 與 Syslog 514/UDP）
New-NetFirewallRule -DisplayName "FortiWAN Monitor Web" -Direction Inbound -Protocol TCP -LocalPort 8081 -Action Allow
New-NetFirewallRule -DisplayName "FortiWAN Monitor Syslog" -Direction Inbound -Protocol UDP -LocalPort 514 -Action Allow

# 建議透過環境變數帶入 Community
$env:FORTIWAN_SNMP_COMMUNITY = "<你的SNMP_COMMUNITY>"
.\.venv\Scripts\python -m app.main --config config.yaml
```

---

## 四、FortiWAN 端設定參考

### 1. SNMP（**你的 `192.168.20.253` 已啟用，免設定**）
- 位於 `Service > SNMP`，`Enable SNMP` 與 `SNMPv1/2` 皆已啟用，直接以唯讀方式輪詢即可。

### 2. Syslog 轉送（**可選**；若要啟用 Firewall 攻擊來源告警與 VIP 存取統計才需設定）
> ⚠️ **正式環境注意**：此步驟會修改 FortiWAN 的 Log 轉送設定，建議在維護時段操作並先備份設定檔。

1. 登入 FortiWAN Web UI → **`Log > Control`**
2. 選取 `Log Type`（例如先選 `Firewall Log`，並視需要套用至 `NAT Log`、`Auto & Persistent Routing Log`、`System Log`）
3. `Method` 改選 **`Syslog`**
4. 填入遠端監控主機 IP（例如監控 VM 的內網 IP）與 Facility（預設 `local0`）並套用。

---

## 五、所有可用端點

| 路徑 | 用途 |
|---|---|
| `/` | 繁體中文即時 Web 儀表板 |
| `/api/overview` | 儀表板完整 JSON（快照 + 告警 + 來源 IP 情報 + VIP 統計 + 24h 趨勢） |
| `/api/syslog` | 查詢 Syslog 事件（支援 `search`、`source_ip`、`dest_ip`、`log_type`、`action`） |
| `/api/poll-now` | `POST` 立即觸發一次輪詢 |
| `/api/export/interfaces.csv` | 下載介面流量與錯誤統計 CSV（含 UTF-8 BOM） |
| `/api/export/syslog.csv` | 下載 Syslog 事件 CSV（含 UTF-8 BOM） |
| `/api/export/snapshot.json` | 下載目前完整快照 JSON |
| `/metrics` | Prometheus 指標端點（可直接接 Grafana） |
| `/api/zabbix/lld` | Zabbix Low-Level Discovery JSON（自動探索 WAN 與實體介面） |
| `/api/zabbix/stats` | Zabbix HTTP Agent 彙總 JSON |
| `/api/health` | 服務健康檢查端點 |
