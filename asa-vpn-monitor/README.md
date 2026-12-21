# Cisco ASA 5525-X 全方位 VPN 監控系統（Web 儀表板版）

專為部署在**公司內網遠端主機**（Linux VM / Proxmox VM / Windows Server / Docker）設計的 Cisco ASA 5525-X VPN 監控系統。部署完成後，只要連進公司 VPN，就能直接用瀏覽器開啟 `http://<遠端主機IP>:8080` 查看所有 VPN 即時連線、來源公網 IP、歷史流量、IPsec SA 健康度與暴力破解來源告警。

---

## 功能總覽

| 模組 | 說明 |
|---|---|
| **SSH 唯讀 CLI 輪詢** | 僅執行 `show vpn-sessiondb` 與 `show crypto ipsec sa` 唯讀指令，涵蓋 AnyConnect、Site-to-Site L2L、IPsec IKEv1/IKEv2 RA、Clientless WebVPN 完整明細（來源公網 IP、配發內網 IP、帳號、Group Policy、Tunnel Group、加密演算法、TX/RX 流量、Client OS/版本、Port、Audit ID）。 |
| **UDP Syslog 即時監聽** | 即時解析 ASA VPN Syslog（`113039` / `113019` / `113015` / `113005` / `722022` / `716001` / `713xxx` / `750xxx`），捕捉**登入失敗／疑似暴力破解來源 IP** 與歷史上下線紀錄。 |
| **SNMP 輪詢（可選）** | 支援 SNMPv2c / v3 查詢 `CISCO-REMOTE-ACCESS-MONITOR-MIB` 與 `CISCO-IPSEC-FLOW-MONITOR-MIB`。 |
| **Web 即時儀表板** | 繁體中文深色網管介面，**零外部 CDN 相依**（純內網可開），支援搜尋來源 IP、點擊展開完整明細、24 小時趨勢圖、可選 HTTP Basic Auth 登入保護、一鍵匯出 CSV / JSON。 |
| **Prometheus + Zabbix** | 原生提供 `/metrics`（接 Grafana）與 `/api/zabbix/lld`、`/api/zabbix/stats`（接 Zabbix HTTP Agent）。 |

---

## 一、遠端主機部署方式（選一種即可）

> 建議將本資料夾整個複製到公司內網的監控主機（例如 Linux VM 或 Windows Server），再依環境啟動。

### 方式 A：Docker Compose（最推薦，Linux / NAS / Proxmox VM 適用）

```bash
cp config.example.yaml config.yaml
# 編輯 config.yaml 填入 ASA IP、SSH 唯讀帳號、開啟 web_auth
docker compose up -d
```

### 方式 B：遠端 Linux 主機（Ubuntu / Debian + systemd 常駐）

```bash
sudo mkdir -p /opt/asa5525-vpn-monitor
# 將專案檔案複製至 /opt/asa5525-vpn-monitor 後：
cd /opt/asa5525-vpn-monitor
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp config.example.yaml config.yaml
# 編輯 config.yaml

# 安裝為開機自啟服務
sudo cp deploy/asa-vpn-monitor.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now asa-vpn-monitor
sudo systemctl status asa-vpn-monitor
```

### 方式 C：遠端 Windows Server

```powershell
cd C:\opt\asa5525-vpn-monitor
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
copy config.example.yaml config.yaml
# 編輯 config.yaml

# 開放防火牆埠（Web 8080/TCP 與 Syslog 1514/UDP）
New-NetFirewallRule -DisplayName "ASA VPN Monitor Web" -Direction Inbound -Protocol TCP -LocalPort 8080 -Action Allow
New-NetFirewallRule -DisplayName "ASA VPN Monitor Syslog" -Direction Inbound -Protocol UDP -LocalPort 1514 -Action Allow

# 啟動服務
.\.venv\Scripts\python -m app.main --config config.yaml
```

### 先用「離線模擬模式」試看網頁（不需連線 ASA）

```bash
python -m app.main --demo
```
啟動後開啟瀏覽器：`http://127.0.0.1:8080`

---

## 二、Cisco ASA 5525-X 端設定參考

> ⚠️ **正式環境注意**：以下指令會變更 ASA 設定，請先確認變更窗口並先 `write memory` 前於測試確認。程式本身只使用唯讀 `show` 指令，不會修改 ASA 設定。

### 1. 建立最小權限唯讀 SSH 監控帳號（建議）

```cisco
username vpn_monitor password <STRONG_PASSWORD> privilege 5
privilege show level 5 mode exec command vpn-sessiondb
privilege show level 5 mode exec command crypto
aaa authentication ssh console LOCAL
ssh <遠端監控主機IP> 255.255.255.255 inside
```

> 若現場使用 privilege 15 帳號（或 TACACS+/RADIUS），可直接使用現有唯讀帳號，不需額外設定 `privilege show`。

### 2. 設定 Syslog 送到遠端監控主機（捕捉暴力破解來源 IP 必開）

```cisco
logging enable
logging timestamp
logging trap informational
logging host inside <遠端監控主機IP> 17/1514
```

*(註：`17/1514` 代表 UDP 1514 埠，無須在 Linux 上使用 root 權限綁定 514 埠。)*

---

## 三、所有可用端點

| 路徑 | 用途 |
|---|---|
| `/` | 繁體中文即時 Web 儀表板 |
| `/api/overview` | 儀表板完整 JSON 資料（快照 + 來源 IP 情報 + 趨勢） |
| `/api/syslog` | 查詢歷史與即時 Syslog 安全事件（支援 `source_ip`、`event_type` 篩選） |
| `/api/poll-now` | `POST` 立即觸發一次 ASA SSH 輪詢 |
| `/api/export/sessions.csv` | 下載目前線上 VPN 明細 CSV（含 UTF-8 BOM，Excel 開啟不亂碼） |
| `/api/export/sessions.json` | 下載目前完整快照 JSON |
| `/metrics` | Prometheus 指標端點（可直接接 Grafana） |
| `/api/zabbix/lld` | Zabbix Low-Level Discovery JSON（探索 L2L Peer） |
| `/api/zabbix/stats` | Zabbix HTTP Agent 彙總 JSON |
| `/api/health` | 服務健康檢查端點 |
