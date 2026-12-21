# VMware vSphere 6.5+ / vCenter 全方位即時監控戰情室

專為 **VMware vCenter 6.5+ (`192.168.10.21` / `corp.local`)** 雙叢集環境打造的企業內網監控系統，與 `asa-vpn-monitor` (`:8080`)、`fortiwan-monitor` (`:8081`)、`proxmox-monitor` (`:8082`)、`hardware-nas-monitor` (`:8084`) 採用完全一致的架構與深色戰情室風格，並內建**統一頂部導覽列**與 **Microsoft Teams Webhook 告警推播**。

---

## 核心模組總覽

| 模組 | 說明 |
|---|---|
| **vSphere SOAP API 唯讀輪詢（`pyVmomi`）** | 使用最小權限 `Read-only` 帳號，每次輪詢完畢自動 `Disconnect` 不在 vCenter 6.5 累積閒置 Session；支援 OpenSSL 3 連線 vSphere 6.5 舊版 TLS Cipher (`allow_legacy_tls: true`)。 |
| **ESXi 主機與硬體健康（含原生告警明細）** | 完整呈現各叢集 ESXi 連線狀態、CPU/RAM/Uptime、NTP (`ntpd`)、實體網卡 Up/Down、異常硬體感測器（電源/風扇/溫度/RAID/記憶體），並直接抓出主機黃/紅燈的 **vCenter Triggered Alarms 明細**。 |
| **vCenter & ESXi 憑證到期日預警** | 純唯讀 TLS 握手即時監測 `192.168.10.21` 與所有在線 ESXi 的 X.509 憑證剩餘天數（預設 30 天黃燈、14 天紅燈），預防 vSphere 6.5 憑證過期造成服務中斷。 |
| **Datastore 水位、超配與 Multipath 多路徑** | 監控 VMFS / NFS 空間、Thin Provisioning 超配倍數、SQLite 14 天線性成長推估「距離 90% 寫滿天數」，並直接透過 API 抓取各 ESXi 的 iSCSI/FC **Multipath Active/Dead 路徑**（免開 ESXi SSH）。 |
| **VM 深度體檢 & 遺忘快照稽核** | 自動揪出 **Need Consolidation（需合併磁碟）**、超過 7/30 天的遺忘快照、會阻礙 vMotion 的掛載 ISO 與本機儲存、VMware Tools 異常、**Ballooning / Swapping**、**CPU Ready %**，以及透過 VMware Tools 免 Agent 讀取 **Guest OS 磁碟空間（C:/D:/ `/`）**。 |
| **閒置空間回收 & Proxmox 遷移規劃** | 自動彙算全站關機 VM 空間佔用排行與各 Datastore 開機/關機/未歸屬空間拆解；提供 **vSphere → Proxmox VE 遷移清冊**（VMDK、Thin/Thick、VLAN/PortGroup、Firmware、阻礙項）並支援 `/api/export/migration.csv` 一鍵匯出。 |
| **Cluster N-1 容災模擬 & 6.5 檢核表** | 依各 Cluster 獨立模擬單台 ESXi 斷電後的剩餘 RAM% 與 vCPU 超配比；提供 Build 版本一致性、憑證、HA、NTP、多路徑與快照衛生 6 大檢核，並支援直接顯示 ESXi `configIssue` 設定提醒。 |
| **Telegram / Teams + Prometheus + Zabbix** | 可搭配同系列 `telegram-notifier` 實現全站戰情室統一 Telegram 告警、早安健康日報與雙向指令，亦內建 Teams Webhook（Adaptive Card 1.4）與 `/metrics`、`/api/zabbix/lld`、`/api/zabbix/stats`、CSV/JSON 匯出。 |

---

## 一、先用「離線模擬模式」看戰情室（不需連線 vCenter）

```powershell
# Windows
.\.venv\Scripts\python -m app.main --demo
```
```bash
# Linux / macOS
.venv/bin/python -m app.main --demo
```
開啟瀏覽器：`http://127.0.0.1:8083`

---

## 二、上線前唯讀設定步驟（vCenter 6.5 `192.168.10.21`）

> ⚠️ **正式環境注意**：以下建立唯讀帳號的步驟會在 vCenter 新增一個最小權限使用者，請確認變更窗口後操作；監控程式執行期間全程僅執行唯讀查詢，不會修改任何設定。

### 1. 在 vCenter 6.5 建立唯讀帳號
1. 登入 `https://192.168.10.21/ui`（或 Web Client）。
2. 進入 **Administration → Single Sign-On → Users and Groups → Users**（Domain 選 `vsphere.local`），新增使用者 `monitor`（建議設強密碼）。
3. 回到 **Hosts and Clusters**，點選最上層 **`192.168.10.21`** → **Permissions** 分頁 → 新增權限：
   - User：`monitor@vsphere.local`
   - Role：**Read-only**
   - 勾選 **Propagate to children**

### 2. 上線前先跑唯讀探測工具驗證（建議）

```bash
# 先純測 443 連通性與 TLS 憑證（免帳密）：
python scripts/probe_vsphere.py --host 192.168.10.21 --tls-only

# 驗證唯讀帳號採集結果：
cp config.example.yaml config.yaml
# 編輯 config.yaml 或以環境變數 VSPHERE_PASSWORD 提供密碼
python scripts/probe_vsphere.py --config config.yaml
```

---

## 三、部署方式

### 方式 A：Docker Compose（推薦）
```bash
cp config.example.yaml config.yaml
# 編輯 config.yaml 後啟動
docker compose up -d
```

### 方式 B：Linux + systemd
```bash
sudo mkdir -p /opt/vsphere-monitor
# 複製專案檔案至 /opt/vsphere-monitor
cd /opt/vsphere-monitor
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp config.example.yaml config.yaml
sudo cp deploy/vsphere-monitor.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now vsphere-monitor
```

---

## 四、所有可用端點

| 路徑 | 用途 |
|---|---|
| `/` | 繁體中文深色即時戰情室（含跨系統統一導覽列） |
| `/api/overview` | 儀表板完整 JSON（快照 + 24h 趨勢 + 告警歷史 + Portal 導覽） |
| `/api/hosts/{host}/trend` | 單台 ESXi 主機 24h CPU / RAM 趨勢 |
| `/api/vms/{mo_id}/trend` | 單台 VM 24h CPU / RAM / Balloon / Swap 趨勢 |
| `/api/poll-now` | `POST` 立即觸發一次採集 |
| `/api/alerts/mute` / `/api/alerts/unmute` | `POST` 告警靜音／解除靜音 |
| `/api/teams/test` | `POST` 一鍵測試 Microsoft Teams Webhook |
| `/api/export/vms.csv` | 匯出 VM 清冊與健檢警示 CSV（含 UTF-8 BOM） |
| `/api/export/snapshots.csv` | 匯出全站快照清冊 CSV（含 UTF-8 BOM） |
| `/api/export/alerts.csv` | 匯出告警清單 CSV |
| `/api/export/snapshot.json` | 下載完整 JSON 快照 |
| `/metrics` | Prometheus 指標端點（接 Grafana） |
| `/api/zabbix/lld` | Zabbix LLD JSON（`?type=all\|cluster\|host\|vm\|datastore\|multipath`） |
| `/api/zabbix/stats` | Zabbix HTTP Agent 彙總 JSON |
| `/api/health` | 服務健康檢查端點 |
