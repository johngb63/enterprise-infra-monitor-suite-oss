# Proxmox VE Cluster + iSCSI/NFS + PBS 全方位即時監控戰情室

專為 **2→3 節點 Proxmox VE Cluster（搭配雙控 iSCSI / Multipath、NFS 與 Proxmox Backup Server）** 打造的企業內網監控系統，與 `asa5525-vpn-monitor` (`:8080`)、`fortiwan-monitor` (`:8081`) 同系列架構，並內建**三套戰情室統一頂部導覽列**與 **Microsoft Teams Webhook 告警推播**。

---

## 核心模組總覽

| 模組 | 說明 |
|---|---|
| **PVE REST API 唯讀輪詢（主軸）** | 使用最小權限 `PVEAuditor` API Token，支援多節點 Endpoint 自動 Failover；免裝 Agent 即可掌握 Cluster Quorum、HA、Node CPU / **`iowait%`** / Load / RAM / Swap / KSM / TLS 憑證到期日、實體磁碟 SMART / SSD Wearout、所有 VM/LXC 即時吞吐率與 Cluster 任務失敗紀錄。 |
| **SSH 唯讀深層採集（iSCSI / NFS / Thin / OOM）** | 專抓 PVE API 看不到的底層地雷：**`multipath -ll` 雙控路徑降級偵測**、`iscsiadm` Session、**LVM-Thin Metadata 水位（防 100% 鎖死）**、NFS Stale/Hang 偵測與即時延遲 (ms)、NTP 時間偏移、Corosync 雙 Link 狀態、以及過去 24h **Linux OOM Killer** 紀錄。 |
| **PBS 備份與 RPO 覆蓋率稽核** | 透過 PBS 唯讀 `Audit` Token 監控 Datastore 空間、Dedup Ratio、GC 與 Verify 損壞檔；自動交叉比對所有運行中 VM，揪出**未納入備份的裸奔 VM** 或超過 26h/50h 的 RPO 逾時告警，支援一鍵匯出 ISO 27001 稽核 CSV。 |
| **N-1 容災模擬 & 3 節點擴充就緒度** | 模擬任一節點突然斷電後的剩餘 RAM% 與 vCPU 超配比；針對 2 台擴充至 3 台提供 6 大檢核（Quorum 仲裁、PVE/Kernel 版本對齊、共享儲存一致性、NTP、Corosync、Live Migration 阻礙項）。 |
| **VM 設定體檢 & 遺忘快照稽核** | 自動抓出會阻擋遷移的**掛載 ISO** / 本地磁碟 / `cpu=host`、未啟用或無回應的 **`qemu-guest-agent`**、關鍵 DB VM 未關 Ballooning、`cache=writeback/unsafe`，以及超過 N 天未刪的**遺忘快照**。 |
| **Microsoft Teams Webhook 告警** | 支援新版 **Power Automate Workflows Adaptive Card** 與傳統 MessageCard；內建 `firing → resolved` 恢復通知、冷卻時間防風暴、告警靜音（24h/永久）與 Web 一鍵測試按鈕。 |
| **Prometheus + Zabbix + 三套導覽列** | 原生提供 `/metrics`（接 Grafana）與 `/api/zabbix/lld`、`/api/zabbix/stats`（接 Zabbix HTTP Agent）；頂部導覽列一鍵切換 ASA VPN / FortiWAN / Proxmox 三套系統。 |

---

## 一、先用「離線模擬模式」看戰情室（不需連線 PVE / PBS）

```powershell
# Windows
.\.venv\Scripts\python -m app.main --demo
```
```bash
# Linux / macOS
.venv/bin/python -m app.main --demo
```
開啟瀏覽器：`http://127.0.0.1:8082`

---

## 二、上線前唯讀設定參考（PVE / PBS / SSH / Teams）

> ⚠️ **正式環境注意**：以下建立帳號／Token／sudoers 的步驟會新增唯讀權限設定，請確認變更窗口後操作；程式執行期間全程僅使用唯讀查詢，不會異動任何正式環境設定。

### 1. 在 Proxmox VE 建立唯讀 API Token（只需在任一台 Cluster Node 執行一次）

```bash
pveum user add monitor@pve --comment "Read-only monitoring user"
pveum aclmod / -user monitor@pve -role PVEAuditor
pveum user token add monitor@pve readonly --privsep=0
# 記下回傳的 Token Secret，填入 config.yaml 或環境變數 PVE_TOKEN_SECRET
```

### 2. 在 Proxmox Backup Server (PBS) 建立唯讀 Audit Token

```bash
proxmox-backup-manager user create monitor@pbs --comment "Read-only monitor"
proxmox-backup-manager acl update / Audit --auth-id monitor@pbs
proxmox-backup-manager user generate-token monitor@pbs readonly
# 記下回傳的 Token Secret，填入 config.yaml 或環境變數 PBS_TOKEN_SECRET
```

### 3. 在各 PVE 節點建立最小權限 SSH 唯讀帳號（啟用 iSCSI / Multipath / LVM-Thin / NFS 監控用）

```bash
useradd -m -s /bin/bash pve-monitor
# 放上監控主機的 SSH 公鑰至 /home/pve-monitor/.ssh/authorized_keys
# 僅授權這 4 條唯讀查詢指令可免密碼 sudo：
cat <<'EOF' > /etc/sudoers.d/pve-monitor-readonly
pve-monitor ALL=(root) NOPASSWD: /sbin/multipath -ll, /usr/sbin/multipath -ll, /usr/bin/iscsiadm -m session, /sbin/lvs --units b --nosuffix --noheadings --separator | -o vg_name\,lv_name\,lv_attr\,lv_size\,data_percent\,metadata_percent, /usr/sbin/corosync-cfgtool -s
EOF
chmod 440 /etc/sudoers.d/pve-monitor-readonly
```

### 4. 設定 Microsoft Teams Webhook
1. 在 Teams 目標頻道點選 `...` → **工作流程 (Workflows)** → 選擇「**在收到 Webhook 要求時張貼至頻道 (Post to a channel when a webhook request is received)**」。
2. 複製產生的 Webhook URL，填入 `config.yaml` 的 `teams.webhook_url`（或設定環境變數 `TEAMS_WEBHOOK_URL`），並設 `teams.enabled: true`、`teams.format: "adaptive_card"`。
3. 啟動系統後，於「**告警中心與 Teams Webhook**」分頁點擊「**發送測試 Teams 卡片**」即可立即驗證。

### 5. 上線前先跑唯讀探測工具驗證權限

```bash
python scripts/probe_proxmox.py --config config.yaml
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
sudo mkdir -p /opt/proxmox-monitor
# 複製專案檔案至 /opt/proxmox-monitor
cd /opt/proxmox-monitor
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp config.example.yaml config.yaml
sudo cp deploy/proxmox-monitor.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now proxmox-monitor
```

---

## 四、所有可用端點

| 路徑 | 用途 |
|---|---|
| `/` | 繁體中文深色即時戰情室（含三套監控統一導覽列） |
| `/api/overview` | 儀表板完整 JSON（快照 + 24h 趨勢 + 告警歷史 + Portal 導覽） |
| `/api/nodes/{node}/trend` | 單一節點 24h CPU / iowait / RAM 趨勢 |
| `/api/vms/{vmid}/trend` | 單一 VM 24h CPU / RAM / Disk / Net 趨勢 |
| `/api/poll-now` | `POST` 立即觸發一次採集 |
| `/api/alerts/mute` / `/api/alerts/unmute` | `POST` 告警靜音／解除靜音 |
| `/api/teams/test` | `POST` 一鍵測試 Microsoft Teams Webhook |
| `/api/export/vms.csv` | 匯出 VM 資源與設定體檢清冊 CSV（含 UTF-8 BOM） |
| `/api/export/backups.csv` | 匯出 ISO 27001 / DR 備份 RPO 稽核報表 CSV（含 UTF-8 BOM） |
| `/api/export/alerts.csv` | 匯出告警清單 CSV |
| `/api/export/snapshot.json` | 下載完整 JSON 快照 |
| `/metrics` | Prometheus 指標端點（接 Grafana） |
| `/api/zabbix/lld` | Zabbix Low-Level Discovery JSON（`?type=all\|node\|vm\|storage\|multipath\|pbs`） |
| `/api/zabbix/stats` | Zabbix HTTP Agent 彙總 JSON |
| `/api/health` | 服務健康檢查端點 |
