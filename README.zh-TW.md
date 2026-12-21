# Enterprise Infrastructure Monitor Suite（企業內網全方位監控戰情室）

[English](README.md) | [繁體中文](README.zh-TW.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Docker Demo](https://img.shields.io/badge/Docker-一鍵離線%20Demo-2496ED.svg)](#方式-a一鍵離線-demo-模式免連線真實設備最快體驗)
[![Security: Read-Only](https://img.shields.io/badge/Security-唯讀採集-brightgreen.svg)](SECURITY.md)

一套模組化、可跨公司快速部署的 **企業基礎架構監控與告警平台**，涵蓋虛擬化、光纖儲存、NAS、多廠牌伺服器帶外硬體（OOB）、Cisco 交換器與自動拓樸、防火牆／負載平衡與 Telegram 雙向維運機器人，並透過統一單一登入入口（SSO Portal）整合為單一操作介面。

---

## 畫面預覽（離線 Demo 模式）

| 全機房端到端即時拓樸圖（SSO Portal） | Proxmox VE Cluster 戰情室 |
|---|---|
| ![全機房端到端即時拓樸圖](docs/screenshots/topology.png) | ![Proxmox VE 戰情室](docs/screenshots/proxmox-dashboard.png) |

---

## 系統架構

```mermaid
flowchart LR
    User["維運人員瀏覽器"] --> Portal["SSO Portal (:8088)<br/>單一登入 + NOC 七合一總覽"]
    Portal --> ASA["ASA VPN Monitor<br/>127.0.0.1:8080"]
    Portal --> FW["FortiWAN Monitor<br/>127.0.0.1:8081"]
    Portal --> PVE["Proxmox VE Monitor<br/>127.0.0.1:8082"]
    Portal --> VS["VMware vSphere Monitor<br/>127.0.0.1:8083"]
    Portal --> HW["Hardware & NAS Monitor<br/>127.0.0.1:8084"]
    Portal --> GS["Guest & Service Monitor<br/>127.0.0.1:8085"]
    Portal --> NET["Network Switch Monitor<br/>127.0.0.1:8086"]

    MD["Dell MD3820f (SMcli 唯讀排程)"] -->|X-Ingest-Token| Portal
    VS --> VC["vCenter / ESXi API + FC HBA"]
    VS --> CIMC["Cisco IMC XML API"]
    HW --> RF["Redfish API<br/>(Dell iDRAC / Fujitsu iRMC / HPE iLO)"]
    HW --> SYNO["Synology SNMP / DSM API"]
    NET --> SW["Cisco IOS / IOS-XE / C1300<br/>SNMPv2c/v3 + ICMP + CDP/LLDP"]
    GS --> PVE & VS

    TG["Telegram Notifier Bot<br/>告警狀態機 + 08:30 早安日報 + /status"] --> ASA & FW & PVE & VS & HW & GS & NET
```

---

## 模組清冊

> **不用全裝，也不用跟作者一模一樣的硬體！**  
> 多數模組採用通用標準協定（Proxmox API、vSphere API、DMTF Redfish、Synology SNMP/DSM、`generic_snmp`、`icmp_only`），只要挑選你環境有的設備啟用即可：
> - **Homelab / 小型機房（Proxmox + NAS + 告警）：** `proxmox-monitor` + `hardware-nas-monitor` + `telegram-notifier`
> - **VMware + 交換器：** `vsphere-monitor` + `network-monitor`（支援 `generic_snmp` / `icmp_only` / Cisco）+ `portal`
> - **純伺服器硬體帶外監控：** `hardware-nas-monitor`（Dell iDRAC / HPE iLO / Fujitsu iRMC / Lenovo XCC 通用）
> - **特定廠牌（選配）：** `asa-vpn-monitor`（Cisco ASA）、`fortiwan-monitor`（Fortinet FortiWAN），以及 `vsphere-monitor` 內選配的 MD3820f / Cisco IMC 模組

| 目錄 | 預設內部埠 | 監控對象與核心功能 |
|---|---|---|
| `portal/` | `0.0.0.0:8088` | **統一單一登入閘道 (SSO)** + 全站 NOC 七合一總覽牆與端到端即時拓樸，將所有子系統隔離於內部網路，僅留單一認證入口 |
| `vsphere-monitor/` | `127.0.0.1:8083` | VMware vSphere 6.5+ 唯讀監控（Cluster / ESXi / VM CPU Ready & Guest Disk / 憑證到期 / 快照稽核 / N-1 容災 / Proxmox 遷移清冊 / FC HBA / Dell MD3820f / Cisco IMC） |
| `proxmox-monitor/` | `127.0.0.1:8082` | Proxmox VE Cluster（節點 Quorum / VM / 儲存 / PBS 備份狀態 / 趨勢圖 / 告警） |
| `hardware-nas-monitor/` | `127.0.0.1:8084` | **通用 DMTF Redfish**（Dell iDRAC、Fujitsu iRMC、HPE iLO、Lenovo XCC）實體硬碟 / RAID / 電源 / 風扇 / 溫度 + **Synology NAS**（SNMP v2c/v3 唯讀或 DSM API：儲存集區 / Volume / 硬碟 S.M.A.R.T. / 溫度） |
| `guest-service-monitor/` | `127.0.0.1:8085` | **免裝 Agent 之 Guest VM 與關鍵業務服務存活戰情室**（自動同步 PVE+vSphere 預期基準、MAC→ARP 自動反查 IP、BSOD/Zombie 死因診斷、SQL/Web/AD/TACACS+ Port 探活、HTTPS 憑證效期、宿主機連坐折疊與死前最後遺言） |
| `network-monitor/` | `127.0.0.1:8086` | **企業網路交換器與拓樸戰情室**（Cisco Catalyst IOS/IOS-XE 與 C1300 RADLAN MIB 唯讀 SNMPv2c/v3、ICMP 存活、64-bit 即時流量與 Error/Discard Δ、Port-Channel 聚合健康、CDP/LLDP 自動拓樸與 1U 機箱面板視覺化） |
| `fortiwan-monitor/` | `127.0.0.1:8081` | FortiWAN 多 WAN 線路流量、連線數與 Syslog 資安事件分析 |
| `asa-vpn-monitor/` | `127.0.0.1:8080` | Cisco ASA VPN 在線連線、登入失敗統計與暴力破解偵測 |
| `telegram-notifier/` | 背景服務 | 統一輪詢各戰情室、去抖動狀態機（`firing` → `resolved`）、冷卻控制、每日 08:30 早安健康日報與互動指令（`/status`、`/alerts`、`/report`、`/level`） |

---

## 快速開始

### 方式 A：一鍵離線 Demo 模式（免連線真實設備，最快體驗）

```bash
git clone https://github.com/johngb63/enterprise-infra-monitor-suite-oss.git
cd enterprise-infra-monitor-suite-oss
docker compose -f docker-compose.demo.yml up -d --build
```

啟動後開啟瀏覽器前往 `http://127.0.0.1:8088`（Demo 預設帳密：`admin` / `demo1234`，僅供本機展示）。

### 方式 B：正式環境 Docker Compose 一鍵部署

1. **建立環境變數檔**
   ```bash
   cp .env.example .env
   chmod 600 .env
   # 編輯 .env 填入正式唯讀帳密、SNMP Community 與 Token
   ```

2. **依各模組範本建立正式 `config.yaml`**（已被 `.gitignore` 排除，不會提交進版控）
   ```bash
   cp deploy/portal.docker.example.yaml portal/config.yaml
   cp deploy/telegram.docker.example.yaml telegram-notifier/config.yaml
   for m in asa-vpn-monitor fortiwan-monitor proxmox-monitor vsphere-monitor hardware-nas-monitor guest-service-monitor network-monitor; do
     if [ -f "$m/config.example.yaml" ]; then
       cp "$m/config.example.yaml" "$m/config.yaml"
     fi
   done
   ```

3. **啟動服務**
   ```bash
   # 啟動戰情室 + SSO Portal
   docker compose up -d --build

   # 若同時啟用 Telegram 告警與日報 Bot
   docker compose --profile telegram up -d --build
   ```

4. **透過 HTTPS 反向代理提供存取**。Portal 預設只監聽主機的 `127.0.0.1`。Nginx 設定可參考 `deploy/nginx-https.conf.example`。

Compose 只會將 `docker-compose.yml` 中為各服務列出的環境變數傳入該容器。如果原有模組設定引用自訂環境變數，請在本機 Compose override 將它加到對應服務的 `environment`。Proxmox 的 Token Secret 請在 `.env` 使用 `PVE_TOKEN_SECRET`。

Guest Service Monitor 預設驗證 HTTPS 探測及 Proxmox 探索的憑證。若使用內部 CA，在對應的探測或探索項目指定 `ca_bundle_path`，再透過 Compose override 將 PEM 憑證以唯讀方式掛載到該路徑，並使用與憑證相符的 URL 主機名或 SNI。舊設備若確實需要例外，可在該項目設定 `verify_ssl: false`。

### 方式 C：Linux + systemd 原生部署

各模組皆已附帶安全加固的 systemd Unit 檔案（位於 `<module>/deploy/*.service`），可搭配獨立虛擬環境與 `/etc/*.env`（`chmod 640`）進行原生部署。

---

## 執行自動化測試

建議依各模組 `requirements.txt` 獨立執行 `pytest`，避免不同子系統共用 `app` 套件名稱造成匯入衝突：

```bash
for d in portal hardware-nas-monitor vsphere-monitor telegram-notifier proxmox-monitor fortiwan-monitor asa-vpn-monitor network-monitor guest-service-monitor; do
  if [ -d "$d/tests" ]; then
    echo "=== Testing $d ==="
    (cd "$d" && pytest -v)
  fi
done
```

---

## 資安設計原則
- **唯讀優先**：所有設備採集皆走唯讀 API / SNMP，不變更任何正式設備設定。
- **最小暴露面**：所有後端服務僅監聽內部網路或 `127.0.0.1`，對外僅開放統一 SSO Portal (`:8088`)。
- **非 root 執行**：Docker 容器與 systemd 服務皆支援以最小權限非 root 帳號（`monitor`）運作。
- **零明碼入庫**：密碼與 Token 一律由外部環境變數注入，`.gitignore` 強制排除所有 `config.yaml`、`.env` 與 SQLite 資料庫檔案。詳見 [SECURITY.md](SECURITY.md)。

---

## 授權條款
本專案採用 [MIT License](LICENSE) 釋出。Copyright (c) 2026 Mingyuan Chang (`johngb63`).
