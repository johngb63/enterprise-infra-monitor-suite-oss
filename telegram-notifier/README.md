# 企業內網五大監控戰情室統一 Telegram 告警與雙向互動 Bot

單一輕量守護服務，統一監控五大戰情室（`:8080` ASA VPN、`:8081` FortiWAN、`:8082` Proxmox VE、`:8083` VMware vSphere 6.5、`:8084` 硬體與 NAS）與各服務本身存活狀態。

## 功能
- **即時告警推播與恢復通知**：內建 SQLite 狀態機（`firing → escalated → resolved`）、冷卻時間防風暴，並尊重各戰情室網頁上的靜音設定。
- **每日 08:30 早安健康日報**：自動彙整全站系統總覽推播至 Telegram。
- **Telegram 雙向查詢指令**（嚴格限白名單 Chat ID）：
  - `/status`：即時查看全站戰情室健康總覽
  - `/alerts`：列出目前所有未靜音告警
  - `/report`：立即產出完整健康日報
  - `/level critical` / `/level warning`：手機即時切換推播門檻
  - `/help`：指令說明
