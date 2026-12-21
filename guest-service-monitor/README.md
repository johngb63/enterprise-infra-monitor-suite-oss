# Guest VM & Business Service Liveness Monitor (`guest-service-monitor`)

免安裝 Agent 的虛擬機（Proxmox VE + VMware vSphere）智慧存活、關鍵服務埠（SQL / Web / AD / TACACS+）與 HTTPS 憑證到期戰情室。

## 六大實戰核心特色
1. **智慧預期運行基準（Expected-Running Baseline）**：自動從同機 `proxmox-monitor` 與 `vsphere-monitor` 同步所有運行中 VM 納入保護；支援網頁一鍵切換「預期關機」或「1 小時維護視窗」。
2. **Proxmox 無 Agent VM 之 MAC → ARP 自動反查 IP**：即使未安裝 QEMU Guest Agent，亦可唯讀查詢網卡 MAC 並自動對照二層 ARP 表找出 IP 進行 Ping 與 Port 探活。
3. **多訊號交叉死因診斷（Zombie / BSOD 偵測）**：結合電源狀態、Tools/QGA 心跳、ICMP Ping、關鍵服務 Port 與 Uptime 突降，精準區分「非預期關機」、「OS 藍屏死當」、「網路失聯」、「關鍵服務中斷」與「剛剛重開機」。
4. **宿主機連坐告警抑制（Parent-Child Dependency）**：當 ESXi 或 Proxmox 節點本身異常時，自動折疊底下所有 Guest 失聯告警為單一根因告警，杜絕 Telegram 告警風暴。
5. **死前最後遺言（Last Gasp Metrics）**：告警內直接附上該 VM 當機前最後一筆正常 CPU / RAM / 磁碟數據，免開電腦即可初步判斷是否為 OOM 或磁碟塞滿所致。
6. **業務網站與 HTTPS 憑證到期監控**：支援自訂 `Host` / SNI 標頭（如單機多網域 Nginx 虛擬主機）、HTTP 狀態碼、回應延遲與 TLS 憑證剩餘天數告警。
