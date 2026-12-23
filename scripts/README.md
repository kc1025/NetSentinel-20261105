# 資訊安全監控日報腳本（去識別化範例版）

Synology NAS 上以 root 排程執行的每日資安監控日報，彙整防火牆、ESXi、應用/資料庫主機與 NAS 的 syslog，產出報表歸檔（SHA-256 校驗）並經 Apprise 推播。

## 檔案

- `cron_check_update.sh` — 主腳本：日誌總量檢核 (A.8.15)、備份檢核 (A.8.13)、特權帳號稽核 (A.8.2)、異常統計 (A.8.16)、歸檔 (A.8.24)。
- `audit_modules/check_a8_13_backup.sh` — 備份模組：ABB 整機備份、Snapshot Replication、Hyper Backup（異地 NAS / Synology C2 / USB 外接硬碟）。查不到完成紀錄時顯示未查得，不輸出假正常結果。

## 2026-12-23 修正經驗

- **SDNS 評級失敗與封鎖頁分開統計**：FortiGate DNS 過濾在 SDNS 評級失敗時把正常網域導向 FortiGuard SDNS Blocked Page，後續 HTTPS 連線 log 含 `Blocked`（大寫 B），SQLite `LIKE` 不分大小寫會撈到、awk `/block/` 分大小寫卻對不上，整對 log 掉進「內部資安警報」誤報。修正：分類一律轉小寫比對，SDNS 評級失敗與封鎖頁各自成類。
- **去重**：SDNS DNS 查詢同一筆會對兩個 DNS 伺服器各寫一筆，以 `xid+qname` 去重；封鎖頁進出兩筆以 `sessionid` 去重。
- **完整統計不取樣**：廣播封包在 SQL 階段先排除、不設 LIMIT。取樣（LIMIT 20000）會讓外部噪音佔滿名額，內部事件數字失真（實測 SDNS 取樣 272 次、完整 784 次）。
- **彙總精簡**：異常統計改總量＋影響主機數＋前五名，內部阻擋拆 DNS／AnyDesk／其他三類；高風險威脅與真警報保留逐筆。
- **推播分段**：Telegram 單則上限 4096 字，整份日報超長會被拒收且錯誤被 `>/dev/null 2>&1` 吞掉。修正：自動分段推播、結果寫入 `apprise_last.log` 不吞錯誤。
- **備份假正常**：查不到完成紀錄的 fallback 不可顯示「正常／排程在線」，一律【注意】未查得。Snapshot Replication 實際 schema 無 `replica_record` 表，正確查詢為 `plan JOIN share_replication JOIN remote_conn` 以 `replica_addr` 篩選、`plan.status=1` 為正常。
- **連帶根因**：SDNS anycast DoT（TCP 853）連通失敗時，DNS 解析被導向封鎖頁 IP，連 NAS 的 NTP 校時（time.google.com 解析）都失敗；授權正常時改 unicast（`fortiguard-anycast disable`＋`sdns-server-ip` 清單，UDP 53）可恢復。NTP 封包（UDP 123）也要確認防火牆政策有放行。

## 部署前必改

本目錄為去識別化範例，主機名稱（ESXi-01、APP-01、DB-01、NAS-01/02、NAS-REMOTE）、IP、ABB 任務名稱與路徑皆為範例值：

1. 修改兩支腳本開頭的資料庫路徑與主機名稱，對應實際 Log Center 匯出目錄。
2. 填入主腳本 awk `dict` 的內部 IP 對照表（範例僅 3 筆）。
3. 備份模組 `replica_addr = '10.0.0.49'` 改為實際複寫夥伴伺服器 IP。
4. `apprise.txt` 自行建立並填入通知設定；真實 token/URL 切勿提交至版控。
5. 放置路徑範例：主腳本 `/volume1/docker/apprise/cron_check_update.sh`，模組 `/volume1/docker/apprise/audit_modules/`，`chmod +x` 後以 DSM 任務排程每日執行。

## 注意

- 範例版未在實機驗證；部署前請先在測試環境執行並核對報表輸出。實機原版已於 2026-12-23 驗證完整統計、彙總與分段推播。
- Hyper Backup 任務在日誌中的名稱若與範例不同（`[NAS-REMOTE]`、`[C2]`、`[USB-EXAMPLE]`），請抽查本機日誌 `msg` 關鍵字後調整 LIKE 條件。
