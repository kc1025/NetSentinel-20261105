# 資訊安全監控日報腳本（去識別化範例版）

Synology NAS 上以 root 排程執行的每日資安監控日報，彙整防火牆、ESXi、應用/資料庫主機與 NAS 的 syslog，產出報表歸檔（SHA-256 校驗）並經 Apprise 推播。

## 檔案

- `cron_check_update.sh` — 主腳本：日誌總量檢核 (A.8.15)、備份檢核 (A.8.13)、特權帳號稽核 (A.8.2)、異常統計 (A.8.16)、歸檔 (A.8.24)。內部連線阻擋中，AnyDesk 服務（`service` 符合 `/AnyDesk/i`）會收斂合併為單一筆 `目標連線遭阻擋 (AnyDesk-AnyDesk)` 並累計次數，其餘連線維持顯示目標 IP:埠號與服務名稱。
- `audit_modules/check_a8_13_backup.sh` — 備份模組：ABB 整機備份、Snapshot Replication、Hyper Backup（異地 NAS / Synology C2 / USB 外接硬碟）。查不到完成紀錄時顯示未查得，不輸出假正常結果。

## 部署前必改

本目錄為去識別化範例，主機名稱（ESXi-01、APP-01、DB-01、NAS-01/02、NAS-REMOTE）、IP、ABB 任務名稱與路徑皆為範例值：

1. 修改兩支腳本開頭的資料庫路徑與主機名稱，對應實際 Log Center 匯出目錄。
2. 填入主腳本 awk `dict` 的內部 IP 對照表（範例僅 3 筆）。
3. `apprise.txt` 自行建立並填入通知設定；真實 token/URL 切勿提交至版控。
4. 放置路徑範例：主腳本 `/volume1/docker/apprise/cron_check_update.sh`，模組 `/volume1/docker/apprise/audit_modules/`，`chmod +x` 後以 DSM 任務排程每日執行。

## 注意

- 尚未在實機以此範例版驗證；部署前請先在測試環境執行並核對報表輸出。
- Hyper Backup 任務在日誌中的名稱若與範例不同（`[NAS-REMOTE]`、`[C2]`、`[USB-EXAMPLE]`），請抽查本機日誌 `msg` 關鍵字後調整 LIKE 條件。
