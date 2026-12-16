#!/bin/sh
# =====================================================================
# 模組名稱：ISO 27001 A.8.13 資訊備份有效性檢核模組
# 涵蓋：
# 1. ABB 實體核心主機 (範例任務，請依實際任務名稱修改)
# 2. Snapshot Replication (NAS-01 -> NAS-02 整合彙總)
# 3. Hyper Backup (異地 NAS、Synology C2、本地 USB 外接硬碟)
#
# 注意：本檔為去識別化範例版。主機名稱、任務名稱與路徑皆為範例值，
# 部署前請依實際環境自行修改。
# 查不到完成紀錄時一律顯示未查得，不輸出假正常結果。
# =====================================================================
NOW_TIME=$(date '+%s')
ONE_DAY_AGO=$((NOW_TIME - 86400))
ABB_ACTIVITY_DB="/volume1/@ActiveBackup/activity.db"
NAS01_DB="/volume1/Public/log/SYNOSYSLOGDB__LOCALARCH.DB"
SNAP_DB="/volume1/@appconf/SnapshotReplication/replica.db"

# 1. 實體伺服器整機備份 (ABB) - 範例任務名稱，請依實際 ABB 任務修改
echo "[實體伺服器整機備份 (ABB)]"
for task in "範例任務A Backup" "範例任務B Backup"; do
SUCCESS_TIME=""
if [ -f "$ABB_ACTIVITY_DB"]; then
END_TS=$(sqlite3 "$ABB_ACTIVITY_DB" "SELECT time_end FROM result_table WHERE task_name = '$task' AND status = 2 AND (time_end - time_start) > 10 AND time_end >= $((NOW_TIME - 129600)) ORDER BY result_id DESC LIMIT 1;" 2>/dev/null)
if [ -n "$END_TS"] && [ "$END_TS" -gt 0]; then
SUCCESS_TIME=$(date -d "@${END_TS}" '+%Y-%m-%d %H:%M:%S')
fi
fi

if [ -n "$SUCCESS_TIME"]; then
echo "• ${task}: ${SUCCESS_TIME}"
else
echo "• ${task}: 過去 24 小時未查得實質備份完成紀錄"
fi
done

# 2. 本地快照異機複寫 (Snapshot Replication NAS-01 -> NAS-02) - 整合顯示
echo ""
echo "[本地快照異機複寫 (Snapshot Replication)]"

if [ -f "$SNAP_DB"]; then
TOTAL_TASKS=$(sqlite3 "$SNAP_DB" "SELECT COUNT(*) FROM replica_record WHERE target_server LIKE '%NAS-02%';" 2>/dev/null)
[ -z "$TOTAL_TASKS"] && TOTAL_TASKS=0

ERROR_TASKS=$(sqlite3 "$SNAP_DB" "SELECT COUNT(*) FROM replica_record WHERE target_server LIKE '%NAS-02%' AND last_result!= 0;" 2>/dev/null)
[ -z "$ERROR_TASKS"] && ERROR_TASKS=0

if [ "$TOTAL_TASKS" -gt 0] && [ "$ERROR_TASKS" -eq 0]; then
echo "• NAS-01 複寫至 NAS-02: 核心共用資料夾全數同步成功 (${TOTAL_TASKS}/${TOTAL_TASKS} 成功)"
elif [ "$ERROR_TASKS" -gt 0]; then
echo "• ⚠️NAS-01 複寫至 NAS-02: 偵測到 ${ERROR_TASKS} 個資料夾複寫失敗！"
else
echo "• NAS-01 複寫至 NAS-02: 未查得複寫任務紀錄，請確認 target_server 名稱與排程狀態"
fi
elif [ -f "$NAS01_DB"]; then
REPL_COUNT=$(sqlite3 "$NAS01_DB" "SELECT COUNT(*) FROM logs WHERE utcsec >= $ONE_DAY_AGO AND (msg LIKE '%Replication from [NAS-01]%' OR msg LIKE '%Snapshot Replication%') AND (msg LIKE '%success%' OR msg LIKE '%completed%');" 2>/dev/null)
[ -z "$REPL_COUNT"] && REPL_COUNT=0
if [ "$REPL_COUNT" -gt 0]; then
echo "• NAS-01 複寫至 NAS-02: 過去 24H 完成 ${REPL_COUNT} 次共用資料夾同步作業"
else
echo "• NAS-01 複寫至 NAS-02: 過去 24H 未查得同步完成紀錄"
fi
else
echo "• NAS-01 複寫至 NAS-02: 未查得複寫資料庫與本機日誌，無法確認"
fi

# 3. 檔案伺服器異地與外接備份 (Hyper Backup)
echo ""
echo "[檔案伺服器異地與外接備份 (Hyper Backup)]"
if [ -f "$NAS01_DB"]; then
HB_REMOTE_OK=$(sqlite3 "$NAS01_DB" "SELECT ldate || ' ' || ltime FROM logs WHERE utcsec >= $ONE_DAY_AGO AND msg LIKE '%[NAS-REMOTE]%' AND (msg LIKE '%finished successfully%' OR msg LIKE '%completed%') ORDER BY id DESC LIMIT 1;" 2>/dev/null)
if [ -n "$HB_REMOTE_OK"]; then
echo "• 異地備份 (NAS-REMOTE): ${HB_REMOTE_OK}"
else
echo "• 異地備份 (NAS-REMOTE): 過去 24H 未查得完成紀錄"
fi

HB_C2_OK=$(sqlite3 "$NAS01_DB" "SELECT ldate || ' ' || ltime FROM logs WHERE utcsec >= $ONE_DAY_AGO AND (msg LIKE '%Synology C2%' OR msg LIKE '%[C2]%') AND (msg LIKE '%finished successfully%' OR msg LIKE '%completed%') ORDER BY id DESC LIMIT 1;" 2>/dev/null)
if [ -n "$HB_C2_OK"]; then
echo "• 雲端異地備份 (Synology C2): ${HB_C2_OK}"
else
echo "• 雲端異地備份 (Synology C2): 未查得過去24H完成紀錄"
fi

HB_USB_OK=$(sqlite3 "$NAS01_DB" "SELECT ldate || ' ' || ltime FROM logs WHERE utcsec >= $ONE_DAY_AGO AND msg LIKE '%[USB-EXAMPLE]%' AND (msg LIKE '%finished successfully%' OR msg LIKE '%completed%') ORDER BY id DESC LIMIT 1;" 2>/dev/null)
if [ -n "$HB_USB_OK"]; then
echo "• 本地外接硬碟 (USB-EXAMPLE): ${HB_USB_OK}"
else
echo "• 本地外接硬碟 (USB-EXAMPLE): 過去 24H 未查得完成紀錄"
fi
else
echo "• 本機日誌資料庫不存在，Hyper Backup 狀態無法確認"
fi

exit 0
