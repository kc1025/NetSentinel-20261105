#!/bin/sh
# =====================================================================
# 腳本名稱：資訊安全監控日報 (單一標題精準對齊版)
# 執行帳號：root
#
# 注意：本檔為去識別化範例版。主機名稱、IP、路徑與下方 IP 對照表
# 皆為範例值，部署前請依實際環境自行修改，切勿直接套用。
# =====================================================================
APPRISE_DIR="/volume1/docker/apprise"
CONFIG_FILE="/volume1/docker/apprise/apprise.txt"
ARCHIVE_BASE="/volume1/Public/log/Audit_Reports"

# 各主機 syslog 資料庫路徑（範例，請依實際 Log Center 匯出目錄修改）
FG_DB="/volume1/Public/log/10.0.0.1/SYNOSYSLOGDB_10.0.0.1.DB"
VM_DB="/volume1/Public/log/ESXi-01/SYNOSYSLOGDB_ESXi-01.DB"
W3_DB="/volume1/Public/log/APP-01/SYNOSYSLOGDB_APP-01.DB"
DB_DB="/volume1/Public/log/DB-01/SYNOSYSLOGDB_DB-01.DB"
NAS02_DB="/volume1/Public/log/NAS-02/SYNOSYSLOGDB_NAS-02.DB"
NAS01_DB="/volume1/Public/log/SYNOSYSLOGDB__LOCALARCH.DB"

if [! -f "$CONFIG_FILE"]; then
echo "[錯誤] 找不到 $CONFIG_FILE 設定檔！"
exit 1
fi

NOW_TIME=$(date '+%s')
ONE_DAY_AGO=$((NOW_TIME - 86400))
DATE_TODAY=$(date -d "@$NOW_TIME" '+%Y-%m-%d')
DATE_YESTERDAY=$(date -d "@$ONE_DAY_AGO" '+%Y-%m-%d')
YEAR_MONTH=$(date -d "@$NOW_TIME" '+%Y-%m')

ARCHIVE_DIR="${ARCHIVE_BASE}/${YEAR_MONTH}"
mkdir -p "$ARCHIVE_DIR"
ARCHIVE_REPORT="${ARCHIVE_DIR}/Log_Audit_${DATE_TODAY}.log"

MSG_FILE="/tmp/apprise_msg.txt"
TMP_FG="/tmp/alert_fg.txt"
TMP_DB="/tmp/alert_db.txt"
TMP_VM="/tmp/alert_vm.txt"
TMP_W3="/tmp/alert_w3.txt"
TMP_NAS02="/tmp/alert_nas02.txt"
TMP_HEALTH="/tmp/health_check.txt"
TMP_BACKUP="/tmp/audit_backup.txt"
TMP_PRIV="/tmp/audit_priv.txt"

rm -f "$MSG_FILE" "$TMP_FG" "$TMP_DB" "$TMP_VM" "$TMP_W3" "$TMP_NAS02" "$TMP_HEALTH" "$TMP_BACKUP" "$TMP_PRIV"
touch "$TMP_FG" "$TMP_DB" "$TMP_VM" "$TMP_W3" "$TMP_NAS02" "$TMP_HEALTH" "$TMP_BACKUP" "$TMP_PRIV"

FG_TOTAL=0; NAS01_TOTAL=0; VM_TOTAL=0; W3_TOTAL=0; DB_TOTAL=0; NAS02_TOTAL=0

# 1. 防火牆 (FortiGate) 統計與內部連線解析
if [ -f "$FG_DB"]; then
FG_TOTAL=$(sqlite3 "$FG_DB" "SELECT COUNT(*) FROM logs WHERE utcsec >= $ONE_DAY_AGO AND host = '10.0.0.1';" 2>/dev/null)
[ -z "$FG_TOTAL"] && FG_TOTAL=0
[ "$FG_TOTAL" -eq 0] && echo "• 防火牆過去24H無日誌寫入！" >> "$TMP_HEALTH"

sqlite3 "$FG_DB" "SELECT msg FROM logs WHERE utcsec >= $ONE_DAY_AGO AND (msg LIKE '%deny%' OR msg LIKE '%block%' OR msg LIKE '%error%' OR msg LIKE '%fail%') ORDER BY id DESC LIMIT 2000;" 2>/dev/null | awk '
BEGIN {
# IP 對照表為範例，請依實際資產清冊自行填入
dict["192.168.0.10"] = "[範例部門-範例主機A]"
dict["192.168.0.11"] = "[範例部門-範例主機B]"
dict["10.0.0.13"] = "[範例部門-資產管理主機]"
ext_count = 0
}
function extract_field(line, key, p, rest, sp, qp, val) {
p = index(line, key "=")
if (p == 0) return ""
rest = substr(line, p + length(key) + 1)
if (substr(rest, 1, 1) == "\"") {
rest = substr(rest, 2)
qp = index(rest, "\"")
val = (qp > 0)? substr(rest, 1, qp - 1): rest
} else {
sp = index(rest, " ")
val = (sp > 0)? substr(rest, 1, sp - 1): rest
}
gsub(/"|;/, "", val)
return val
}
{
src = extract_field($0, "srcip")
dst = extract_field($0, "dstip")
dport = extract_field($0, "dstport")
svc = extract_field($0, "service")
threat = extract_field($0, "attack")

if (dst ~ /\.255$/ || dst == "255.255.255.255") next

if (src ~ /^192\.168\.0\./ || src ~ /^10\.0\.0\./) {
user = (src in dict)? dict[src]: "[未登錄內部主機-" src "]"
if (threat!= "") {
item = user " -> 威脅特徵: " threat
in_threat[item]++
} else if ($0 ~ /deny|block/) {
if (svc ~ /[Aa][Nn][Yy][Dd][Ee][Ss][Kk]/) {
item = user " -> 目標連線遭阻擋 (AnyDesk-AnyDesk)"
} else {
target = (dst!= "")? dst: "外部IP"
if (dport!= "") target = target ":" dport
if (svc!= "") target = target ", " svc
item = user " -> 目標連線遭阻擋 (" target ")"
}
in_deny[item]++
} else if ($0 ~ /no available Fortiguard SDNS servers/) {
item = user " -> FortiGuard SDNS 查詢異常"
in_sdns[item]++
} else {
item = user " -> 觸發資安事件警報"
in_alert[item]++
}
} else {
ext_count++
}
}
END {
if (ext_count > 0) {
print "• 外部掃描防禦：常態阻擋共 " ext_count " 次 (WAN->LAN)"
}
for (k in in_threat) print "• " k " (共 " in_threat[k] " 次) [需即時追查]"
for (k in in_sdns) print "• " k " (共 " in_sdns[k] " 次)"
for (k in in_alert) print "• " k " (共 " in_alert[k] " 次) [需覆核處置]"
for (k in in_deny) print "• " k " (共 " in_deny[k] " 次)"
}' > "$TMP_FG"
fi

# 2. 各主機日誌吞吐量讀取
[ -f "$NAS01_DB"] && NAS01_TOTAL=$(sqlite3 "$NAS01_DB" "SELECT COUNT(*) FROM logs WHERE utcsec >= $ONE_DAY_AGO;" 2>/dev/null)
[ -z "$NAS01_TOTAL"] && NAS01_TOTAL=0

if [ -f "$DB_DB"]; then
DB_TOTAL=$(sqlite3 "$DB_DB" "SELECT COUNT(*) FROM logs WHERE ldate = '${DATE_TODAY}' OR ldate = '${DATE_YESTERDAY}';" 2>/dev/null)
[ -z "$DB_TOTAL"] && DB_TOTAL=0
sqlite3 "$DB_DB" "SELECT msg FROM logs WHERE (ldate = '${DATE_TODAY}' OR ldate = '${DATE_YESTERDAY}') AND msg LIKE '%4625%' AND msg NOT LIKE '%APPCRASH%';" 2>/dev/null | awk '
{ count++} END { if(count > 0) print "DB-01: [登入失敗(4625)] 帳號密碼登入失敗 (共 " count " 次)"}' > "$TMP_DB"
fi

if [ -f "$W3_DB"]; then
W3_TOTAL=$(sqlite3 "$W3_DB" "SELECT COUNT(*) FROM logs WHERE ldate = '${DATE_TODAY}' OR ldate = '${DATE_YESTERDAY}';" 2>/dev/null)
[ -z "$W3_TOTAL"] && W3_TOTAL=0
sqlite3 "$W3_DB" "SELECT msg FROM logs WHERE (ldate = '${DATE_TODAY}' OR ldate = '${DATE_YESTERDAY}') AND msg LIKE '%4625%' AND msg NOT LIKE '%APPCRASH%';" 2>/dev/null | awk '
{ count++} END { if(count > 0) print "APP-01: [登入失敗(4625)] 帳號密碼登入失敗 (共 " count " 次)"}' > "$TMP_W3"
fi

if [ -f "$VM_DB"]; then
VM_TOTAL=$(sqlite3 "$VM_DB" "SELECT COUNT(*) FROM logs WHERE ldate = '${DATE_TODAY}' OR ldate = '${DATE_YESTERDAY}';" 2>/dev/null)
[ -z "$VM_TOTAL"] && VM_TOTAL=0
sqlite3 "$VM_DB" "SELECT msg FROM logs WHERE (ldate = '${DATE_TODAY}' OR ldate = '${DATE_YESTERDAY}') AND (priority < 4 OR msg LIKE '%error%' OR msg LIKE '%failed%') ORDER BY id DESC LIMIT 10;" 2>/dev/null | awk '
{ msg=$0; if(length(msg)>50) msg=substr(msg,1,50)"..."; print "ESXi-01: [ESXi異常] " msg}' | sort | uniq -c | while read -r count text; do
echo "${text} (共 ${count} 次)" >> "$TMP_VM"
done
fi

if [ -f "$NAS02_DB"]; then
NAS02_TOTAL=$(sqlite3 "$NAS02_DB" "SELECT COUNT(*) FROM logs WHERE ldate = '${DATE_TODAY}' OR ldate = '${DATE_YESTERDAY}';" 2>/dev/null)
[ -z "$NAS02_TOTAL"] && NAS02_TOTAL=0
sqlite3 "$NAS02_DB" "SELECT msg FROM logs WHERE (ldate = '${DATE_TODAY}' OR ldate = '${DATE_YESTERDAY}') AND (priority < 4 OR msg LIKE '%error%' OR msg LIKE '%fail%' OR msg LIKE '%warning%') ORDER BY id DESC LIMIT 10;" 2>/dev/null | awk '
{ msg=$0; if(length(msg)>50) msg=substr(msg,1,50)"..."; print "NAS-02: [備援機異常] " msg}' | sort | uniq -c | while read -r count text; do
echo "${text} (共 ${count} 次)" >> "$TMP_NAS02"
done
fi

# 3. 獨立執行 A.8.13 (備份) 與 A.8.2 (特權) 模組
if [ -x "/volume1/docker/apprise/audit_modules/check_a8_13_backup.sh"]; then
/volume1/docker/apprise/audit_modules/check_a8_13_backup.sh > "$TMP_BACKUP" 2>&1
fi

if [ -x "/volume1/docker/apprise/audit_modules/check_a8_02_privileged.sh"]; then
/volume1/docker/apprise/audit_modules/check_a8_02_privileged.sh > "$TMP_PRIV" 2>&1
fi

TITLE="資訊安全監控日報 (${DATE_TODAY})"

{
echo "==========================="
echo ""
echo "• 產表時間：$(date '+%Y-%m-%d %H:%M:%S')"
echo "• 檢核週期：過去 24 小時 (${DATE_YESTERDAY} ~ ${DATE_TODAY})"
if [ -s "$TMP_HEALTH"]; then
cat "$TMP_HEALTH"
else
echo "• 健康狀態：各核心系統日誌通道轉送連線正常"
fi

echo ""
echo "━━━━━━━━━━━━━━━━━━━"
echo ""
printf "• %-16s: %'d 筆\n" "防火牆" "$FG_TOTAL"
printf "• %-16s: %'d 筆\n" "ESXi-01 (ESXi)" "$VM_TOTAL"
printf "• %-16s: %'d 筆\n" "APP-01" "$W3_TOTAL"
printf "• %-16s: %'d 筆\n" "DB-01" "$DB_TOTAL"
printf "• %-16s: %'d 筆\n" "NAS-01 (本機)" "$NAS01_TOTAL"
printf "• %-16s: %'d 筆\n" "NAS-02 (備援)" "$NAS02_TOTAL"

if [ -s "$TMP_BACKUP"]; then
echo ""
echo "━━━━━━━━━━━━━━━━━━━"
echo ""
cat "$TMP_BACKUP"
fi

if [ -s "$TMP_PRIV"]; then
echo ""
echo "━━━━━━━━━━━━━━━━━━━"
echo ""
cat "$TMP_PRIV"
fi

echo ""
echo "━━━━━━━━━━━━━━━━━━━"
echo ""
HAS_ANY_ALERT=0
for f in "$TMP_FG" "$TMP_DB" "$TMP_W3" "$TMP_VM" "$TMP_NAS02"; do
if [ -s "$f"]; then
cat "$f"
HAS_ANY_ALERT=1
fi
done
[ $HAS_ANY_ALERT -eq 0] && echo "• 各核心系統日誌比對完畢，無重大異常事件觸發。"

echo ""
echo "━━━━━━━━━━━━━━━━━━━"
echo ""
echo "• 歸檔路徑：${ARCHIVE_REPORT}"
echo "• 產生方式：系統排程自動產出 (root / SHA-256 完整性校驗)"
echo "• 紀錄狀態：每日例行審查完成備查"
echo "---------------------------"
echo "[系統維護情資路標]"
echo "• 主腳本實體路徑：/volume1/docker/apprise/cron_check_update.sh"
echo "==========================="
} > "$MSG_FILE"

# 1. 寫入永久稽核歸檔並計算 SHA256 雜湊
cp "$MSG_FILE" "$ARCHIVE_REPORT"
if command -v sha256sum >/dev/null 2>&1; then
sha256sum "$ARCHIVE_REPORT" > "${ARCHIVE_REPORT}.sha256"
fi

# 2. 外部推播 (Apprise)；apprise.txt 請自行填入通知設定，勿將真實 token 提交至版控
if [ -f "/usr/local/bin/docker"]; then
/usr/local/bin/docker run --rm -v /volume1/docker/apprise/apprise.txt:/config/apprise.txt -v /tmp:/tmp caronc/apprise apprise -t "$TITLE" -b "$(cat "$MSG_FILE")" --config=/config/apprise.txt >/dev/null 2>&1
elif [ -f "/usr/bin/docker"]; then
/usr/bin/docker run --rm -v /volume1/docker/apprise/apprise.txt:/config/apprise.txt -v /tmp:/tmp caronc/apprise apprise -t "$TITLE" -b "$(cat "$MSG_FILE")" --config=/config/apprise.txt >/dev/null 2>&1
fi

rm -f "$MSG_FILE" "$TMP_FG" "$TMP_DB" "$TMP_VM" "$TMP_W3" "$TMP_NAS02" "$TMP_HEALTH" "$TMP_BACKUP" "$TMP_PRIV"
