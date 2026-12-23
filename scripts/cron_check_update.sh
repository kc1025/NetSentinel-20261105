#!/bin/sh
# =====================================================================
# 腳本名稱：資訊安全監控日報 (v3 完整統計彙總精簡版 2026-12-23)
# 執行帳號：root
# 注意：本檔為去識別化範例版。主機名稱、IP、路徑與 IP 對照表
# 皆為範例值，部署前請依實際環境自行修改，切勿直接套用。
# 修正重點：
#   1. SDNS 評級失敗與 SDNS Blocked Page 分開統計，不再誤入內部警報
#   2. deny/block 分類改為不分大小寫
#   3. 廣播封包在 SQL 階段先排除，不設 LIMIT，統計完整 24 小時
#   4. SDNS DNS 查詢以 xid+qname 去重，封鎖頁以 sessionid 去重
#   5. 內部警報帶出 subtype/eventtype/level/action，不再只寫觸發警報
#   6. 外部數字改稱外部來源阻擋/錯誤紀錄，不宣稱逐筆驗證為掃描
#   7. SDNS 與內部阻擋改彙總顯示總量、主機數與前幾名，縮短推播
# =====================================================================
APPRISE_DIR="/volume1/docker/apprise"
CONFIG_FILE="/volume1/docker/apprise/apprise.txt"
ARCHIVE_BASE="/volume1/Public/log/Audit_Reports"

FG_DB="/volume1/Public/log/10.0.0.1/SYNOSYSLOGDB_10.0.0.1.DB"
VM_DB="/volume1/Public/log/ESXi-01/SYNOSYSLOGDB_ESXi-01.DB"
W3_DB="/volume1/Public/log/APP-01/SYNOSYSLOGDB_APP-01.DB"
DB_DB="/volume1/Public/log/DB-01/SYNOSYSLOGDB_DB-01.DB"
NAS02_DB="/volume1/Public/log/NAS-02/SYNOSYSLOGDB_NAS-02.DB"
NAS01_DB="/volume1/Public/log/SYNOSYSLOGDB__LOCALARCH.DB"

if [ ! -f "$CONFIG_FILE" ]; then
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
TMP_NAS02="/tmp/alert_1618.txt"
TMP_HEALTH="/tmp/health_check.txt"
TMP_BACKUP="/tmp/audit_backup.txt"
TMP_PRIV="/tmp/audit_priv.txt"

rm -f "$MSG_FILE" "$TMP_FG" "$TMP_DB" "$TMP_VM" "$TMP_W3" "$TMP_NAS02" "$TMP_HEALTH" "$TMP_BACKUP" "$TMP_PRIV"
touch "$TMP_FG" "$TMP_DB" "$TMP_VM" "$TMP_W3" "$TMP_NAS02" "$TMP_HEALTH" "$TMP_BACKUP" "$TMP_PRIV"

FG_TOTAL=0; NAS923_TOTAL=0; VM_TOTAL=0; W3_TOTAL=0; DB_TOTAL=0; NAS02_TOTAL=0

# 1. FortiGate 統計與內部連線解析
if [ -f "$FG_DB" ]; then
    FG_TOTAL=$(sqlite3 "$FG_DB" "SELECT COUNT(*) FROM logs WHERE utcsec >= $ONE_DAY_AGO AND host = '10.0.0.1';" 2>/dev/null)
    [ -z "$FG_TOTAL" ] && FG_TOTAL=0
    [ "$FG_TOTAL" -eq 0 ] && echo "• 【通訊警訊】FortiGate 過去24H無日誌寫入！" >> "$TMP_HEALTH"

    sqlite3 "$FG_DB" "SELECT msg FROM logs WHERE utcsec >= $ONE_DAY_AGO AND (msg LIKE '%deny%' OR msg LIKE '%block%' OR msg LIKE '%error%' OR msg LIKE '%fail%') AND msg NOT LIKE '%dstip=%.255 %' AND msg NOT LIKE '%dstip=255.255.255.255%';" 2>/dev/null | awk '
    BEGIN {
        # IP 對照表為範例，請依實際資產清冊自行填入
        dict["192.168.0.10"] = "[範例部門-範例主機A]"
        dict["192.168.0.11"] = "[範例部門-範例主機B]"
        dict["10.0.0.13"]    = "[範例部門-資產管理主機]"
        ext_count = 0
    }
    function extract_field(line, key,    p, rest, sp, qp, val) {
        p = index(line, key "=")
        if (p == 0) return ""
        rest = substr(line, p + length(key) + 1)
        if (substr(rest, 1, 1) == "\"") {
            rest = substr(rest, 2)
            qp = index(rest, "\"")
            val = (qp > 0) ? substr(rest, 1, qp - 1) : rest
        } else {
            sp = index(rest, " ")
            val = (sp > 0) ? substr(rest, 1, sp - 1) : rest
        }
        gsub(/"|;/, "", val)
        return val
    }
    {
        line = $0
        lower = tolower(line)
        src = extract_field(line, "srcip")
        dst = extract_field(line, "dstip")
        dport = extract_field(line, "dstport")
        svc = extract_field(line, "service")
        threat = extract_field(line, "attack")
        subtype = extract_field(line, "subtype")
        eventtype = extract_field(line, "eventtype")
        level = extract_field(line, "level")
        action = extract_field(line, "action")
        hostname = extract_field(line, "hostname")
        qname = extract_field(line, "qname")
        xid = extract_field(line, "xid")
        sessionid = extract_field(line, "sessionid")

        if (dst ~ /\.255$/ || dst == "255.255.255.255") next

        if (src ~ /^192\.168\.0\./ || src ~ /^10\.10\.0\./) {
            user = (src in dict) ? dict[src] : "[未登錄內部主機-" src "]"
            if (threat != "") {
                item = user " -> 威脅特徵: " threat
                in_threat[item]++
            } else if (lower ~ /no available fortiguard sdns servers/) {
                key = user "|sdns-dns|" xid "|" qname
                if (!(key in seen)) {
                    seen[key] = 1
                    in_sdns[user]++
                }
            } else if (lower ~ /fortiguard sdns blocked page/) {
                key = user "|sdns-page|" sessionid
                if (!(key in seen)) {
                    seen[key] = 1
                    in_sdns_page[user]++
                }
            } else if (lower ~ /deny|block/) {
                if (tolower(svc) ~ /anydesk/) {
                    item = user " -> 目標連線遭阻擋 (AnyDesk-AnyDesk)"
                } else {
                    target = (dst != "") ? dst : "外部IP"
                    if (dport != "") target = target ":" dport
                    if (svc != "") target = target ", " svc
                    item = user " -> 目標連線遭阻擋 (" target ")"
                }
                in_deny[item]++
                if (tolower(svc) ~ /anydesk/) {
                    deny_anydesk_total++
                    deny_anydesk_host[user]++
                } else if (dport == "53" || tolower(svc) ~ /dns/) {
                    deny_dns_total++
                    deny_dns_host[user]++
                } else {
                    deny_other_total++
                    deny_other_host[user]++
                }
            } else {
                detail = subtype
                if (eventtype != "") detail = detail "/" eventtype
                if (detail == "") detail = "unknown"
                if (level != "") detail = detail ", level=" level
                if (action != "") detail = detail ", action=" action
                if (qname != "") detail = detail ", qname=" qname
                else if (hostname != "") detail = detail ", hostname=" hostname
                item = user " -> " detail
                in_alert[item]++
            }
        } else {
            ext_count++
        }
    }
    function print_top(arr, limit, label,    total, hosts, i, k, best, bestval, out) {
        total = 0; hosts = 0
        for (k in arr) { total += arr[k]; hosts++ }
        if (total == 0) return total
        out = ""
        for (i = 1; i <= limit && i <= hosts; i++) {
            best = ""; bestval = -1
            for (k in arr) {
                if (!(k in picked) && arr[k] > bestval) { best = k; bestval = arr[k] }
            }
            if (best == "") break
            picked[best] = 1
            out = out (out == "" ? "" : "、") best " " bestval " 次"
        }
        for (k in picked) delete picked[k]
        print label out
        return total
    }
    END {
        if (ext_count > 0) {
            print "• 外部來源防禦：阻擋/錯誤紀錄共 " ext_count " 次 (外部來源，非逐筆驗證掃描)"
        }
        for (k in in_threat) print "• 【高風險威脅】" k " (共 " in_threat[k] " 次) [需即時追查]"

        sdns_total = 0; sdns_hosts = 0
        for (k in in_sdns) { sdns_total += in_sdns[k]; sdns_hosts++ }
        if (sdns_total > 0) {
            print "• 【FortiGuard SDNS 查詢異常】共 " sdns_total " 次，影響 " sdns_hosts " 台主機 [檢查 FortiGate SDNS 連通/授權]"
            print_top(in_sdns, 5, "  SDNS 前五名：")
        }

        page_total = 0; page_hosts = 0
        for (k in in_sdns_page) { page_total += in_sdns_page[k]; page_hosts++ }
        if (page_total > 0) {
            print "• 【FortiGuard SDNS 封鎖頁】正常網域被導向 Blocked Page 共 " page_total " 個連線，影響 " page_hosts " 台主機"
            print_top(in_sdns_page, 3, "  封鎖頁前三名：")
        }

        for (k in in_alert) print "• 【內部資安警報】" k " (共 " in_alert[k] " 次) [需覆核處置]"

        if (deny_dns_total > 0) {
            print "• 【內部連線阻擋-DNS】對外 DNS 遭阻擋共 " deny_dns_total " 次"
            print_top(deny_dns_host, 5, "  DNS 阻擋前五名：")
        }
        if (deny_anydesk_total > 0) {
            print "• 【內部連線阻擋-AnyDesk】AnyDesk 遭阻擋共 " deny_anydesk_total " 次"
            print_top(deny_anydesk_host, 5, "  AnyDesk 阻擋前五名：")
        }
        if (deny_other_total > 0) {
            print "• 【內部連線阻擋-其他】其他連線遭阻擋共 " deny_other_total " 次"
            print_top(deny_other_host, 5, "  其他阻擋前五名：")
        }
    }' > "$TMP_FG"
fi

# 2. 各主機日誌吞吐量讀取
[ -f "$NAS01_DB" ] && NAS923_TOTAL=$(sqlite3 "$NAS01_DB" "SELECT COUNT(*) FROM logs WHERE utcsec >= $ONE_DAY_AGO;" 2>/dev/null)
[ -z "$NAS923_TOTAL" ] && NAS923_TOTAL=0

if [ -f "$DB_DB" ]; then
    DB_TOTAL=$(sqlite3 "$DB_DB" "SELECT COUNT(*) FROM logs WHERE ldate = '${DATE_TODAY}' OR ldate = '${DATE_YESTERDAY}';" 2>/dev/null)
    [ -z "$DB_TOTAL" ] && DB_TOTAL=0
    sqlite3 "$DB_DB" "SELECT msg FROM logs WHERE (ldate = '${DATE_TODAY}' OR ldate = '${DATE_YESTERDAY}') AND msg LIKE '%4625%' AND msg NOT LIKE '%APPCRASH%';" 2>/dev/null | awk '
    { count++ } END { if(count > 0) print "DB-01: [登入失敗(4625)] 帳號密碼登入失敗 (共 " count " 次)" }' > "$TMP_DB"
fi

if [ -f "$W3_DB" ]; then
    W3_TOTAL=$(sqlite3 "$W3_DB" "SELECT COUNT(*) FROM logs WHERE ldate = '${DATE_TODAY}' OR ldate = '${DATE_YESTERDAY}';" 2>/dev/null)
    [ -z "$W3_TOTAL" ] && W3_TOTAL=0
    sqlite3 "$W3_DB" "SELECT msg FROM logs WHERE (ldate = '${DATE_TODAY}' OR ldate = '${DATE_YESTERDAY}') AND msg LIKE '%4625%' AND msg NOT LIKE '%APPCRASH%';" 2>/dev/null | awk '
    { count++ } END { if(count > 0) print "APP-01: [登入失敗(4625)] 帳號密碼登入失敗 (共 " count " 次)" }' > "$TMP_W3"
fi

if [ -f "$VM_DB" ]; then
    VM_TOTAL=$(sqlite3 "$VM_DB" "SELECT COUNT(*) FROM logs WHERE ldate = '${DATE_TODAY}' OR ldate = '${DATE_YESTERDAY}';" 2>/dev/null)
    [ -z "$VM_TOTAL" ] && VM_TOTAL=0
    sqlite3 "$VM_DB" "SELECT msg FROM logs WHERE (ldate = '${DATE_TODAY}' OR ldate = '${DATE_YESTERDAY}') AND (priority < 4 OR msg LIKE '%error%' OR msg LIKE '%failed%') ORDER BY id DESC LIMIT 10;" 2>/dev/null | awk '
    { msg=$0; if(length(msg)>50) msg=substr(msg,1,50)"..."; print "ESXi-01: [ESXi異常] " msg }' | sort | uniq -c | while read -r count text; do
        echo "${text} (共 ${count} 次)" >> "$TMP_VM"
    done
fi

if [ -f "$NAS02_DB" ]; then
    NAS02_TOTAL=$(sqlite3 "$NAS02_DB" "SELECT COUNT(*) FROM logs WHERE ldate = '${DATE_TODAY}' OR ldate = '${DATE_YESTERDAY}';" 2>/dev/null)
    [ -z "$NAS02_TOTAL" ] && NAS02_TOTAL=0
    sqlite3 "$NAS02_DB" "SELECT msg FROM logs WHERE (ldate = '${DATE_TODAY}' OR ldate = '${DATE_YESTERDAY}') AND (priority < 4 OR msg LIKE '%error%' OR msg LIKE '%fail%' OR msg LIKE '%warning%') ORDER BY id DESC LIMIT 10;" 2>/dev/null | awk '
    { msg=$0; if(length(msg)>50) msg=substr(msg,1,50)"..."; print "NAS-02: [備援機異常] " msg }' | sort | uniq -c | while read -r count text; do
        echo "${text} (共 ${count} 次)" >> "$TMP_NAS02"
    done
fi

# 3. 獨立執行 A.8.13 (備份) 與 A.8.2 (特權) 模組
if [ -x "/volume1/docker/apprise/audit_modules/check_a8_13_backup.sh" ]; then
    /volume1/docker/apprise/audit_modules/check_a8_13_backup.sh > "$TMP_BACKUP" 2>&1
fi

if [ -x "/volume1/docker/apprise/audit_modules/check_a8_02_privileged.sh" ]; then
    /volume1/docker/apprise/audit_modules/check_a8_02_privileged.sh > "$TMP_PRIV" 2>&1
fi

TITLE="資訊安全監控日報 (${DATE_TODAY})"

{
    echo "==========================="
    echo "【報表資訊】"
    echo "• 產表時間：$(date '+%Y-%m-%d %H:%M:%S')"
    echo "• 檢核週期：過去 24 小時 (${DATE_YESTERDAY} ~ ${DATE_TODAY})"
    if [ -s "$TMP_HEALTH" ]; then
        cat "$TMP_HEALTH"
    else
        echo "• 健康狀態：各核心系統日誌通道轉送連線正常"
    fi

    echo ""
    echo "━━━━━━━━━━━━━━━━━━━"
    echo "【一、 核心設備日誌總量檢核 (A.8.15)】"
    printf "• %-16s : %'d 筆\n" "FortiGate" "$FG_TOTAL"
    printf "• %-16s : %'d 筆\n" "ESXi-01 (ESXi)" "$VM_TOTAL"
    printf "• %-16s : %'d 筆\n" "APP-01" "$W3_TOTAL"
    printf "• %-16s : %'d 筆\n" "DB-01" "$DB_TOTAL"
    printf "• %-16s : %'d 筆\n" "NAS-01 (本機)" "$NAS923_TOTAL"
    printf "• %-16s : %'d 筆\n" "NAS-02 (備援)" "$NAS02_TOTAL"

    if [ -s "$TMP_BACKUP" ]; then
        echo ""
        echo "━━━━━━━━━━━━━━━━━━━"
        echo "【二、 核心備份有效性檢核 (A.8.13)】"
        cat "$TMP_BACKUP"
    fi

    if [ -s "$TMP_PRIV" ]; then
        echo ""
        echo "━━━━━━━━━━━━━━━━━━━"
        echo "【三、 特權帳號存取稽核 (A.8.2)】"
        cat "$TMP_PRIV"
    fi

    echo ""
    echo "━━━━━━━━━━━━━━━━━━━"
    echo "【四、 資安事件與異常統計摘要 (A.8.16)】"
    HAS_ANY_ALERT=0
    for f in "$TMP_FG" "$TMP_DB" "$TMP_W3" "$TMP_VM" "$TMP_NAS02"; do
        if [ -s "$f" ]; then
            cat "$f"
            HAS_ANY_ALERT=1
        fi
    done
    [ $HAS_ANY_ALERT -eq 0 ] && echo "• 各核心系統日誌比對完畢，無重大異常事件觸發。"

    echo ""
    echo "━━━━━━━━━━━━━━━━━━━"
    echo "【五、 合規審查與數位軌跡 (A.8.24)】"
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

# 2. 外部推播 (Apprise，Telegram 單則上限 4096 字，自動分段)
PUSH_LOG="/volume1/docker/apprise/apprise_last.log"
DOCKER_BIN=""
[ -x /usr/local/bin/docker ] && DOCKER_BIN="/usr/local/bin/docker"
[ -z "$DOCKER_BIN" ] && [ -x /usr/bin/docker ] && DOCKER_BIN="/usr/bin/docker"

{
    echo "=== $(date '+%Y-%m-%d %H:%M:%S') $TITLE ==="
    if [ -z "$DOCKER_BIN" ]; then
        echo "[錯誤] 找不到 docker 執行檔，推播未送出"
    else
        rm -f /tmp/apprise_chunk_*.txt /tmp/apprise_chunk_count.txt
        awk -v limit=3000 '
        BEGIN { n = 1; size = 0 }
        {
            len = length($0) + 1
            if (size + len > limit && size > 0) { n++; size = 0 }
            print $0 > ("/tmp/apprise_chunk_" n ".txt")
            size += len
        }
        END { print n > "/tmp/apprise_chunk_count.txt" }' "$MSG_FILE"
        CHUNK_COUNT=$(cat /tmp/apprise_chunk_count.txt 2>/dev/null)
        [ -z "$CHUNK_COUNT" ] && CHUNK_COUNT=1
        echo "日報分段推播：共 ${CHUNK_COUNT} 段"
        i=1
        while [ "$i" -le "$CHUNK_COUNT" ]; do
            if [ "$CHUNK_COUNT" -gt 1 ]; then
                CHUNK_TITLE="${TITLE} (${i}/${CHUNK_COUNT})"
            else
                CHUNK_TITLE="$TITLE"
            fi
            "$DOCKER_BIN" run --rm -v /volume1/docker/apprise/apprise.txt:/config/apprise.txt -v /tmp:/tmp caronc/apprise apprise -t "$CHUNK_TITLE" -b "$(cat /tmp/apprise_chunk_${i}.txt)" --config=/config/apprise.txt
            echo "第 ${i} 段 exit code: $?"
            i=$((i + 1))
        done
        rm -f /tmp/apprise_chunk_*.txt /tmp/apprise_chunk_count.txt
    fi
} > "$PUSH_LOG" 2>&1
rm -f "$MSG_FILE" "$TMP_FG" "$TMP_DB" "$TMP_VM" "$TMP_W3" "$TMP_NAS02" "$TMP_HEALTH" "$TMP_BACKUP" "$TMP_PRIV"
