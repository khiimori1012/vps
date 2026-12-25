#!/bin/bash
set -euo pipefail
umask 077
export TZ="${GUARD_TZ:-Asia/Shanghai}"

usage() {
    echo '用法：不带参数或 --dry-run 仅预览，--status 只读查看，--apply 保活并按需备份，-h 或 --help 查看帮助。'
}
if (( $# > 1 )); then usage >&2; exit 64; fi
mode=${1---dry-run}
case "$mode" in
    -h|--help) usage; exit 0 ;;
    --dry-run|--status|--apply) ;;
    *) usage >&2; exit 64 ;;
esac

home=${NAS_OPS_HOME:-/volume1/homes/nasadmin}
OPS_STATE_DIR=${OPS_STATE_DIR:-$home/.ops/state}
OPS_LOG_DIR=${OPS_LOG_DIR:-$home/.ops/logs}
LA_TUNNEL_SCRIPT=${LA_TUNNEL_SCRIPT:-$home/.ops/la/run-la-mail-tunnel.sh}
LA_TUNNEL_LOCK=${LA_TUNNEL_LOCK:-$home/.ops/la/ds423-la-mail-tunnel.lock}
DE_TUNNEL_SCRIPT=${DE_TUNNEL_SCRIPT:-$home/.ops/de/run-mail-tunnel.sh}
DE_TUNNEL_LOCK=${DE_TUNNEL_LOCK:-$home/.ops/de/mail-tunnel.lock}
LA_BACKUP_SCRIPT=${LA_BACKUP_SCRIPT:-$home/.ops/la/run-la-cold-backup-pull.sh}
DE_BACKUP_SCRIPT=${DE_BACKUP_SCRIPT:-$home/.ops/de/run-de-backup-pull.sh}
LA_BACKUP_ARGS=${LA_BACKUP_ARGS---apply}
DE_BACKUP_ARGS=${DE_BACKUP_ARGS-}
BACKUP_WINDOW_START=${BACKUP_WINDOW_START:-0345}
BACKUP_WINDOW_END=${BACKUP_WINDOW_END:-0559}
BACKUP_MAX_RETRIES=${BACKUP_MAX_RETRIES:-4}
TUNNEL_VERIFY_DELAY=${TUNNEL_VERIFY_DELAY:-1}
LOG_MAX_BYTES=${LOG_MAX_BYTES:-2097152}
backup_lock=$OPS_STATE_DIR/backup-pull.lock
now=$(date '+%Y-%m-%d %H%M')
today=${NOW_DATE_OVERRIDE:-${now% *}}
hhmm=${NOW_HHMM_OVERRIDE:-${now#* }}
date_pattern='^[0-9]{4}-[0-9]{2}-[0-9]{2}$'
[[ $today =~ $date_pattern && $BACKUP_MAX_RETRIES =~ ^[0-9]+$ && $LOG_MAX_BYTES =~ ^[0-9]+$ ]] || exit 64
for t in "$hhmm" "$BACKUP_WINDOW_START" "$BACKUP_WINDOW_END"; do
    [[ $t =~ ^([01][0-9]|2[0-3])[0-5][0-9]$ ]] || exit 64
done
window=outside_window
if (( 10#$hhmm >= 10#$BACKUP_WINDOW_START && 10#$hhmm <= 10#$BACKUP_WINDOW_END )); then
    window=inside_window
fi
if [[ $mode == --dry-run ]]; then
    printf '预览 %s %s 备份时段 %s-%s %s\n' "$today" "$hhmm" "$BACKUP_WINDOW_START" "$BACKUP_WINDOW_END" "$window"
    printf '美西发信 %s 检查锁 %s\n德国发信 %s 检查锁 %s\n' "$LA_TUNNEL_SCRIPT" "$LA_TUNNEL_LOCK" "$DE_TUNNEL_SCRIPT" "$DE_TUNNEL_LOCK"
    printf '美西备份 %s\n德国备份 %s\n检查共用锁 %s，忙时跳过\n' "$LA_BACKUP_SCRIPT" "$DE_BACKUP_SCRIPT" "$backup_lock"
    exit 0
fi

# 仅无诊断的冲突码 1 表示锁忙，打开文件或工具异常不能当作已运行。
try_lock() {
    local diagnostic rc
    diagnostic=$(flock -n "$1" 2>&1) && return 0
    rc=$?
    if [[ $rc == 1 && -z $diagnostic ]]; then return 1; fi
    return 2
}

probe() (
    if [[ $mode == --status ]]; then
        [[ -e $1 ]] || exit 0
        [[ -f $1 ]] || exit 2
        exec 9<"$1" || exit 2
    else
        [[ ! -e $1 || -f $1 ]] || exit 2
        exec 9>>"$1" || exit 2
    fi
    try_lock 9
)

lock_state() {
    if probe "$1"; then echo idle
    elif [[ $? == 1 ]]; then echo running
    else echo unknown
    fi
}

# 只接受单行日期，避免把损坏的文件内容带入输出。
last_date() {
    local file=$OPS_STATE_DIR/$1-backup.done-date value
    if [[ -f $file ]] && value=$(cat "$file") && [[ $value =~ $date_pattern ]]; then
        printf '%s' "$value"
    fi
}

summary() {
    printf '{"date":"%s","hhmm":"%s","la_tunnel":"%s","de_tunnel":"%s","la_backup":"%s","de_backup":"%s","la_last_success":"%s","de_last_success":"%s"}\n' \
        "$today" "$hhmm" "$la_tunnel" "$de_tunnel" "$la_backup" "$de_backup" "$(last_date la)" "$(last_date de)"
}

if [[ $mode == --status ]]; then
    la_tunnel=$(lock_state "$LA_TUNNEL_LOCK")
    de_tunnel=$(lock_state "$DE_TUNNEL_LOCK")
    la_backup=$(lock_state "$backup_lock")
    if [[ $la_backup == running ]]; then la_backup=shared_lock_busy; fi
    de_backup=$la_backup
    summary
    exit 0
fi

mkdir -p "$OPS_STATE_DIR" "$OPS_LOG_DIR"
atomic_write() {
    local tmp
    [[ ! -d $1 ]] || return 1
    tmp=$(mktemp "$1.XXXXXX") || return 1
    if printf '%s\n' "$2" >"$tmp" && mv -f "$tmp" "$1"; then return 0; fi
    rm -f "$tmp"
    return 1
}

rotate() {
    local size
    [[ -f $1 ]] || return 0
    size=$(wc -c <"$1") || return 1
    if (( size > 10#$2 )); then mv -f "$1" "$1.1"; fi
}

# 只有取得写入权的一方能启动通道。5 从巡检交给写入端，配对后释放；
# 6 持有至管道末尾排空。通道独立脱离，两把锁都不继承。
# 写入和归档各先举旗再看对方，归档优先。正常逐行写入只需 Bash 内建命令。
write_tunnel_log() {
    trap '' HUP
    local log=$1 writer=$2 pause=$2.pause line i
    exec 6>>"$writer"
    try_lock 6 || return 1
    : >"$writer"
    rotate "$log" "$4"
    : >>"$log"
    # Bash 3.2 会为同一条 exec 命令的重定向保留副本，须先单独关闭锁。
    exec 4< <(exec 5>&- 6>&-; exec setsid "$3" </dev/null 2>&1)
    atomic_write "$writer.pair" "$$ $!"
    exec 5>&-
    while :; do
        if IFS= read -r line; then
            line+=$'\n'
        elif [[ -z $line ]]; then
            break
        fi
        for ((i=1; ; i++)); do
            printf 1 >"$writer"
            [[ -s $pause ]] || break
            : >"$writer"
            sleep 0.005
            # 若巡检被强制终止，取得归档锁后可安全清除遗留标记。
            if (( i % 20 == 0 )); then
                exec 7<"$log"
                if try_lock 7; then : >"$pause"; fi
                exec 7<&-
            fi
        done
        printf '%s' "$line" >>"$log"
        : >"$writer"
    done <&4
    rm -f "$writer.pair"
}

# 仅归档由本总管接管输出的日志，外部已在运行的通道不动。
rotate_live() (
    local size tmp copied writer=$2 pause=$2.pause
    [[ -f $1 && -f $writer ]] || exit 0
    size=$(wc -c <"$1") || exit 1
    (( size > 10#$LOG_MAX_BYTES )) || exit 0
    exec 7<"$1" || exit 1
    if try_lock 7; then :; elif [[ $? == 1 ]]; then exit 0; else exit 1; fi
    if probe "$writer"; then exit 0; elif [[ $? != 1 ]]; then exit 1; fi
    trap ': >"$pause"' EXIT
    printf 1 >"$pause" || exit 1
    for ((i=0; i<100; i++)); do
        [[ -s $writer ]] || break
        sleep 0.01
    done
    # 已等到写入空隙后，后续写入会被暂停标记挡住。只判断是否耗尽等待次数。
    (( i < 100 )) || exit 1
    size=$(wc -c <"$1") || exit 1
    (( size > 10#$LOG_MAX_BYTES )) || exit 0
    [[ ! -d $1.1 ]] || exit 1
    tmp=$(mktemp "$1.XXXXXX") || exit 1
    if ! cat "$1" >"$tmp" || ! copied=$(wc -c <"$tmp") || ! mv -f "$tmp" "$1.1"; then
        rm -f "$tmp"
        exit 1
    fi
    size=$(wc -c <"$1") || exit 1
    if (( size == copied )); then : >"$1"; fi
)

# 配对记录只由本路写入端创建。两端都存活且两把业务锁均在，才确认启动。
pair_alive() {
    local owner child
    [[ -f $1.pair ]] && read -r owner child <"$1.pair" &&
        [[ $owner =~ ^[1-9][0-9]*$ && $child =~ ^[1-9][0-9]*$ ]] &&
        [[ -z ${2-} || $owner == "$2" ]] &&
        kill -0 "$owner" 2>/dev/null && kill -0 "$child" 2>/dev/null &&
        [[ $(lock_state "$1") == running ]]
}

# 仅在持有本路启动锁且业务锁已确认占用时调用。外部通道没有配对，
# 还须确认没有自管写入端。遗留的空闲锁文件可以保留。
writer_healthy() {
    local mode=--status
    if [[ -e $1.pair || -L $1.pair ]]; then
        pair_alive "$1" ""
    else
        probe "$1"
    fi
}

# 竞争方只读复查，不创建文件、不启动。每次返回都先释放本路锁。
recheck_pending() (
    local mode=--status
    exec 5<"$1.start" || exit 1
    if try_lock 5; then
        [[ $(lock_state "$2") == running ]] && writer_healthy "$1"
    elif [[ $? == 1 && -s $1.pause ]]; then
        # 活跃归档时只认可仍然完整的原配对，不能把已退出的一路当作外部通道。
        pair_alive "$1" "" && [[ $(lock_state "$2") == running ]]
    else
        exit 1
    fi
)

# 两路都先启动，再共用一次等待。竞争方只复查，不能启动另一半。
log_error=0
ensure_tunnel() {
    local log=$OPS_LOG_DIR/$1-tunnel.log writer=$OPS_STATE_DIR/$1-tunnel.writer
    result=failed
    launched=
    [[ -f $2 && -x $2 ]] || return 0
    {
        if try_lock 5; then :
        elif [[ $? == 1 ]]; then result=pending; return 0
        else return 0
        fi
        case "$(lock_state "$3")" in
            running)
                writer_healthy "$writer" || return 0
                result=running
                # 归档到清空全程持有本路的 5，日志改名也不会让下一轮抢先换文件。
                rotate_live "$log" "$writer" || log_error=1 ;;
            idle)
                if [[ -f $writer ]]; then
                    if probe "$writer"; then :
                    elif [[ $? == 1 ]]; then result=pending; return 0
                    else return 0
                    fi
                fi
                # 用独立会话执行当前脚本内的函数，参数只作为位置参数传入。
                setsid /bin/bash -c "set -euo pipefail
$(declare -f try_lock rotate atomic_write write_tunnel_log)
write_tunnel_log \"\$@\"" guard-writer "$log" "$writer" "$2" "$LOG_MAX_BYTES" </dev/null >/dev/null 2>&1 &
                launched=$!
                result=starting ;;
        esac
    } 5>>"$writer.start" || return 0
}
verify_tunnel() {
    local writer=$OPS_STATE_DIR/$2-tunnel.writer delay
    case "$1" in
        starting|pending)
            result=failed
            # 只给刚启动的两端一次短暂补查，超时保留原配对，后续巡检再确认。
            for delay in 0 0.15; do
                if [[ $delay != 0 ]]; then sleep "$delay"; fi
                if [[ $1 == pending ]]; then
                    if recheck_pending "$writer" "$3"; then result=running; break; fi
                elif pair_alive "$writer" "$4" && [[ $(lock_state "$3") == running ]]; then
                    result=started
                    break
                fi
            done ;;
        *) result=$1 ;;
    esac
}
ensure_tunnel la "$LA_TUNNEL_SCRIPT" "$LA_TUNNEL_LOCK"
la_tunnel=$result
la_launched=$launched
ensure_tunnel de "$DE_TUNNEL_SCRIPT" "$DE_TUNNEL_LOCK"
de_tunnel=$result
de_launched=$launched
if [[ $la_tunnel == starting || $de_tunnel == starting || $la_tunnel == pending || $de_tunnel == pending ]]; then
    sleep "$TUNNEL_VERIFY_DELAY" || true
    verify_tunnel "$la_tunnel" la "$LA_TUNNEL_LOCK" "$la_launched"
    la_tunnel=$result
    verify_tunnel "$de_tunnel" de "$DE_TUNNEL_LOCK" "$de_launched"
    de_tunnel=$result
fi

backup() {
    local prefix=$OPS_STATE_DIR/$1-backup log=$OPS_LOG_DIR/$1-backup.log count=0 record
    local -a args
    result=failed
    if [[ $(last_date "$1") == "$today" ]]; then result=already_done; return 0; fi
    if [[ -f $prefix.attempts ]]; then
        record=$(cat "$prefix.attempts") || return 0
        if [[ $record == "$today:"* ]]; then
            count=${record#*:}
            [[ $count =~ ^[0-9]+$ ]] || return 0
        fi
    fi
    if (( 10#$count >= 10#$BACKUP_MAX_RETRIES )); then result=retry_exhausted; return 0; fi
    rotate "$log" "$LOG_MAX_BYTES" || return 0
    # 只按空白拆参数，不执行传入的命令或通配符。兼容 Bash 3.2 的空数组。
    read -r -a args <<< "$3"
    # 子壳持有共锁直到当前目标记账完毕。即使总管被终止，业务关闭或
    # 复用 8 也不会提前解锁，且不会把锁传给业务的常驻后代。
    if (
        if "$2" ${args[@]+"${args[@]}"} 8>&- </dev/null >>"$log" 2>&1; then
            atomic_write "$prefix.done-date" "$today"
        else
            atomic_write "$prefix.attempts" "$today:$((10#$count + 1))"
            exit 1
        fi
    ); then
        result=ok
    fi
}

la_backup=outside_window
de_backup=outside_window
if [[ $window == inside_window ]]; then
    la_backup=failed
    de_backup=failed
    if [[ ! -e $backup_lock || -f $backup_lock ]] && exec 8>>"$backup_lock"; then
        if try_lock 8; then
            backup la "$LA_BACKUP_SCRIPT" "$LA_BACKUP_ARGS"
            la_backup=$result
            backup de "$DE_BACKUP_SCRIPT" "$DE_BACKUP_ARGS"
            de_backup=$result
        elif [[ $? == 1 ]]; then
            la_backup=busy_skipped
            de_backup=busy_skipped
        fi
        exec 8>&-
    fi
fi
atomic_write "$OPS_STATE_DIR/last-status.json" "$(summary)"
for state in "$la_tunnel" "$de_tunnel" "$la_backup" "$de_backup"; do
    if [[ $state == failed ]]; then exit 1; fi
done
exit "$log_error"
