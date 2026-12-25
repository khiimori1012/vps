#!/usr/bin/env bash
# 美西 LA Gatus 接入 Orca Webhook 受控部署与回滚脚本；被 set-gatus-orca-webhook.sh source 时仅定义共享函数。

find_local_python() {
    local repo_dir=$1 candidate common_dir common_parent
    if [[ -n ${GATUS_ORCA_PYTHON:-} ]]; then
        builtin printf '%s\n' "$GATUS_ORCA_PYTHON"
        return 0
    fi
    for candidate in "$repo_dir/.venv/bin/python"; do
        if [[ -x "$candidate" ]] && "$candidate" -B -c 'import yaml' >/dev/null 2>&1; then
            builtin printf '%s\n' "$candidate"
            return 0
        fi
    done
    if command -v git >/dev/null 2>&1; then
        common_dir=$(git -C "$repo_dir" rev-parse --git-common-dir 2>/dev/null || true)
        if [[ -n "$common_dir" ]]; then
            [[ "$common_dir" == /* ]] || common_dir="$repo_dir/$common_dir"
            common_parent=$(cd "$common_dir/.." 2>/dev/null && pwd || true)
            candidate="$common_parent/.venv/bin/python"
            if [[ -n "$common_parent" && -x "$candidate" ]] && "$candidate" -B -c 'import yaml' >/dev/null 2>&1; then
                builtin printf '%s\n' "$candidate"
                return 0
            fi
        fi
    fi
    for candidate in /usr/bin/python3 python3; do
        if command -v "$candidate" >/dev/null 2>&1 && "$candidate" -B -c 'import yaml' >/dev/null 2>&1; then
            command -v "$candidate"
            return 0
        fi
    done
    builtin printf '%s\n' python3
}

LA_USE_NC_PROXY=${LA_USE_NC_PROXY:-0}
gatus_library=${BASH_SOURCE[0]}
[[ $gatus_library == */* ]] || gatus_library=./$gatus_library

validate_gatus_port() {
    local p=$1
    [[ "$p" =~ ^[0-9]+$ ]] && (( 10#$p >= 1 && 10#$p <= 65535 ))
}

validate_gatus_host() {
    python3 -B "${gatus_library%/*}/public_host.py" check-host "$1" >/dev/null
}

configure_gatus_target() {
    local target=$1 custom_host=${2:-} custom_port=${3:-} parsed_host parsed_port
    case "$target" in
        la)
            GATUS_ORCA_TARGET=la
            GATUS_ORCA_SSH_HOST=${GATUS_LA_HOST:-192.0.2.10}
            GATUS_ORCA_SSH_PORT=22
            GATUS_ORCA_TARGET_LABEL=美西
            ;;
        de)
            GATUS_ORCA_TARGET=de
            GATUS_ORCA_SSH_HOST=${GATUS_DE_HOST:-198.51.100.20}
            GATUS_ORCA_SSH_PORT=22
            GATUS_ORCA_TARGET_LABEL=德国
            ;;
        *)
            echo '目标主机仅支持 la 或 de。' >&2
            return 2
            ;;
    esac
    if [[ -z "$custom_host" && $GATUS_ORCA_SSH_HOST != 192.0.2.10 && $GATUS_ORCA_SSH_HOST != 198.51.100.20 ]]; then
        validate_gatus_host "$GATUS_ORCA_SSH_HOST" || return 2
    fi
    if [[ -n "$custom_host" ]]; then
        if [[ "$custom_host" == *:* ]]; then
            parsed_host=${custom_host%:*}
            parsed_port=${custom_host##*:}
            if ! validate_gatus_host "$parsed_host" || ! validate_gatus_port "$parsed_port"; then
                echo '目标主机地址或端口无效（仅支持 IPv4/主机名[:端口]，严禁传入链接）。' >&2
                return 2
            fi
            GATUS_ORCA_SSH_HOST=$parsed_host
            GATUS_ORCA_SSH_PORT=$parsed_port
        else
            if ! validate_gatus_host "$custom_host"; then
                echo '目标主机地址无效（仅支持 IPv4/主机名，严禁传入链接）。' >&2
                return 2
            fi
            GATUS_ORCA_SSH_HOST=$custom_host
        fi
        if [[ "$GATUS_ORCA_SSH_HOST" == "198.51.100.20" ]]; then
            GATUS_ORCA_TARGET=de
            GATUS_ORCA_TARGET_LABEL=德国
            [[ "$custom_host" == *:* ]] || GATUS_ORCA_SSH_PORT=22
        elif [[ "$GATUS_ORCA_SSH_HOST" == "192.0.2.10" ]]; then
            GATUS_ORCA_TARGET=la
            GATUS_ORCA_TARGET_LABEL=美西
            [[ "$custom_host" == *:* ]] || GATUS_ORCA_SSH_PORT=22
        else
            GATUS_ORCA_TARGET_LABEL=$GATUS_ORCA_SSH_HOST
        fi
    fi
    if [[ -n "$custom_port" ]]; then
        if ! validate_gatus_port "$custom_port"; then
            echo 'SSH 端口无效（需为 1..65535 整数）。' >&2
            return 2
        fi
        GATUS_ORCA_SSH_PORT=$custom_port
    fi
}

parse_target() {
    local chosen=${GATUS_ORCA_TARGET:-la} host='' port='' seen_target=0
    args=()
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --target|--host|--port)
                [[ $# -ge 2 && -n $2 ]] || return 2
                case "$1" in --target) (( ! seen_target )) || return 2; seen_target=1; chosen=$2 ;; --host) [[ -z $host ]] || return 2; host=$2 ;; --port) [[ -z $port ]] || return 2; port=$2 ;; esac
                shift 2 ;;
            --target=*) (( ! seen_target )) || return 2; seen_target=1; chosen=${1#*=}; shift ;;
            --host=*) [[ -z $host ]] || return 2; host=${1#*=}; [[ -n $host ]] || return 2; shift ;;
            --port=*) [[ -z $port ]] || return 2; port=${1#*=}; [[ -n $port ]] || return 2; shift ;;
            *) args+=("$1"); shift ;;
        esac
    done
    configure_gatus_target "$chosen" "$host" "$port" || return 2
    target=$GATUS_ORCA_TARGET
    target_label=$GATUS_ORCA_TARGET_LABEL
    target_host=$GATUS_ORCA_SSH_HOST
    target_port=$GATUS_ORCA_SSH_PORT
}

la_attempt() {
    local failure
    local -a parts
    if "$producer" | "$ssh_bin" "${ssh_opts[@]}" "$@" "root@${target_host:-192.0.2.10}" "$remote_cmd"; then
        return 0
    else
        parts=("${PIPESTATUS[@]}")
        failure=${parts[1]}
        (( failure != 0 )) || failure=${parts[0]}
        return "$failure"
    fi
}

la_request() {
    local remote_cmd producer=$2 ssh_bin=${GATUS_ORCA_SSH_BIN:-/usr/bin/ssh}
    local keys=${GATUS_ORCA_KEY_DIR:-"$HOME/.ssh"} reply rc
    local known="$keys/known_hosts"
    local -a ssh_opts=(-T -F /dev/null -p "${target_port:-22}" -o BatchMode=yes -o StrictHostKeyChecking=yes
        -o GlobalKnownHostsFile=/dev/null -o UpdateHostKeys=no -o IdentitiesOnly=yes -o ConnectTimeout=12
        -o ServerAliveInterval=12 -o ServerAliveCountMax=3 -o "UserKnownHostsFile=${GATUS_ORCA_KNOWN_HOSTS:-${PHASE1_KNOWN_HOSTS:-$known}}"
        -i "${GATUS_ORCA_SSH_KEY:-$keys/id_ed25519}")
    local original_host=${target_host:-192.0.2.10}
    local target_host=$original_host
    if [[ ! $original_host =~ ^[0-9.]+$ ]]; then
        target_host=$(python3 -B "${gatus_library%/*}/public_host.py" resolve-host "$original_host") || return 2
        ssh_opts+=(-o "HostKeyAlias=$original_host")
    fi
    # argv 仅含固定公开程序与受控操作名；敏感输入全程经 stdin 内存管道传输。
    remote_cmd=$(builtin printf 'expected_address = "%s"\n%s' "$target_host" "$1" | "$py" -B -c 'import shlex, sys; print("python3 -B -c " + shlex.quote(sys.stdin.read()) + " " + shlex.quote(sys.argv[1]))' "$3") || return
    if [[ $LA_USE_NC_PROXY == 1 && $(uname -s) == Darwin ]]; then
        reply=$(la_attempt -o 'ProxyCommand=/usr/bin/nc -4 -b en0 -G 7 %h %p') || return
        builtin printf '%s\n' "$reply"
        return 0
    fi
    if reply=$(la_attempt); then
        builtin printf '%s\n' "$reply"
    else
        rc=$?
        [[ $rc == 255 && $(uname -s) == Darwin ]] || return "$rc"
        reply=$(la_attempt -o 'ProxyCommand=/usr/bin/nc -4 -b en0 -G 7 %h %p') || return
        LA_USE_NC_PROXY=1
        builtin printf '%s\n' "$reply"
    fi
}

no_input() { :; }

remote_common() {
    cat <<'PY'
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import shutil
import stat
import subprocess
import sys
import tempfile
import time

import yaml

# 离线测试在独立 mock-SSH 进程中替换路径与系统命令；线上路径不接受环境变量重定向。
ETC = Path("/etc/gatus")
CONFIG = ETC / "config.yaml"
ORIGINAL_ENV = ETC / "gatus.env"
ORCA_ENV = ETC / "orca-webhook.env"
UNIT = Path("/etc/systemd/system/gatus.service")
DROP = UNIT.parent / "gatus.service.d/10-orca-webhook.conf"
DROP_TEXT = "[Service]\nEnvironment=ORCA_ALERT_ENABLED=false\nEnvironmentFile=-/etc/gatus/orca-webhook.env\n"
BACKUP = Path("/root/backup-gatus-orca-webhook")
GATUS = Path("/usr/local/bin/gatus")
HEALTH_SECONDS = 30
UNIT_NAME = "gatus.service"


class Refused(Exception):
    """仅向终端显示调用方写死的无密文中文说明。"""


def need(ok, message):
    if not ok:
        raise Refused(message)


def command(*args, timeout=8, cwd=None):
    return subprocess.run(args, cwd=cwd, check=True, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout).stdout


def checksum(data):
    return hashlib.sha256(data).hexdigest()


def file_mode(path):
    st = path.lstat()
    need(stat.S_ISREG(st.st_mode), "文件类型异常")
    return stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid


def private_meta():
    need(file_mode(ORIGINAL_ENV) == (0o600, 0, 0), "原凭据文件权限或属主异常")
    digest = command("sha256sum", ORIGINAL_ENV).split(maxsplit=1)[0]
    need(bool(re.fullmatch(b"[a-f0-9]{64}", digest)), "无法核验原凭据文件")
    return b"600 root:root " + digest + b"\n"


def fsync_dir(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic(path, data, mode):
    expected = checksum(data)
    fd, tmp = tempfile.mkstemp(prefix=".gatus-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fchmod(out.fileno(), mode)
            if os.geteuid() == 0:
                os.fchown(out.fileno(), 0, 0)
            os.fsync(out.fileno())
        os.replace(tmp, path)
        fsync_dir(path.parent)
    finally:
        Path(tmp).unlink(missing_ok=True)
    need(checksum(path.read_bytes()) == expected, "文件落盘后摘要读回不一致")


@contextlib.contextmanager
def service_lock():
    fd = os.open(ETC, os.O_RDONLY | os.O_DIRECTORY)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused("已有另一项看门狗配置操作正在执行，请稍后再试")
        yield
    finally:
        os.close(fd)


def invocation():
    value = command("systemctl", "show", "-p", "InvocationID", "--value", UNIT_NAME).decode().strip()
    need(bool(re.fullmatch("[0-9a-f]{32}", value)) and value != "0" * 32, "无法确认本次启动记录")
    return value


def is_active():
    try:
        return command("systemctl", "is-active", UNIT_NAME).strip() == b"active"
    except subprocess.SubprocessError:
        return False


def channel_flag():
    """逐行校验独立凭据文件，仅输出布尔开关与脱敏权限描述，绝不留存或返回 URL 原文。"""
    if not os.path.lexists(ORCA_ENV):
        return False, "独立凭据文件不存在"
    mode, uid, gid = file_mode(ORCA_ENV)
    who = "root:root" if uid == gid == 0 else "%d:%d" % (uid, gid)
    description = "独立凭据文件已存在，权限 %04o %s" % (mode, who)
    if (mode, uid, gid) != (0o600, 0, 0):
        return None, description
    enabled_val = None
    url_present = False
    with ORCA_ENV.open("rb") as stream:
        for raw_line in stream:
            line = raw_line.strip()
            if not line or line.startswith(b"#"):
                continue
            if line == b"ORCA_ALERT_ENABLED=true":
                enabled_val = True
            elif line == b"ORCA_ALERT_ENABLED=false":
                enabled_val = False
            elif line.startswith(b"ORCA_ALERT_ENABLED="):
                enabled_val = None
            elif line.startswith(b"ORCA_ALERT_WEBHOOK_URL="):
                val = line[len(b"ORCA_ALERT_WEBHOOK_URL="):].strip()
                if len(val) >= 2 and val[0] == val[-1] and val[0] in (ord("'"), ord('"')):
                    val = val[1:-1]
                url_present = val.startswith(b"https://") and len(val) > len(b"https://")
                del val
            del line, raw_line
    if enabled_val is True and url_present:
        return True, description
    if enabled_val is False:
        return False, description
    if enabled_val is True and not url_present:
        return None, description + "（缺少有效地址）"
    return None, description


def service_state():
    active = is_active()
    healthy, total, expected_count, matching, all_probed = 0, None, 0, False, False
    unhealthy_names = []
    providers, validated = set(), False
    try:
        configured = yaml.safe_load(CONFIG.read_bytes())["endpoints"]
        expected = [ep for ep in configured if ep.get("enabled", True) is not False]
        expected_count = len(expected) if isinstance(expected, list) else 0
        names = {(e["group"], e["name"]) for e in expected} if expected_count >= 1 else set()
        inv = invocation()
        journal = command("journalctl", "_SYSTEMD_INVOCATION_ID=" + inv, "--no-pager", "-o", "cat",
                          "--grep=ValidateAlertingConfig|ValidateEndpointsConfig").decode(errors="replace")
        fields = re.findall(r"\[config\.ValidateAlertingConfig\][^\n]*?\bconfiguredProviders=\[([a-z0-9 -]*)\]", journal)
        if fields:
            providers = set(fields[-1].split())
        validated = (expected_count >= 1 and bool(
            re.search(r"\[config\.ValidateEndpointsConfig\]\s+Validated %d endpoints\b" % expected_count, journal)
        ))
        response = command("curl", "-q", "-fsS", "--noproxy", "*", "--max-time", "3",
                           "http://127.0.0.1:8082/api/v1/endpoints/statuses?pageSize=1")
        rows = json.loads(response)
        matching = (isinstance(rows, list) and expected_count >= 1 and len(rows) == expected_count
                    and len(names) == expected_count and {(r["group"], r["name"]) for r in rows} == names)
        total = len(rows)
        all_probed = matching and all(bool(r.get("results")) for r in rows)
        healthy = sum(bool(r.get("results")) and r["results"][-1].get("success") is True for r in rows)
        if matching:
            by_key = {(r["group"], r["name"]): r for r in rows}
            unhealthy_names = [
                e["name"] for e in expected
                if not (bool(by_key[(e["group"], e["name"])].get("results"))
                        and by_key[(e["group"], e["name"])]["results"][-1].get("success") is True)
            ]
        active = active and invocation() == inv
    except (Refused, OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError):
        matching = False
    return active, healthy, total, expected_count, matching, all_probed, unhealthy_names, providers, validated


def summary(state):
    active, healthy, total, _expected_count, matching, _all_probed, unhealthy_names, providers, _ = state
    # 仅输出白名单通道名与公开端点名，日志中的其他文本绝不原样回显。
    shown = [p for p in ("custom", "n8n") if p in providers]
    if providers - set(shown):
        shown.append("其他")
    coverage = "未知" if total is None else "%d/%d" % (healthy, total)
    if total is not None and not matching:
        coverage += "（对象清单不符）"
    elif matching and unhealthy_names:
        coverage += "（外部异常：%s）" % "、".join(unhealthy_names)
    return "服务%s，健康 %s，configuredProviders=[%s]" % (
        "运行中" if active else "未运行", coverage, " ".join(shown))


def wait_healthy(enabled, original):
    deadline = time.monotonic() + HEALTH_SECONDS
    degraded_since = None
    while True:
        state = service_state()
        active, healthy, total, expected_count, matching, all_probed, _unhealthy_names, providers, validated = state
        need(private_meta() == original, "原凭据文件发生变化")
        service_ok = (active and expected_count >= 1 and total == expected_count and matching and all_probed
                      and validated and "custom" in providers and ("n8n" in providers) == enabled)
        if service_ok and healthy == expected_count:
            print(summary(state))
            return
        if service_ok and healthy > 0:
            if degraded_since is None:
                degraded_since = time.monotonic()
            elif time.monotonic() - degraded_since >= 5:
                print(summary(state))
                return
        else:
            degraded_since = None
        need(time.monotonic() < deadline, "服务、监控结果或本次启动的告警通道尚未通过验收")
        time.sleep(1)


@contextlib.contextmanager
def activation(paths, original):
    """Keep a private before-image until the new or restored service is verified."""
    previous, _ = channel_flag()
    previous = previous and DROP.exists()
    receipt = Path(tempfile.mkdtemp(prefix=".activation-", dir=ETC))
    modes = {}
    try:
        for path in paths:
            if os.path.lexists(path):
                mode, uid, gid = file_mode(path)
                need(uid == gid == 0, "配置文件属主异常")
                modes[path.name] = mode
                atomic(receipt / path.name, path.read_bytes(), 0o600)
        atomic(receipt / "modes.json", json.dumps(modes).encode(), 0o600)
        fsync_dir(ETC)
    except BaseException:
        shutil.rmtree(receipt)
        raise
    try:
        yield
    except BaseException as failure:
        try:
            for path in paths:
                if path.name in modes:
                    path.parent.mkdir(mode=0o755, exist_ok=True)
                    atomic(path, (receipt / path.name).read_bytes(), modes[path.name])
                elif os.path.lexists(path):
                    path.unlink()
                    fsync_dir(path.parent)
            if DROP in paths:
                command("systemctl", "daemon-reload")
            command("systemctl", "restart", UNIT_NAME, timeout=60)
            need(previous is not None, "原通道状态未知")
            wait_healthy(previous, original)
        except BaseException:
            restored = []
            for path in paths:
                try:
                    same = (file_mode(path)[0] == modes[path.name] and
                            path.read_bytes() == (receipt/path.name).read_bytes()) if path.name in modes else not os.path.lexists(path)
                    restored.append(path.name + (" 已还原" if same else " 未还原"))
                except (OSError, Refused):
                    restored.append(path.name + " 未知")
            try:
                flag, _ = channel_flag()
            except (OSError, Refused):
                flag = None
            try:
                state = service_state()
                providers = ",".join(sorted(state[-2] & {"custom", "n8n"})) if state[0] and state[-1] else "未知"
                unit_state = command("systemctl", "show", "-p", "ActiveState", "--value", UNIT_NAME).decode().strip()
                if unit_state not in {"active", "inactive", "failed", "activating", "deactivating", "reloading"}:
                    unit_state = "未知"
            except Exception:
                unit_state, providers = "未知", "未知"
            raise Refused("自动回退未通过。" + "、".join(restored) + "，配置开关" + {True:"开",False:"关",None:"未知"}[flag]
                          + "，服务状态 " + unit_state + "，本次服务通道 " + providers
                          + "，请人工接管，原件保存在 " + str(receipt)) from None
        shutil.rmtree(receipt)
        fsync_dir(ETC)
        raise Refused("激活失败，已恢复并复核原配置和通道") from failure
    shutil.rmtree(receipt)
    fsync_dir(ETC)


def guarded(function):
    def interrupted(signum, _frame):
        raise SystemExit(128 + signum)

    os.umask(0o077)
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, interrupted)
    try:
        function(sys.argv[1])
    except Refused as exc:
        sys.exit(str(exc))
    except Exception:
        sys.exit("操作失败，请核对文件、服务和连接状态。")
PY
}

deploy_program() {
    remote_common
    # 远端在留存原件、校验补丁与生成隔离预演配置时共享同一份 gatus_orca_config.py，杜绝校验分叉。
    "$py" -B -c 'from pathlib import Path; import sys
print("validator = {\"__name__\": \"gatus_config\"}")
print("exec(" + repr(Path(sys.argv[1]).read_text(encoding="utf-8")) + ", validator)")' "$here/gatus_orca_config.py"
    cat <<'PY'
MEMBERS = ("config.yaml.before", "gatus.service.before", "gatus.env.meta")


def identity():
    addrs = json.loads(command("ip", "-j", "-4", "addr", "show"))
    need(any(a.get("local") == expected_address for dev in addrs for a in dev.get("addr_info", [])),
         "机器地址不符")
    need(GATUS.is_file() and os.access(GATUS, os.X_OK) and CONFIG.is_file() and UNIT.is_file()
         and ORIGINAL_ENV.is_file(), "美西服务文件不全")
    need(command("systemctl", "show", "--property=SystemState", "--value").strip() in
         (b"running", b"degraded"), "系统服务管理器不可用")


def manifest(path):
    return "".join(checksum((path / name).read_bytes()) + "  " + name + "\n" for name in MEMBERS).encode()


def inspect_backup():
    """严格核验远端备份目录权限、成员全集与 SHA256SUMS 完整性；不因日后轮换 gatus.env 或调整 gatus.service 死锁回滚。"""
    st = BACKUP.lstat()
    need(stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o700 and st.st_uid == st.st_gid == 0,
         "远端备份目录权限异常")
    for name in MEMBERS + ("SHA256SUMS",):
        need(file_mode(BACKUP / name) == (0o600, 0, 0), "远端备份文件权限异常")
    need((BACKUP / "SHA256SUMS").read_bytes() == manifest(BACKUP), "远端备份校验失败")
    command("sha256sum", "--status", "-c", "SHA256SUMS", cwd=BACKUP)
    return (BACKUP / MEMBERS[0]).read_bytes()


def snapshot():
    if not os.path.lexists(BACKUP):
        before = CONFIG.read_bytes()
        validator["patch"](before.decode("utf-8"))
        need(not os.path.lexists(DROP) and "n8n" not in yaml.safe_load(before)["alerting"],
             "当前配置已接入告警，不能当作原始备份")
        with tempfile.TemporaryDirectory(dir=BACKUP.parent, prefix=".gatus-backup-") as temp:
            stage = Path(temp) / "baseline"
            stage.mkdir(mode=0o700)
            for name, data in zip(MEMBERS, (before, UNIT.read_bytes(), private_meta())):
                atomic(stage / name, data, 0o600)
            atomic(stage / "SHA256SUMS", manifest(stage), 0o600)
            stage.rename(BACKUP)
            fsync_dir(BACKUP.parent)
    # 带长度边界与摘要的 JSON 封装，防止 SSH 中断或换行截断污染基线字节。
    baseline = inspect_backup()
    validator["patch"](baseline.decode("utf-8"))
    import base64
    print(json.dumps({"sha256": checksum(baseline), "data": base64.b64encode(baseline).decode("ascii")}))


def rehearse(data):
    expected_count = len(yaml.safe_load(data)["endpoints"])
    expected_marker = ("Validated %d endpoints" % expected_count).encode("ascii")
    with tempfile.TemporaryDirectory(prefix="gatus-stage-") as temp:
        work = Path(temp)
        conf = work / "config.yaml"
        staged_text = validator["build_staged_config"](data.decode("utf-8"), 18996, str(work / "data.db"))
        conf.write_text(staged_text, encoding="utf-8")
        # 独立网络命名空间仅启用回环接口，预演期间绝不向公网或本机其他服务发探测包。
        argv = ["unshare", "--net", "--", "sh", "-ec", 'ip link set lo up; exec "$1"', "gatus", str(GATUS)]
        env = {"PATH": os.defpath + ":/usr/sbin:/sbin", "GATUS_CONFIG_PATH": str(conf),
               "SC_SENDKEY": "stage-only", "DTOK": "stage-only", "ORCA_ALERT_ENABLED": "false",
               "ORCA_ALERT_WEBHOOK_URL": ""}
        log = work / "startup"
        with log.open("wb") as out:
            child = subprocess.Popen(argv, cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=out,
                                     stderr=subprocess.STDOUT, start_new_session=True)
            try:
                deadline = time.monotonic() + 15
                while child.poll() is None and time.monotonic() < deadline:
                    lines = log.read_bytes()
                    if re.search(rb"(?i)\b(?:panic|fatal)\b|level=error|failed to (?:load|parse)", lines):
                        break
                    if (expected_marker in lines and b"Listening on 127.0.0.1:18996" in lines
                            and re.search(rb"configuredProviders=\[custom\]", lines)):
                        return
                    time.sleep(.2)
                tail = ""
                if log.exists():
                    nonempty = [ln.strip() for ln in log.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
                    if nonempty:
                        tail = "（" + " | ".join(nonempty[-2:])[:200] + "）"
                raise Refused("隔离试启动未通过，线上配置尚未切换" + tail)
            finally:
                if child.poll() is None:
                    os.killpg(child.pid, signal.SIGTERM)
                    try:
                        child.wait(3)
                    except subprocess.TimeoutExpired:
                        os.killpg(child.pid, signal.SIGKILL)
                        child.wait()


def deploy(action):
    identity()
    with service_lock():
        original = private_meta()
        if action == "snapshot":
            snapshot()
            return
        before = inspect_backup()
        enabled = False
        if action == "apply":
            if os.path.lexists(DROP):
                need(file_mode(DROP) == (0o644, 0, 0) and DROP.read_text(encoding="utf-8") == DROP_TEXT,
                     "已有附加设置与模板不同")
            req = json.load(sys.stdin)
            data = req["config"].encode("utf-8")
            need(checksum(before) == req["before"] and req["drop"] == DROP_TEXT, "双端备份或模板不一致")
            validator["verify"](before.decode("utf-8"), data.decode("utf-8"))
            need(CONFIG.read_bytes() in (before, data), "现用配置已变化，请重新核对")
            if os.path.lexists(ORCA_ENV):
                need(DROP.is_file() and CONFIG.read_bytes() == data,
                     "检测到残留独立凭据文件，请先执行 set-gatus-orca-webhook.sh --disable 清理后再重新部署")
                enabled, _ = channel_flag()
                need(enabled is not None, "独立凭据开关或权限异常")
            rehearse(data)
            need(private_meta() == original and CONFIG.read_bytes() in (before, data), "预演期间配置发生变化")
            with activation((DROP, CONFIG), original):
                if not DROP.parent.exists():
                    DROP.parent.mkdir(mode=0o755)
                    DROP.parent.chmod(0o755)
                atomic(DROP, DROP_TEXT.encode("utf-8"), 0o644)
                atomic(CONFIG, data, 0o644)
                command("systemctl", "daemon-reload")
                command("systemctl", "restart", UNIT_NAME, timeout=60)
                wait_healthy(enabled, original)
            return
        elif action == "rollback":
            with activation((DROP, CONFIG), original):
                atomic(CONFIG, before, 0o644)
                DROP.unlink(missing_ok=True)
                if DROP.parent.is_dir():
                    fsync_dir(DROP.parent)
                    if not any(DROP.parent.iterdir()):
                        DROP.parent.rmdir()
                        fsync_dir(DROP.parent.parent)
                command("systemctl", "daemon-reload")
                command("systemctl", "restart", UNIT_NAME, timeout=60)
                wait_healthy(enabled, original)
        else:
            raise Refused("不支持此操作")



guarded(deploy)
PY
}

save_local_backup() {
    "$py" -B -c '
import base64, hashlib, json, os, stat, sys, tempfile
from pathlib import Path

def save():
    folder, envelope = map(Path, sys.argv[1:3])
    record = json.loads(envelope.read_bytes())
    data = base64.b64decode(record["data"], validate=True)
    digest = hashlib.sha256(data).hexdigest()
    if record["sha256"] != digest:
        raise ValueError()
    entries = {"config.yaml.before": data, "SHA256SUMS": (digest + "  config.yaml.before\n").encode()}
    folder.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not os.path.lexists(folder):
        with tempfile.TemporaryDirectory(dir=folder.parent, prefix=".gatus-backup-") as stage:
            base = Path(stage) / "baseline"
            base.mkdir(mode=0o700)
            for name, content in entries.items():
                p = base / name
                p.write_bytes(content)
                p.chmod(0o600)
            for durable in [*base.iterdir(), base]:
                fd = os.open(durable, os.O_RDONLY)
                try: os.fsync(fd)
                finally: os.close(fd)
            base.rename(folder)
            fd = os.open(folder.parent, os.O_RDONLY | os.O_DIRECTORY)
            try: os.fsync(fd)
            finally: os.close(fd)
    st = folder.lstat()
    if not stat.S_ISDIR(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o700 or st.st_uid != os.geteuid():
        raise ValueError()
    for name, content in entries.items():
        path = folder / name
        st = path.lstat()
        if (not stat.S_ISREG(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o600 or
                st.st_uid != os.geteuid() or path.read_bytes() != content):
            raise ValueError()
try:
    save()
except Exception:
    sys.exit("本机备份不完整或与远端不符，已停止。")
' "$backup" "$temp/baseline"
}

deploy_usage() {
    builtin printf '%s\n' \
        '用法：deploy_la_gatus_orca.sh [--dry-run | --apply | --rollback --dry-run | --rollback --apply | --help]' \
        '  --target de|la       选择德国或美西，默认美西' \
        '  --dry-run             仅预览受控上线计划（零远端写入、零本机写盘）' \
        '  --apply               执行美西 LA 双备份、隔离试启动、原子上线与 11/11 验收' \
        '  --rollback --dry-run  仅预览回滚计划（零远端写入）' \
        '  --rollback --apply    校验远端备份 SHA256SUMS 后精准还原改前配置并验收'
}

deploy_main() {
    set -euo pipefail
    parse_target "$@" || return 2
    set -- ${args[@]+"${args[@]}"}
    local action
    if [[ $# == 1 && ( $1 == --help || $1 == -h ) ]]; then
        deploy_usage
        return 0
    elif [[ $# == 1 && $1 == --dry-run ]]; then
        builtin printf '%s\n' \
            '仅预览：核对所选服务器身份及原凭据权限，保存并核验远端与本机两地改前备份（0700/0600）。' \
            '核对全部现役监控及方糖配置零漂移，在独立网络命名空间 18996 隔离试启动真实 Gatus。' \
            '试启动通过后原子切换 10-orca-webhook.conf 与 config.yaml，重启并核验全部监控健康及原凭据零变动。' \
            '如需还原，执行 --rollback --apply 核验原备份 SHA256SUMS 后恢复配置并再次核验全部监控。'
        return 0
    elif [[ $# == 2 && $1 == --rollback && $2 == --dry-run ]]; then
        builtin printf '%s\n' \
            '仅预览（回滚）：核对所选服务器身份与远端备份目录 /root/backup-gatus-orca-webhook/ 完整性（0700/0600 + SHA256SUMS）。' \
            '原子还原 /etc/gatus/config.yaml，移除 /etc/systemd/system/gatus.service.d/10-orca-webhook.conf（空目录一并清理），不触碰 gatus.env。' \
            '执行 systemctl daemon-reload && systemctl restart gatus.service，轮询核验全部监控健康与 configuredProviders=[custom]。'
        return 0
    elif [[ $# == 1 && $1 == --apply ]]; then
        action=apply
    elif [[ $# == 2 && $1 == --rollback && $2 == --apply ]]; then
        action=rollback
    else
        echo '用法：--dry-run、--apply、--rollback --dry-run 或 --rollback --apply。' >&2
        return 2
    fi
    umask 077
    local here repo py program backup temp
    here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
    repo=$(cd "$here/../.." && pwd)
    py=$(find_local_python "$repo")
    program=$(deploy_program)
    if [[ $action == rollback ]]; then
        la_request "$program" no_input rollback
        return
    fi
    temp=$(mktemp -d)
    # EXIT 在函数返回后仍需要该临时目录路径。
    trap "rm -rf -- $(builtin printf '%q' "$temp")" EXIT
    backup=${GATUS_ORCA_LOCAL_BACKUP:-"$HOME/.local/state/gatus/$target_host"}
    la_request "$program" no_input snapshot > "$temp/baseline"
    save_local_backup
    "$py" -B "$here/gatus_orca_config.py" --input "$backup/config.yaml.before" --output "$temp/patched"
    prepare_request() {
        "$py" -B -c 'import hashlib,json,sys;from pathlib import Path
baseline, patched, drop = map(Path, sys.argv[1:])
print(json.dumps({"before": hashlib.sha256(baseline.read_bytes()).hexdigest(),
                  "config": patched.read_text(encoding="utf-8"),
                  "drop": drop.read_text(encoding="utf-8")}))' \
            "$backup/config.yaml.before" "$temp/patched" "$here/10-orca-webhook.conf"
    }
    if ! la_request "$program" prepare_request apply; then
        echo '部署未通过，请按上方回退结果核对。手工恢复入口是 --rollback --apply。' >&2
        return 1
    fi
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then deploy_main "$@"; fi
