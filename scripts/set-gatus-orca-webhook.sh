#!/usr/bin/env bash
set +x
set +v
set +a
set -euo pipefail
unset url entered preview ORCA_ALERT_WEBHOOK_URL
umask 077

cleanup_secrets() {
    unset url entered preview ORCA_ALERT_WEBHOOK_URL 2>/dev/null || true
}
trap cleanup_secrets EXIT

usage() {
    echo '直接运行从剪贴板读取链接；若剪贴板为空或无效且处于交互终端，则自动切换为无回显输入。'
    echo '--target la 或 de 选择美西或德国，默认美西；--host 和 --port 可指定连接地址。'
    echo '--stdin 从标准输入读取；--dry-run 仅本地校验预览（可与 --stdin 合用）；--status 只读查询状态；--disable 停用并退回纯微信；--help 查看用法。'
}

script_path=${BASH_SOURCE[0]}
[[ $script_path == */* ]] || script_path=./$script_path
repo=$(cd "${script_path%/*}/.." && pwd)
source "$repo/deployment/gatus/deploy_la_gatus_orca.sh"
parse_target "$@" || exit 2
set -- ${args[@]+"${args[@]}"}
if [[ $# == 1 && ( $1 == --help || $1 == -h ) ]]; then usage; exit 0; fi
source_mode=clipboard
action=enable
for opt in "$@"; do
    case "$opt" in
        --stdin)
            if [[ $source_mode != clipboard ]]; then echo '请只选择一次标准输入。' >&2; exit 2; fi
            source_mode=stdin ;;
        --dry-run|--status|--disable)
            if [[ $action != enable ]]; then echo '一次只能选择一种操作。' >&2; exit 2; fi
            action=${opt#--} ;;
        *)
            echo '参数无效。严禁在命令行参数中传递链接，请复制后直接运行或使用 --stdin。' >&2
            exit 2 ;;
    esac
done
if [[ $source_mode == stdin && ( $action == status || $action == disable ) ]]; then
    echo '查询或停用时请勿提供链接。' >&2
    exit 2
fi


py=${GATUS_ORCA_PYTHON:-$(command -v python3)}

url_validator() {
    cat <<'PY'
import ipaddress
import re
import sys
import urllib.parse

NON_PUBLIC_V4 = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
)
NON_PUBLIC_V6 = (
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::ffff:0:0/96"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("100::/64"),
    ipaddress.ip_network("2001:db8::/32"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)
FORBIDDEN_SUFFIXES = (".localhost", ".local", ".localdomain", ".internal", ".home.arpa")
LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
PUBLIC_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59}[a-z0-9])$")


def _is_public_v4(addr):
    if (not addr.is_global or addr.is_private or addr.is_loopback or addr.is_link_local
            or addr.is_unspecified or addr.is_multicast or addr.is_reserved):
        return False
    return not any(addr in net for net in NON_PUBLIC_V4)


def _is_public_v6(addr):
    if addr.ipv4_mapped is not None:
        return False
    if addr.sixtofour is not None and not _is_public_v4(addr.sixtofour):
        return False
    if addr.teredo is not None:
        server_v4, client_v4 = addr.teredo
        if not (_is_public_v4(server_v4) and _is_public_v4(client_v4)):
            return False
    if (not addr.is_global or addr.is_private or addr.is_loopback or addr.is_link_local
            or addr.is_unspecified or addr.is_multicast or addr.is_reserved
            or getattr(addr, "is_site_local", False)):
        return False
    return not any(addr in net for net in NON_PUBLIC_V6)


def read_url():
    # 先按原始字节读取，确保 NUL 字节、超长与多行输入均被精准拦截。
    data = bytearray()
    trailing_space = False
    for chunk in iter(lambda: sys.stdin.buffer.read(4096), b""):
        if b"\x00" in chunk:
            raise ValueError()
        if not data:
            chunk = chunk.lstrip(b" \t\r\n")
        body = chunk.rstrip(b" \t\r\n")
        if body and (trailing_space or len(data) + len(body) > 2048):
            raise ValueError()
        data.extend(body)
        trailing_space |= len(body) != len(chunk)
    if not 0 < len(data) <= 2048:
        raise ValueError()
    url = data.decode("ascii")
    if (any(ord(c) <= 32 or ord(c) == 127 or c in "'\"\\\x60$;<>{}^|" for c in url)
            or re.search(r"%(?![0-9a-fA-F]{2})", url)
            or not url.startswith("https://")):
        raise ValueError()
    parsed = urllib.parse.urlsplit(url)
    if not parsed.hostname or "@" in parsed.netloc or "%" in parsed.netloc:
        raise ValueError()
    if not re.fullmatch(r"(?:\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]+)(?::[0-9]+)?", parsed.netloc):
        raise ValueError()
    try:
        port = parsed.port
    except ValueError:
        raise ValueError() from None
    if port is not None and not 1 <= port <= 65535:
        raise ValueError()
    host = parsed.hostname
    bracketed = parsed.netloc.startswith("[")
    if bracketed:
        try:
            ip = ipaddress.IPv6Address(host)
        except ValueError:
            raise ValueError() from None
        if not _is_public_v6(ip):
            raise ValueError()
    else:
        try:
            ip = ipaddress.IPv4Address(host)
        except ValueError:
            dns = host.lower()
            if (dns.startswith(".") or dns.endswith(".") or len(dns) > 253
                    or dns in ("localhost", "home.arpa")
                    or dns.endswith(FORBIDDEN_SUFFIXES)):
                raise ValueError()
            labels = dns.split(".")
            if (len(labels) < 2
                    or not PUBLIC_TLD_RE.fullmatch(labels[-1])
                    or not all(LABEL_RE.fullmatch(lbl) for lbl in labels)):
                raise ValueError()
        else:
            if not _is_public_v4(ip):
                raise ValueError()
    host_part = "[" + host + "]" if bracketed else host
    port_part = (":" + str(port)) if port is not None else ""
    return url, "https://" + host_part + port_part + "/..."
PY
}

setter_program() {
    remote_common
    url_validator
    cat <<'PY'

def set_channel(action):
    if action == "status":
        switch, description = channel_flag()
        print(description + "，通道开关" + {True: "已开", False: "已关", None: "未知"}[switch])
        print(summary(service_state()))
        return
    with service_lock():
        original = private_meta()
        if action == "disable":
            data = None
        elif action == "enable":
            try:
                url, preview = read_url()
            except ValueError:
                raise Refused("远端拒绝此链接")
            need(os.path.lexists(DROP) and file_mode(DROP) == (0o644, 0, 0)
                 and DROP.read_text(encoding="utf-8") == DROP_TEXT, "请先部署目标看门狗的告警配置")
            config = yaml.safe_load(CONFIG.read_bytes())
            need(isinstance(config, dict)
                 and isinstance(config.get("alerting"), dict)
                 and config["alerting"].get("n8n", {}).get("webhook-url") == "${ORCA_ALERT_WEBHOOK_URL}"
                 and isinstance(config.get("endpoints"), list)
                 and len(config["endpoints"]) >= 1
                 and all(
                     [a.get("enabled") for a in ep.get("alerts", []) if a.get("type") == "n8n"]
                     == ["${ORCA_ALERT_ENABLED}"]
                     for ep in config["endpoints"] if ep.get("enabled", True) is not False
                 ), "目标看门狗告警配置不完整")
            data = ("ORCA_ALERT_ENABLED=true\nORCA_ALERT_WEBHOOK_URL='" + url + "'\n").encode("ascii")

        else:
            raise Refused("未知操作")
        with activation((ORCA_ENV,), original):
            if data is None:
                ORCA_ENV.unlink(missing_ok=True)
                fsync_dir(ORCA_ENV.parent)
            else:
                atomic(ORCA_ENV, data, 0o600)
                need(file_mode(ORCA_ENV) == (0o600, 0, 0), "独立凭据文件权限异常")
            command("systemctl", "restart", UNIT_NAME, timeout=60)
            wait_healthy(action == "enable", original)
        if action == "enable":
            print("已启用 " + preview)
        else:
            print("已停用，原微信告警继续运行。")


guarded(set_channel)
PY
}

case "$action" in
    status|disable)
        la_request "$(setter_program)" no_input "$action"
        exit ;;
esac

validator=$(url_validator)
validate() {
    "$py" -B -c "$validator
try:
    value, preview = read_url()
    print(preview if sys.argv[1] == 'preview' else value)
except (ValueError, OSError):
    sys.exit(1)" "$1"
}
send_url() { builtin printf '%s\n' "$url"; }

if [[ $source_mode == stdin ]]; then
    if ! url=$(validate value); then
        echo '输入无效，请提供单行公网 https:// 链接（不含空白、引号及内网地址）。' >&2
        exit 1
    fi
else
    if ! url=$("${GATUS_ORCA_PBPASTE_BIN:-pbpaste}" 2>/dev/null | validate value); then
        echo '剪贴板未提供有效公网 https:// 链接。' >&2
        if [[ ! -t 0 ]]; then
            echo '当前为非交互模式，无法降级手动输入；请在终端直接运行或改用 --stdin 管道传入。' >&2
            exit 1
        fi
        term_state=$(stty -g)
        trap 'stty "$term_state" 2>/dev/null || true; cleanup_secrets; echo >&2; echo "输入已取消，尚未连接目标主机或写入配置。" >&2; exit 130' INT HUP TERM
        builtin printf '%s' '请粘贴链接后按回车（输入不可见）：' >&2
        IFS= read -r -s entered || { stty "$term_state" 2>/dev/null || true; echo >&2; exit 1; }
        stty "$term_state" 2>/dev/null || true
        trap - INT HUP TERM
        echo >&2
        if ! url=$(builtin printf '%s\n' "$entered" | validate value); then
            unset entered
            echo '链接无效，请确认是以 https:// 开头的单行公网地址。' >&2
            exit 1
        fi
        unset entered
    fi
fi

preview=$(send_url | validate preview)
if [[ $action == dry-run ]]; then
    builtin printf '预览 %s\n正式执行时会在%s原子写入 0600 独立凭据文件，重启并核验全部监控对象及两个告警通道。\n' "$preview" "$target_label"
else
    trap 'cleanup_secrets; echo >&2; echo "操作在提交阶段被中断，远端状态不确定，请执行 --status 核对。" >&2; exit 130' INT HUP TERM
    if ! la_request "$(setter_program)" send_url enable; then
        echo '启用未通过验收。可用 --status 查看当前状态，或用 --disable 停用。' >&2
        exit 1
    fi
    trap - INT HUP TERM
fi
