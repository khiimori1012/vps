#!/usr/bin/env bash
# Controlled deployment script for Notify Hub (https://notify.example.com) on DE host 198.51.100.20
# Defaults to --dry-run (zero host writes).
# Usage:
#   bash deploy_de.sh [--dry-run]
#   bash deploy_de.sh --apply
#   bash deploy_de.sh --rollback --apply | --rollback-first --apply
#   bash deploy_de.sh --status
#   bash deploy_de.sh --render-nginx <output_path> [--cert <fullchain>] [--key <privkey>]
set -euo pipefail

EXPECTED_IP="${NOTIFY_HUB_EXPECTED_IP:-198.51.100.20}"
DOMAIN="${NOTIFY_HUB_DOMAIN:-notify.example.com}"
APP_DIR="${NOTIFY_HUB_APP_DIR:-/opt/notify-hub}"
STATE_DIR="${NOTIFY_HUB_STATE_DIR:-/var/lib/notify-hub}"
ETC_DIR="${NOTIFY_HUB_ETC_DIR:-/etc/notify-hub}"
MASTER_KEY_FILE="${ETC_DIR}/master.key"
SETUP_TOKEN_FILE="${ETC_DIR}/setup.token"
NGINX_CONF="${NOTIFY_HUB_NGINX_CONF:-/etc/nginx/conf.d/notify-hub.conf}"
SYSTEMD_DIR="${NOTIFY_HUB_SYSTEMD_DIR:-/etc/systemd/system}"
BACKUP_ROOT="${NOTIFY_HUB_BACKUP_ROOT:-/root/backup-notify-hub}"
BACKUP_FIRST="${BACKUP_ROOT}/first"
BACKUP_PRIOR="${BACKUP_ROOT}/prior"
ACME_WEBROOT="${NOTIFY_HUB_ACME_WEBROOT:-/var/www/html}"
CERTBOT_DIR="${NOTIFY_HUB_CERTBOT_DIR:-/etc/letsencrypt}"
SVC_USER="${NOTIFY_HUB_SVC_USER:-notifyhub}"
LOCK_FILE="${NOTIFY_HUB_LOCK_FILE:-/run/notify-hub-deploy.lock}"
HEALTH_URL="${NOTIFY_HUB_HEALTH_URL:-http://127.0.0.1:18085/api/health}"
SRC_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"

CERT_PATH="/etc/letsencrypt/live/${DOMAIN}/fullchain.pem"
KEY_PATH="/etc/letsencrypt/live/${DOMAIN}/privkey.pem"

MODE=""
FLAG_DRY_RUN=0
FLAG_APPLY=0
FLAG_ROLLBACK=0
FLAG_ROLLBACK_FIRST=0
FLAG_STATUS=0
RENDER_OUT=""
STAGE_DIR=""
CHANGED=0

check_directories() {
  local src app
  src="$(python3 -B -c 'import pathlib,sys; print(pathlib.Path(sys.argv[1]).resolve(strict=True))' "$SRC_DIR")" || return 64
  app="$(python3 -B -c 'import pathlib,sys; print(pathlib.Path(sys.argv[1]).resolve())' "$APP_DIR")" || return 64
  if [[ "$src" == "$app" || "$src/" == "${app%/}/"* || "$app/" == "${src%/}/"* || "$src" -ef "$app" ]]; then
    echo "错误：发布源与安装目录不能相同或互相包含，请使用独立临时发布目录。" >&2
    return 64
  fi
  SRC_DIR="$src"
  APP_DIR="$app"
}

ensure_renewal_hook() {
  local hooks="$CERTBOT_DIR/renewal-hooks/deploy"
  local target="$hooks/notify-hub-nginx" existing
  local candidate="$STAGE_DIR/renewal-hook"
  [[ "$DOMAIN" =~ ^[a-zA-Z0-9.-]+$ ]] || return 1
  printf '%s\n' '#!/bin/sh' 'set -eu' "DOMAIN='$DOMAIN'" \
    'case "${RENEWED_LINEAGE:-}" in' '  */"$DOMAIN") nginx -t && systemctl reload nginx ;;' \
    'esac' > "$candidate"
  if [[ -e "$target" || -L "$target" ]]; then
    if [[ -f "$target" && -x "$target" ]] && cmp -s "$target" "$candidate"; then return 0; fi
    echo "错误：已存在同名续签钩子，保留原文件，请人工核对。" >&2
    return 1
  fi
  for existing in "$hooks"/* "$CERTBOT_DIR"/renewal-hooks/post/* "$CERTBOT_DIR"/renewal/"$DOMAIN".conf "$CERTBOT_DIR/cli.ini"; do
    [[ -f "$existing" ]] || continue
    case "$existing" in
      */renewal-hooks/*) [[ -x "$existing" ]] || continue ;;
    esac
    # A different site's certificate hook must not suppress this site's reload.
    if python3 -B - "$existing" "$DOMAIN" <<'PY'
import re, sys
from pathlib import Path
path, domain = sys.argv[1:]
body = "\n".join(line.split("#", 1)[0] for line in Path(path).read_text(errors="replace").splitlines())
reloads = re.search(r"\b(?:reload\s+nginx(?:\.service)?|nginx\s+(?:-s\s+)?reload)\b", body)
scope_text = re.sub(r"\.(service|conf|sh|log)\b", "", body)
scoped = re.search(r"RENEWED_(?:LINEAGE|DOMAINS)|/(?:live|renewal)/|\b(?:[\w-]+\.)+[a-zA-Z]{2,}\b", scope_text)
ours = re.search(r"(?<![\w.-])" + re.escape(domain) + r"(?![\w.-])", body)
sys.exit(0 if reloads and (not scoped or ours) else 1)
PY
    then
      echo "已发现现有 Nginx 续签重载安排，保留原配置，不重复安装。"
      return 0
    fi
  done
  [[ -d "$hooks" ]] || install -d -m 0755 "$hooks"
  install -m 0755 "$candidate" "$target"
}

render_nginx_conf() {
  local out_file="$1"
  local cert="$2"
  local key="$3"
  local tpl="${SRC_DIR}/notify-hub.nginx.conf.template"
  if [[ ! -f "$tpl" ]]; then
    echo "错误：缺少 Nginx 模板文件 ${tpl}" >&2
    return 1
  fi
  local version
  version="$(nginx -v 2>&1 || true)"
  python3 -B - "$tpl" "$out_file" "$cert" "$key" "$ACME_WEBROOT" "$version" "$DOMAIN" <<'PY'
from pathlib import Path
import re
import sys

tpl_path, out_path, cert_val, key_val, webroot = sys.argv[1:6]
text = Path(tpl_path).read_text(encoding="utf-8")
if "__ACME_WEBROOT__" not in text or "__CERTIFICATE__" not in text or "__CERTIFICATE_KEY__" not in text:
    raise SystemExit("模板缺少证书占位符")
if not re.fullmatch(r"(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}", sys.argv[7]):
    raise SystemExit("通知站域名无效")
text = text.replace("notify.example.com", sys.argv[7])
rendered = text.replace("__ACME_WEBROOT__", webroot).replace("__CERTIFICATE__", cert_val).replace("__CERTIFICATE_KEY__", key_val)
version = re.search(r"nginx/(\d+)\.(\d+)\.(\d+)", sys.argv[6])
if version and tuple(map(int, version.groups())) >= (1, 25, 1):
    rendered = rendered.replace("listen 443 ssl http2;", "listen 443 ssl;\n    http2 on;")
Path(out_path).write_text(rendered, encoding="utf-8")
PY
}

check_health_http_200() {
  local url="${1:-$HEALTH_URL}"
  local http_code
  http_code="$(curl -sS --max-time 2 -o /dev/null -w '%{http_code}' "$url" 2>/dev/null || echo "000")"
  [[ "$http_code" == "200" ]]
}

SNAP_FLAGS=(had_nginx_conf had_app_dir had_notify-hub.service had_notify-hub-cleanup.service
            had_notify-hub-cleanup.timer service_enabled service_active timer_enabled timer_active)

snapshot_is_valid() {
  local snap_dir="$1"
  [[ -d "$snap_dir" && ! -L "$snap_dir" && -f "$snap_dir/manifest.done" && -f "$snap_dir/sha256sums.txt" ]] || return 1
  (
    cd "$snap_dir" || exit 1
    local flag payload=backup.tar
    [[ ! -f empty.marker ]] || payload=empty.marker
    for flag in "${SNAP_FLAGS[@]}"; do
      [[ -f "$flag" && ! -L "$flag" && "$(cat "$flag")" =~ ^[01]$ ]] || exit 1
    done
    # Require the exact list as well as the digests, including all negative flags.
    sha256sum "${SNAP_FLAGS[@]}" "$payload" | cmp -s - sha256sums.txt || exit 1
    sha256sum -c sha256sums.txt >/dev/null 2>&1 || exit 1
    python3 -B - "$NGINX_CONF" "$APP_DIR" "$SYSTEMD_DIR" <<'PY'
import sys, tarfile
from pathlib import Path
conf, app, units = [p.lstrip("/") for p in sys.argv[1:]]
paths = {"nginx_conf": conf, "app_dir": app}
for unit in ("notify-hub.service", "notify-hub-cleanup.service", "notify-hub-cleanup.timer"):
    paths[unit] = units + "/" + unit
required = {p for k,p in paths.items() if Path("had_"+k).read_text().strip() == "1"}
if not required:
    sys.exit(0 if Path("empty.marker").is_file() and not Path("backup.tar").exists() else 1)
if Path("empty.marker").exists():
    sys.exit(1)
with tarfile.open("backup.tar", "r:") as archive:
    names = set()
    for m in archive:
        name = m.name.rstrip("/")
        if ".." in Path(name).parts or not (m.isfile() or m.isdir()):
            sys.exit(1)
        if name not in required and not (app in required and name.startswith(app+"/")):
            sys.exit(1)
        if name in required and (m.isdir() != (name == app)):
            sys.exit(1)
        names.add(name)
    sys.exit(0 if required <= names else 1)
PY
  ) || return 1
}

create_snapshot() {
  local target_dir="$1" tmp_dir flag unit payload
  mkdir -p -m 0700 "$BACKUP_ROOT" || return 1
  tmp_dir="$(mktemp -d "${target_dir}.staging.XXXXXX")" || return 1
  local members=()
  for flag in "${SNAP_FLAGS[@]}"; do echo 0 > "$tmp_dir/$flag" || return 1; done
  if [[ -e "$NGINX_CONF" ]]; then
    echo 1 > "$tmp_dir/had_nginx_conf"
    members+=("${NGINX_CONF#/}")
  fi
  if [[ -d "$APP_DIR" ]]; then
    echo 1 > "$tmp_dir/had_app_dir"
    members+=("${APP_DIR#/}")
  fi
  for unit in notify-hub.service notify-hub-cleanup.service notify-hub-cleanup.timer; do
    if [[ -e "${SYSTEMD_DIR}/${unit}" ]]; then
      echo 1 > "$tmp_dir/had_${unit}"
      members+=("${SYSTEMD_DIR#/}/${unit}")
    fi
  done
  if command -v systemctl >/dev/null 2>&1; then
    if systemctl is-enabled --quiet notify-hub.service 2>/dev/null; then echo 1 > "$tmp_dir/service_enabled"; fi
    if systemctl is-active --quiet notify-hub.service 2>/dev/null; then echo 1 > "$tmp_dir/service_active"; fi
    if systemctl is-enabled --quiet notify-hub-cleanup.timer 2>/dev/null; then echo 1 > "$tmp_dir/timer_enabled"; fi
    if systemctl is-active --quiet notify-hub-cleanup.timer 2>/dev/null; then echo 1 > "$tmp_dir/timer_active"; fi
  fi
  if ((${#members[@]} > 0)); then
    payload=backup.tar
    COPYFILE_DISABLE=1 tar -cpf "$tmp_dir/$payload" -C / "${members[@]}" || return 1
  else
    payload=empty.marker
    : > "$tmp_dir/$payload"
  fi
  (cd "$tmp_dir" && sha256sum "${SNAP_FLAGS[@]}" "$payload" > sha256sums.txt) || return 1
  touch "$tmp_dir/manifest.done" || return 1
  if ! snapshot_is_valid "$tmp_dir"; then
    rm -rf "$tmp_dir"
    echo "错误：新建快照校验失败。" >&2
    return 1
  fi
  if [[ -e "$target_dir" ]]; then
    # An interrupted two-rename sequence must never leave prior missing.
    python3 -B - "$tmp_dir" "$target_dir" <<'PY' || return 1
import ctypes, os, sys
lib = ctypes.CDLL(None, use_errno=True)
a, b = map(os.fsencode, sys.argv[1:])
if sys.platform == "darwin":
    status = lib.renamex_np(a, b, 2)  # RENAME_SWAP
else:
    status = lib.renameat2(-100, a, -100, b, 2)  # AT_FDCWD, RENAME_EXCHANGE
if status:
    raise OSError(ctypes.get_errno(), "原子轮换失败，已保留原快照")
PY
    rm -rf "$tmp_dir"
  else
    mv "$tmp_dir" "$target_dir" || return 1
  fi
}

ensure_first_snapshot() {
  # Fail-closed: if `first` already exists (directory or file) but fails verification, NEVER overwrite it!
  if [[ -e "$BACKUP_FIRST" ]]; then
    if snapshot_is_valid "$BACKUP_FIRST"; then
      return 0
    fi
    echo "错误：首次备份快照 ${BACKUP_FIRST} 已存在但缺少 manifest.done 或校验损坏，拒绝自动覆盖重建（已保留现场，请人工核查）。" >&2
    return 1
  fi
  create_snapshot "$BACKUP_FIRST"
}

restore_unit_state() {
  local unit="$1"
  local want_enabled="$2"
  local want_active="$3"
  local act_st=""
  local en_st=""

  if ((want_enabled)); then
    systemctl enable "$unit" || {
      echo "错误：回滚启用 ${unit} 失败。" >&2
      return 1
    }
    if ! systemctl is-enabled --quiet "$unit" 2>/dev/null; then
      en_st="$(systemctl is-enabled "$unit" 2>/dev/null || true)"
      echo "错误：回滚要求 ${unit} 自启，但回读状态为 ${en_st:-unknown}。" >&2
      return 1
    fi
  else
    systemctl disable "$unit" 2>/dev/null || true
    en_st="$(systemctl is-enabled "$unit" 2>/dev/null || true)"
    case "$en_st" in
      disabled|static|masked|indirect) ;;
      not-found)
        if [[ -e "${SYSTEMD_DIR}/${unit}" || -e "/lib/systemd/system/${unit}" || -e "/usr/lib/systemd/system/${unit}" ]]; then
          echo "错误：回滚要求禁用 ${unit}，systemctl 返回 not-found 但单元文件仍存在。" >&2
          return 1
        fi
        ;;
      *)
        echo "错误：回滚要求禁用 ${unit}，但回读自启状态异常（${en_st:-empty}）。" >&2
        return 1
        ;;
    esac
  fi

  if ((want_active)); then
    systemctl restart "$unit" || {
      echo "错误：回滚启动 ${unit} 失败。" >&2
      return 1
    }
    if ! systemctl is-active --quiet "$unit" 2>/dev/null; then
      act_st="$(systemctl is-active "$unit" 2>/dev/null || true)"
      echo "错误：回滚要求 ${unit} 运行中，但回读状态为 ${act_st:-unknown}。" >&2
      return 1
    fi
  else
    systemctl stop "$unit" 2>/dev/null || true
    act_st="$(systemctl is-active "$unit" 2>/dev/null || true)"
    case "$act_st" in
      inactive|failed) ;;
      not-found)
        if [[ -e "${SYSTEMD_DIR}/${unit}" || -e "/lib/systemd/system/${unit}" || -e "/usr/lib/systemd/system/${unit}" ]]; then
          echo "错误：回滚要求停用 ${unit}，systemctl 返回 not-found 但单元文件仍存在。" >&2
          return 1
        fi
        ;;
      *)
        echo "错误：回滚要求停用 ${unit}，但回读运行状态异常（${act_st:-empty}）。" >&2
        return 1
        ;;
    esac
  fi
  return 0
}

perform_rollback() {
  local snap_dir=""
  if ((FLAG_ROLLBACK_FIRST)); then
    snap_dir="$BACKUP_FIRST"
  else
    snap_dir="$BACKUP_PRIOR"
  fi

  if ! snapshot_is_valid "$snap_dir"; then
    echo "错误：未找到已校验的有效备份快照（${snap_dir}），已中止回滚。" >&2
    return 1
  fi

  # A first installation also produces a prior snapshot with no running application.
  # Only an explicit removal or the failed installation's EXIT trap can restore that state.
  if ((FLAG_ROLLBACK && !FLAG_ROLLBACK_FIRST)) && [[ "$(<"$snap_dir/had_app_dir")" != 1 ]]; then
    echo "错误：最近备份中没有可恢复的应用，普通回滚不会撤站。" >&2
    return 1
  fi

  # Never delete STATE_DIR (/var/lib/notify-hub), MASTER_KEY_FILE, SETUP_TOKEN_FILE, or /etc/letsencrypt!
  if [[ "$(<"$snap_dir/had_nginx_conf")" == 1 ]]; then
    tar -xpf "$snap_dir/backup.tar" -C / "${NGINX_CONF#/}" || {
      echo "错误：恢复 Nginx 配置失败。" >&2
      return 1
    }
  else
    rm -f "$NGINX_CONF" || return 1
  fi

  local unit
  for unit in notify-hub.service notify-hub-cleanup.service notify-hub-cleanup.timer; do
    if [[ "$(<"$snap_dir/had_${unit}")" == 1 ]]; then
      tar -xpf "$snap_dir/backup.tar" -C / "${SYSTEMD_DIR#/}/${unit}" || {
        echo "错误：恢复 systemd 单元 ${unit} 失败。" >&2
        return 1
      }
    else
      rm -f "${SYSTEMD_DIR}/${unit}" || return 1
    fi
  done

  if [[ "$(<"$snap_dir/had_app_dir")" == 1 ]]; then
    rm -rf "$APP_DIR" || return 1
    tar -xpf "$snap_dir/backup.tar" -C / "${APP_DIR#/}" || {
      echo "错误：恢复应用目录 ${APP_DIR} 失败。" >&2
      return 1
    }
  else
    rm -rf "$APP_DIR" || return 1
  fi

  systemctl daemon-reload || {
    echo "错误：回滚阶段 systemctl daemon-reload 失败。" >&2
    return 1
  }

  local svc_en=0 svc_act=0 tmr_en=0 tmr_act=0
  [[ "$(<"$snap_dir/service_enabled")" == 1 ]] && svc_en=1
  [[ "$(<"$snap_dir/service_active")" == 1 ]] && svc_act=1
  [[ "$(<"$snap_dir/timer_enabled")" == 1 ]] && tmr_en=1
  [[ "$(<"$snap_dir/timer_active")" == 1 ]] && tmr_act=1

  restore_unit_state "notify-hub.service" "$svc_en" "$svc_act" || return 1
  restore_unit_state "notify-hub-cleanup.timer" "$tmr_en" "$tmr_act" || return 1

  if ! nginx -t; then
    echo "错误：回滚后 nginx -t 校验失败，请人工介入检查 ${NGINX_CONF}。" >&2
    return 1
  fi
  if ! systemctl reload nginx; then
    echo "错误：回滚后 systemctl reload nginx 失败。" >&2
    return 1
  fi

  echo "已完成回滚并恢复到快照（${snap_dir}），保留了数据库、图床、主密钥与证书。"
  return 0
}

cleanup_stage() {
  if [[ -n "${STAGE_DIR:-}" && -d "${STAGE_DIR:-}" ]]; then
    rm -rf "$STAGE_DIR" || true
  fi
}

install_application() {
  check_directories || return 64
  install -d -m 0755 "$APP_DIR" "$APP_DIR/channels" "$APP_DIR/static"
  # 4. Sync application code
  local f
  for f in app.py auth.py cleanup.py crypto_util.py db.py media.py; do
    install -m 0644 "${SRC_DIR}/${f}" "${APP_DIR}/${f}"
  done
  for f in __init__.py http_client.py wecom.py dingtalk.py feishu.py email_smtp.py groups.py; do
    install -m 0644 "${SRC_DIR}/channels/${f}" "${APP_DIR}/channels/${f}"
  done
  for f in index.html app.css app.js; do
    install -m 0644 "${SRC_DIR}/static/${f}" "${APP_DIR}/static/${f}"
  done
  chmod 0755 "${APP_DIR}/app.py" "${APP_DIR}/media.py" "${APP_DIR}/cleanup.py"

}

require_deployment_host() {
  # ---- Destructive modes (--apply / --rollback --apply) require root, systemd & exact DE IP ----
  if [[ "$EUID" -ne 0 ]]; then
    echo "错误：--apply 与 --rollback --apply 必须以 root 身份在目标德国机执行。" >&2
    exit 1
  fi
  if [[ ! -d /run/systemd/system ]]; then
    echo "错误：未检测到 systemd 运行环境。" >&2
    exit 1
  fi
  if ! ip -4 -o addr show | awk '{print $4}' | cut -d/ -f1 | grep -Fxq "$EXPECTED_IP"; then
    echo "错误：当前主机 IPv4 不含 ${EXPECTED_IP}，已拒绝变更操作。" >&2
    exit 1
  fi

  exec 9>"$LOCK_FILE"
  flock -n 9 || {
    echo "错误：另一个部署进程正在运行。" >&2
    exit 1
  }
}

main() {
  while (($# > 0)); do
    case "$1" in
      --dry-run)
        FLAG_DRY_RUN=1
        shift
        ;;
      --apply)
        FLAG_APPLY=1
        shift
        ;;
      --rollback)
        FLAG_ROLLBACK=1
        shift
        ;;
      --rollback-first)
        FLAG_ROLLBACK_FIRST=1
        shift
        ;;
      --status)
        FLAG_STATUS=1
        shift
        ;;
      --render-nginx)
        if (($# < 2)) || [[ -z "${2:-}" || "${2:-}" == --* ]]; then
          echo "错误：--render-nginx 必须指定输出文件路径。" >&2
          exit 64
        fi
        RENDER_OUT="$2"
        shift 2
        ;;
      --cert)
        if (($# < 2)) || [[ -z "${2:-}" ]]; then
          echo "错误：--cert 缺少路径参数。" >&2
          exit 64
        fi
        CERT_PATH="$2"
        shift 2
        ;;
      --key)
        if (($# < 2)) || [[ -z "${2:-}" ]]; then
          echo "错误：--key 缺少路径参数。" >&2
          exit 64
        fi
        KEY_PATH="$2"
        shift 2
        ;;
      -h|--help)
        echo "用法：deploy_de.sh [--dry-run | --apply | --rollback --apply | --rollback-first --apply | --status | --render-nginx <out>]"
        exit 0
        ;;
      *)
        echo "错误：未知参数：$1" >&2
        exit 64
        ;;
    esac
  done

  # Validate mutually exclusive flag combinations (exit 64 on conflict)
  if ((FLAG_DRY_RUN && FLAG_APPLY)); then
    echo "错误：参数冲突，--dry-run 与 --apply 不能同时使用。" >&2
    exit 64
  fi
  if ((FLAG_ROLLBACK && !FLAG_APPLY)); then
    echo "错误：--rollback 必须显式搭配 --apply 执行。" >&2
    exit 64
  fi
  if ((FLAG_ROLLBACK_FIRST && (FLAG_ROLLBACK || !FLAG_APPLY || FLAG_DRY_RUN || FLAG_STATUS))) || { ((FLAG_ROLLBACK_FIRST)) && [[ -n "$RENDER_OUT" ]]; }; then
    echo "错误：--rollback-first 仅可单独搭配 --apply 使用。" >&2
    exit 64
  fi
  if ((FLAG_STATUS && (FLAG_APPLY || FLAG_ROLLBACK || FLAG_DRY_RUN))); then
    echo "错误：--status 不能与其他变更参数混用。" >&2
    exit 64
  fi
  if [[ -n "$RENDER_OUT" ]] && ((FLAG_APPLY || FLAG_ROLLBACK || FLAG_STATUS || FLAG_DRY_RUN)); then
    echo "错误：--render-nginx 不能与其他模式参数混用。" >&2
    exit 64
  fi

  if [[ -n "$RENDER_OUT" ]]; then
    MODE="render-nginx"
  elif ((FLAG_STATUS)); then
    MODE="status"
  elif (((FLAG_ROLLBACK || FLAG_ROLLBACK_FIRST) && FLAG_APPLY)); then
    MODE="rollback"
  elif ((FLAG_APPLY)); then
    MODE="apply"
  else
    MODE="dry-run"
  fi

  check_directories || exit 64
  if [[ ! "$ACME_WEBROOT" =~ ^/[a-zA-Z0-9_./-]+$ ]]; then
    echo "错误：证书验证目录必须为绝对路径。" >&2
    exit 64
  fi
  if [[ "$MODE" == "render-nginx" ]]; then
    render_nginx_conf "$RENDER_OUT" "$CERT_PATH" "$KEY_PATH"
    echo "已渲染 Nginx 配置至 ${RENDER_OUT}"
    exit 0
  fi

  if [[ "$MODE" == "dry-run" ]]; then
    echo "[dry-run] 目标主机：${EXPECTED_IP}，域名：https://${DOMAIN}，本地监听：127.0.0.1:18085"
    echo "[dry-run] 零远端/零宿主机写入演练计划："
    echo "  1. 校验目标主机 IPv4 为 ${EXPECTED_IP}、root 权限与 Python 3 / cryptography / nginx 环境；"
    echo "  2. 双层非破坏备份：${BACKUP_FIRST} 首次创建后不可覆盖（若损坏即停机拒绝覆盖），${BACKUP_PRIOR} 采用 staging 校验后原子轮换；"
    echo "  3. 幂等创建静态系统账号 ${SVC_USER}、${STATE_DIR} (0700)，并以 root:root 0600 校准或生成主密钥 ${MASTER_KEY_FILE} 与一次性建站口令 ${SETUP_TOKEN_FILE}（systemd LoadCredential 注入，绝不打印）；"
    echo "  4. 同步代码至 ${APP_DIR}，安装 notify-hub.service / notify-hub-cleanup.{service,timer}，先启动服务并精确校验 ${HEALTH_URL} 返回 HTTP 200；"
    echo "  5. 若证书缺失则通过 webroot ${ACME_WEBROOT}（--register-unsafely-without-email）签发 Let's Encrypt 证书；"
    echo "  6. 后端就绪后再渲染 ${NGINX_CONF}，执行 nginx -t 通过后重载 Nginx（零 502 切流窗口）；"
    echo "  7. 任意步骤失败自动触发 Fail-Closed 回滚（逐单元回读启停状态，回滚失败必返非 0），绝不删除数据、主密钥与证书。"
    exit 0
  fi

  if [[ "$MODE" == "status" ]]; then
    echo "=== Notify Hub 运行状态（只读检查）==="
    if command -v systemctl >/dev/null 2>&1; then
      systemctl is-active notify-hub.service || true
      systemctl is-active notify-hub-cleanup.timer || true
    else
      echo "systemctl 不可用（非 systemd 宿主机）。"
    fi
    if command -v curl >/dev/null 2>&1; then
      curl -fsS --max-time 3 "$HEALTH_URL" 2>/dev/null || echo "本地健康检查暂未就绪。"
      echo ""
    fi
    exit 0
  fi

  require_deployment_host

  if [[ "$MODE" == "rollback" ]]; then
    perform_rollback
    exit $?
  fi

  # ---- Apply Mode ----
  /usr/bin/python3 -B -c 'import sqlite3, cryptography'
  nginx -t

  umask 077
  # 1. Dual-tier backup: fail-closed immutable `first` snapshot + atomic-swap `prior` snapshot
  ensure_first_snapshot
  create_snapshot "$BACKUP_PRIOR"

  STAGE_DIR="$(mktemp -d /tmp/notify-hub-stage.XXXXXX)"
  CHANGED=0
  on_exit() {
    local rc=$?
    trap - EXIT
    cleanup_stage
    if ((rc != 0 && CHANGED != 0)); then
      echo "部署过程中发生异常（exit=${rc}），正在自动回滚..." >&2
      if ! perform_rollback; then
        echo "错误：自动回滚未成功，请人工介入并执行：bash ${SRC_DIR}/deploy_de.sh --rollback --apply" >&2
      fi
    fi
    exit "$rc"
  }
  trap on_exit EXIT

  CHANGED=1

  # 2. Static dedicated system user & hardened directories
  if ! id -u "$SVC_USER" >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin "$SVC_USER"
  fi

  install -d -m 0700 -o "$SVC_USER" -g "$SVC_USER" "$STATE_DIR" "$STATE_DIR/media" "$STATE_DIR/qr"
  install -d -m 0700 -o root -g root "$ETC_DIR"

  # 3. Generate master.key and one-time bootstrap setup.token idempotently (root:root 0600, NEVER printed)
  if [[ ! -s "$MASTER_KEY_FILE" ]]; then
    /usr/bin/python3 -B - "$MASTER_KEY_FILE" <<'PY'
import os, sys
from cryptography.fernet import Fernet

path = sys.argv[1]
key = Fernet.generate_key() + b"\n"
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
try:
    os.write(fd, key)
finally:
    os.close(fd)
PY
  fi
  chown root:root "$MASTER_KEY_FILE"
  chmod 0600 "$MASTER_KEY_FILE"

  if [[ ! -s "$SETUP_TOKEN_FILE" ]]; then
    /usr/bin/python3 -B - "$SETUP_TOKEN_FILE" <<'PY'
import os, secrets, sys

path = sys.argv[1]
tok = (secrets.token_urlsafe(32) + "\n").encode("ascii")
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
try:
    os.write(fd, tok)
finally:
    os.close(fd)
PY
  fi
  chown root:root "$SETUP_TOKEN_FILE"
  chmod 0600 "$SETUP_TOKEN_FILE"

  install_application

  # 5. Install systemd units, start backend FIRST, and verify exact HTTP 200 on /api/health (zero-502 cutover)
  [[ "$DOMAIN" =~ ^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$ && "$EXPECTED_IP" =~ ^[0-9.]+$ ]] || return 1
  sed -e "s/notify\.example\.com/$DOMAIN/g" -e "s/198\.51\.100\.20/$EXPECTED_IP/g" \
    "$SRC_DIR/notify-hub.service" > "$STAGE_DIR/notify-hub.service"
  install -m 0644 "$STAGE_DIR/notify-hub.service" "$SYSTEMD_DIR/notify-hub.service"
  for asset in index.html app.js; do
    sed -e "s/notify\.example\.com/$DOMAIN/g" -e "s/198\.51\.100\.20/$EXPECTED_IP/g" \
      "$SRC_DIR/static/$asset" > "$APP_DIR/static/$asset"
  done
  install -m 0644 "${SRC_DIR}/notify-hub-cleanup.service" "${SYSTEMD_DIR}/notify-hub-cleanup.service"
  install -m 0644 "${SRC_DIR}/notify-hub-cleanup.timer" "${SYSTEMD_DIR}/notify-hub-cleanup.timer"
  systemctl daemon-reload
  systemctl enable --now notify-hub.service notify-hub-cleanup.timer
  systemctl restart notify-hub.service

  local ok=0
  local i
  for i in $(seq 1 15); do
    if check_health_http_200 "$HEALTH_URL"; then
      ok=1
      break
    fi
    sleep 1
  done
  if ((ok == 0)); then
    echo "错误：notify-hub 本地健康检查未返回 HTTP 200，尚未切换 Nginx 流量。" >&2
    exit 1
  fi

  # 6. Issue Let's Encrypt certificate if not present yet
  if [[ ! -f "$CERT_PATH" || ! -f "$KEY_PATH" ]]; then
    install -d -m 0755 "$ACME_WEBROOT"
    cat > "${STAGE_DIR}/acme.conf" <<EOF
server {
    listen 80;
    server_name ${DOMAIN};
    server_tokens off;
    access_log off;
    location ^~ /.well-known/acme-challenge/ {
        root ${ACME_WEBROOT};
        default_type text/plain;
        try_files \$uri =404;
    }
    location / { return 404; }
}
EOF
    install -m 0644 "${STAGE_DIR}/acme.conf" "$NGINX_CONF"
    nginx -t
    systemctl reload nginx
    certbot certonly --non-interactive --agree-tos --register-unsafely-without-email --webroot -w "$ACME_WEBROOT" -d "$DOMAIN"
  fi

  # 7. Render final HTTPS Nginx config and verify with nginx -t before reload
  render_nginx_conf "${STAGE_DIR}/notify-hub.conf" "$CERT_PATH" "$KEY_PATH"
  install -m 0644 "${STAGE_DIR}/notify-hub.conf" "$NGINX_CONF"
  nginx -t
  systemctl reload nginx

  ensure_renewal_hook
  cleanup_stage
  trap - EXIT
  echo "Notify Hub 部署完成：https://${DOMAIN}（后端先就绪 127.0.0.1:18085，Nginx 零 502 切流完成）。"
  echo "首次建站提示：如尚未初始化站长，请在服务器以 root 读取 ${SETUP_TOKEN_FILE}，或本机运行 --create-admin 完成首建站长。"
  echo "运维保留提示：请勿删除 ${SETUP_TOKEN_FILE}（root:root 0600），systemd LoadCredential 每次重启服务均需挂载该文件；建站完成后数据库 setup_completed='1' 已永久阻断重放。"
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  main "$@"
fi
