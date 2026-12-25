#!/usr/bin/env bash
set -euo pipefail
umask 077
mode=''
req_flag=0
for arg in "$@"; do
    case "$arg" in
        --dry-run|--apply)
            [[ -z $mode ]] || exit 2
            mode=$arg
            ;;
        --require-notify-hub)
            (( ! req_flag )) || exit 2
            req_flag=1
            ;;
        *) exit 2 ;;
    esac
done
req_env=${DE_BACKUP_REQUIRE_NOTIFY_HUB:-0}
case "$req_env" in 0|1) ;; *) exit 2 ;; esac
if [[ ${mode:---dry-run} == --dry-run ]]; then
    echo '每日只读拉回德国加密备份，验证后再发布和清理。'
    exit 0
fi
verify_extra=()
if (( req_flag )) || [[ $req_env == 1 ]]; then
    verify_extra=(--require-notify-hub)
fi
: "${DE_BACKUP_KEY:?}" "${DE_BACKUP_KNOWN_HOSTS:?}" "${DE_BACKUP_IDENTITY:?}"
py=${DE_BACKUP_PYTHON:-python3}
here=$(cd "$(dirname "$0")" && pwd)
"$py" -B "$here/de_backup.py" --check-identity "$DE_BACKUP_IDENTITY"
dest=${DE_BACKUP_DEST:-/volume1/backups/de-services}
[[ $dest == /* && $dest != / && ! -L $dest ]]
days=${DE_BACKUP_DAYS:-30}
[[ $days =~ ^[1-9][0-9]{0,2}$ ]]
mkdir -p "$dest"
chmod 700 "$dest"
lock="$dest/.pull.lock.d"
stage=''
owned=0
cleanup() {
    [[ -z $stage ]] || rm -rf -- "$stage"
    if (( owned )); then rmdir "$lock"; fi
}
trap cleanup EXIT
trap 'exit 130' TERM INT HUP
if command -v flock >/dev/null; then
    exec 9>"$dest/.pull.lock"
    flock -n 9
else
    mkdir -m 700 "$lock" || { echo '备份拉取锁已被占用' >&2; exit 1; }
    owned=1
fi
stage=$(mktemp -d "$dest/.incoming.XXXXXXXX")
# Use a dedicated key forced to rrsync -ro /var/backups/de-services on DE.
export DE_BACKUP_KEY DE_BACKUP_KNOWN_HOSTS
cat > "$stage/transport" <<'EOF'
#!/bin/sh
exec ssh -F /dev/null -p "${DE_BACKUP_PORT:-22}" -oBatchMode=yes -oGlobalKnownHostsFile=/dev/null -oUpdateHostKeys=no -oConnectTimeout=15 -oStrictHostKeyChecking=yes -oIdentitiesOnly=yes -o "UserKnownHostsFile=$DE_BACKUP_KNOWN_HOSTS" -i "$DE_BACKUP_KEY" "$@"
EOF
chmod 700 "$stage/transport"
rsync_cmd=(rsync -r --chmod=D700,F600 -e "$stage/transport")
host=${DE_BACKUP_HOST:-198.51.100.20}
user=${DE_BACKUP_USER:-root}
[[ $host =~ ^[a-zA-Z0-9][a-zA-Z0-9.-]*$ && $user =~ ^[a-z_][a-z0-9_-]*$ ]] || exit 2
remote=$user@$host:
# Either force rrsync -ro or force de_backup.py --serve for the dedicated key.
method=${DE_BACKUP_TRANSPORT:-auto}
case "$method" in auto|rsync|stream) ;; *) exit 2 ;; esac
if [[ $method != stream ]] && listing=$("${rsync_cmd[@]}" --list-only "$remote./" 2>/dev/null); then
    latest=$(printf '%s\n' "$listing" | awk '$1 ~ /^d/ && $NF ~ /^[0-9]+T[0-9]+Z$/ {print $NF}' | sort | tail -1)
    method=rsync
else
    [[ $method != rsync ]]
    method=stream
    latest=$("$stage/transport" "${remote%:}" latest)
fi
[[ $latest =~ ^[0-9]{8}T[0-9]{12}Z$ ]]
if [[ ! -d $dest/$latest ]]; then
    mkdir -m 700 "$stage/$latest"
    if [[ $method == rsync ]]; then
        "${rsync_cmd[@]}" "$remote$latest/" "$stage/$latest/"
    else
        for file in services.cms SHA256SUMS; do
            "$stage/transport" "${remote%:}" "get $latest $file" > "$stage/$latest/$file"
        done
    fi
    "$py" -B "$here/de_backup.py" --fresh --verify "$stage/$latest" --identity "$DE_BACKUP_IDENTITY" ${verify_extra[@]+"${verify_extra[@]}"}
    mv "$stage/$latest" "$dest/$latest"
fi
"$py" -B "$here/de_backup.py" --fresh --verify "$dest/$latest" --identity "$DE_BACKUP_IDENTITY" ${verify_extra[@]+"${verify_extra[@]}"}
"$py" -B "$here/de_backup.py" --prune "$dest" --latest "$latest" --days "$days" --min-keep "${DE_BACKUP_MIN_KEEP:-7}" --identity "$DE_BACKUP_IDENTITY" ${verify_extra[@]+"${verify_extra[@]}"}
