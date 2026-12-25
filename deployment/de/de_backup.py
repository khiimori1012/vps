"""Create and verify encrypted DE backups using OpenSSL CMS and SQLite Online Backup."""
from __future__ import annotations

import argparse
import configparser
from contextlib import closing
from datetime import datetime, timezone, timedelta
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import sqlite3
import stat
import shlex
import subprocess
import sys
import tarfile
import tempfile

CONF = ["etc/gatus/config.yaml", "etc/gatus/gatus.env", "etc/systemd/system/gatus.service",
        "etc/systemd/system/gatus.service.d/10-orca-webhook.conf"]
OPTIONAL_CONF = ["etc/ssh/sshd_config.d/90-mail-tunnel.conf"]
SITES = os.environ.get("BACKUP_SITES", "watch").split(",")
if any(not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", site) for site in SITES):
    raise ValueError("站点配置名无效")
REQUIRED_CERT_SITES = set(SITES)
DATABASES = ["var/lib/gatus/data.db"]
NOTIFY_DOMAIN = os.environ.get("NOTIFY_HUB_DOMAIN", "notify.example.com")
NOTIFY_HUB_CONF = [
    "etc/notify-hub/master.key",
    "etc/notify-hub/setup.token",
    "etc/systemd/system/notify-hub.service",
    "etc/systemd/system/notify-hub-cleanup.service",
    "etc/systemd/system/notify-hub-cleanup.timer",
]
NOTIFY_HUB_SITE = "notify-hub"
NOTIFY_HUB_DB = "var/lib/notify-hub/notify.db"
NOTIFY_HUB_QR_DIR = "var/lib/notify-hub/qr"
NOTIFY_HUB_OPTIONAL_HOOKS = (
    "etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh",
    "etc/letsencrypt/renewal-hooks/deploy/notify-hub-nginx",
)
NOTIFY_HUB_TRIGGERS = (
    *NOTIFY_HUB_CONF,
    NOTIFY_HUB_DB,
    "etc/nginx/conf.d/" + NOTIFY_HUB_SITE + ".conf",
    NOTIFY_HUB_QR_DIR,
    f"etc/letsencrypt/renewal/{NOTIFY_DOMAIN}.conf",
    f"etc/letsencrypt/live/{NOTIFY_DOMAIN}",
    f"etc/letsencrypt/archive/{NOTIFY_DOMAIN}",
    "etc/letsencrypt/renewal-hooks/deploy/notify-hub-nginx",
)
DROP_DB = "var/lib/mobile-drop/drops.db"
DROP_KEY = "etc/mobile-drop/secrets.json"
DROP_CONF = [DROP_KEY, "etc/systemd/system/mobile-drop.service",
             "etc/systemd/system/mobile-drop-cleanup.service",
             "etc/systemd/system/mobile-drop-cleanup.timer",
             "etc/letsencrypt/renewal-hooks/deploy/mobile-drop-nginx"]
DROP_SITE = "mobile-drop"
DROP_NGINX = "etc/nginx/conf.d/mobile-drop.conf"
DROP_REQUIRED = set(DROP_CONF + [DROP_DB, DROP_NGINX])


def check_drop_key(data):
    obj = json.loads(data)
    if not isinstance(obj, dict) or set(obj) != {"storage_key","session_secret","upload_token_hash","passcode_hash"}:
        raise ValueError("取件站凭据内容异常")
    for key in ("storage_key", "session_secret", "upload_token_hash", "passcode_hash"):
        pattern = r"[a-f0-9]{32}:" if key == "passcode_hash" else ""
        if not isinstance(obj, dict) or not re.fullmatch(pattern + r"[a-f0-9]{64}", str(obj.get(key))):
            raise ValueError("取件站凭据不完整")


CIPHERTEXT = "services.cms"
SUMS = "SHA256SUMS"


def has_notify_hub_root(root):
    root = Path(root).resolve()
    return any((root / rel).exists() or (root / rel).is_symlink() for rel in NOTIFY_HUB_TRIGGERS)


def has_notify_hub_entries(names):
    for name in names:
        for trigger in NOTIFY_HUB_TRIGGERS:
            if name == trigger or name.startswith(trigger + "/"):
                return True
    return False


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def checkdb(path):
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        if db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise ValueError("数据库完整性异常")


def renewal_config(text, lineage):
    # Certbot uses top-level lineage keys followed by [renewalparams].
    parser = configparser.RawConfigParser()
    try:
        parser.read_string("[lineage]\n" + text)
    except configparser.Error:
        raise ValueError("续签配置无法解析") from None
    fields = parser["lineage"]
    if fields.get("archive_dir") != "/etc/letsencrypt/archive/" + lineage or any(
            fields.get(key) != f"/etc/letsencrypt/live/{lineage}/{key}.pem"
            for key in ("cert", "privkey", "chain", "fullchain")):
        raise ValueError("续签配置与证书谱系不符")
    if not parser.get("renewalparams", "authenticator", fallback="").strip():
        raise ValueError("缺少续签认证方式")


def complete_cert_pairs(certs):
    return bool(certs) and all(
        {"privkey.pem", "fullchain.pem"} <= {Path(path).name for path, name in certs if name == lineage}
        for lineage in {name for _, name in certs})


def selection(root, require_notify_hub=False, require_mobile_drop=False):
    root = Path(root).resolve()
    include_nh = bool(require_notify_hub) or has_notify_hub_root(root)
    active_conf = list(CONF) + [rel for rel in OPTIONAL_CONF if (root / rel).exists() or (root / rel).is_symlink()] + (list(NOTIFY_HUB_CONF) if include_nh else [])
    active_sites = list(SITES) + ([NOTIFY_HUB_SITE] if include_nh else [])
    active_required_certs = set(REQUIRED_CERT_SITES) | ({NOTIFY_HUB_SITE} if include_nh else set())
    # Stopped first installs may retain only the data directory after rollback.
    include_drop = any((root / rel).exists() or (root / rel).is_symlink()
                       for rel in DROP_REQUIRED - {DROP_DB})
    withdrawn = (root / "root/mobile-drop-backup/withdrawn").is_file()
    if (include_drop or require_mobile_drop or (root / "opt/mobile-drop").exists()
            or ((root / DROP_DB).exists() and not withdrawn)):
        active_conf.extend(DROP_CONF)
        active_sites.append(DROP_SITE)
        active_required_certs.add(DROP_SITE)
        for rel in DROP_REQUIRED:
            path = root / rel
            if path.resolve() != path or not path.is_file():
                raise ValueError("取件站配置或数据库缺失")
        if stat.S_IMODE((root / DROP_KEY).stat().st_mode) != 0o600:
            raise ValueError("取件站凭据权限异常")
        check_drop_key((root / DROP_KEY).read_bytes())
    files = {}
    for rel in active_conf + ["etc/nginx/conf.d/" + s + ".conf" for s in active_sites]:
        files[rel] = root / rel
    folders = ["etc/gatus"] + ([NOTIFY_HUB_QR_DIR] if include_nh else [])
    for folder in folders:
        p = root / folder
        if p.is_symlink() or not p.is_dir():
            raise ValueError("备份源缺少目录")
        for item in p.rglob("*"):
            if item.is_symlink():
                raise ValueError("备份源出现意外链接")
            if item.is_file():
                files[str(item.relative_to(root))] = item
    if include_nh:
        for hook_rel in NOTIFY_HUB_OPTIONAL_HOOKS:
            hook_path = root / hook_rel
            if hook_path.is_file() and not hook_path.is_symlink() and root in hook_path.resolve().parents:
                files[hook_rel] = hook_path
    # Resolve only the named sites' certificates, including real Certbot lineage names.
    for site in active_sites:
        site_conf = files["etc/nginx/conf.d/" + site + ".conf"]
        if not site_conf.is_file() or site_conf.is_symlink():
            raise ValueError("备份源文件缺失或类型异常")
        rules = site_conf.read_text()
        certs = re.findall(r"(?m)^\s*ssl_certificate(?:_key)?\s+(/etc/letsencrypt/live/([\w.-]+)/(?:[\w.-]+\.pem));", rules)
        if site in active_required_certs and not complete_cert_pairs(certs):
            raise ValueError("必要站点缺少证书")
        for path in re.findall(r"(?m)^\s*ssl_certificate(?:_key)?\s+(/[^;\s]+);", rules):
            if path.startswith("/etc/letsencrypt/live/"):
                continue
            candidate = root / path.lstrip("/")
            if candidate.is_file() and not candidate.is_symlink() and root in candidate.resolve().parents:
                files[path.lstrip("/")] = candidate
        for lineage in sorted({name for _, name in certs}):
            if lineage in (".", ".."):
                raise ValueError("证书谱系名称无效")
            if site not in active_required_certs and not (root / "etc/letsencrypt/live" / lineage).exists():
                continue
            for filename in ("cert.pem", "chain.pem", "fullchain.pem", "privkey.pem"):
                rel = f"etc/letsencrypt/live/{lineage}/{filename}"
                path = root / rel
                resolved = path.resolve(strict=True)
                if root not in resolved.parents or resolved != path and resolved.parent != (root / "etc/letsencrypt/archive" / lineage).resolve():
                    raise ValueError("证书链接越界")
                files[rel] = resolved
                if resolved != path:
                    files[str(resolved.relative_to(root))] = resolved
            renewal = f"etc/letsencrypt/renewal/{lineage}.conf"
            if site in active_required_certs:
                candidate = root / renewal
                if candidate.is_symlink() or not candidate.is_file() or root not in candidate.resolve().parents:
                    raise ValueError("必要站点缺少独立的续签配置")
                renewal_config(candidate.read_text(), lineage)
            if (root / renewal).is_file():
                files[renewal] = root / renewal
    if any(not v.is_file() or v.is_symlink() or root not in v.resolve().parents for v in files.values()):
        raise ValueError("备份源文件缺失或类型异常")
    return files


def private_dir(path):
    if not path.exists():
        path.mkdir(parents=True, mode=0o700)
    if path.is_symlink() or not path.is_dir() or stat.S_IMODE(path.stat().st_mode) != 0o700:
        raise ValueError("备份目录必须仅限所有者访问")


def openssl(*options, **kwargs):
    return subprocess.run(["openssl", *map(str, options)], check=True, stderr=subprocess.DEVNULL, **kwargs)


def table_counts(path):
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("BEGIN")
        names = db.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        return {name: db.execute('SELECT count(*) FROM "' + name.replace('"', '""') + '"').fetchone()[0]
                for name, in names}


# The verifier can run on DSM without an nginx executable. Accept only known
# directive signatures in that case. Reject external includes and module code.
_SITE_BLOCKS = {
    "server": {"http"}, "location": {"server", "location"},
    "upstream": {"http"}, "if": {"server", "location"}, "map": {"http"},
}
_SITE_DIRECTIVES = {
    "server_name": (1,None), "listen": (1,None), "ssl_certificate": (1,1),
    "ssl_certificate_key": (1,1), "ssl_protocols": (1,None), "ssl_session_tickets": (1,1),
    "ssl_reject_handshake": (1,1), "server_tokens": (1,1), "access_log": (1,None),
    "error_log": (1,2), "add_header": (2,3), "charset": (1,1),
    "root": (1,1), "alias": (1,1), "default_type": (1,1), "auth_basic": (1,1),
    "auth_basic_user_file": (1,1), "limit_req_zone": (3,None), "limit_req": (1,None),
    "limit_req_status": (1,1), "limit_rate_after": (1,1), "limit_rate": (1,1),
    "gzip": (1,1), "gzip_vary": (1,1), "gzip_comp_level": (1,1),
    "gzip_min_length": (1,1), "gzip_types": (1,None),
    "fastcgi_param": (2,3), "fastcgi_pass": (1,1), "fastcgi_split_path_info": (1,1),
    "fastcgi_index": (1,1), "include": (1,1),
    "proxy_http_version": (1,1), "proxy_pass": (1,1),
    "proxy_set_header": (2,2), "proxy_hide_header": (1,1), "proxy_connect_timeout": (1,1),
    "proxy_read_timeout": (1,1), "proxy_send_timeout": (1,1), "proxy_buffering": (1,1), "proxy_request_buffering": (1,1),
    "proxy_cache": (1,1), "proxy_redirect": (1,2), "return": (1,2), "try_files": (2,None),
    "client_max_body_size": (1,1), "index": (1,None), "keepalive": (1,1),
    "rewrite": (2,3), "set": (2,2), "expires": (1,2), "server": (1,None),
}
_SITE_CONTEXTS = {
    "listen": {"server"}, "server_name": {"server"}, "limit_req_zone": {"http"},
    "ssl_certificate": {"http", "server"}, "ssl_certificate_key": {"http", "server"},
    "ssl_protocols": {"http", "server"}, "ssl_session_tickets": {"http", "server"},
    "ssl_reject_handshake": {"http", "server"},
    "alias": {"location"}, "return": {"server", "location", "if"},
    "set": {"server", "location", "if"}, "rewrite": {"server", "location", "if"},
    "server": {"upstream"}, "keepalive": {"upstream"},
    "proxy_cache": {"http", "server", "location"},
    "proxy_pass": {"location", "if"}, "fastcgi_pass": {"location", "if"},
    "try_files": {"location", "server"},
}
_NGINX_TOKEN = re.compile(r"""(?:\s+|\#[^\n]*|[{};]|(?:\\.|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s;{}"'\\#])+ )""", re.X)


def isolated_site(text):
    """Parse complete statements, retaining quoted routing expressions for nginx."""
    stack, pending, output = ["http"], [], []
    offset = 0
    for token in _NGINX_TOKEN.finditer(text):
        if token.start() != offset:
            raise ValueError("网站配置包含无效字符")
        offset = token.end()
        word = token.group()
        if word.isspace() or word.startswith("#"):
            continue
        if word == "}":
            if pending or len(stack) == 1:
                raise ValueError("网站配置块不完整")
            stack.pop()
        elif word in (";", "{"):
            if not pending:
                raise ValueError("网站配置缺少指令")
            name, *args = pending
            if word == "{":
                if stack[-1] not in _SITE_BLOCKS.get(name, set()) or (name == "server" and args) or (name != "server" and not args):
                    raise ValueError("不支持的网站配置块")
                stack.append(name)
            else:
                limits = (1,1) if stack[-1] == "map" else _SITE_DIRECTIVES.get(name)
                if not limits or len(args) < limits[0] or limits[1] is not None and len(args) > limits[1]:
                    raise ValueError("未知网站指令或参数数量错误")
                if stack[-1] != "map" and stack[-1] not in _SITE_CONTEXTS.get(name, {"http", "server", "location", "if"}):
                    raise ValueError("网站指令位于无效位置")
                if (name in ("ssl_session_tickets", "ssl_reject_handshake", "proxy_buffering", "proxy_request_buffering", "gzip", "gzip_vary") and args[0] not in ("on", "off")
                        or name == "proxy_cache" and args[0] != "off"
                        or name == "include" and args[0] not in ("fastcgi_params", "/etc/ops-edge/probe.inc")
                        or name == "proxy_http_version" and args[0] not in ("1.0", "1.1")
                        or name == "add_header" and len(args) == 3 and args[2] != "always"):
                    raise ValueError("网站指令参数无效")
                if name == "listen" and stack[-1] == "server":
                    address = args[0].strip('"').strip("'")
                    port = address.rsplit(":", 1)[-1]
                    if port.isdigit() and not 0 < int(port) <= 65535:
                        raise ValueError("网站监听端口无效")
                    if os.geteuid() != 0 and port.isdigit() and int(port) < 1024:
                        prefix = address[:-len(port)]
                        pending = [name, prefix + str(int(port) + 10000)] + args[1:]
                if name in ("ssl_certificate", "ssl_certificate_key"):
                    pending = [name, name + ".pem"]
                elif name == "include" and args[0] == "/etc/ops-edge/probe.inc":
                    pending = [name, "edge_probe.inc"]
                elif name == "auth_basic_user_file":
                    pending = [name, "verify.htpasswd"]
                elif name in ("access_log", "error_log") and args[0] != "off":
                    pending[1] = "verify.log"
            output.append(" ".join(pending))
            pending = []
        else:
            pending.append(word)
            continue
        output.append((" " + word if word == "{" else word) + "\n")
    if offset != len(text) or pending or len(stack) != 1:
        raise ValueError("网站配置未完整闭合")
    return "".join(output)


def check_nginx(configs, sites=None):
    active_sites = list(SITES) if sites is None else list(sites)
    rendered = "\n".join(isolated_site(configs["etc/nginx/conf.d/" + s + ".conf"]) for s in active_sites)
    binary = shutil.which("nginx")
    if not binary:
        return  # Complete structural and directive checks above still apply.
    with tempfile.TemporaryDirectory(prefix="nginx-verify-") as td:
        work = Path(td)
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=offline",
                "-keyout", work/"ssl_certificate_key.pem", "-out", work/"ssl_certificate.pem")
        (work/"temp").mkdir()
        (work/"fastcgi_params").write_text("")
        (work/"edge_probe.inc").write_text("")
        (work/"verify.htpasswd").write_text("")
        (work/"nginx.conf").write_text(
            "error_log verify.log; pid verify.pid; events {} http { "
            "client_body_temp_path temp; proxy_temp_path temp; fastcgi_temp_path temp; "
            "uwsgi_temp_path temp; scgi_temp_path temp; access_log off;\n" + rendered + "\n}"
        )
        subprocess.run([binary, "-t", "-q", "-p", str(work) + "/", "-e", str(work/"verify.log"),
                        "-c", str(work/"nginx.conf")], check=True, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=15)


def validate_contents(configs, include_notify_hub=False):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from deployment.gatus.gatus_de_config import verify_de_config
    from deployment.gatus.gatus_orca_config import verify_patched, InvalidConfig
    try:
        verify_de_config(configs["etc/gatus/config.yaml"])
    except InvalidConfig:
        verify_patched(configs["etc/gatus/config.yaml"])
    active_sites = list(SITES) + ([NOTIFY_HUB_SITE] if include_notify_hub else [])
    if DROP_NGINX in configs:
        active_sites.append(DROP_SITE)
    for site in active_sites:
        active = re.sub(r"(?m)#.*$", "", configs["etc/nginx/conf.d/" + site + ".conf"])
        if re.search(r"\bhttp2\s+on\s*;|\blisten\s+[^;]*\bquic\b", active):
            raise ValueError("备份的网站配置不兼容服务版本")
    check_nginx(configs, sites=active_sites)
    public = [configs["etc/gatus/config.yaml"]] + [configs["etc/nginx/conf.d/" + site + ".conf"] for site in active_sites]
    for text in public:
        if re.search(r"-----BEGIN [^\n]*PRIVATE KEY-----|(?im:^\s*(?:SMTP_PASS|SC_SENDKEY|CF_API_TOKEN)\s*=\s*(?!\$)\S+)|(?i:Authorization\s*[: ]\s*(?:Bearer|Basic)\s+(?!\$)[\w+/=-]{8,})", text):
            raise ValueError("公开配置内含明文凭据")
    rules = configs.get("etc/ssh/sshd_config.d/90-mail-tunnel.conf")
    if rules is None:
        return
    match = re.search(r"(?ms)^Match User mailtunnel\s*\n(.*?)(?=^Match |\Z)", rules)
    required = ("AllowTcpForwarding remote", "PermitListen 127.0.0.1:2465", "PermitOpen none",
                "GatewayPorts no", "ForceCommand /bin/false", "MaxSessions 0", "PermitTTY no",
                "X11Forwarding no", "AllowAgentForwarding no", "AllowStreamLocalForwarding no")
    lines = [line.split("#")[0].strip().lower().split() for line in match[1].splitlines()] if match else []
    for rule in required:
        tokens = rule.lower().split()
        if [line for line in lines if line[:1] == tokens[:1]] != [tokens]:
            raise ValueError("备份的邮件隧道限制不完整")


def create(root, dest, recipient, require_notify_hub=False, require_mobile_drop=False):
    root = root.resolve()
    private_dir(dest)
    name = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    if dest.resolve() == dest.resolve().parent:
        raise ValueError("导出目录不能是文件系统根目录")
    stage = Path(tempfile.mkdtemp(prefix=".partial-", dir=dest))
    try:
        with tempfile.TemporaryDirectory(prefix=".private-de-snapshot-", dir=dest.resolve().parent) as scratch:
            work = Path(scratch)
            work.chmod(0o700)
            include_nh = bool(require_notify_hub) or has_notify_hub_root(root)
            files = selection(root, require_notify_hub=include_nh, require_mobile_drop=require_mobile_drop)
            active_dbs = list(DATABASES) + ([NOTIFY_HUB_DB] if include_nh else [])
            if DROP_NGINX in files:
                active_dbs.append(DROP_DB)
            for index, rel in enumerate(active_dbs):
                snap = work / str(index)
                snap.touch(mode=0o600, exist_ok=False)
                src = root / rel
                if src.resolve() != src or not src.is_file():
                    raise ValueError("备份源数据库缺失或类型异常")
                with closing(sqlite3.connect(src.as_uri() + "?mode=ro", uri=True)) as a, closing(sqlite3.connect(snap)) as b:
                    a.backup(b)
                    b.execute("PRAGMA journal_mode=DELETE")
                checkdb(snap)
                if rel == DROP_DB and not {"drops","media","pending","failures"}.issubset(table_counts(snap)):
                    raise ValueError("取件站元数据不完整")
                files[rel] = snap
            counts = table_counts(files[DATABASES[0]])
            nh_counts = table_counts(files[NOTIFY_HUB_DB]) if include_nh else None
            links = {rel: str(path.relative_to(root)) for rel, path in files.items()
                     if rel.startswith("etc/letsencrypt/live/") and path != root / rel}
            hashes = {}
            with subprocess.Popen(["openssl", "cms", "-encrypt", "-binary", "-stream", "-aes-256-cbc",
                                   "-outform", "DER", "-out", str(stage / CIPHERTEXT), str(recipient)],
                                  stdin=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
                try:
                    with tarfile.open(mode="w|gz", fileobj=child.stdin) as tar:
                        for rel, path in sorted(files.items()):
                            # Hash the exact bytes sent, even if a source rotates during backup.
                            data = path.read_bytes()
                            if rel == DROP_KEY:
                                check_drop_key(data)
                            hashes[rel] = hashlib.sha256(data).hexdigest()
                            add(tar, rel, data)
                        inv = dict(files=hashes, rows=counts, links=links)
                        if DROP_DB in files:
                            inv["mobile_drop_rows"] = table_counts(files[DROP_DB])
                        if include_nh:
                            inv["notify_hub"] = True
                            inv["notify_hub_rows"] = nh_counts
                        add(tar, "inventory.json", json.dumps(inv, sort_keys=True).encode())
                finally:
                    child.stdin.close()
                if child.wait() != 0:
                    raise ValueError("加密失败")
        (stage / SUMS).write_text(digest(stage / CIPHERTEXT) + "  " + CIPHERTEXT + "\n")
        for p in stage.iterdir():
            p.chmod(0o600)
        verify(stage)
        stage.rename(dest / name)
        return dest / name
    finally:
        if stage.exists():
            shutil.rmtree(stage)


def add(tar, name, data):
    info = tarfile.TarInfo(name)
    info.mode, info.size = 0o600, len(data)
    tar.addfile(info, io.BytesIO(data))


def open_identity(path):
    mode = Path(path).lstat().st_mode
    if not stat.S_ISREG(mode) or stat.S_IMODE(mode) != 0o600:
        raise ValueError("解密私钥必须是权限 0600 的普通文件")
    handle = os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb")
    mode = os.fstat(handle.fileno()).st_mode
    if not stat.S_ISREG(mode) or stat.S_IMODE(mode) != 0o600:
        handle.close()
        raise ValueError("解密私钥权限已变化")
    return handle


def verify(folder, identity=None, restore_to=None, require_notify_hub=False, require_mobile_drop=False):
    if folder.is_symlink() or not folder.is_dir():
        raise ValueError("备份目录不存在")
    private_dir(folder)
    if {p.name for p in folder.iterdir()} != {CIPHERTEXT, SUMS}:
        raise ValueError("备份成员不符")
    for p in folder.iterdir():
        if not stat.S_ISREG(p.lstat().st_mode) or stat.S_IMODE(p.stat().st_mode) != 0o600:
            raise ValueError("备份文件权限异常")
    enc = folder / CIPHERTEXT
    if (folder / SUMS).read_text() != digest(enc) + "  " + CIPHERTEXT + "\n":
        raise ValueError("密文指纹不符")
    # ASN.1 contentType id-envelopedData. Parsing also rejects malformed CMS payloads.
    with enc.open("rb") as f:
        if bytes.fromhex("06092a864886f70d010703") not in f.read(24):
            raise ValueError("备份并非加密文件")
    openssl("cms", "-cmsout", "-inform", "DER", "-in", enc, "-out", os.devnull)
    if identity is None:
        if restore_to is not None or require_notify_hub or require_mobile_drop:
            raise ValueError("校验指定站点或恢复需要解密凭据")
        return
    if restore_to is not None and (restore_to.exists() or restore_to.is_symlink()):
        raise ValueError("恢复目标必须是新目录")
    with tempfile.TemporaryDirectory(dir=restore_to.parent if restore_to else None) as tmp:
        restored = Path(tmp) / "restored"
        if restore_to:
            restored.mkdir(mode=0o700)
        with tempfile.TemporaryFile(dir=tmp) as plain:
            with open_identity(identity) as key:
                openssl("cms", "-decrypt", "-binary", "-inform", "DER", "-in", enc,
                        "-inkey", f"/dev/fd/{key.fileno()}", pass_fds=(key.fileno(),), stdout=plain)
            plain.seek(0)
            hashes, manifest = {}, None
            configs, counts, nh_counts = {}, None, None
            drop_counts = None
            nh_secret_lens = {}
            with tarfile.open(fileobj=plain, mode="r:gz") as tar:
                for member in tar:
                    rel = PurePosixPath(member.name)
                    if not member.isfile() or rel.is_absolute() or ".." in rel.parts or member.mode != 0o600:
                        raise ValueError("归档成员异常")
                    if str(rel).startswith(("var/lib/mobile-drop/media/", "root/mobile-drop-")):
                        raise ValueError("取件站媒体、回执和快照禁止进入冷备")
                    data = tar.extractfile(member).read()
                    if str(rel) == "inventory.json":
                        if manifest is not None:
                            raise ValueError("重复清单")
                        manifest = json.loads(data)
                        continue
                    if str(rel) in hashes:
                        raise ValueError("重复成员")
                    hashes[str(rel)] = hashlib.sha256(data).hexdigest()
                    if restore_to:
                        out = restored / rel
                        out.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                        out.write_bytes(data)
                        out.chmod(0o600)
                    if str(rel) == "etc/gatus/config.yaml" or str(rel).endswith(".conf"):
                        configs[str(rel)] = data.decode()
                    if str(rel) in ("etc/notify-hub/master.key", "etc/notify-hub/setup.token"):
                        nh_secret_lens[str(rel)] = len(data.strip())
                    if str(rel) == DROP_KEY:
                        check_drop_key(data)
                    if str(rel) in DATABASES or str(rel) in (NOTIFY_HUB_DB, DROP_DB):
                        snap = Path(tmp) / rel.name
                        snap.write_bytes(data)
                        checkdb(snap)
                        if str(rel) == DATABASES[0]:
                            counts = table_counts(snap)
                        elif str(rel) == DROP_DB:
                            drop_counts = table_counts(snap)
                        elif str(rel) == NOTIFY_HUB_DB:
                            nh_counts = table_counts(snap)
            include_nh = (
                bool(require_notify_hub)
                or (isinstance(manifest, dict) and bool(manifest.get("notify_hub")))
                or has_notify_hub_entries(hashes)
            )
            active_sites = list(SITES) + ([NOTIFY_HUB_SITE] if include_nh else [])
            active_required_certs = set(REQUIRED_CERT_SITES) | ({NOTIFY_HUB_SITE} if include_nh else set())
            required = set(CONF + DATABASES + ["etc/nginx/conf.d/" + s + ".conf" for s in active_sites])
            if require_mobile_drop or DROP_REQUIRED.intersection(hashes) or isinstance(manifest, dict) and "mobile_drop_rows" in manifest:
                required |= DROP_REQUIRED
                active_required_certs.add(DROP_SITE)
                if (not isinstance(manifest, dict) or not isinstance(drop_counts, dict)
                        or not {"drops", "media", "pending", "failures"}.issubset(drop_counts)
                        or drop_counts != manifest.get("mobile_drop_rows")):
                    raise ValueError("取件站元数据不完整")
            if include_nh:
                required |= set(NOTIFY_HUB_CONF + [NOTIFY_HUB_DB])
            if not isinstance(manifest, dict) or hashes != manifest.get("files") or counts != manifest.get("rows") or not required.issubset(hashes):
                raise ValueError("归档清单不完整")
            if include_nh:
                if (manifest.get("notify_hub") is not True
                        or not isinstance(nh_counts, dict)
                        or nh_counts != manifest.get("notify_hub_rows")
                        or nh_secret_lens.get("etc/notify-hub/master.key", 0) < 32
                        or nh_secret_lens.get("etc/notify-hub/setup.token", 0) < 32):
                    raise ValueError("通知站备份清单或凭据不完整")

            validate_contents(configs, include_notify_hub=include_nh)
            for site in active_required_certs:
                rules = configs["etc/nginx/conf.d/" + site + ".conf"]
                certs = re.findall(r"(?m)^\s*ssl_certificate(?:_key)?\s+(/etc/letsencrypt/live/([\w.-]+)/(?:fullchain|privkey)\.pem);", rules)
                if not complete_cert_pairs(certs):
                    raise ValueError("必要站点缺少证书")
                for path, lineage in certs:
                    if path.lstrip("/") not in hashes:
                        raise ValueError("归档缺少网站证书")
                    renewal_config(configs.get(f"etc/letsencrypt/renewal/{lineage}.conf", ""), lineage)
            for live, target in manifest["links"].items():
                source = PurePosixPath(live)
                archived = PurePosixPath(target)
                if (not re.fullmatch(r"etc/letsencrypt/live/[\w.-]+/(cert|chain|fullchain|privkey)\.pem", live)
                        or archived.parent != PurePosixPath("etc/letsencrypt/archive") / source.parent.name
                        or not re.fullmatch(re.escape(source.stem) + r"\d+\.pem", archived.name)
                        or target not in hashes or hashes[target] != hashes.get(live)):
                    raise ValueError("备份证书谱系不完整")
                if restore_to:
                    (restored / live).unlink()
                    (restored / live).symlink_to(os.path.relpath(restored / target, (restored / live).parent))
            if restore_to:
                for directory in restored.rglob("*"):
                    if directory.is_dir() and not directory.is_symlink():
                        directory.chmod(0o700)
                restored.rename(restore_to)


def serve_latest(dest):
    # Forced command for the NAS pull key. Requires no remote shell or rsync.
    command = shlex.split(os.environ.get("SSH_ORIGINAL_COMMAND", ""))
    names = sorted(p.name for p in dest.iterdir() if p.is_dir() and not p.is_symlink()
                   and re.fullmatch(r"\d{8}T\d{12}Z", p.name))
    if command == ["latest"] and names:
        print(names[-1])
    elif len(command) == 3 and command[0] == "get" and command[1] in names and command[2] in (SUMS, CIPHERTEXT):
        folder = dest / command[1]
        verify(folder)
        with (folder / command[2]).open("rb") as src:
            shutil.copyfileobj(src, sys.stdout.buffer)
    else:
        raise ValueError("只读备份请求无效")


def backup_time(name):
    return datetime.strptime(name, "%Y%m%dT%H%M%S%fZ").replace(tzinfo=timezone.utc)


def require_fresh(name, now=None):
    age = (now or datetime.now(timezone.utc)) - backup_time(name)
    if not timedelta(0) <= age < timedelta(hours=36):
        raise ValueError("服务备份已过期或时间超前")


def prune(dest, latest, days, floor, identity, require_notify_hub=False, require_mobile_drop=False):
    if (days < 1 or floor < 7 or not identity
            or not isinstance(latest, str) or not re.fullmatch(r"\d{8}T\d{12}Z", latest)):
        raise ValueError("保留规则无效")
    if dest.is_symlink() or not dest.is_dir():
        raise ValueError("备份目录不存在")
    now = datetime.now(timezone.utc)
    require_fresh(latest, now)
    latest_dir = dest / latest
    if latest_dir.is_symlink() or not latest_dir.is_dir():
        raise ValueError("最新备份不存在")
    if require_notify_hub or require_mobile_drop:
        verify(latest_dir, identity, require_notify_hub=require_notify_hub, require_mobile_drop=require_mobile_drop)
    else:
        verify(latest_dir, identity)
    verified = 1
    for folder in sorted(dest.iterdir(), reverse=True):
        if folder.name == latest or folder.is_symlink() or not re.fullmatch(r"\d{8}T\d{12}Z", folder.name):
            continue
        try:
            verify(folder, identity)
        except (ValueError, OSError, subprocess.SubprocessError, tarfile.TarError):
            continue  # Preserve unverified copies for inspection; never count them toward the floor.
        verified += 1
        if verified > floor and now - backup_time(folder.name) > timedelta(days=days):
            shutil.rmtree(folder)


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser()
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--verify", type=Path)
    mode.add_argument("--check-identity", type=Path)
    p.add_argument("--fresh", action="store_true")
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--prune", type=Path)
    p.add_argument("--latest")
    p.add_argument("--days", type=int, default=30)
    p.add_argument("--min-keep", type=int, default=7)
    mode.add_argument("--serve", action="store_true")
    mode.add_argument("--create", action="store_true")
    p.add_argument("--root", type=Path, default=Path("/"))
    p.add_argument("--dest", type=Path, default=Path("/var/backups/de-services"))
    p.add_argument("--recipient", type=Path)
    p.add_argument("--identity", type=Path)
    p.add_argument("--restore-to", type=Path)
    p.add_argument("--require-notify-hub", action="store_true")
    p.add_argument("--require-mobile-drop", action="store_true")
    a = p.parse_args()
    if a.check_identity:
        with open_identity(a.check_identity):
            pass
    elif a.verify:
        if a.fresh:
            require_fresh(a.verify.name)
        verify(a.verify, a.identity, a.restore_to, require_notify_hub=a.require_notify_hub, require_mobile_drop=a.require_mobile_drop)
        print("解密、逐文件指纹及数据库恢复校验通过" if a.identity else "密文格式、权限及指纹通过")
    elif a.prune:
        prune(a.prune, a.latest, a.days, a.min_keep, a.identity, require_notify_hub=a.require_notify_hub, require_mobile_drop=a.require_mobile_drop)
    elif a.serve:
        serve_latest(a.dest)
    elif not a.create:
        print("预览：在线快照、证书谱系及环境设置加密发布至 " + str(a.dest))
    elif a.recipient:
        print(create(a.root, a.dest, a.recipient, require_notify_hub=a.require_notify_hub, require_mobile_drop=a.require_mobile_drop).name)
    else:
        p.error("请提供群晖备份公钥证书")


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("服务备份失败，请核对输入文件、权限、证书及指纹")
