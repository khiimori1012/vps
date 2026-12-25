"""Local host installer. No SSH, DNS, ACME issuance or cross-site edits."""
import argparse
import fcntl
import ipaddress
import re
import hashlib
import sys
import stat
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.request

from auth import generate, validate

DOMAIN = os.environ.get("MOBILE_DROP_DOMAIN", "drop.example.com")
if not re.fullmatch(r"(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}", DOMAIN):
    raise ValueError("取件站域名无效")
SOURCE = Path(__file__).resolve().parent
APP = Path("opt/mobile-drop")
STATE = Path("var/lib/mobile-drop")
KEY = Path("etc/mobile-drop/secrets.json")
SAVE = Path("root/mobile-drop-backup")
UNITS = ["mobile-drop.service", "mobile-drop-cleanup.service", "mobile-drop-cleanup.timer"]
SITE = Path("etc/nginx/conf.d/mobile-drop.conf")
HOOK = Path("etc/letsencrypt/renewal-hooks/deploy/mobile-drop-nginx")
FILES = {SITE: "mobile-drop.nginx.conf.template", HOOK: "renew-nginx.sh",
         **{Path("etc/systemd/system") / u: u for u in UNITS}}
PATHS = [APP, KEY, *FILES]
WITHDRAWN = SAVE / "withdrawn"
MANAGED = (UNITS[0], UNITS[2])


def clone(src, dst):
    dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if src.is_dir():
        shutil.copytree(src, dst)
    else:
        shutil.copy2(src, dst)


def erase(path):
    if path.is_dir():
        shutil.rmtree(path)
    else:
        path.unlink(missing_ok=True)


def inventory(folder):
    result = {}
    for rel in PATHS:
        path = folder / rel
        if path.is_symlink():
            raise ValueError("快照路径异常")
        if not path.exists():
            continue
        for f in [path, *path.rglob("*")]:
            if f.is_symlink() or not (f.is_dir() or f.is_file()):
                raise ValueError("快照内容异常")
            result[str(f.relative_to(folder))] = [
                stat.S_IMODE(f.stat().st_mode),
                hashlib.sha256(f.read_bytes()).hexdigest() if f.is_file() else None,
            ]
    return result


def service_state():
    return {unit: [run("systemctl", check, "--quiet", unit, check=False) == 0
                   for check in ("is-enabled", "is-active")] for unit in MANAGED}


def snapshot(root, live):
    original = inventory(root)
    if original:
        if not all((root / rel).is_file() for rel in [KEY, APP / ".managed", *FILES]):
            raise ValueError("拒绝备份不完整的安装")
        validate(json.loads((root / KEY).read_bytes()))
        if original[str(KEY)][0] != 0o600:
            raise ValueError("凭据权限异常")
    state = service_state() if live else {}
    store = root / SAVE
    store.mkdir(mode=0o700, parents=True, exist_ok=True)
    dest = Path(tempfile.mkdtemp(dir=store))
    for rel in PATHS:
        if (root / rel).exists():
            clone(root / rel, dest / rel)
    if inventory(dest) != original:
        raise ValueError("快照复制不完整")
    meta = json.dumps({"files": original, "services": state}, sort_keys=True).encode()
    (dest / "manifest").write_bytes(meta)
    (dest / "complete").write_text(hashlib.sha256(meta).hexdigest())
    pointer = store / ".next"
    pointer.write_text(dest.name)
    pointer.replace(store / "latest")
    return dest


def run(*args, check=True):
    return subprocess.run(args, check=check, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode


def activate(state):
    run("nginx", "-t")
    run("systemctl", "daemon-reload")
    for unit, (enabled, running) in state.items():
        run("systemctl", "enable" if enabled else "disable", unit)
        run("systemctl", "restart" if running else "stop", unit)
    if state.get(UNITS[0], [False, False])[1]:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        for _ in range(20):
            try:
                with opener.open("http://127.0.0.1:18086/api/health", timeout=2) as r:
                    if json.load(r) == {"ok": True}:
                        break
            except OSError:
                pass
            time.sleep(0.5)
        else:
            raise RuntimeError("健康检查失败")
    run("systemctl", "reload", "nginx")
    if state and state != service_state():
        raise RuntimeError("服务状态与预期不符")


def restore(root, backup, live):
    if (backup.resolve().parent != (root / SAVE).resolve() or backup.is_symlink()
            or not (backup / "complete").is_file()):
        raise ValueError("没有完整快照")
    meta = (backup / "manifest").read_bytes()
    manifest = json.loads(meta)
    if (hashlib.sha256(meta).hexdigest() != (backup / "complete").read_text()
            or inventory(backup) != manifest["files"]
            or live and set(manifest["services"]) != set(MANAGED)):
        raise ValueError("快照不完整，原站未改动")
    if live:
        run("systemctl", "disable", "--now", UNITS[0], UNITS[2], check=False)
        run("systemctl", "stop", UNITS[1], check=False)
    for rel in PATHS:
        erase(root / rel)
        if (backup / rel).exists():
            clone(backup / rel, root / rel)
    if inventory(root) != manifest["files"]:
        raise ValueError("回退后文件不一致")
    if (root / APP).exists():
        (root / WITHDRAWN).unlink(missing_ok=True)
    else:
        (root / WITHDRAWN).touch()
    if live:
        activate(manifest["services"] if manifest["files"] else {})
        if not manifest["files"] and any(any(v) for v in service_state().values()):
            raise RuntimeError("撤站后服务未停止")


def install(root, live, rotate):
    if live:
        run("nginx", "-t")
        if not (root / APP).exists():
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 18086))
    for name in ("fullchain.pem", "privkey.pem"):
        if not (root / "etc/letsencrypt/live" / DOMAIN / name).is_file():
            raise ValueError("请先单独准备证书")
    if (root / APP).exists() and not (root / APP / ".managed").is_file():
        raise ValueError("拒绝覆盖非本工具管理的目录")
    if not (root / APP).exists() and any((root / p).exists() for p in PATHS):
        raise ValueError("已有同名配置，请核对")
    if (root / APP).exists() and not (root / KEY).is_file():
        raise ValueError("原凭据缺失")
    needs_key = rotate or not (root / KEY).exists()
    if needs_key and live and not sys.stdout.isatty():
        raise ValueError("首次安装或轮换请使用私密交互终端，禁止重定向")
    backup = snapshot(root, live)
    try:
        if live:
            if run("id", "mobiledrop", check=False):
                run("useradd", "--system", "--user-group", "--no-create-home", "--shell", "/usr/sbin/nologin", "mobiledrop")
            import pwd
            if pwd.getpwnam("mobiledrop").pw_shell != "/usr/sbin/nologin":
                raise ValueError("服务账号异常")
        state = root / STATE
        state.mkdir(parents=True, exist_ok=True, mode=0o700)
        state.chmod(0o700)
        if live:
            shutil.chown(state, "mobiledrop", "mobiledrop")
        if needs_key:
            config, receipt = generate()
            dst = root / KEY
            if dst.exists():
                config["storage_key"] = validate(json.loads(dst.read_bytes()))["storage_key"]
            dst.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(mode="w", dir=dst.parent, delete=False) as f:
                json.dump(config, f)
            os.replace(f.name, dst)
        if live:
            shutil.chown(root / KEY, "root", "root")
        if (root / KEY).stat().st_mode & 0o777 != 0o600:
            raise ValueError("凭据权限异常")
        app = root / APP
        erase(app)
        app.mkdir(mode=0o755, parents=True)
        app.chmod(0o755)
        for name in ("app.py","db.py","auth.py","media.py","cleanup.py",
                     "static/index.html","static/style.css","static/app.js"):
            clone(SOURCE / name, app / name)
            (app / name).chmod(0o644)
        (app / "static").chmod(0o755)
        (app / ".managed").touch()
        for rel, name in FILES.items():
            dst = root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text((SOURCE / name).read_text().replace("drop.example.com", DOMAIN))
            dst.chmod(0o755 if rel == HOOK else 0o644)
        if live:
            run("systemd-analyze", "verify", *[str(root/"etc/systemd/system"/unit) for unit in UNITS])
            activate({unit: [True, True] for unit in MANAGED})
        (root / WITHDRAWN).unlink(missing_ok=True)
        if needs_key:
            print(json.dumps(receipt), flush=True)
    except BaseException:
        restore(root, backup, live)
        raise


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group()
    for name in ("dry-run","apply","status"):
        mode.add_argument("--"+name, action="store_true")
    parser.add_argument("--rollback",action="store_true")
    parser.add_argument("--rotate",action="store_true")
    parser.add_argument("--fixture-root",type=Path)
    args = parser.parse_args()
    if ((args.rollback or args.rotate) and not args.apply) or (args.rollback and args.rotate):
        parser.error("回退或轮换需单独搭配 --apply")
    if not args.apply and not args.status:
        print(f"仅预览，零写入。独立安装 {DOMAIN} → 127.0.0.1:18086，改前保存配置和程序。")
        return
    live = args.fixture_root is None
    root = Path("/") if live else args.fixture_root.resolve(strict=True)
    if not live and (root == Path("/") or not (root / ".offline-fixture").is_file()):
        raise ValueError("缺少隔离标志")
    if args.status:
        print("已安装" if (root / APP / ".managed").is_file() else "未安装")
        if live:
            run("systemctl","is-active",UNITS[0],UNITS[2])
        return
    if live:
        import cryptography.hazmat.primitives.ciphers.aead
        expected = ipaddress.IPv4Address(os.environ["MOBILE_DROP_EXPECTED_IP"])
    if live and (os.geteuid() or f" {expected}/" not in subprocess.check_output(
            ["ip","-4","addr","show"],text=True)):
        raise ValueError("目标机器不符")
    target = (root / APP).resolve()
    if target == SOURCE or target in SOURCE.parents or SOURCE in target.parents:
        raise ValueError("安装源必须独立")
    for rel in [*PATHS, STATE, SAVE]:
        if (root / rel).resolve() != root / rel:
            raise ValueError("安装路径异常")
    with (root / ("run/mobile-drop-deploy.lock" if live else ".deploy.lock")).open("a") as fd:
        fcntl.flock(fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.rollback:
            store = root / SAVE
            restore(root, store / (store / "latest").read_text(), live)
        else:
            install(root,live,args.rotate)
    print("完成，数据目录保留")


if __name__ == "__main__":
    os.umask(0o077)
    main()
