"""Offline Docker test. Reuse the existing DE backup fixtures."""
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile


D = Path(__file__).resolve().parents[1]
ROOT = D.parents[1]
sys.path[:0] = [str(D),str(ROOT)]
import db
import deploy
from unittest.mock import patch
from deployment.de import de_backup as backup

from test_de_services_backup import backup_tree


def exercise(tmp):
    root=tmp/"root"
    backup_tree(root)
    base=root/"etc/letsencrypt"
    shutil.copytree(base/"live/test",base/"live/drop.example.com")
    (base/"renewal/drop.example.com.conf").write_text(
        (base/"renewal/test.conf").read_text().replace("/test","/drop.example.com"))
    (root/".offline-fixture").touch()
    deploy_cmd=[str(D/"deploy_de.sh"),"--fixture-root",str(root)]

    def run(*args,ok=True):
        r=subprocess.run(deploy_cmd+list(args),capture_output=True,text=True)
        if ok and r.returncode:
            raise RuntimeError(r.stderr)
        assert bool(r.returncode)!=ok
        return r.stdout

    run()
    run("--dry-run")
    run("--rollback",ok=False)
    run("--a",ok=False)
    run("--apply","--status",ok=False)
    assert not (root/backup.DROP_KEY).exists()
    fullchain=base/"live/drop.example.com/fullchain.pem"
    fullchain.rename(fullchain.with_suffix(".hold"))
    run("--apply",ok=False)
    fullchain.with_suffix(".hold").rename(fullchain)
    assert not (root/backup.DROP_KEY).exists()
    one = json.loads(run("--apply").splitlines()[0])
    db.init(root/deploy.STATE)
    run("--rollback","--apply")
    assert backup.DROP_NGINX not in backup.selection(root)
    first = tmp/"withdrawn"
    shutil.copytree(root,first,symlinks=True)
    (root/deploy.WITHDRAWN).unlink()
    try:
        backup.selection(root)
    except ValueError:
        pass
    else:
        raise AssertionError("database without intentional withdrawal")
    (root/deploy.WITHDRAWN).touch()
    assert not (root/backup.DROP_KEY).exists() and not (root/"opt/mobile-drop").exists()
    material=json.loads(run("--apply").splitlines()[0])
    print("PASS dry-run, invalid flags and first offline install")
    key=root/backup.DROP_KEY
    receipt=root/"root/mobile-drop-receipt.json"
    before=key.read_bytes()
    assert not receipt.exists() and key.stat().st_mode&0o777==0o600
    assert (root/"var/lib/mobile-drop").stat().st_mode&0o777==0o700
    for value in material.values():
        assert value not in run("--status") and value.encode() not in before
    assert run("--apply").strip()=="完成，数据目录保留"
    assert key.read_bytes()==before
    rotated=json.loads(run("--rotate","--apply").splitlines()[0])
    assert json.loads(key.read_bytes())["storage_key"] == json.loads(before)["storage_key"]
    assert set(rotated)==set(material)=={"passcode","uploadToken"} and rotated!=material
    store=root/deploy.SAVE
    snap=store/(store/"latest").read_text()
    saved=(snap/deploy.KEY).read_bytes()
    (snap/deploy.KEY).write_bytes(b"corrupt")
    current=key.read_bytes()
    run("--rollback","--apply",ok=False)
    assert key.read_bytes()==current
    (snap/deploy.KEY).write_bytes(saved)
    assert not receipt.exists()
    for f in root.rglob("*"):
        if f.is_file():
            assert all(v.encode() not in f.read_bytes() for r in (one,material,rotated) for v in r.values())
    assert key.read_bytes()!=before
    run("--rollback","--apply")
    assert key.read_bytes()==before and not receipt.exists()
    print("PASS status, no cleartext, repeat install, rotation and rollback")
    status={deploy.UNITS[0]:[True,False],deploy.UNITS[2]:[False,True]}
    def simulate(cmd,*args,**kwargs):
        if cmd=="systemctl":
            action=args[0]
            for unit in args[1:]:
                if unit not in status: continue
                if action in ("is-enabled","is-active"): return int(not status[unit][action=="is-active"])
                if action in ("enable","disable"): status[unit][0]=action=="enable"
                if action in ("stop","restart") or "--now" in args: status[unit][1]=action=="restart"
        return 0
    with patch.object(deploy,"run",simulate):
        expected=deploy.service_state()
        snap=deploy.snapshot(root,True)
        status[deploy.UNITS[0]]=[False,True]
        status[deploy.UNITS[2]]=[True,False]
        deploy.restore(root,snap,True)
        assert deploy.service_state()==expected
    print("PASS modified snapshot refused and original enabled/active state restored (simulated manager)")
    for unit in ("mobile-drop","mobile-drop-cleanup"):
        txt=(root/f"etc/systemd/system/{unit}.service").read_text()
        for token in ("ProtectSystem=strict","ProtectHome=yes","PrivateTmp=yes","MemoryMax=256M",
                      "User=mobiledrop","NoNewPrivileges=yes","MemorySwapMax=0","UMask=0077"):
            assert token in txt
    site=(root/backup.DROP_NGINX).read_text()
    for text in ("client_max_body_size 200m","proxy_request_buffering off","proxy_read_timeout 180s",
                 "proxy_pass http://127.0.0.1:18086","client_max_body_size 2m","Disallow: /"):
        assert text in site
    for route in ("/p/","/api/v1/","/api/v1/drops"):
        assert "access_log off;" in site.split("location ^~ "+route+" {")[1].split("}")[0]
    print("PASS systemd sandbox and nginx template assertions")
    state=root/"var/lib/mobile-drop"
    from urllib.request import build_opener, ProxyHandler
    import time
    clean_env = {"PATH":os.environ["PATH"], "CREDENTIALS_DIRECTORY":str(key.parent),
                 "MOBILE_DROP_DATA":str(state)}
    server = subprocess.Popen([sys.executable,"-B",root/"opt/mobile-drop/app.py"],env=clean_env)
    try:
        opener=build_opener(ProxyHandler({}))
        for _ in range(60):
            if server.poll() is not None:
                raise RuntimeError("installer startup failed")
            try:
                with opener.open("http://127.0.0.1:18086/api/health",timeout=1) as r:
                    assert json.load(r)=={"ok": True}
                break
            except OSError:
                time.sleep(0.05)
        else:
            raise RuntimeError("health timeout")
    finally:
        server.terminate()
        server.wait(timeout=5)
    subprocess.run([sys.executable,"-B",root/"opt/mobile-drop/cleanup.py"],env=clean_env,check=True)
    print("PASS installed service credentials, loopback 18086, cleanup process")
    (state/"media/private.mp4").write_bytes(b"no-backup")
    cert=tmp/"cert"
    private=tmp/"private"
    subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-subj","/CN=offline",
                    "-keyout",str(private),"-out",str(cert),"-days","1"],capture_output=True,check=True)
    private.chmod(0o600)
    legacy=backup.create(first,tmp/"old",cert)
    backup.verify(legacy,private,tmp/"old-restored")
    for fn in (lambda: backup.verify(legacy,private,require_mobile_drop=True),
               lambda: backup.selection(first,require_mobile_drop=True)):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("required site omitted")
    print("PASS intentional withdrawal: legacy encrypted backup restored, strict checks rejected missing site")
    bad={**json.loads(before),"passcode":"forbidden"}
    key.write_text(json.dumps(bad))
    try:
        backup.selection(root)
    except ValueError:
        pass
    else:
        raise AssertionError("invalid credential fields")
    key.write_bytes(before)
    with db.connect(state) as conn:
        conn.execute("INSERT INTO drops(id,share_token_hash,title) VALUES ('a','b','committed')")
        conn.commit()
        assert (state/"drops.db-wal").stat().st_size>0
        folder=backup.create(root,tmp/"out",cert,require_mobile_drop=True)
        restored=tmp/"restored"
        backup.verify(folder,private,restored,require_mobile_drop=True)
    assert (restored/backup.DROP_NGINX).read_text()==site
    for f in restored.rglob("*"):
        if f.is_file():
            assert all(v.encode() not in f.read_bytes() for r in (one,material,rotated) for v in r.values())
    assert (restored/backup.DROP_KEY).read_bytes()==before
    assert (restored/backup.DROP_KEY).stat().st_mode&0o777==0o600
    assert not (restored/"var/lib/mobile-drop/media").exists()
    assert not (restored/"root/mobile-drop-receipt.json").exists()
    with sqlite3.connect(restored/backup.DROP_DB) as conn:
        assert conn.execute("PRAGMA integrity_check").fetchone()==("ok",)
        assert conn.execute("select title from drops").fetchone()==("committed",)
    print("PASS encrypted backup, restore, committed WAL row, db integrity, media and receipt excluded")
    for rel in backup.DROP_REQUIRED:
        file=root/rel
        hidden=file.with_suffix(".missing")
        file.rename(hidden)
        try:
            backup.selection(root)
        except ValueError:
            pass
        else:
            raise AssertionError("accepted partial site")
        hidden.rename(file)
    print("PASS refused all",len(backup.DROP_REQUIRED),"partial sites")
    if os.environ.get("RESTORED_SITE"):
        Path(os.environ["RESTORED_SITE"]).write_text((restored/backup.DROP_NGINX).read_text())


if __name__=="__main__":
    with tempfile.TemporaryDirectory() as work:
        exercise(Path(work))
