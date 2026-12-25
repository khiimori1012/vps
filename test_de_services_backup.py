from __future__ import annotations

from contextlib import closing, nullcontext
from copy import deepcopy
import hashlib
import io
from datetime import datetime, timezone, timedelta
import json
import shlex
import shutil
import time
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import yaml
from deployment.de import de_backup as backup
from deployment.gatus import gatus_de_config as config
from test_gatus_orca_webhook import BEFORE

ROOT = Path(__file__).resolve().parent


def backup_tree(root):
    for rel in backup.CONF + backup.OPTIONAL_CONF:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("fixture-marker-for-encryption")
    (root/"etc/gatus/config.yaml").write_text(config.transform(BEFORE))
    (root/"etc/ssh/sshd_config.d/90-mail-tunnel.conf").write_bytes((ROOT/"deployment/de/90-mail-tunnel.conf").read_bytes())
    for site in backup.SITES:
        path = root / ("etc/nginx/conf.d/"+site+".conf")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"server {{\nlisten 443 ssl;\nserver_name {site}.test;\n"
                        "ssl_certificate /etc/letsencrypt/live/test/fullchain.pem;\n"
                        "ssl_certificate_key /etc/letsencrypt/live/test/privkey.pem;\n}\n")
    live = root/"etc/letsencrypt/live/test"
    live.mkdir(parents=True)
    renewal = root/"etc/letsencrypt/renewal/test.conf"
    renewal.parent.mkdir()
    names = ("cert", "chain", "fullchain", "privkey")
    renewal.write_text("archive_dir = /etc/letsencrypt/archive/test\n"
                       + "".join(f"{key} = /etc/letsencrypt/live/test/{key}.pem\n" for key in names)
                       + "[renewalparams]\nauthenticator = webroot\n")
    for name in names:
        (live/(name+".pem")).write_text("offline-fixture")
    for rel in backup.DATABASES:
        (root/rel).parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(root/rel)) as db:
            db.execute("CREATE TABLE restored(x)")
            db.execute("INSERT INTO restored VALUES (1)")
            db.commit()


class BackupTests(unittest.TestCase):
    def test_all_shipped_sites_can_be_checked_offline(self):
        sites = sorted((ROOT / "deployment").rglob("*.nginx.conf.template"))
        self.assertIn(ROOT / "deployment/hkg/subscription.nginx.conf.template", sites)
        for site in sites:
            with self.subTest(site=site.name):
                self.assertIn("server_name", backup.isolated_site(site.read_text()))
        with self.assertRaises(ValueError):
            backup.isolated_site("server { location /s/ { proxy_cache shared; } }")

    def test_container_has_no_network_or_writable_host_mounts(self):
        from deployment.de.verify_restore import command
        with tempfile.TemporaryDirectory() as name:
            base = Path(name)
            src = base / "archive"
            src.mkdir(mode=0o700)
            key = base / "identity"
            key.touch(mode=0o600)
            for member in (backup.CIPHERTEXT, backup.SUMS):
                (src / member).touch(mode=0o600)
            cmd = command(src, key, "vps-restore:1", drop=True, notify=True)
            for flag, value in (("--network", "none"), ("--pull", "never"), ("--restore-to", "/tmp/restored")):
                self.assertEqual(cmd[cmd.index(flag) + 1], value)
            mounts = [cmd[i+1] for i, flag in enumerate(cmd) if flag == "--mount"]
            self.assertEqual(len(mounts), 2)
            self.assertTrue(all(m.endswith(",readonly") for m in mounts))
            for flag in ("--read-only", "--cap-drop=ALL", "--require-mobile-drop", "--require-notify-hub"):
                self.assertIn(flag, cmd)
            key.chmod(0o644)
            with self.assertRaises(ValueError):
                command(src, key, "local")
            key.chmod(0o600)
            (src / "unexpected").touch()
            with self.assertRaises(ValueError):
                command(src, key, "local")

    def test_encrypted_archive_recovery_permissions_and_tampering(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            root, out = base/"server", base/"out"
            backup_tree(root)
            crt, key = base/"public", base/"identity"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=offline",
                            "-keyout", str(key), "-out", str(crt), "-days", "1"], capture_output=True, check=True)
            key.chmod(0o600)
            live = root/"etc/letsencrypt/live/test"
            archive = root/"etc/letsencrypt/archive/test"
            archive.mkdir(parents=True)
            for member in live.iterdir():
                target = archive/(member.stem + "1.pem")
                member.rename(target)
                member.symlink_to("../../archive/test/" + target.name)
            (root/"etc/nginx/conf.d/hkg-deconnect.conf").write_text(
                "server {\nlisten 80; server_name optional.test;\n}\n")
            folder = backup.create(root, out, crt)
            restored = base/"restored"
            backup.verify(folder, key, restored)
            for member in live.iterdir():
                result = restored/member.relative_to(root)
                self.assertEqual(os.readlink(result), os.readlink(member))
                self.assertEqual(result.read_bytes(), member.read_bytes())
            enc = folder/backup.CIPHERTEXT
            self.assertNotIn(b"fixture-marker-for-encryption", enc.read_bytes())
            self.assertEqual(stat.S_IMODE(folder.stat().st_mode), 0o700)
            enc.chmod(0o644)
            with self.assertRaises(ValueError):
                backup.verify(folder)
            enc.chmod(0o600)
            with enc.open("ab") as f:
                f.write(b"x")
            with self.assertRaises(ValueError):
                backup.verify(folder)
            (root/"etc/letsencrypt/live/test/privkey.pem").unlink()
            (root/"etc/letsencrypt/live/test/privkey.pem").symlink_to(key)
            with self.assertRaises(ValueError):
                backup.selection(root)

    def test_daily_pull_verifies_before_pruning_and_rejects_stale(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            root, source, dest = base/"server", base/"source", base/"dest"
            backup_tree(root)
            crt, key = base/"public", base/"identity"
            subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-subj","/CN=test",
                            "-keyout",str(key),"-out",str(crt),"-days","1"], capture_output=True, check=True)
            key.chmod(0o600)
            folder = backup.create(root, source, crt)
            bin_dir = base/"bin"
            bin_dir.mkdir()
            for name, code in {"flock": "exit 0", "rsync": """
if [[ " $* " == *" --list-only "* ]]; then
    for x in "$TEST_SOURCE"/*; do printf 'drwx------ 0 0 %s\n' "${x##*/}"; done
else
    for last in "$@"; do :; done
    cp "$TEST_SOURCE"/*/* "$last/"
    chmod 600 "$last/"*
fi
"""}.items():
                tool = bin_dir/name
                tool.write_text("#!/usr/bin/env bash\nset -eu\n"+code)
                tool.chmod(0o755)
            env = dict(os.environ, DE_BACKUP_PYTHON=sys.executable, DE_BACKUP_DEST=str(dest), TEST_SOURCE=str(source), DE_BACKUP_KEY="unused",
                       DE_BACKUP_KNOWN_HOSTS="unused", DE_BACKUP_IDENTITY=str(key), PATH=str(bin_dir)+":"+os.environ["PATH"])
            script = [str(ROOT/"deployment/de/ds423-pull-de-backup.sh"),"--apply"]
            old = dest/"20200101T000000000000Z"
            old.mkdir(parents=True)
            for _ in range(2):
                proc = subprocess.run(script,env=env,capture_output=True)
                self.assertEqual(proc.returncode,0,proc.stderr)
            self.assertTrue(old.is_dir())
            self.assertTrue((dest/folder.name/backup.CIPHERTEXT).is_file())
            # Run the real pull, decryption and deep verification with the same clock
            # throughout, including the check immediately before publishing the directory.
            clock = base / "frozen-python"
            clock.write_text("#!" + sys.executable + "\n" + """import sys, os, importlib.util
from datetime import datetime, timezone
sys.dont_write_bytecode = True
_, _, script, *args = sys.argv
spec = importlib.util.spec_from_file_location('pull_verify', script)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
class Fixed(datetime):
    @classmethod
    def now(cls, tz=None):
        return datetime.fromisoformat(os.environ['QA_FIXED_NOW']).astimezone(tz)
module.datetime = Fixed
sys.argv = [script] + args
module.main()
""")
            clock.chmod(0o755)
            for seconds in (129599, 129600, 129601):
                history = base / ("history-" + str(seconds))
                retained = history / old.name
                retained.mkdir(parents=True)
                marker = retained / "history"
                marker.write_bytes(b"retained")
                frozen = dict(env, DE_BACKUP_PYTHON=str(clock), DE_BACKUP_DEST=str(history),
                              QA_FIXED_NOW=(backup.backup_time(folder.name)+timedelta(seconds=seconds)).isoformat())
                got = subprocess.run(script, env=frozen, capture_output=True)
                self.assertEqual(got.returncode == 0, seconds < 129600, (seconds, got.stderr))
                self.assertEqual((history/folder.name).exists(), seconds < 129600)
                self.assertEqual(marker.read_bytes(), b"retained")
                self.assertFalse(list(history.glob(".incoming.*")))
            stale = source / "20200102T000000000000Z"
            folder.rename(stale)
            before = sorted(path.name for path in dest.iterdir())
            self.assertNotEqual(subprocess.run(script, env=env, capture_output=True).returncode, 0)
            self.assertEqual(sorted(path.name for path in dest.iterdir()), before)
            stale.rename(folder)
            damaged = source / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
            folder.rename(damaged)
            (damaged/backup.CIPHERTEXT).write_bytes(b"corrupt")
            self.assertNotEqual(subprocess.run(script, env=env, capture_output=True).returncode, 0)
            self.assertEqual(sorted(path.name for path in dest.iterdir()), before)
            damaged.rename(folder)
            (dest/folder.name/backup.CIPHERTEXT).write_bytes(b"corrupt")
            self.assertNotEqual(subprocess.run(script,env=env,capture_output=True).returncode,0)
            self.assertTrue(old.is_dir())

    def test_notify_hub_encrypted_backup_restore_and_fail_closed(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            root, out = base/"server", base/"out"
            backup_tree(root)
            crt, key = base/"public.pem", base/"identity.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=offline",
                            "-keyout", str(key), "-out", str(crt), "-days", "1"], capture_output=True, check=True)
            key.chmod(0o600)

            # 1. Pre-notify-hub legacy backup stays valid by default, rejected under require_notify_hub=True
            legacy = backup.create(root, out, crt)
            backup.verify(legacy, key)
            with self.assertRaises(ValueError):
                backup.verify(legacy, key, require_notify_hub=True)

            # 2. Populate complete notify-hub assets (using real rendered template, WAL DB, QR image, cert lineage)
            tpl = (ROOT / "deployment/notify-hub/notify-hub.nginx.conf.template").read_text()
            rendered_nh = (
                tpl.replace("__ACME_WEBROOT__", "/var/www/html")
                   .replace("__CERTIFICATE__", "/etc/letsencrypt/live/notify.example.com/fullchain.pem")
                   .replace("__CERTIFICATE_KEY__", "/etc/letsencrypt/live/notify.example.com/privkey.pem")
            )
            (root / "etc/nginx/conf.d/notify-hub.conf").write_text(rendered_nh)
            for rel, content in [
                ("etc/notify-hub/master.key", "M" * 44 + "\n"),
                ("etc/notify-hub/setup.token", "T" * 43 + "\n"),
                ("etc/systemd/system/notify-hub.service", (ROOT / "deployment/notify-hub/notify-hub.service").read_text()),
                ("etc/systemd/system/notify-hub-cleanup.service", (ROOT / "deployment/notify-hub/notify-hub-cleanup.service").read_text()),
                ("etc/systemd/system/notify-hub-cleanup.timer", (ROOT / "deployment/notify-hub/notify-hub-cleanup.timer").read_text()),
                ("etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh", "#!/bin/sh\n/usr/sbin/nginx -t && /usr/sbin/nginx -s reload\n"),
            ]:
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content)
            nh_live = root / "etc/letsencrypt/live/notify.example.com"
            nh_arch = root / "etc/letsencrypt/archive/notify.example.com"
            nh_live.mkdir(parents=True)
            nh_arch.mkdir(parents=True)
            for name in ("cert", "chain", "fullchain", "privkey"):
                target = nh_arch / (name + "1.pem")
                target.write_text("notify-cert-fixture")
                (nh_live / (name + ".pem")).symlink_to("../../archive/notify.example.com/" + target.name)
            (root / "etc/letsencrypt/renewal/notify.example.com.conf").write_text(
                "archive_dir = /etc/letsencrypt/archive/notify.example.com\n"
                + "".join(f"{k} = /etc/letsencrypt/live/notify.example.com/{k}.pem\n" for k in ("cert", "chain", "fullchain", "privkey"))
                + "[renewalparams]\nauthenticator = webroot\n"
            )
            nh_db = root / backup.NOTIFY_HUB_DB
            nh_db.parent.mkdir(parents=True, exist_ok=True)
            with sqlite3.connect(nh_db) as db:
                db.execute("PRAGMA journal_mode=WAL")
                db.execute("CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT)")
                db.execute("INSERT INTO users VALUES (1, 'owner')")
            qr_dir = root / backup.NOTIFY_HUB_QR_DIR
            qr_dir.mkdir(parents=True, exist_ok=True)
            (qr_dir / "qr_wecom_fixture.png").write_bytes(b"\x89PNG\r\n\x1a\nfixture")
            ephemeral_dir = root / "var/lib/notify-hub/media"
            ephemeral_dir.mkdir(parents=True, exist_ok=True)
            (ephemeral_dir / "ephemeral_skip.png").write_bytes(b"ephemeral-temp")

            folder = backup.create(root, out, crt, require_notify_hub=True)
            restored = base / "restored-nh"
            backup.verify(folder, key, restored, require_notify_hub=True)
            self.assertEqual((restored / "etc/notify-hub/master.key").read_text(), "M" * 44 + "\n")
            self.assertEqual((restored / "etc/notify-hub/setup.token").read_text(), "T" * 43 + "\n")
            self.assertEqual((restored / "var/lib/notify-hub/qr/qr_wecom_fixture.png").read_bytes(), b"\x89PNG\r\n\x1a\nfixture")
            self.assertFalse((restored / "var/lib/notify-hub/media/ephemeral_skip.png").exists())
            self.assertEqual(backup.table_counts(restored / backup.NOTIFY_HUB_DB), {"users": 1})
            self.assertEqual(
                os.readlink(restored / "etc/letsencrypt/live/notify.example.com/fullchain.pem"),
                "../../archive/notify.example.com/fullchain1.pem",
            )

            # 3. Fail-closed checks: short token, missing master.key, symlink in qr, missing renewal
            (root / "etc/notify-hub/setup.token").write_text("short\n")
            weak = backup.create(root, out, crt)
            with self.assertRaises(ValueError):
                backup.verify(weak, key)
            (root / "etc/notify-hub/setup.token").write_text("T" * 43 + "\n")

            (qr_dir / "evil.png").symlink_to(root / "etc/notify-hub/master.key")
            with self.assertRaises(ValueError):
                backup.selection(root)
            (qr_dir / "evil.png").unlink()

            (root / "etc/notify-hub/master.key").unlink()
            with self.assertRaises(ValueError):
                backup.selection(root)

            # 4. StageB-P1-1: --verify --require-notify-hub MUST require --identity
            backup.verify(legacy)  # keyless ciphertext check without require_notify_hub still passes
            backup.verify(folder)
            with self.assertRaises(ValueError):
                backup.verify(legacy, require_notify_hub=True)
            with self.assertRaises(ValueError):
                backup.verify(folder, require_notify_hub=True)
            cli_no_id = subprocess.run(
                [sys.executable, "-B", str(ROOT / "deployment/de/de_backup.py"), "--verify", str(legacy), "--require-notify-hub"],
                capture_output=True, text=True,
            )
            self.assertNotEqual(cli_no_id.returncode, 0)

            # 5. StageB-P2-2: --verify --fresh --restore-to on stale backup fails BEFORE creating restore dir
            stale_dir = out / "20200102T000000000000Z"
            folder.rename(stale_dir)
            stale_restore = base / "must-not-exist-stale-restore"
            cli_stale = subprocess.run(
                [sys.executable, "-B", str(ROOT / "deployment/de/de_backup.py"),
                 "--verify", str(stale_dir), "--fresh", "--identity", str(key), "--restore-to", str(stale_restore)],
                capture_output=True, text=True,
            )
            self.assertNotEqual(cli_stale.returncode, 0)
            self.assertFalse(stale_restore.exists())
            stale_dir.rename(folder)

    def test_notify_hub_partial_install_triggers_and_prune_and_pull_require_flag(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            crt, key = base / "public.pem", base / "identity.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=offline",
                            "-keyout", str(key), "-out", str(crt), "-days", "1"], capture_output=True, check=True)
            key.chmod(0o600)

            # 1. StageB-P1-2: EVERY notify-hub-exclusive residual path triggers fail-closed create()
            partial_cases = [
                ("etc/notify-hub/master.key", "file"),
                ("etc/notify-hub/setup.token", "file"),
                ("etc/systemd/system/notify-hub.service", "file"),
                ("etc/systemd/system/notify-hub-cleanup.service", "file"),
                ("etc/systemd/system/notify-hub-cleanup.timer", "file"),
                ("var/lib/notify-hub/notify.db", "file"),
                ("etc/nginx/conf.d/notify-hub.conf", "file"),
                ("var/lib/notify-hub/qr", "file"),
                ("var/lib/notify-hub/qr/stray.png", "file"),
                ("etc/letsencrypt/renewal/notify.example.com.conf", "file"),
                ("etc/letsencrypt/live/notify.example.com/fullchain.pem", "file"),
                ("etc/letsencrypt/archive/notify.example.com/fullchain1.pem", "file"),
                ("etc/letsencrypt/renewal-hooks/deploy/notify-hub-nginx", "file"),
            ]
            for idx, (rel, _kind) in enumerate(partial_cases):
                with self.subTest(partial_root=rel):
                    r = base / f"partial-root-{idx}"
                    out = base / f"partial-out-{idx}"
                    backup_tree(r)
                    p = r / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text("stray-residual")
                    self.assertTrue(backup.has_notify_hub_root(r))
                    with self.assertRaises(ValueError):
                        backup.create(r, out, crt)
                    self.assertTrue(backup.has_notify_hub_entries({rel}))

            # Verify shared global reload-nginx.sh alone does NOT falsely trigger notify-hub on pre-NH hosts
            clean_root = base / "clean-with-global-hook"
            clean_out = base / "clean-out"
            backup_tree(clean_root)
            hook = clean_root / "etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh"
            hook.parent.mkdir(parents=True, exist_ok=True)
            hook.write_text("#!/bin/sh\nnginx -t && nginx -s reload\n")
            self.assertFalse(backup.has_notify_hub_root(clean_root))
            legacy_clean = backup.create(clean_root, clean_out, crt)
            backup.verify(legacy_clean, key)

            # 2. StageB-P1-2 archive verify(): tampered legacy archive with stray notify-hub entry fails closed
            import tarfile as _tf
            for idx, stray_rel in enumerate([
                "etc/notify-hub/setup.token",
                "etc/systemd/system/notify-hub-cleanup.timer",
                "var/lib/notify-hub/qr/stray.png",
                "etc/letsencrypt/renewal/notify.example.com.conf",
                "etc/letsencrypt/live/notify.example.com/fullchain.pem",
                "etc/letsencrypt/renewal-hooks/deploy/notify-hub-nginx",
            ]):
                with self.subTest(partial_archive=stray_rel):
                    tampered_dir = base / f"tampered-{idx}"
                    tampered_dir.mkdir(mode=0o700)
                    plain_in = subprocess.check_output(
                        ["openssl", "cms", "-decrypt", "-binary", "-inform", "DER",
                         "-in", str(legacy_clean / backup.CIPHERTEXT), "-inkey", str(key)],
                        stderr=subprocess.DEVNULL,
                    )
                    members = {}
                    inv = None
                    with _tf.open(fileobj=io.BytesIO(plain_in), mode="r:gz") as tar:
                        for m in tar:
                            raw = tar.extractfile(m).read()
                            if m.name == "inventory.json":
                                inv = json.loads(raw)
                            else:
                                members[m.name] = raw
                    stray_bytes = b"S" * 44
                    members[stray_rel] = stray_bytes
                    inv["files"][stray_rel] = hashlib.sha256(stray_bytes).hexdigest()
                    buf = io.BytesIO()
                    with _tf.open(fileobj=buf, mode="w:gz") as tar:
                        for k, v in sorted(members.items()):
                            backup.add(tar, k, v)
                        backup.add(tar, "inventory.json", json.dumps(inv, sort_keys=True).encode())
                    enc_path = tampered_dir / backup.CIPHERTEXT
                    subprocess.run(
                        ["openssl", "cms", "-encrypt", "-binary", "-aes-256-cbc",
                         "-outform", "DER", "-out", str(enc_path), str(crt)],
                        input=buf.getvalue(), stderr=subprocess.DEVNULL, check=True,
                    )
                    (tampered_dir / backup.SUMS).write_text(backup.digest(enc_path) + "  " + backup.CIPHERTEXT + "\n")
                    enc_path.chmod(0o600)
                    (tampered_dir / backup.SUMS).chmod(0o600)
                    with self.assertRaises(ValueError):
                        backup.verify(tampered_dir, key)

            # 3. StageB-P2-1: prune() with non-existent or symlink fresh latest MUST raise and delete ZERO backups
            pdest = base / "prune-dest"
            pdest.mkdir()
            now = datetime.now(timezone.utc)
            older = [(now - timedelta(days=n + 2)).strftime("%Y%m%dT%H%M%S%fZ") for n in range(9)]
            for name in older:
                (pdest / name).mkdir()
            missing_latest = now.strftime("%Y%m%dT%H%M%S%fZ")
            with patch.object(backup, "verify", side_effect=lambda p, i: None):
                with self.assertRaises(ValueError):
                    backup.prune(pdest, missing_latest, 1, 7, "fixture")
                self.assertEqual({p.name for p in pdest.iterdir()}, set(older))
                # Also symlink latest must be rejected without pruning
                (pdest / missing_latest).symlink_to(pdest / older[0])
                with self.assertRaises(ValueError):
                    backup.prune(pdest, missing_latest, 1, 7, "fixture")
                (pdest / missing_latest).unlink()
                self.assertEqual({p.name for p in pdest.iterdir()}, set(older))

            # 4. ds423-pull-de-backup.sh --require-notify-hub rejects legacy latest, accepts complete NH + preserves legacy history
            bin_dir = base / "pull-bin"
            bin_dir.mkdir()
            for name, code in {"flock": "exit 0", "rsync": """
if [[ " $* " == *" --list-only "* ]]; then
    for x in "$TEST_SOURCE"/*; do printf 'drwx------ 0 0 %s\\n' "${x##*/}"; done
else
    for last in "$@"; do :; done
    cp "$TEST_SOURCE"/*/* "$last/"
    chmod 600 "$last/"*
fi
"""}.items():
                tool = bin_dir / name
                tool.write_text("#!/usr/bin/env bash\nset -eu\n" + code)
                tool.chmod(0o755)
            pull_dest = base / "pull-dest"
            pull_env = dict(
                os.environ,
                DE_BACKUP_PYTHON=sys.executable,
                DE_BACKUP_DEST=str(pull_dest),
                TEST_SOURCE=str(clean_out),
                DE_BACKUP_KEY="unused",
                DE_BACKUP_KNOWN_HOSTS="unused",
                DE_BACKUP_IDENTITY=str(key),
                PATH=str(bin_dir) + ":" + os.environ["PATH"],
            )
            script_path = str(ROOT / "deployment/de/ds423-pull-de-backup.sh")
            # Duplicate flag & bad env rejected with exit 2
            self.assertEqual(subprocess.run([script_path, "--apply", "--require-notify-hub", "--require-notify-hub"],
                                            env=pull_env, capture_output=True).returncode, 2)
            self.assertEqual(subprocess.run([script_path, "--apply"],
                                            env=dict(pull_env, DE_BACKUP_REQUIRE_NOTIFY_HUB="2"),
                                            capture_output=True).returncode, 2)
            # Legacy latest rejected when --require-notify-hub is set
            fail_legacy = subprocess.run([script_path, "--apply", "--require-notify-hub"], env=pull_env, capture_output=True)
            self.assertNotEqual(fail_legacy.returncode, 0)
            self.assertFalse((pull_dest / legacy_clean.name).exists())

            # Now build a complete notify-hub backup and pull with --require-notify-hub alongside legacy old history
            nh_root = base / "nh-full-root"
            nh_source = base / "nh-source"
            backup_tree(nh_root)
            tpl = (ROOT / "deployment/notify-hub/notify-hub.nginx.conf.template").read_text()
            (nh_root / "etc/nginx/conf.d/notify-hub.conf").write_text(
                tpl.replace("__ACME_WEBROOT__", "/var/www/html")
                   .replace("__CERTIFICATE__", "/etc/letsencrypt/live/notify.example.com/fullchain.pem")
                   .replace("__CERTIFICATE_KEY__", "/etc/letsencrypt/live/notify.example.com/privkey.pem")
            )
            for rel, content in [
                ("etc/notify-hub/master.key", "M" * 44 + "\n"),
                ("etc/notify-hub/setup.token", "T" * 43 + "\n"),
                ("etc/systemd/system/notify-hub.service", (ROOT / "deployment/notify-hub/notify-hub.service").read_text()),
                ("etc/systemd/system/notify-hub-cleanup.service", (ROOT / "deployment/notify-hub/notify-hub-cleanup.service").read_text()),
                ("etc/systemd/system/notify-hub-cleanup.timer", (ROOT / "deployment/notify-hub/notify-hub-cleanup.timer").read_text()),
            ]:
                p = nh_root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content)
            nh_live = nh_root / "etc/letsencrypt/live/notify.example.com"
            nh_arch = nh_root / "etc/letsencrypt/archive/notify.example.com"
            nh_live.mkdir(parents=True)
            nh_arch.mkdir(parents=True)
            for name in ("cert", "chain", "fullchain", "privkey"):
                target = nh_arch / (name + "1.pem")
                target.write_text("notify-cert-fixture")
                (nh_live / (name + ".pem")).symlink_to("../../archive/notify.example.com/" + target.name)
            (nh_root / "etc/letsencrypt/renewal/notify.example.com.conf").write_text(
                "archive_dir = /etc/letsencrypt/archive/notify.example.com\n"
                + "".join(f"{k} = /etc/letsencrypt/live/notify.example.com/{k}.pem\n" for k in ("cert", "chain", "fullchain", "privkey"))
                + "[renewalparams]\nauthenticator = webroot\n"
            )
            nh_db = nh_root / backup.NOTIFY_HUB_DB
            nh_db.parent.mkdir(parents=True, exist_ok=True)
            with sqlite3.connect(nh_db) as db:
                db.execute("CREATE TABLE users(id INTEGER PRIMARY KEY)")
            (nh_root / backup.NOTIFY_HUB_QR_DIR).mkdir(parents=True, exist_ok=True)
            nh_folder = backup.create(nh_root, nh_source, crt, require_notify_hub=True)

            # Seed an older valid legacy pre-notify-hub backup in pull_dest to prove --prune keeps legacy compatible
            old_legacy_copy = pull_dest / "20261211T000000000000Z"
            shutil.copytree(legacy_clean, old_legacy_copy)
            old_legacy_copy.chmod(0o700)
            for item in old_legacy_copy.iterdir():
                item.chmod(0o600)
            nh_env = dict(pull_env, TEST_SOURCE=str(nh_source))
            ok_pull = subprocess.run([script_path, "--apply", "--require-notify-hub"], env=nh_env, capture_output=True)
            self.assertEqual(ok_pull.returncode, 0, ok_pull.stderr)
            self.assertTrue((pull_dest / nh_folder.name / backup.CIPHERTEXT).is_file())
            self.assertTrue((old_legacy_copy / backup.CIPHERTEXT).is_file())

    def test_backup_deep_content_checks_and_verified_floor(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)/'server'
            backup_tree(root)
            confs={str(f.relative_to(root)):f.read_text() for f in (root/'etc').rglob('*') if f.is_file() and f.suffix in ('.conf','.yaml')}
            backup.validate_contents(confs)
            for path,stray in [('etc/nginx/conf.d/watch.conf','http2 on;'),('etc/nginx/conf.d/watch.conf','Authorization: Bearer '+'x'*9)]:
                with self.assertRaises(ValueError):
                    backup.validate_contents(dict(confs,**{path:confs[path]+'\n'+stray}))
            ssh='etc/ssh/sshd_config.d/90-mail-tunnel.conf'
            with self.assertRaises(ValueError):
                backup.validate_contents(dict(confs,**{ssh:confs[ssh].replace('PermitOpen none','PermitOpen any\n    PermitOpen none')}))
            dest=Path(td)/'pull'; dest.mkdir()
            now=datetime.now(timezone.utc)
            names=[(now-timedelta(days=n)).strftime('%Y%m%dT%H%M%S%fZ') for n in range(10)]
            for name in names: (dest/name).mkdir()
            def verified(p,identity):
                if p.name==names[1]: raise ValueError('damaged')
            with patch.object(backup,'verify',side_effect=verified):
                with self.assertRaises(ValueError): backup.prune(dest,names[0],1,1,'fixture')
                with self.assertRaises(ValueError): backup.prune(dest,names[3],1,7,'fixture')
                backup.prune(dest,names[0],1,7,'fixture')
                self.assertEqual({p.name for p in dest.iterdir()},set(names[:8]))


    def test_backup_fixed_clock_boundary(self):
        now = datetime(2026, 12, 12, 8, 30, 0, 123456, tzinfo=timezone.utc)
        for age in [129599, 129600, 129601, -1]:
            with self.subTest(age=age):
                name = (now-timedelta(seconds=age)).strftime("%Y%m%dT%H%M%S%fZ")
                with (nullcontext() if age == 129599 else self.assertRaises(ValueError)):
                    backup.require_fresh(name, now)

    def test_private_snapshot_cleanup_key_mode_and_deep_restore_checks(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            root, out, key, pub = [base / name for name in ("server", "export", "key", "pub")]
            backup_tree(root)
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj",
                            "/CN=offline", "-keyout", str(key), "-out", str(pub)], check=True, capture_output=True)
            key.chmod(0o600)
            seen = []
            check = backup.checkdb
            def inspect(snap):
                self.assertNotIn(out.resolve(), snap.resolve().parents)
                self.assertEqual(stat.S_IMODE(snap.parent.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(snap.stat().st_mode), 0o600)
                self.assertEqual(list(out.rglob("*.db")), [])
                seen.append(snap)
                check(snap)
            with patch.object(backup, "checkdb", side_effect=inspect):
                folder = backup.create(root, out, pub)
            self.assertEqual(len(seen), len(backup.DATABASES))
            self.assertTrue(all(not snap.parent.exists() for snap in seen))
            with patch.object(backup, "table_counts", side_effect=ValueError), self.assertRaises(ValueError):
                backup.create(root, out, pub)
            self.assertEqual(list(base.glob(".private-de-snapshot-*")), [])
            link = base / "alias"
            link.symlink_to(key)
            for identity, mode in [(link, 0o600), (key, 0o644)]:
                key.chmod(mode)
                with patch.object(backup, "openssl", wraps=backup.openssl) as crypt, self.assertRaises(ValueError):
                    backup.verify(folder, identity)
                self.assertFalse(any("-decrypt" in c.args for c in crypt.call_args_list))
            key.chmod(0o600)
            backup.verify(folder, key)
            rules = root / "etc/nginx/conf.d/watch.conf"
            saved = rules.read_text()
            rules.write_text(saved.replace("listen 443 ssl;", "listen 443 ssl; bogus_invalid_directive on;"))
            broken = backup.create(root, out, pub)
            with self.assertRaises((ValueError, subprocess.CalledProcessError)):
                backup.verify(broken, key)
            rules.write_text(saved)
            files = backup.selection(root)
            del files["etc/letsencrypt/renewal/test.conf"]
            with patch.object(backup, "selection", return_value=files):
                missing = backup.create(root, out, pub)
            with self.assertRaises((ValueError, backup.configparser.Error)):
                backup.verify(missing, key)
            renewal = root / "etc/letsencrypt/renewal/test.conf"
            renewal.unlink()
            with self.assertRaises(ValueError):
                backup.selection(root)

    def test_nginx_grammar_and_real_validator(self):
        configs = {"etc/nginx/conf.d/"+site+".conf":"server { listen 80; }" for site in backup.SITES}
        key = next(iter(configs))
        for invalid in ("server { location / { server_name invalid; } }", "server { listen 80; ",
                        "server { ssl_session_tickets invalid; }", "server { include /etc/other.inc; }"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                backup.isolated_site(invalid)
        self.assertIn("include edge_probe.inc;\n",
                      backup.isolated_site("server { listen 443 ssl; include /etc/ops-edge/probe.inc; }"))
        configs[key] = "server { listen 80 default_server; } server { listen 80 default_server; }"
        # Verify the binary receives the isolated syntax check. On Debian, execute
        # the real parser to detect a duplicate default across two server blocks.
        if shutil.which("nginx"):
            with self.assertRaises(subprocess.CalledProcessError):
                backup.check_nginx(configs)
        else:
            with patch.object(backup.shutil, "which", return_value="/isolated/nginx"), \
                    patch.object(backup, "openssl"), patch.object(backup.subprocess, "run", side_effect=OSError) as run, \
                    self.assertRaises(OSError):
                backup.check_nginx(configs)
            self.assertIn("-t", run.call_args.args[0])
