"""全离线测试。所有工作路径均指向本次临时目录。"""
import fcntl
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest

GUARD = Path(__file__).resolve().parent / "deployment/ds423/ds423-ops-guard.sh"
TODAY = "2026-12-14"

FLOCK = """
import fcntl, os, sys, time
assert sys.argv[1] == '-n'
if sys.argv[2] == '6' and os.getenv('SLOW') == 'writer':
    time.sleep(.12)
try:
    fcntl.flock(int(sys.argv[2]), fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    sys.exit(1)
"""

SETSID = """
import os, sys
os.setsid()
os.execv(sys.argv[1], sys.argv[1:])
"""

TUNNEL = """
import fcntl, os, stat, sys, time
from pathlib import Path
target = Path(sys.argv[0]).name[:2]
root = Path(os.environ['TEST_ROOT'])
with (root / (target + '.starts')).open('a') as out:
    print(os.getpid(), file=out)
if (root / 'early').exists():
    sys.exit(1)
if os.getenv('SLOW') == 'mail':
    time.sleep(.3)
deadline = time.monotonic() + 5
while (root / (target + '.delay')).exists() and time.monotonic() < deadline:
    time.sleep(.01)
with (root / (target + '.lock')).open('a') as lock:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    forbidden = [os.stat(root / 'state' / (target + '-tunnel.writer' + suffix))
                 for suffix in ('', '.start')]
    for fd in range(3, 32):
        try:
            info = os.fstat(fd)
        except OSError:
            continue
        assert not any(os.path.samestat(info, entry) for entry in forbidden)
    assert os.path.samestat(os.fstat(0), os.stat('/dev/null'))
    assert stat.S_ISFIFO(os.fstat(1).st_mode)
    assert os.path.samestat(os.fstat(1), os.fstat(2))
    print('ready'*10 if os.getenv('SLOW') else os.getenv('GREETING', 'tunnel ready'), flush=True)
    (root / (target + '.pid')).write_text(str(os.getpid()))
    end = time.monotonic() + 15
    request = root / (target + '.write')
    while root.exists() and not (root / 'stop').exists() and time.monotonic() < end:
        if (root / (target + '.quit')).exists():
            break
        if request.exists():
            print(request.read_text(), flush=True)
            request.unlink()
        time.sleep(.02)
    if (root / 'tail').exists():
        sys.stderr.write('  final line  ')
        sys.stderr.flush()
"""

BACKUP = """#!/bin/bash
name=${0##*/}
target=${name%%-*}
printf '%s %s %s\\n' "$target" "$#" "$*" >> "$TEST_ROOT/calls"
printf 'new %s\\n' "$target"
echo noisy >&2
[[ ! -f "$TEST_ROOT/$target.fail" ]]
"""


class GuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory(prefix="guard tools ", dir=GUARD.parents[2])
        cls.addClassCleanup(temp.cleanup)
        cls.tools = Path(temp.name)
        # macOS 首次执行新文件的检查耗时不计入模拟隧道的启动时间。
        header = f"#!{sys.executable} -S\nimport sys\nif sys.argv[1:] == ['--check']: sys.exit(0)\n"
        scripts = {"la-tunnel": TUNNEL, "de-tunnel": TUNNEL}
        for name, code in (("flock", FLOCK), ("setsid", SETSID)):
            if not shutil.which(name, path=os.defpath):
                scripts[name] = code
        for name, code in scripts.items():
            path = cls.tools / name
            path.write_text(header + code)
            path.chmod(0o700)
            subprocess.run([str(path), "--check"], cwd=cls.tools, env={"PATH": os.defpath},
                           check=True, timeout=5)

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="guard test ", dir=GUARD.parents[2])
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.state = self.root / "state"
        self.logs = self.root / "logs"
        self.status = self.state / "last-status.json"
        self.calls = self.root / "calls"
        self.env = dict(PATH=os.pathsep.join((str(self.root), str(self.tools), os.defpath)),
                        TEST_ROOT=str(self.root), OPS_STATE_DIR=str(self.state),
                        OPS_LOG_DIR=str(self.logs), TMPDIR=str(self.root),
                        NOW_DATE_OVERRIDE=TODAY, NOW_HHMM_OVERRIDE="0345",
                        TUNNEL_VERIFY_DELAY="0.2", PYTHONDONTWRITEBYTECODE="1")
        for target in ("la", "de"):
            self.env[target.upper() + "_TUNNEL_LOCK"] = str(self.root / (target + ".lock"))
            self.env[target.upper() + "_TUNNEL_SCRIPT"] = str(self.tools / (target + "-tunnel"))
            self.env[target.upper() + "_BACKUP_SCRIPT"] = self.executable(target + "-backup", BACKUP)
        self.addCleanup(self.stop_tunnels)

    def writer_stopped(self, file):
        with file.open() as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return False
        return True

    def stop_tunnels(self):
        (self.root / "stop").touch()
        deadline = time.monotonic() + 3
        for file in self.root.glob("*.starts"):
            for pid in map(int, file.read_text().splitlines()):
                while True:
                    try:
                        os.kill(pid, 0)
                    except ProcessLookupError:
                        break
                    if time.monotonic() >= deadline:
                        self.fail("测试后台进程未退出")
                    time.sleep(.02)
        for file in self.state.glob("*.writer"):
            self.wait_until(lambda: self.writer_stopped(file))

    def executable(self, name, content):
        path = self.root / name
        path.write_text(content)
        path.chmod(0o700)
        return str(path)

    def invoke(self, *args, expected=0, timeout=5, **env):
        proc = subprocess.run([str(GUARD), *args], cwd=self.root, text=True,
                              env={**self.env, **env}, timeout=timeout, capture_output=True)
        self.assertEqual(proc.returncode, expected, (proc.stdout, proc.stderr,
                         self.status.read_text() if self.status.exists() else ""))
        return proc.stdout

    def apply(self, hhmm="0345", **kwargs):
        self.invoke("--apply", NOW_HHMM_OVERRIDE=hhmm, **kwargs)
        self.assertEqual(stat.S_IMODE(self.status.stat().st_mode), 0o600)
        return json.loads(self.status.read_text())

    def snapshot(self):
        return {p: (p.stat().st_mtime_ns, p.read_bytes() if p.is_file() else None)
                for p in self.root.rglob("*")}

    def wait_until(self, condition):
        deadline = time.monotonic() + 5
        while not condition():
            if time.monotonic() > deadline:
                self.fail("等待模拟进程超时")
            time.sleep(.02)

    def test_preview_help_usage_and_status_do_not_write(self):
        before = self.snapshot()
        for args in ((), ("--dry-run",)):
            output = self.invoke(*args)
            self.assertIn("inside_window", output)
            for key, value in self.env.items():
                if key.endswith(("_SCRIPT", "_LOCK")):
                    self.assertIn(value, output)
        self.assertIn("outside_window", self.invoke("--dry-run", NOW_HHMM_OVERRIDE="0344"))
        for option in ("--help", "-h"):
            self.assertIn("用法", self.invoke(option))
        for args in (("--bad",), ("",), ("--apply", "--status"), ("--apply", "--apply"),
                     ("--help", "--dry-run")):
            self.invoke(*args, expected=64)
        self.assertEqual(json.loads(self.invoke("--status"))["la_tunnel"], "idle")
        self.assertEqual(before, self.snapshot())

    def test_detach_stdio_and_second_run_leaves_both_pids_unchanged(self):
        start = time.monotonic()
        first = self.apply("1200", timeout=2, TUNNEL_VERIFY_DELAY="")
        self.assertLess(time.monotonic() - start, 2)
        again = self.apply("1200", timeout=2)
        before = self.snapshot()
        live = json.loads(self.invoke("--status"))
        self.assertEqual(before, self.snapshot())
        for target in ("la", "de"):
            field = target + "_tunnel"
            self.assertEqual((first[field], again[field], live[field]), ("started", "running", "running"))
            pid = int((self.root / (target + ".pid")).read_text())
            self.assertEqual(os.getsid(pid), pid)
            owner, child = map(int, (self.state / (target + "-tunnel.writer.pair")).read_text().split())
            self.assertEqual(child, pid)
            self.assertNotEqual(owner, child)
            self.assertEqual(os.getsid(owner), owner)
            self.assertTrue(self.writer_stopped(self.state / (target + "-tunnel.writer.start")))
            self.assertEqual((self.root / (target + ".starts")).read_text(), f"{pid}\n")
            with (self.root / (target + ".lock")).open() as lock:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def use_default_timing_and_limit(self):
        self.env.pop("TUNNEL_VERIFY_DELAY", None)
        self.env.pop("LOG_MAX_BYTES", None)
        self.env["GREETING"] = "ready"

    def test_default_restart_after_normal_exit(self):
        self.use_default_timing_and_limit()
        for n in range(1, 4):
            result = self.apply("1200")
            for side in ("la", "de"):
                self.assertEqual(result[side + "_tunnel"], "started")
                self.assertEqual((self.logs / (side + "-tunnel.log")).read_bytes(), b"ready\n"*n)
            self.stop_tunnels()
            (self.root / "stop").unlink()

    def test_default_start_with_small_existing_logs(self):
        self.use_default_timing_and_limit()
        self.logs.mkdir()
        for side in ("la", "de"):
            (self.logs / (side + "-tunnel.log")).write_bytes(b"old\n")
        self.apply("1200")
        for side in ("la", "de"):
            self.assertEqual((self.logs / (side + "-tunnel.log")).read_bytes(), b"old\nready\n")

    def test_default_retry_after_first_failure(self):
        self.use_default_timing_and_limit()
        early = self.root / "early"
        early.touch()
        self.apply("1200", expected=1)
        early.unlink()
        self.apply("1200")
        for side in ("la", "de"):
            self.assertEqual((self.logs / (side + "-tunnel.log")).read_bytes(), b"ready\n")
            self.assertEqual(len((self.root / (side + ".starts")).read_text().splitlines()), 2)

    def test_restart_cannot_replace_log_during_final_archive_step(self):
        self.env.update(LOG_MAX_BYTES="32", NOW_HHMM_OVERRIDE="1200")
        self.apply("1200")
        self.write_live_log("x"*80)
        log = self.logs / "la-tunnel.log"
        archive = self.logs / "la-tunnel.log.1"
        old = log.read_bytes()
        self.executable("wc", """#!/bin/bash
/usr/bin/wc "$@" || exit 1
if [[ -f "$WATCH" && ! -e sampled ]]; then
    touch sampled
    for i in {1..500}; do [[ -e release ]] && break; sleep .01; done
fi
""")
        with subprocess.Popen([str(GUARD), "--apply"], cwd=self.root,
                              env={**self.env, "WATCH": str(archive)}) as previous:
            try:
                self.wait_until((self.root / "sampled").exists)
                quit_la = self.root / "la.quit"
                quit_la.touch()
                writer = self.state / "la-tunnel.writer"
                self.wait_until(lambda: self.writer_stopped(writer))
                quit_la.unlink()
                before = (self.root / "la.starts").read_text()
                result = self.apply("1200", expected=1, timeout=2)
                self.assertEqual(result["la_tunnel"], "failed")
                self.assertEqual(result["de_tunnel"], "running")
                self.assertEqual((self.root / "la.starts").read_text(), before)
                self.assertIsNone(previous.poll())
                self.assertEqual(log.read_bytes(), old)
                self.assertEqual(archive.read_bytes(), old)
            finally:
                (self.root / "release").touch()
                self.assertEqual(previous.wait(timeout=4), 0)
        self.assertEqual(self.apply("1200")["la_tunnel"], "started")
        self.write_live_log("new")
        self.assertEqual(self.apply("1200")["la_tunnel"], "running")
        self.assertEqual(log.read_bytes(), b"tunnel ready\nnew\n")
        self.assertEqual(archive.read_bytes(), old)

    def test_staggered_cold_starts_keep_the_original_pair(self):
        self.logs.mkdir()
        self.env.update(NOW_HHMM_OVERRIDE="1200", LOG_MAX_BYTES="32", TUNNEL_VERIFY_DELAY="0.25")
        for side in ("la", "de"):
            (self.logs / (side + "-tunnel.log")).write_text("old"*15)
        with subprocess.Popen([str(GUARD), "--apply"], cwd=self.root,
                              env={**self.env, "SLOW": "mail"}) as first:
            for side in ("la", "de"):
                writer = self.state / (side + "-tunnel.writer")
                self.wait_until(lambda: writer.exists() and not self.writer_stopped(writer))
            self.apply("1200", SLOW="writer")
            self.assertEqual(first.wait(timeout=3), 0)
        again = self.apply("1200")
        for side in ("la", "de"):
            self.assertEqual(again[side + "_tunnel"], "running")
            self.assertEqual(len((self.root / (side + ".starts")).read_text().splitlines()), 1)
            self.assertFalse(self.writer_stopped(self.state / (side + "-tunnel.writer")))
            log = self.logs / (side + "-tunnel.log")
            combined = log.with_suffix(".log.1").read_text() + log.read_text()
            self.assertEqual(combined.count("ready"*10+"\n"), 1)

    def test_timeout_does_not_split_or_restart_pending_pair(self):
        delay = self.root / "la.delay"
        delay.touch()
        try:
            for i in range(2):
                result = self.apply("1200", expected=1, timeout=2)
                self.assertEqual(result["la_tunnel"], "failed")
                self.assertEqual(result["de_tunnel"], "started" if not i else "running")
                self.assertEqual(len((self.root / "la.starts").read_text().splitlines()), 1)
        finally:
            delay.unlink()
        self.wait_until((self.root / "la.pid").exists)
        self.assertEqual(self.apply("1200")["la_tunnel"], "running")
        self.assertEqual((self.logs / "la-tunnel.log").read_text(), "tunnel ready\n")

    def test_old_writer_prevents_new_launch_until_drained(self):
        self.state.mkdir()
        with (self.state / "la-tunnel.writer").open("a") as old:
            fcntl.flock(old, fcntl.LOCK_EX)
            result = self.apply("1200", expected=1, timeout=2)
            self.assertEqual(result["la_tunnel"], "failed")
            self.assertEqual(result["de_tunnel"], "started")
            self.assertFalse((self.root / "la.starts").exists())
        self.assertEqual(self.apply("1200")["la_tunnel"], "started")

    def test_writer_start_failure_never_starts_unpaired_tunnel(self):
        broken = self.state / "la-tunnel.writer"
        broken.mkdir(parents=True)
        result = self.apply(expected=1)
        self.assertFalse((self.root / "la.starts").exists())
        self.assertEqual((result["la_tunnel"], result["de_tunnel"]), ("failed", "started"))
        self.assertEqual((result["la_backup"], result["de_backup"]), ("ok", "ok"))
        broken.rmdir()

    def test_missing_then_early_exit_does_not_block_others(self):
        self.env["LA_TUNNEL_SCRIPT"] = str(self.root / "la-tunnel")
        first = self.apply(expected=1)
        self.assertEqual(first["la_tunnel"], "failed")
        self.assertEqual(first["de_tunnel"], "started")
        self.assertEqual((first["la_backup"], first["de_backup"]), ("ok", "ok"))
        self.executable("la-tunnel", "#!/bin/bash\nexit 3\n")
        self.assertEqual(self.apply(expected=1)["la_tunnel"], "failed")

    def test_lock_open_failure_is_not_contention(self):
        result = self.apply(expected=1, LA_TUNNEL_LOCK=str(self.root / "absent/lock"))
        self.assertEqual((result["la_tunnel"], result["de_tunnel"]), ("failed", "started"))
        self.assertFalse((self.root / "la.starts").exists())
        self.assertEqual(result["la_backup"], "ok")

    def test_probe_errors_are_not_contention(self):
        for error in ("exit 71", "echo broken >&2; exit 1"):
            self.executable("flock", "#!/bin/bash\n" + error + "\n")
            result = self.apply(expected=1)
            for key in ("la_tunnel", "de_tunnel", "la_backup", "de_backup"):
                self.assertEqual(result[key], "failed")
            self.assertFalse(self.calls.exists())

    def test_window_and_exact_arguments_and_dates(self):
        for hhmm in ("0344", "0600", "1200"):
            result = self.apply(hhmm)
            self.assertEqual((result["la_backup"], result["de_backup"]), ("outside_window",)*2)
            self.assertFalse(self.calls.exists())
            self.assertFalse((self.state / "backup-pull.lock").exists())
        for day, hhmm in ((TODAY, "0345"), ("2026-12-15", "0559")):
            result = self.apply(hhmm, NOW_DATE_OVERRIDE=day)
            again = self.apply(hhmm, NOW_DATE_OVERRIDE=day)
            before = self.snapshot()
            live = json.loads(self.invoke("--status"))
            self.assertEqual(before, self.snapshot())
            for name in ("la", "de"):
                self.assertEqual(result[name + "_backup"], "ok")
                self.assertEqual(again[name + "_backup"], "already_done")
                self.assertEqual(live[name + "_last_success"], day)
                self.assertEqual((self.state / (name + "-backup.done-date")).read_text(), day + "\n")
        self.assertEqual(self.calls.read_text(), "la 1 --apply\nde 0 \n"*2)

    def test_override_window_and_arguments_without_expansion(self):
        result = self.apply("0809", BACKUP_WINDOW_START="0800", BACKUP_WINDOW_END="0900",
                            LA_BACKUP_ARGS="", DE_BACKUP_ARGS="--test *")
        self.assertEqual(result["de_backup"], "ok")
        self.assertEqual(self.calls.read_text(), "la 0 \nde 2 --test *\n")

    def test_failure_limit_and_reset_per_day(self):
        (self.root / "la.fail").touch()
        for i in range(1, 5):
            result = self.apply(expected=1)
            self.assertEqual(result["la_backup"], "failed")
            self.assertEqual(result["de_backup"], "ok" if i == 1 else "already_done")
            self.assertFalse((self.state / "la-backup.done-date").exists())
            self.assertEqual((self.state / "la-backup.attempts").read_text(), f"{TODAY}:{i}\n")
        self.assertEqual(self.apply()["la_backup"], "retry_exhausted")
        self.assertEqual(self.calls.read_text().count("la "), 4)
        self.assertEqual(self.calls.read_text().count("de "), 1)
        self.apply(expected=1, NOW_DATE_OVERRIDE="2026-12-15")
        self.assertEqual((self.state / "la-backup.attempts").read_text(), "2026-12-15:1\n")

    def test_german_retry_recovers_without_repeating_la(self):
        fail = self.root / "de.fail"
        fail.touch()
        self.apply(expected=1)
        self.assertEqual(self.apply(BACKUP_MAX_RETRIES="1")["de_backup"], "retry_exhausted")
        fail.unlink()
        result = self.apply()
        self.assertEqual((result["la_backup"], result["de_backup"]), ("already_done", "ok"))
        self.assertEqual(self.calls.read_text(), "la 1 --apply\nde 0 \nde 0 \n")

    def test_backup_contention_still_starts_tunnels(self):
        self.state.mkdir()
        lockfile = self.state / "backup-pull.lock"
        lockfile.write_text("keep")
        with lockfile.open("r+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            result = self.apply(timeout=2)
            self.assertEqual(json.loads(self.invoke("--status"))["de_backup"], "shared_lock_busy")
            for target in ("la", "de"):
                self.assertEqual(result[target + "_tunnel"], "started")
                self.assertEqual(result[target + "_backup"], "busy_skipped")
            self.assertFalse(self.calls.exists())
            self.assertEqual(lockfile.read_text(), "keep")
        self.assertEqual(self.apply()["la_backup"], "ok")

    def test_backup_lock_really_held_during_each_pull(self):
        for target in ("la", "de"):
            self.executable(target + "-backup", "#!" + sys.executable + """
import fcntl, os, sys
with open(os.environ['OPS_STATE_DIR'] + '/backup-pull.lock') as lock:
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        sys.exit(0)
    sys.exit(1)
""")
        self.apply()

    def check_interrupted_pull(self, target):
        pause = self.root / "pause"
        pause.touch()
        self.executable(target + "-backup", "#!" + sys.executable + """ -S
import fcntl, os, time
with open('calls', 'a') as calls, open('pull.starts', 'a') as starts:
    print('pull', file=calls)
    print(os.getpid(), file=starts)
with open('own.lock', 'a') as own:
    os.dup2(own.fileno(), 8)
    fcntl.flock(8, fcntl.LOCK_EX | fcntl.LOCK_NB)
    open('occupied', 'w').close()
    deadline = time.monotonic() + 10
    while os.path.exists('pause') and time.monotonic() < deadline:
        time.sleep(.02)
""")
        parent = subprocess.Popen([str(GUARD), "--apply"], cwd=self.root, env=self.env)
        try:
            self.wait_until((self.root / "occupied").exists)
            before = self.calls.read_text()
            parent.terminate()
            parent.wait(timeout=2)
            with (self.root / "own.lock").open() as own:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(own, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = self.apply()
            for name in ("la", "de"):
                self.assertEqual(result[name + "_tunnel"], "running")
                self.assertEqual(result[name + "_backup"], "busy_skipped")
            self.assertEqual(self.calls.read_text(), before)
            self.assertFalse(list(self.state.glob("*.attempts")))
        finally:
            pause.unlink()
            parent.wait(timeout=5)
        self.wait_until(lambda: json.loads(self.invoke("--status"))["la_backup"] == "idle")
        self.assertEqual(self.apply()[target + "_backup"], "already_done")
        self.assertEqual(self.calls.read_text().count("pull"), 1)

    def test_la_pull_outlives_guard(self):
        self.check_interrupted_pull("la")

    def test_de_pull_outlives_guard(self):
        self.check_interrupted_pull("de")

    def write_live_log(self, message):
        request = self.root / "la.write"
        temp = self.root / "request"
        temp.write_text(message)
        temp.rename(request)
        self.wait_until(lambda: not request.exists())
        self.wait_until(lambda: message in (self.logs / "la-tunnel.log").read_text())

    def test_live_rotation_keeps_writer_and_latest_output(self):
        self.apply("1200")
        log = self.logs / "la-tunnel.log"
        writer = (self.root / "la.starts").read_text()
        inode = log.stat().st_ino
        for i in range(3):
            self.write_live_log(str(i)*80)
            previous = log.read_bytes()
            result = self.apply("1200", LOG_MAX_BYTES="32")
            self.assertEqual(result["la_tunnel"], "running")
            self.assertEqual(log.stat().st_ino, inode)
            self.assertEqual(log.stat().st_size, 0)
            self.write_live_log(f"latest {i}")
            self.assertEqual(log.read_text(), f"latest {i}\n")
            self.assertEqual(list(self.logs.glob(log.name + ".*")), [self.logs / (log.name + ".1")])
            self.assertEqual((self.logs / (log.name + ".1")).read_bytes(), previous)
            self.assertEqual((self.root / "la.starts").read_text(), writer)

    def test_writer_flushes_unterminated_tail_then_exits(self):
        self.apply("1200")
        (self.root / "tail").touch()
        for target in ("la", "de"):
            self.assertFalse(self.writer_stopped(self.state / (target + "-tunnel.writer")))
        self.stop_tunnels()
        for target in ("la", "de"):
            self.assertEqual((self.logs / (target + "-tunnel.log")).read_bytes(),
                             b"tunnel ready\n  final line  ")

    def contend_on_la(self, expected):
        # 先占住美西启动锁，等巡检已转到德国再放开，确保经过竞争复查分支。
        self.state.mkdir(exist_ok=True)
        with (self.state / "la-tunnel.writer.start").open("a") as gate:
            fcntl.flock(gate, fcntl.LOCK_EX)
            with subprocess.Popen([str(GUARD), "--apply"], cwd=self.root,
                                  env={**self.env, "NOW_HHMM_OVERRIDE": "1200"}) as guard:
                self.wait_until((self.state / "de-tunnel.writer.start").exists)
                fcntl.flock(gate, fcntl.LOCK_UN)
                self.assertEqual(guard.wait(timeout=3), expected, self.status.read_text())
        self.assertFalse((self.root / "la.starts").exists())
        return json.loads(self.status.read_text())

    def test_contention_rechecks_existing_external_channels(self):
        with (self.root / "la.lock").open("a") as la, (self.root / "de.lock").open("a") as de:
            for lock in (la, de):
                fcntl.flock(lock, fcntl.LOCK_EX)
            result = self.contend_on_la(0)
            self.assertEqual((result["la_tunnel"], result["de_tunnel"]), ("running", "running"))
            self.assertFalse(list(self.state.glob("*.writer")))
            self.assertFalse(list(self.root.glob("*.starts")))

    def test_contention_with_external_and_new_managed_channel(self):
        with (self.root / "la.lock").open("a") as la:
            fcntl.flock(la, fcntl.LOCK_EX)
            result = self.contend_on_la(0)
            self.assertEqual((result["la_tunnel"], result["de_tunnel"]), ("running", "started"))
            self.assertFalse((self.state / "la-tunnel.writer").exists())
            self.assertEqual(self.apply("1200")["de_tunnel"], "running")
            self.assertEqual(len((self.root / "de.starts").read_text().splitlines()), 1)

    def test_contention_does_not_start_idle_channel_or_create_lock(self):
        self.assertEqual(self.contend_on_la(1)["la_tunnel"], "failed")
        self.assertFalse((self.root / "la.lock").exists())

    def test_contention_does_not_hide_bad_business_lock(self):
        (self.root / "la.lock").mkdir()
        self.assertEqual(self.contend_on_la(1)["la_tunnel"], "failed")

    def test_contention_does_not_accept_writer_without_pair(self):
        self.state.mkdir()
        with (self.root / "la.lock").open("a") as la, (self.state / "la-tunnel.writer").open("a") as writer:
            for lock in (la, writer):
                fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertEqual(self.contend_on_la(1)["la_tunnel"], "failed")
            self.assertEqual(self.apply("1200", expected=1)["la_tunnel"], "failed")

    def test_contention_does_not_reclassify_broken_pair_as_external(self):
        self.state.mkdir()
        (self.state / "la-tunnel.writer.pair").write_text(f"{os.getpid()} {os.getpid()}\n")
        with (self.root / "la.lock").open("a") as la:
            fcntl.flock(la, fcntl.LOCK_EX)
            self.assertEqual(self.contend_on_la(1)["la_tunnel"], "failed")
            self.assertFalse((self.state / "la-tunnel.writer").exists())

    def test_external_writer_is_untouched_even_with_stale_marker(self):
        self.logs.mkdir()
        self.state.mkdir()
        log = self.logs / "la-tunnel.log"
        log.write_text("outside"*20)
        before = log.stat()
        (self.state / "la-tunnel.writer").touch()
        with (self.root / "la.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertEqual(self.apply("1200", LOG_MAX_BYTES="32")["la_tunnel"], "running")
            self.assertFalse((self.root / "la.starts").exists())
            self.assertEqual(log.read_text(), "outside"*20)
            self.assertEqual(log.stat().st_mtime_ns, before.st_mtime_ns)
            self.assertFalse((self.logs / "la-tunnel.log.1").exists())

    def test_writer_recovers_after_stale_pause(self):
        self.apply("1200")
        pause = self.state / "la-tunnel.writer.pause"
        pause.write_text("1")
        self.write_live_log("resumed")
        self.assertEqual(pause.read_text(), "")

    def test_failed_live_archive_preserves_both_logs(self):
        self.apply("1200")
        log = self.logs / "la-tunnel.log"
        archive = self.logs / "la-tunnel.log.1"
        archive.write_text("older")
        self.write_live_log("x"*80)
        before = log.read_bytes()
        self.executable("mv", '#!/bin/bash\ncase "${!#}" in *.log.1) exit 1;; esac\nexec /bin/mv "$@"\n')
        self.apply("1200", LOG_MAX_BYTES="32", expected=1)
        self.assertEqual(log.read_bytes(), before)
        self.assertEqual(archive.read_text(), "older")
        self.assertEqual(list(self.logs.glob(log.name + ".*")), [archive])

    def test_writer_at_final_rotation_boundary(self):
        self.apply("1200")
        log = self.logs / "la-tunnel.log"
        self.write_live_log("x"*80)
        self.executable("mv", """#!/bin/bash
/bin/mv "$@" || exit 1
case "$3" in *la-tunnel.log.1) touch armed;; esac
""")
        self.executable("wc", """#!/bin/bash
/usr/bin/wc "$@" || exit 1
if [[ -f armed ]]; then
    rm armed
    printf BETWEEN > msg
    /bin/mv msg la.write
    for i in {1..200}; do [[ -e la.write ]] || break; sleep .01; done
    [[ ! -e la.write ]] && touch sent
fi
""")
        self.apply("1200", LOG_MAX_BYTES="32")
        self.assertTrue((self.root / "sent").exists())
        self.wait_until(lambda: "BETWEEN" in log.read_text())
        self.assertEqual(log.read_text(), "BETWEEN\n")
        self.assertNotIn("BETWEEN", (self.logs / "la-tunnel.log.1").read_text())

    def test_concurrent_rotation_and_append_do_not_erase_new_data(self):
        self.apply("1200")
        log = self.logs / "la-tunnel.log"
        self.write_live_log("x"*80)
        before = log.read_bytes()
        with log.open() as other:
            fcntl.flock(other, fcntl.LOCK_EX)
            self.apply("1200", LOG_MAX_BYTES="32")
            self.assertEqual(log.read_bytes(), before)
        # 模拟刚完成复制、尚未清空时，常驻脚本又追加了一行。
        self.executable("mv", """#!/bin/bash
case "${!#}" in *.log.1) echo concurrent >> "$OPS_LOG_DIR/la-tunnel.log";; esac
exec /bin/mv "$@"
""")
        self.apply("1200", LOG_MAX_BYTES="32")
        self.assertEqual(log.read_bytes(), before + b"concurrent\n")
        (self.root / "mv").unlink()
        self.apply("1200", LOG_MAX_BYTES="32")
        self.assertEqual((self.logs / "la-tunnel.log.1").read_bytes(), before + b"concurrent\n")
        self.assertEqual(log.read_bytes(), b"")

    def test_rotation_atomic_replacement_and_no_private_output_in_status(self):
        self.logs.mkdir()
        self.state.mkdir()
        self.status.write_text("previous")
        self.status.chmod(0o644)
        old = self.state / "la-backup.done-date"
        old.write_text("invalid-data")
        for name in ("la-backup", "la-tunnel"):
            (self.logs / (name + ".log")).write_text("previous-log")
            (self.logs / (name + ".log.1")).write_text("older")
        de = self.logs / "de-backup.log"
        de.write_text("123456")
        with self.status.open() as previous, old.open() as prior_date:
            result = self.apply(LOG_MAX_BYTES="6", LA_BACKUP_ARGS="test-private")
            self.assertEqual(previous.read(), "previous")
            self.assertEqual(prior_date.read(), "invalid-data")
        self.assertEqual(result["la_last_success"], TODAY)
        self.assertNotIn("test-private", self.status.read_text())
        self.assertNotIn("noisy", self.status.read_text())
        for name in ("la-backup", "la-tunnel"):
            self.assertEqual((self.logs / (name + ".log.1")).read_text(), "previous-log")
            self.assertFalse((self.logs / (name + ".log.2")).exists())
        self.assertEqual((self.logs / "la-backup.log").read_text(), "new la\nnoisy\n")
        self.assertEqual((self.logs / "la-tunnel.log").read_text(), "tunnel ready\n")
        self.assertEqual(de.read_text(), "123456new de\nnoisy\n")
        old.write_text('test-private"')
        self.assertNotIn("test-private", self.invoke("--status"))
