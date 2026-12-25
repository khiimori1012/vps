"""站点监控（Gatus）零密钥接入 Orca Webhook 全离线验收测试套件。

覆盖配置幂等补丁、双态环境变量展开、70+ URL/SSRF 边界矩阵、Bash 3.2 零泄露与防导出、
控制终端交互与非交互边界、mock-SSH 端到端部署/注入/状态/停用/回滚及全部互审回归用例。
兼容 Python 3.9.6（.venv）与 Python 3.12+；零真实 SSH 与零公网访问。
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import pty
import select
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
import termios
import time
import unittest

import yaml

from deployment.gatus import gatus_orca_config as cfg


ROOT = Path(__file__).resolve().parent
DEPLOY = ROOT / "deployment/gatus/deploy_la_gatus_orca.sh"
DROP = DEPLOY.with_name("10-orca-webhook.conf")
SETTER = ROOT / "scripts/set-gatus-orca-webhook.sh"
DROP_TEXT = "[Service]\nEnvironment=ORCA_ALERT_ENABLED=false\nEnvironmentFile=-/etc/gatus/orca-webhook.env\n"
MARKER = "sample-only-private-marker"
LINK = "https://hooks.example.org/" + MARKER + "?a=1&b=2%20c#frag"
BEFORE = r"""web:
  address: 127.0.0.1
  port: 8082
storage:
  type: sqlite
  path: /var/lib/gatus/data.db
ui:
  title: Ops & VPS 业务与证书看门狗
  header: 业务级拨测与证书看门狗
alerting:
  custom:
    url: https://sctapi.ftqq.com/${SC_SENDKEY}.send
    method: POST
    headers:
      Content-Type: application/json
    body: "{\n  \"title\": \"[Gatus看门狗] [ENDPOINT_NAME] [ALERT_TRIGGERED_OR_RESOLVED]\"\
      ,\n  \"desp\": \"**监控对象**：[ENDPOINT_NAME]\\n\\n**当前状态**：[ALERT_TRIGGERED_OR_RESOLVED]\\\
      n\\n**失败详情**：[RESULT_ERRORS]\",\n  \"noip\": \"1\"\n}\n"
    placeholders:
      ALERT_TRIGGERED_OR_RESOLVED:
        TRIGGERED: 故障告警
        RESOLVED: 已恢复正常
    default-alert:
      enabled: true
      failure-threshold: 3
      success-threshold: 2
      send-on-resolved: true
endpoints:
- name: 主站 www.example.com
  group: 1. 核心业务站点
  url: https://www.example.com
  interval: 1m
  headers:
    User-Agent: Mozilla/5.0 HKG-VPS-Monitor
  conditions:
  - '[STATUS] == 200'
  - '[BODY] == pat(*站点*)'
  - '[RESPONSE_TIME] < 3500'
  - '[CERTIFICATE_EXPIRATION] > 336h'
- name: 示例博客 blog.example.com
  group: 1. 核心业务站点
  url: https://blog.example.com
  interval: 2m
  headers:
    User-Agent: Mozilla/5.0 HKG-VPS-Monitor
  alerts:
  - type: custom
  conditions:
  - '[STATUS] == 200'
  - '[BODY] == pat(*Example Blog*)'
  - '[RESPONSE_TIME] < 8000'
  - '[CERTIFICATE_EXPIRATION] > 336h'
- name: 示例数据站 daily.example.com
  group: 1. 核心业务站点
  url: https://daily.example.com/${DTOK}/health.json
  interval: 5m
  conditions:
  - '[STATUS] == 200'
  - '[BODY].status == ok'
  - '[BODY].fresh == true'
  - '[CERTIFICATE_EXPIRATION] > 336h'
- name: CF 机器状态面板 status.example.com
  group: 1. 核心业务站点
  url: https://status.example.com
  interval: 3m
  conditions:
  - '[STATUS] < 400'
- name: 德国节点入口与证书 deconnect
  group: 2. 代理入口与家宽通道
  url: https://deconnect.example.com
  interval: 2m
  client:
    ignore-redirect: true
  conditions:
  - '[STATUS] == 302'
  - '[CERTIFICATE_EXPIRATION] > 336h'
- name: 美西节点入口与证书 laconnect
  group: 2. 代理入口与家宽通道
  url: https://laconnect.example.com
  interval: 2m
  client:
    ignore-redirect: true
  conditions:
  - '[STATUS] == 302'
  - '[CERTIFICATE_EXPIRATION] > 336h'
- name: 香港节点入口与证书 hkconnect
  group: 2. 代理入口与家宽通道
  url: https://hkconnect.example.com
  interval: 2m
  client:
    ignore-redirect: true
  conditions:
  - '[STATUS] == 302'
  - '[CERTIFICATE_EXPIRATION] > 336h'
- name: 备用节点入口与证书 hk2connect
  group: 2. 代理入口与家宽通道
  url: https://hk2connect.example.com/
  interval: 2m
  client:
    ignore-redirect: true
  conditions:
  - '[STATUS] == 302'
  - '[CERTIFICATE_EXPIRATION] > 336h'
  alerts:
  - type: custom
- name: 备用节点 VLESS 端口 hk2connect 9445
  group: 2. 代理入口与家宽通道
  url: tcp://hk2connect.example.com:9445
  interval: 2m
  conditions:
  - '[CONNECTED] == true'
  alerts:
  - type: custom
- name: 快速告警示例
  group: 2. 代理入口与家宽通道
  url: http://127.0.0.1:18093/fast-probe.json
  interval: 5m
  alerts:
  - type: custom
    enabled: true
    failure-threshold: 2
    success-threshold: 1
    send-on-resolved: true
  conditions:
  - '[STATUS] == 200'
  - '[BODY].ok == true'
  - '[BODY].ip == 192.0.2.70'
- name: 存储节点与证书 (8443)
  group: 3. 存储节点与证书
  url: https://nas.example.internal:8443
  interval: 3m
  headers:
    User-Agent: Mozilla/5.0 HKG-VPS-Monitor
  client:
    ignore-redirect: true
  alerts:
  - type: custom
    enabled: true
    failure-threshold: 3
    success-threshold: 2
    send-on-resolved: true
  conditions:
  - '[STATUS] < 500'
  - '[CERTIFICATE_EXPIRATION] > 336h'
"""


class ConfigTests(unittest.TestCase):
    def test_template_repo_modes_and_no_set_x(self):
        self.assertEqual(DROP.read_text(encoding="utf-8"), DROP_TEXT)
        for path, mode in (
            (DROP, 0o644),
            (DEPLOY.with_name("gatus_orca_config.py"), 0o644),
            (DEPLOY, 0o755),
            (SETTER, 0o755),
            (Path(__file__), 0o644),
        ):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode, msg=str(path))
        for entrypoint in (DEPLOY, SETTER):
            subprocess.run(["bash", "-n", str(entrypoint)], check=True)
        setter_text = SETTER.read_text(encoding="utf-8")
        self.assertNotIn("set -x", setter_text)
        self.assertNotIn("xtrace", setter_text)

    def test_snapshot_lossless_quotes_and_dual_state_expansion(self):
        output = cfg.patch(BEFORE)
        self.assertEqual(cfg.patch(output), output)
        self.assertEqual(output.count("webhook-url: '${ORCA_ALERT_WEBHOOK_URL}'"), 1)
        self.assertEqual(output.count("enabled: ${ORCA_ALERT_ENABLED}\n"), 11)
        self.assertEqual(output.count("description: 站点监控告警\n"), 11)
        self.assertNotIn("'${ORCA_ALERT_ENABLED}'", output)
        self.assertNotIn('"${ORCA_ALERT_ENABLED}"', output)
        cfg.verify_patched(output)
        old, new = map(yaml.safe_load, (BEFORE, output))
        self.assertEqual(new["alerting"]["custom"], old["alerting"]["custom"])
        self.assertEqual(len(new["endpoints"]), 11)
        self.assertEqual(sum("alerts" in ep for ep in old["endpoints"]), 5)
        for key in ("web", "ui", "storage"):
            self.assertEqual(new[key], old[key])
        for prev, ep in zip(old["endpoints"], new["endpoints"]):
            alerts = ep.pop("alerts")
            self.assertEqual(alerts[:-1], prev.pop("alerts", []))
            self.assertEqual(ep, prev)
            self.assertEqual(alerts[-1]["type"], "n8n")
            limits = (2, 1) if "快速告警" in ep["name"] else (3, 2)
            self.assertEqual(tuple(alerts[-1][k] for k in ("failure-threshold", "success-threshold")), limits)
        for enabled, link in ((False, ""), (True, LINK)):
            expanded = output.replace(cfg.URL, link).replace(cfg.SWITCH, str(enabled).lower())
            data = yaml.safe_load(expanded)
            self.assertEqual(data["alerting"]["n8n"]["webhook-url"], link)
            for ep in data["endpoints"]:
                self.assertIs(ep["alerts"][-1]["enabled"], enabled)

    def test_invalid_baselines_duplicate_keys_and_repairable_n8n_duplicates(self):
        doc_dup = yaml.safe_load(BEFORE)
        doc_dup["endpoints"][-1]["name"] = doc_dup["endpoints"][0]["name"]
        doc_dup["endpoints"][-1]["group"] = doc_dup["endpoints"][0]["group"]
        doc_empty = yaml.safe_load(BEFORE)
        doc_empty["endpoints"] = []
        doc_dup_custom = yaml.safe_load(BEFORE)
        doc_dup_custom["endpoints"][1]["alerts"].append({"type": "custom"})
        doc_no_ws_custom = yaml.safe_load(BEFORE)
        for ep in doc_no_ws_custom["endpoints"]:
            if ep["name"] == cfg.FAST_PROBE:
                ep["alerts"] = []
        for label, bad in (
            ("duplicate-port", BEFORE.replace("port: 8082", "port: 8082\n  port: 8083")),
            ("missing-sendkey", BEFORE.replace("${SC_SENDKEY}", "dummy")),
            ("missing-dtok", BEFORE.replace("${DTOK}", "dummy")),
            ("blog-rt-drift", BEFORE.replace("< 8000", "< 6000")),
            ("fast-probe-threshold-drift", BEFORE.replace("failure-threshold: 2", "failure-threshold: 3")),
            ("duplicate-identity", yaml.safe_dump(doc_dup, allow_unicode=True, sort_keys=False)),
            ("empty-endpoints", yaml.safe_dump(doc_empty, allow_unicode=True, sort_keys=False)),
            ("duplicate-custom", yaml.safe_dump(doc_dup_custom, allow_unicode=True, sort_keys=False)),
            ("fast-probe-missing-custom", yaml.safe_dump(doc_no_ws_custom, allow_unicode=True, sort_keys=False)),
            ("empty-web", BEFORE.replace("address: 127.0.0.1\n  port: 8082", "{}")),
            ("cookie-secret", BEFORE.replace("User-Agent:", "Cookie: sample\n    User-Agent:", 1)),
            ("token-secret", BEFORE.replace("User-Agent:", "X-Auth-Token: sample\n    User-Agent:", 1)),
            ("auth-header-secret", BEFORE + "# Authorization: Bearer sample\n"),
            ("userinfo-secret", BEFORE + "password_url: https://u:p@example.org\n"),
        ):
            with self.subTest(case=label), self.assertRaises(cfg.InvalidConfig):
                cfg.patch(bad)
        doc = yaml.safe_load(BEFORE)
        doc["endpoints"][1]["alerts"][:0] = [{"type": "n8n", "enabled": False}] * 2
        out = yaml.safe_load(cfg.patch(yaml.safe_dump(doc, allow_unicode=True, sort_keys=False)))
        self.assertEqual([a["type"] for a in out["endpoints"][1]["alerts"]], ["n8n", "custom"])

        # 减少两个监控对象后仍保留原有告警。
        doc9 = yaml.safe_load(BEFORE)
        doc9["endpoints"] = [ep for ep in doc9["endpoints"] if "hk2connect" not in ep["name"]]
        self.assertEqual(len(doc9["endpoints"]), 9)
        before9 = yaml.safe_dump(doc9, allow_unicode=True, sort_keys=False)
        patched9 = cfg.patch(before9)
        cfg.verify(before9, patched9)
        cfg.verify_patched(patched9)
        self.assertEqual(patched9.count("enabled: ${ORCA_ALERT_ENABLED}\n"), 9)
        parsed9 = yaml.safe_load(patched9)
        self.assertEqual(sum(any(a["type"] == "custom" for a in ep["alerts"]) for ep in parsed9["endpoints"]), 3)

    def test_verify_rejects_drift_bad_quoting_and_int_bool_confusion(self):
        valid = cfg.patch(BEFORE)
        for label, bad in (
            ("port-drift", valid.replace("port: 8082", "port: 8083")),
            ("db-drift", valid.replace("data.db", "other.db")),
            ("interval-drift", valid.replace("2m", "4m", 1)),
            ("ua-drift", valid.replace("Mozilla/5.0", "Browser", 1)),
            ("desc-drift", valid.replace("站点监控告警", "其它告警", 1)),
            ("quoted-enabled", valid.replace(cfg.SWITCH, "'" + cfg.SWITCH + "'", 1)),
            ("unquoted-webhook-url", valid.replace("'" + cfg.URL + "'", cfg.URL)),
            ("placeholder-drift", valid.replace("故障告警", "故障", 1)),
            ("bool-as-int", valid.replace("enabled: true", "enabled: 1", 1)),
            ("custom-turned-n8n", valid.replace("type: custom", "type: n8n", 1)),
            ("n8n-default-bool-int", valid.replace("send-on-resolved: true", "send-on-resolved: 1", 1)),
        ):
            with self.subTest(case=label), self.assertRaises(cfg.InvalidConfig):
                cfg.verify(BEFORE, bad)

    def test_staged_config_handles_special_chars_in_path_safely(self):
        valid = cfg.patch(BEFORE)
        tricky_db = "/tmp/gatus #1 stage: dir/data.db"
        staged = cfg.build_staged_config(valid, 18996, tricky_db)
        parsed = yaml.safe_load(
            staged.replace(cfg.URL, "").replace(cfg.SWITCH, "false").replace("${SC_SENDKEY}", "x").replace("${DTOK}", "y")
        )
        self.assertEqual(parsed["web"]["port"], 18996)
        self.assertEqual(parsed["storage"]["path"], tricky_db)
        self.assertEqual(parsed["alerting"]["n8n"]["webhook-url"], "")
        for bad_port, bad_db in ((8082, "/tmp/x/data.db"), (80, "/tmp/x/data.db"), (18996, "/var/lib/gatus/data.db")):
            with self.assertRaises(cfg.InvalidConfig):
                cfg.build_staged_config(valid, bad_port, bad_db)

    def test_cli_modes_permissions_and_clean_error_output(self):
        with tempfile.TemporaryDirectory() as folder:
            baseline = Path(folder) / "original.yaml"
            output = Path(folder) / "patched.yaml"
            staged = Path(folder) / "staged.yaml"
            baseline.write_text(BEFORE, encoding="utf-8")
            cli = [sys.executable, "-B", cfg.__file__]

            subprocess.run(cli + ["--input", str(baseline), "--output", str(output)], check=True)
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o644)
            subprocess.run(cli + ["--input", str(output), "--verify"], check=True)
            subprocess.run(cli + ["--input", str(output), "--before", str(baseline), "--verify"], check=True)

            raw = output.read_bytes()
            output.chmod(0o600)
            subprocess.run(cli + ["--input", str(output), "--in-place"], check=True)
            self.assertEqual(output.read_bytes(), raw)
            self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o600)
            self.assertEqual(baseline.read_text(encoding="utf-8"), BEFORE)

            subprocess.run(
                cli + ["--input", str(output), "--output", str(staged), "--stage-port", "18996", "--stage-db", "/tmp/a #b/d.db"],
                check=True,
            )
            self.assertEqual(stat.S_IMODE(staged.stat().st_mode), 0o600)
            self.assertEqual(yaml.safe_load(staged.read_text(encoding="utf-8"))["storage"]["path"], "/tmp/a #b/d.db")

            bad_yaml = Path(folder) / "broken.yaml"
            bad_yaml.write_text("web: [\n  " + MARKER + "\n", encoding="utf-8")
            broken = subprocess.run(cli + ["--input", str(bad_yaml), "--verify"], capture_output=True, text=True)
            self.assertNotEqual(broken.returncode, 0)
            self.assertNotIn(MARKER, broken.stdout + broken.stderr)
            self.assertNotIn("Traceback", broken.stdout + broken.stderr)

            missing = subprocess.run(cli + ["--input", str(Path(folder) / "nope.yaml"), "--verify"], capture_output=True, text=True)
            self.assertNotEqual(missing.returncode, 0)
            self.assertNotIn("Traceback", missing.stdout + missing.stderr)


# Mock SSH 保持真实远端 Python 源码逐字执行，仅替换系统绝对路径、root 属主、Linux 工具与网络命名空间。
FAKE_SSH = r"""
import json, os, pathlib, shlex, stat, subprocess, sys, types
from unittest.mock import patch
import yaml

LocalPath = type(pathlib.Path())
base = LocalPath(os.environ["TEST_REMOTE"])
events = base / "events"
etc = base / "etc/gatus"
fault = (base / "fault").read_text() if (base / "fault").exists() else ""
with (base / "argv").open("a") as handle:
    handle.write(json.dumps(sys.argv[1:]) + "\n")
if any("sample-only-private-marker" in value for value in os.environ.values()):
    sys.exit("链接进入了外部进程环境")
if fault == "direct255" and not any(arg.startswith("ProxyCommand=") for arg in sys.argv):
    sys.exit(255)
if fault == "exit23":
    sys.exit(23)
cmd = shlex.split(sys.argv[-1])
assert sys.argv[-2] == "root@192.0.2.10" and cmd[:3] == ["python3", "-B", "-c"]
source, action = cmd[3:]
sys.argv = ["-c", action]
if fault == "replace-input" and action == "enable":
    sys.stdin = (base / "bad-input").open("rb")

def path(*parts):
    p = LocalPath(*parts)
    if any(str(p) == prefix or str(p).startswith(prefix + "/") for prefix in
           ("/etc/gatus", "/etc/systemd", "/usr/local/bin/gatus", "/root/backup-gatus-orca-webhook", "/root")):
        return base / str(p).lstrip("/")
    return p

old_lstat = LocalPath.lstat
def lstat(p):
    st = old_lstat(p)
    return types.SimpleNamespace(st_mode=st.st_mode, st_uid=0, st_gid=0)

real_run = subprocess.run
def run(args, **kw):
    args = list(map(str, args))
    with events.open("a") as f:
        f.write(json.dumps(args) + "\n")
    if args[0] == "ip":
        result = json.dumps([{"addr_info": [{"local": "192.0.2.10" if fault != "wrong-ip" else "127.0.0.1"}]}])
    elif args[0] == "sha256sum":
        assert args[1:] in (["--status", "-c", "SHA256SUMS"], [str(etc / "gatus.env")])
        return real_run(args, **kw)
    elif args[:2] == ["systemctl", "restart"]:
        number = int((base/"restarted").read_text())+1 if (base/"restarted").exists() else 1
        (base / "restarted").write_text(str(number))
        if fault == "restart" or fault == "restart-once" and number == 1:
            raise subprocess.CalledProcessError(1, args)
        result = ""
    elif args[0] == "systemctl":
        result = {"show": "running" if "--property=SystemState" in args else "active" if "ActiveState" in args else "1" * 32,
                  "is-active": "active", "daemon-reload": ""}[args[1]]
    elif args[0] == "curl":
        assert args[-1].split("?")[0] == "http://127.0.0.1:8082/api/v1/endpoints/statuses"
        rows = [{"group": e["group"], "name": e["name"], "results": [{"success": True}]}
                for e in yaml.safe_load((etc / "config.yaml").read_bytes())["endpoints"]]
        if fault == "all-unhealthy" or (fault == "unhealthy-once" and (base/"restarted").read_text() == "1"):
            for row in rows:
                row["results"] = [{"success": False}]
        if fault == "empty-results":
            rows[-1]["results"] = []
        if fault == "partial-outage":
            for row in rows:
                if "hk2connect" in row["name"]:
                    row["results"] = [{"success": False}]
        if fault == "duplicate-result":
            rows[-1] = rows[0]
        result = json.dumps(rows)
    elif args[0] == "journalctl":
        assert "_SYSTEMD_INVOCATION_ID=" + "1" * 32 in args
        ep_count = len(yaml.safe_load((etc / "config.yaml").read_bytes())["endpoints"])
        orca_ok = False
        if (etc / "orca-webhook.env").is_file() and (base / "etc/systemd/system/gatus.service.d/10-orca-webhook.conf").is_file():
            txt = (etc / "orca-webhook.env").read_text()
            orca_ok = ("ORCA_ALERT_ENABLED=true" in txt and "ORCA_ALERT_WEBHOOK_URL='https://" in txt)
        result = f"[config.ValidateEndpointsConfig] Validated {ep_count} endpoints\n"
        result += ("[config.ValidateAlertingConfig] configuredProviders=[custom n8n]; ignoredProviders=[]"
                   if orca_ok and fault != "wrong-providers" else
                   "[config.ValidateAlertingConfig] configuredProviders=[custom]; ignoredProviders=[n8n]")
    else:
        raise AssertionError("未知模拟命令: " + str(args))
    return subprocess.CompletedProcess(args, 0, result.encode())

old_popen = subprocess.Popen
def popen(args, **kw):
    if args[0] == "unshare":
        assert args[:5] == ["unshare", "--net", "--", "sh", "-ec"]
        assert "ip link set lo up" in args[5] and kw["start_new_session"]
        assert str(kw["cwd"]).startswith(os.environ["TMPDIR"])
        if fault == "concurrent-edit":
            cfg_path = etc / "config.yaml"
            cfg_path.write_text(cfg_path.read_text().replace("业务级拨测与证书看门狗", "并发修改标题"))
        if fault == "unshare-denied":
            return old_popen(["sh", "-c", "echo 'unshare: unshare failed: Operation not permitted' >&2; exit 1"], **kw)
        return old_popen([args[-1]], **kw)
    return old_popen(args, **kw)

old_replace = os.replace
def replace(src, dst):
    assert LocalPath(src).parent == LocalPath(dst).parent
    if LocalPath(dst).name == "orca-webhook.env":
        assert os.stat(src).st_mode & 0o777 == 0o600
        if fault == "write-fails":
            raise OSError("simulated replace failure")
    result = old_replace(src, dst)
    if fault == "dir-sync-once" and LocalPath(dst) == etc / "config.yaml" and not (base / "failed-sync").exists():
        (base/"needs-sync").touch()
    return result

real_fsync = os.fsync
def fsync(fd):
    if (base/"needs-sync").exists() and stat.S_ISDIR(os.fstat(fd).st_mode):
        (base/"needs-sync").unlink()
        (base/"failed-sync").touch()
        raise OSError("simulated directory flush failure")
    return real_fsync(fd)

with patch("pathlib.Path", path), patch.object(LocalPath, "lstat", lstat), \
        patch("subprocess.run", run), patch("subprocess.Popen", popen), patch("os.replace", replace), patch("os.fsync", fsync):
    if fault in ("all-unhealthy", "empty-results", "duplicate-result", "wrong-providers", "unhealthy-once"):
        import itertools, time
        advance = itertools.count(start=1000, step=40).__next__
        real_clock = time.monotonic
        time.monotonic = lambda: (real_clock() if fault == "unhealthy-once" and not (base/"restarted").exists() else advance())
    elif fault == "partial-outage":
        import itertools, time
        time.monotonic = itertools.count(start=1000, step=6).__next__
    exec(compile(source, "<remote>", "exec"), {"__name__": "__main__"})
"""


class ScriptTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.remote = self.base / "remote"
        self.etc = self.remote / "etc/gatus"
        self.etc.mkdir(parents=True)
        self.unit = self.remote / "etc/systemd/system/gatus.service"
        self.unit.parent.mkdir(parents=True)
        self.unit.write_text("[Service]\nEnvironmentFile=/etc/gatus/gatus.env\nExecStart=/usr/local/bin/gatus\n")
        self.drop = self.unit.parent / "gatus.service.d/10-orca-webhook.conf"
        self.config = self.etc / "config.yaml"
        self.config.write_text(BEFORE, encoding="utf-8")
        self.old_env = self.etc / "gatus.env"
        self.old_env.write_text("SC_SENDKEY=offline-fixture\nDTOK=offline-digest-fixture\n", encoding="utf-8")
        self.old_env.chmod(0o600)
        self.env_stat = self.old_env.stat()
        self.env_digest = hashlib.sha256(self.old_env.read_bytes()).digest()
        self.channel = self.etc / "orca-webhook.env"
        self.remote_backup = self.remote / "root/backup-gatus-orca-webhook"
        self.remote_backup.parent.mkdir()
        self.backup = self.base / "owner backup"
        ssh_py = self.base / "mock_ssh.py"
        ssh_py.write_text(FAKE_SSH, encoding="utf-8")
        ssh = self.base / "mock ssh"
        ssh.write_text(
            "#!/bin/sh\nexec " + shlex.quote(sys.executable) + " -B " + shlex.quote(str(ssh_py)) + ' "$@"\n',
            encoding="utf-8",
        )
        ssh.chmod(0o755)
        self.clip = self.base / "clipboard"
        self.clip.write_text("#!/bin/sh\ncat \"$TEST_CLIPBOARD\"\n", encoding="utf-8")
        self.clip.chmod(0o755)
        tmp = self.base / "temp #1 dir"
        tmp.mkdir()
        self.env = dict(
            os.environ,
            TEST_REMOTE=str(self.remote),
            GATUS_ORCA_SSH_BIN=str(ssh),
            GATUS_ORCA_PYTHON=sys.executable,
            GATUS_ORCA_KEY_DIR=str(self.base / "keys with spaces"),
            GATUS_ORCA_LOCAL_BACKUP=str(self.backup),
            GATUS_ORCA_PBPASTE_BIN=str(self.clip),
            TEST_CLIPBOARD=str(self.base / "clipboard-data"),
            TMPDIR=str(tmp),
            PYTHONDONTWRITEBYTECODE="1",
        )
        binary_py = self.base / "fake_gatus.py"
        binary_py.write_text(
            "import sys\nsys.path.insert(0, " + repr(str(Path(yaml.__file__).resolve().parents[1])) + ")\n"
            "import os, pathlib, time, yaml\n"
            "base = pathlib.Path(" + repr(str(self.remote)) + ")\n"
            "conf = pathlib.Path(os.environ['GATUS_CONFIG_PATH'])\n"
            "text = conf.read_text(encoding='utf-8')\n"
            "doc = yaml.safe_load(os.path.expandvars(text))\n"
            "assert doc['web'] == {'address':'127.0.0.1','port':18996}\n"
            "assert doc['storage']['path'] == str(conf.parent/'data.db')\n"
            "assert os.environ['DTOK'] == os.environ['SC_SENDKEY'] == 'stage-only'\n"
            "assert doc['alerting']['n8n']['webhook-url'] == ''\n"
            "ep_count = len(doc['endpoints'])\n"
            "assert ep_count >= 1 and all(ep['alerts'][-1]['enabled'] is False for ep in doc['endpoints'])\n"
            "(base/'trial').write_text(str(conf.parent))\n"
            "if (base/'fault').exists() and (base/'fault').read_text()=='trial':\n"
            "    print('simulated gatus startup failure', flush=True)\n"
            "    raise SystemExit(1)\n"
            "print(f'configuredProviders=[custom]\\nValidated {ep_count} endpoints\\nListening on 127.0.0.1:18996', flush=True)\n"
            "time.sleep(20)\n",
            encoding="utf-8",
        )
        binary = self.remote / "usr/local/bin/gatus"
        binary.parent.mkdir(parents=True)
        binary.write_text(
            "#!/bin/sh\nexec " + shlex.quote(sys.executable) + " -B " + shlex.quote(str(binary_py)) + ' "$@"\n',
            encoding="utf-8",
        )
        binary.chmod(0o755)

    def invoke(self, script, *args, data=b"", ok=True, env=None):
        p = subprocess.run(
            [str(script), *args],
            input=data,
            env=env or self.env,
            capture_output=True,
            start_new_session=True,
            timeout=25,
        )
        output = (p.stdout + p.stderr).decode("utf-8", errors="replace")
        self.assertNotIn(MARKER, output)
        self.assertNotIn(LINK, output)
        argv = self.remote / "argv"
        if argv.exists():
            self.assertNotIn(MARKER, argv.read_text(encoding="utf-8"))
        self.assertEqual(p.returncode == 0, ok, msg=output)
        return output

    def fault(self, name):
        (self.remote / "fault").write_text(name, encoding="utf-8")

    def installed(self):
        self.config.write_text(cfg.patch(BEFORE), encoding="utf-8")
        self.drop.parent.mkdir(parents=True, exist_ok=True)
        self.drop.write_text(DROP_TEXT, encoding="utf-8")
        self.drop.chmod(0o644)

    def original_intact(self):
        self.assertEqual(hashlib.sha256(self.old_env.read_bytes()).digest(), self.env_digest)
        st = self.old_env.stat()
        self.assertEqual(
            (st.st_ino, st.st_mtime_ns, st.st_mode),
            (self.env_stat.st_ino, self.env_stat.st_mtime_ns, self.env_stat.st_mode),
        )

    def test_help_dry_plans_and_unknown_args_no_contact(self):
        self.assertIn("剪贴板", self.invoke(SETTER, "-h"))
        self.assertIn("预览", self.invoke(DEPLOY, "--dry-run"))
        self.assertIn("回滚", self.invoke(DEPLOY, "--rollback", "--dry-run"))
        self.assertIn("用法", self.invoke(DEPLOY, "--help"))
        for script, args in (
            (DEPLOY, ("--rollback",)),
            (DEPLOY, ("--dry-run", "--apply")),
            (DEPLOY, ("--help", "--apply")),
            (SETTER, (LINK,)),
            (SETTER, ("--status", "--stdin")),
            (SETTER, ("--disable", "--stdin")),
            (SETTER, ("--help", LINK)),
            (SETTER, ("--stdin", "--stdin")),
        ):
            self.invoke(script, *args, ok=False)
        self.assertFalse((self.remote / "argv").exists())
        self.assertFalse(self.backup.exists())
        self.assertEqual(list(Path(self.env["TMPDIR"]).iterdir()), [])

    def test_url_validation_matrix_ssrf_and_port_redaction(self):
        valid_cases = (
            ("hooks.example.org", "https://hooks.example.org/..."),
            ("hooks.example.org:8443", "https://hooks.example.org:8443/..."),
            ("123.example.com", "https://123.example.com/..."),
            ("hooks.xn--fiqs8s", "https://hooks.xn--fiqs8s/..."),
        )
        for host, expected_preview in valid_cases:
            with self.subTest(valid_host=host):
                out = self.invoke(
                    SETTER,
                    "--dry-run",
                    "--stdin",
                    data=(" \t https://" + host + "/" + MARKER + ":a?b=2%20c#frag \r\n").encode(),
                )
                self.assertIn(expected_preview, out)

        bad = [
            "",
            "   \t\r\n  ",
            "http://example.org/" + MARKER,
            "ftp://example.org/" + MARKER,
            "javascript:alert(1)",
            "https:///path/" + MARKER,
            "https://@example.org/" + MARKER,
            "https://user@example.org/" + MARKER,
            "https://u:p@example.org/" + MARKER,
            "https://example.org:/" + MARKER,
            "https://example.org:0/" + MARKER,
            "https://example.org:65536/" + MARKER,
            "https://example.org:bad/" + MARKER,
            LINK + "\nnext",
            LINK + "\rnext",
            "https://example.org/a b/" + MARKER,
            "https://example.org/a\tb/" + MARKER,
            "https://example.org/a\x00b/" + MARKER,
            "https://example.org/a\x1fb/" + MARKER,
            "https://example.org/a\x7fb/" + MARKER,
            "https://example.org/中文/" + MARKER,
            "https://example.org/" + "x" * 2048,
            "https://example.org/%zz/" + MARKER,
            "https://example.org/%2/" + MARKER,
        ]
        bad += [
            "https://" + host + "/" + MARKER
            for host in (
                "localhost",
                "localhost.",
                "a.localhost",
                "localhost.localdomain",
                "foo.localdomain",
                "box",
                "intranet",
                "a.local",
                "a.internal",
                "home.arpa",
                "a.home.arpa",
                "hooks.example.org.",
                ".example.org",
                "evil.a",
                "evil.1a",
                "evil.0x7f",
                "evil.0x7fg",
                "x.123",
                "127.0.0.1",
                "10.0.0.1",
                "192.168.0.1",
                "172.16.0.1",
                "169.254.1.2",
                "100.64.0.1",
                "198.18.0.1",
                "0.0.0.0",
                "224.0.0.1",
                "240.0.0.1",
                "255.255.255.255",
                "192.0.2.1",
                "[192.0.2.20]",
                "[::]",
                "[::1]",
                "[fe80::1]",
                "[fc00::1]",
                "[fd00::1]",
                "[ff02::1]",
                "[2001:db8::1]",
                "[::ffff:127.0.0.1]",
                "[::ffff:10.2.0.1]",
                "[::ffff:192.0.2.22]",
                "[2002:7f00:1::1]",
                "[2002:0a00:0001::1]",
                "[2002:c0a8:0101::1]",
                "[2001:0000:c000:0201:8000:1234:ffff:ffff]",
                "0x7f000001",
                "0177.0.0.1",
                "2130706433",
                "127.1",
                "0x7f.0x01",
                "a..com",
                "-abc.com",
                "a-.example.org",
                "foo_b.example.org",
                "a" * 64 + ".com",
                "[::1]extra",
                "[2001:db8::10%25lo]",
                "[2001:db8::10]bad",
            )
        ]
        bad += ["https://hooks.example.org/" + c + MARKER for c in "'\"\\\x60$;<>{}^|"]
        for link in bad:
            with self.subTest(value=link.replace(MARKER, "sample")[:60]):
                self.invoke(SETTER, "--stdin", "--dry-run", data=link.encode(), ok=False)
        self.assertFalse((self.remote / "argv").exists())

    def test_clipboard_fallback_and_non_tty_never_hangs_on_controlling_pty(self):
        clipboard = Path(self.env["TEST_CLIPBOARD"])
        clipboard.write_text("\n " + LINK + " \r\n", encoding="utf-8")
        self.assertIn("https://hooks.example.org/...", self.invoke(SETTER, "--dry-run"))
        clipboard.write_text("bad " + MARKER, encoding="utf-8")
        self.assertIn("剪贴板", self.invoke(SETTER, "--dry-run", ok=False))
        self.assertIn("预览", self.invoke(SETTER, "--stdin", "--dry-run", data=LINK.encode()))
        clipboard.write_text("", encoding="utf-8")
        self.invoke(SETTER, "--dry-run", ok=False)
        self.invoke(SETTER, "--dry-run", ok=False, env=dict(self.env, GATUS_ORCA_PBPASTE_BIN="/missing/pbpaste"))

        # 互审回归：存在控制终端但 stdin 重定向到 /dev/null 时绝不抢占 /dev/tty 挂死。
        pid, fd = pty.fork()
        if pid == 0:
            devnull = os.open(os.devnull, os.O_RDONLY)
            os.dup2(devnull, 0)
            os.close(devnull)
            os.execve(str(SETTER), [str(SETTER), "--dry-run"], self.env)
        try:
            output = b""
            wpid, status = 0, 0
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if select.select([fd], [], [], 0.2)[0]:
                    try:
                        chunk = os.read(fd, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    output += chunk
                wpid, status = os.waitpid(pid, os.WNOHANG)
                if wpid == pid:
                    break
            if wpid == 0:
                end_wait = time.monotonic() + 2
                while time.monotonic() < end_wait:
                    wpid, status = os.waitpid(pid, os.WNOHANG)
                    if wpid == pid:
                        break
                    time.sleep(0.05)
            if wpid == 0:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
                self.fail("stdin=/dev/null 在控制终端内挂死")
            self.assertEqual(os.waitstatus_to_exitcode(status), 1)
            self.assertIn("非交互", output.decode("utf-8", errors="replace"))
        finally:
            os.close(fd)

    def test_hidden_prompt_and_interrupt_restore_terminal(self):
        clipboard = Path(self.env["TEST_CLIPBOARD"])
        clipboard.write_text("not-a-url", encoding="utf-8")
        for interrupt in (False, True):
            master, slave = pty.openpty()
            before = termios.tcgetattr(slave)
            p = subprocess.Popen([str(SETTER), "--dry-run"], stdin=slave, stdout=slave, stderr=slave, env=self.env)
            try:
                output = b""
                until = time.monotonic() + 5
                while "输入不可见".encode() not in output and time.monotonic() < until:
                    if select.select([master], [], [], 0.2)[0]:
                        output += os.read(master, 4096)
                self.assertIn("输入不可见".encode(), output)
                while termios.tcgetattr(slave)[3] & termios.ECHO and time.monotonic() < until:
                    time.sleep(0.01)
                self.assertFalse(termios.tcgetattr(slave)[3] & termios.ECHO)
                if interrupt:
                    p.send_signal(signal.SIGINT)
                else:
                    os.write(master, LINK.encode() + b"\n")
                self.assertEqual(p.wait(timeout=5), 130 if interrupt else 0)
                while select.select([master], [], [], 0.05)[0]:
                    output += os.read(master, 4096)
                self.assertNotIn(MARKER.encode(), output)
                self.assertEqual(termios.tcgetattr(slave), before)
            finally:
                if p.poll() is None:
                    p.kill()
                    p.wait()
                os.close(master)
                os.close(slave)

    def test_enable_repeat_status_channel_edge_cases_disable_and_zero_leak(self):
        self.invoke(SETTER, "--stdin", data=LINK.encode(), ok=False)
        self.assertFalse(self.channel.exists())

        # 互审回归：drop-in 清空或仅 10/11 端点配置 n8n 时，必须在落盘前拦截。
        self.installed()
        self.drop.write_text("", encoding="utf-8")
        self.invoke(SETTER, "--stdin", data=LINK.encode(), ok=False)
        self.assertFalse(self.channel.exists())

        self.installed()
        partial_doc = yaml.safe_load(self.config.read_text(encoding="utf-8"))
        partial_doc["endpoints"][0]["alerts"] = []
        self.config.write_text(yaml.safe_dump(partial_doc, allow_unicode=True, sort_keys=False), encoding="utf-8")
        self.invoke(SETTER, "--stdin", data=LINK.encode(), ok=False)
        self.assertFalse(self.channel.exists())

        self.installed()
        before = self.config.read_bytes()
        self.assertIn("已关", self.invoke(SETTER, "--status"))

        # 互审回归：父环境预先 export 同名 url/entered 变量绝不能污染后续子进程环境。
        inherited = dict(self.env, url="", entered="", ORCA_ALERT_WEBHOOK_URL="")
        for link in (LINK, LINK, LINK.replace("?a=1", "?a=2")):
            out = self.invoke(SETTER, "--stdin", data=link.encode(), env=inherited)
            self.assertIn("健康 11/11，configuredProviders=[custom n8n]", out)
            self.assertEqual(
                self.channel.read_text(encoding="utf-8"),
                "ORCA_ALERT_ENABLED=true\nORCA_ALERT_WEBHOOK_URL='" + link + "'\n",
            )
            self.assertEqual(stat.S_IMODE(self.channel.stat().st_mode), 0o600)

        # 互审回归：channel_flag 必须处理注释/倒序且不把缺 URL 的文件误报为“已开”。
        events = self.remote / "events"
        previous = events.read_text(encoding="utf-8")
        status = self.invoke(SETTER, "--status")
        self.assertIn("0600 root:root", status)
        self.assertIn("已开", status)
        self.assertNotIn("restart", events.read_text(encoding="utf-8")[len(previous):])

        self.channel.write_text("# comment\nORCA_ALERT_WEBHOOK_URL='" + LINK + "'\nORCA_ALERT_ENABLED=true\n", encoding="utf-8")
        self.assertIn("已开", self.invoke(SETTER, "--status"))

        self.channel.write_text("ORCA_ALERT_ENABLED=true\n", encoding="utf-8")
        missing_url_status = self.invoke(SETTER, "--status")
        self.assertIn("缺少有效地址", missing_url_status)
        self.assertIn("未知", missing_url_status)

        for _ in range(2):
            self.assertIn("configuredProviders=[custom]", self.invoke(SETTER, "--disable"))
            self.assertFalse(self.channel.exists())
        self.assertEqual(self.config.read_bytes(), before)
        self.original_intact()
        for line in (self.remote / "argv").read_text(encoding="utf-8").splitlines():
            args = json.loads(line)
            for arg in (
                "-T",
                "-F",
                "/dev/null",
                "-p",
                "22",
                "BatchMode=yes",
                "StrictHostKeyChecking=yes",
                "IdentitiesOnly=yes",
                "ConnectTimeout=12",
                "GlobalKnownHostsFile=/dev/null",
                "UpdateHostKeys=no",
                "UserKnownHostsFile=" + self.env["GATUS_ORCA_KEY_DIR"] + "/known_hosts",
                self.env["GATUS_ORCA_KEY_DIR"] + "/id_ed25519",
            ):
                self.assertIn(arg, args)

    def test_remote_validation_refuses_tampered_stdin_and_atomic_failure(self):
        self.installed()
        self.fault("replace-input")
        (self.remote / "bad-input").write_text("https://127.0.0.1/" + MARKER, encoding="utf-8")
        self.invoke(SETTER, "--stdin", data=LINK.encode(), ok=False)
        self.assertFalse(self.channel.exists())
        self.fault("")
        self.invoke(SETTER, "--stdin", data=LINK.encode())
        old = self.channel.read_bytes()
        self.fault("write-fails")
        self.invoke(SETTER, "--stdin", data=(LINK + "2").encode(), ok=False)
        self.assertEqual(self.channel.read_bytes(), old)
        self.assertEqual(list(self.etc.glob(".gatus-*")), [])
        self.original_intact()

    def test_deploy_repeat_second_machine_and_rollback_resilience(self):
        self.assertIn("11/11", self.invoke(DEPLOY, "--apply"))
        self.assertEqual(self.config.read_text(encoding="utf-8"), cfg.patch(BEFORE))
        self.assertEqual(self.drop.read_text(encoding="utf-8"), DROP_TEXT)
        self.assertEqual(stat.S_IMODE(self.drop.stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(self.config.stat().st_mode), 0o644)
        self.assertFalse(Path((self.remote / "trial").read_text(encoding="utf-8")).exists())
        files = {}
        for folder in (self.backup, self.remote_backup):
            self.assertEqual((folder / "config.yaml.before").read_bytes(), BEFORE.encode("utf-8"))
            self.assertEqual(stat.S_IMODE(folder.stat().st_mode), 0o700)
            for path in folder.iterdir():
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                files[path] = (path.read_bytes(), path.stat().st_ino)
        self.assertEqual(
            (self.remote_backup / "gatus.env.meta").read_text(encoding="utf-8"),
            "600 root:root " + self.env_digest.hex() + "\n",
        )
        self.assertEqual((self.remote_backup / "gatus.service.before").read_bytes(), self.unit.read_bytes())

        # 互审回归：更换维护机（空本机备份目录）再次部署，必须从远端同步真正的改前基线而非已上线配置。
        second_local = self.base / "second-machine-backup"
        self.invoke(DEPLOY, "--apply", env=dict(self.env, GATUS_ORCA_LOCAL_BACKUP=str(second_local)))
        self.assertEqual((second_local / "config.yaml.before").read_bytes(), BEFORE.encode("utf-8"))
        self.assertEqual(stat.S_IMODE(second_local.stat().st_mode), 0o700)

        self.invoke(SETTER, "--stdin", data=LINK.encode())
        credential = self.channel.stat()
        self.assertIn("configuredProviders=[custom n8n]", self.invoke(DEPLOY, "--apply"))
        self.assertEqual(self.channel.stat().st_ino, credential.st_ino)

        # 互审回归：日后轮换 gatus.env、调整 gatus.service 或 drop-in 漂移后，--rollback --apply 仍必须可靠回滚。
        self.old_env.write_text("SC_SENDKEY=rotated-fixture\nDTOK=rotated-digest\n", encoding="utf-8")
        self.old_env.chmod(0o600)
        rotated_digest = hashlib.sha256(self.old_env.read_bytes()).digest()
        self.unit.write_text(self.unit.read_text(encoding="utf-8") + "MemoryMax=96M\n", encoding="utf-8")
        self.drop.write_text("[Service]\n# drifted\n", encoding="utf-8")

        for _ in range(2):
            self.assertIn("11/11", self.invoke(DEPLOY, "--rollback", "--apply"))
            self.assertEqual(self.config.read_bytes(), BEFORE.encode("utf-8"))
            self.assertFalse(self.drop.parent.exists())
            self.assertEqual(self.channel.stat().st_mtime_ns, credential.st_mtime_ns)
            self.assertEqual(hashlib.sha256(self.old_env.read_bytes()).digest(), rotated_digest)

        # 互审回归：回滚保留了 orca-webhook.env 后再执行 --apply，应给清晰 --disable 引导。
        reapply_out = self.invoke(DEPLOY, "--apply", ok=False)
        self.assertIn("--disable", reapply_out)
        self.assertEqual(files, {p: (p.read_bytes(), p.stat().st_ino) for p in files})

    def test_integrity_concurrent_edit_unshare_failure_and_bad_manifest(self):
        self.fault("wrong-ip")
        self.invoke(DEPLOY, "--apply", ok=False)
        self.assertFalse(self.remote_backup.exists())

        self.fault("trial")
        out = self.invoke(DEPLOY, "--apply", ok=False)
        self.assertIn("simulated gatus startup failure", out)
        self.assertFalse(self.drop.exists())
        self.assertEqual(self.config.read_text(encoding="utf-8"), BEFORE)
        self.assertFalse(Path((self.remote / "trial").read_text(encoding="utf-8")).exists())

        self.fault("unshare-denied")
        out = self.invoke(DEPLOY, "--apply", ok=False)
        self.assertIn("Operation not permitted", out)
        self.assertFalse(self.drop.exists())
        self.assertEqual(self.config.read_text(encoding="utf-8"), BEFORE)

        # 互审回归：预演期间另一维护者修改了现用 config.yaml，部署必须在切换前中止且不覆盖他人改动。
        self.fault("concurrent-edit")
        self.invoke(DEPLOY, "--apply", ok=False)
        self.assertIn("并发修改标题", self.config.read_text(encoding="utf-8"))
        self.assertFalse(self.drop.exists())
        self.config.write_text(BEFORE, encoding="utf-8")

        self.fault("")
        before = self.backup / "config.yaml.before"
        before.write_text("损坏", encoding="utf-8")
        self.invoke(DEPLOY, "--apply", ok=False)
        self.assertEqual(before.read_text(encoding="utf-8"), "损坏")
        before.write_text(BEFORE, encoding="utf-8")
        self.invoke(DEPLOY, "--apply")

        # 互审回归：远端 SHA256SUMS 删除成员行时回滚必须拒绝。
        sums = (self.remote_backup / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
        (self.remote_backup / "SHA256SUMS").write_text("\n".join(sums[:-1]) + "\n", encoding="utf-8")
        self.invoke(DEPLOY, "--rollback", "--apply", ok=False)
        self.assertEqual(self.config.read_text(encoding="utf-8"), cfg.patch(BEFORE))
        self.assertTrue(self.drop.exists())
        self.original_intact()

    def test_activation_failure_restores_exact_files_and_proves_health(self):
        for failure in ("restart-once", "unhealthy-once", "dir-sync-once"):
            self.fault(failure)
            original = self.config.read_bytes()
            (self.remote/"restarted").unlink(missing_ok=True)
            with self.subTest(action="deploy", failure=failure):
                message = self.invoke(DEPLOY, "--apply", ok=False)
                self.assertIn("已恢复并复核", message)
                self.assertEqual(self.config.read_bytes(), original)
                self.assertFalse(self.drop.exists())
                self.assertEqual((self.remote/"restarted").read_text(), "1" if failure == "dir-sync-once" else "2")
                self.assertEqual(list(self.etc.glob(".activation-*")), [])
        self.installed()
        self.fault("")
        self.invoke(SETTER, "--stdin", data=LINK.encode())
        before = [(p, p.read_bytes(), p.stat().st_mode) for p in (self.channel, self.drop, self.config)]
        for failure in ("restart-once", "unhealthy-once", "restart"):
            (self.remote/"restarted").unlink(missing_ok=True)
            self.fault(failure)
            with self.subTest(action="disable", failure=failure):
                message = self.invoke(SETTER, "--disable", ok=False)
                for path, data, mode in before:
                    self.assertEqual((path.read_bytes(), path.stat().st_mode), (data, mode))
                if failure == "restart":
                    self.assertIn("人工接管", message)
                    receipt, = self.etc.glob(".activation-*")
                    self.assertEqual(receipt.stat().st_mode & 0o777, 0o700)
                    for path in receipt.iterdir(): self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                else:
                    self.assertIn("已恢复并复核", message)
                    self.assertEqual(list(self.etc.glob(".activation-*")), [])
        self.original_intact()

    def test_restart_failure_false_green_and_bad_env_mode_on_disable(self):
        self.fault("restart")
        self.assertIn("--rollback --apply", self.invoke(DEPLOY, "--apply", ok=False))
        self.fault("")
        self.invoke(DEPLOY, "--rollback", "--apply")
        self.installed()
        for fault in ("wrong-providers", "all-unhealthy", "empty-results", "duplicate-result"):
            self.fault(fault)
            self.invoke(SETTER, "--stdin", data=LINK.encode(), ok=False)
        # 外部节点故障和告警配置异常应分别报告。
        self.fault("partial-outage")
        partial_out = self.invoke(SETTER, "--stdin", data=LINK.encode())
        self.assertIn("健康 9/11（外部异常：", partial_out)
        self.assertIn("hk2connect", partial_out)
        self.assertIn("configuredProviders=[custom n8n]", partial_out)

        # 实机回归：9 端点配置下注入、状态查询与停用全流程必须正常通过。
        self.fault("")
        doc9 = yaml.safe_load(BEFORE)
        doc9["endpoints"] = [ep for ep in doc9["endpoints"] if "hk2connect" not in ep["name"]]
        self.config.write_text(cfg.patch(yaml.safe_dump(doc9, allow_unicode=True, sort_keys=False)), encoding="utf-8")
        out9 = self.invoke(SETTER, "--stdin", data=LINK.encode())
        self.assertIn("健康 9/9，configuredProviders=[custom n8n]", out9)
        self.assertIn("健康 9/9", self.invoke(SETTER, "--status"))
        self.assertIn("健康 9/9，configuredProviders=[custom]", self.invoke(SETTER, "--disable"))
        self.config.write_text(cfg.patch(BEFORE), encoding="utf-8")
        self.invoke(SETTER, "--stdin", data=LINK.encode())
        self.old_env.chmod(0o644)
        self.invoke(SETTER, "--disable", ok=False)
        self.assertTrue(self.channel.is_file())

    def test_only_macos_transport_255_retries_caches_and_resends_stdin(self):
        self.installed()
        uname = self.base / "uname"
        uname.write_text("#!/bin/sh\necho Darwin\n", encoding="utf-8")
        uname.chmod(0o755)
        env = dict(self.env, PATH=str(self.base) + ":" + self.env["PATH"])
        self.fault("direct255")
        self.invoke(SETTER, "--stdin", data=LINK.encode(), env=env)
        calls = [json.loads(l) for l in (self.remote / "argv").read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(calls), 2)
        proxy = "ProxyCommand=/usr/bin/nc -4 -b en0 -G 7 %h %p"
        self.assertNotIn(proxy, calls[0])
        self.assertIn(proxy, calls[1])
        self.assertIn(LINK, self.channel.read_text(encoding="utf-8"))

        # 互审回归：deploy --apply 两次请求中第 1 次 255 切换 en0 后缓存，第 2 次直接走 en0（共 3 次 SSH 而非 4 次）。
        (self.remote / "argv").unlink()
        self.channel.unlink()
        self.drop.unlink()
        self.config.write_text(BEFORE, encoding="utf-8")
        self.invoke(DEPLOY, "--apply", env=env)
        deploy_calls = [json.loads(l) for l in (self.remote / "argv").read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(deploy_calls), 3)
        self.assertNotIn(proxy, deploy_calls[0])
        self.assertIn(proxy, deploy_calls[1])
        self.assertIn(proxy, deploy_calls[2])

        self.fault("exit23")
        self.invoke(SETTER, "--status", env=env, ok=False)
        self.assertEqual(len((self.remote / "argv").read_text(encoding="utf-8").splitlines()), 4)
        uname.write_text("#!/bin/sh\necho Linux\n", encoding="utf-8")
        self.fault("direct255")
        self.invoke(SETTER, "--status", env=env, ok=False)
        self.assertEqual(len((self.remote / "argv").read_text(encoding="utf-8").splitlines()), 5)


if __name__ == "__main__":
    unittest.main()
