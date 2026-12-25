#!/usr/bin/env python3
"""Offline public-tree checks. Diagnostics identify locations, never values."""
import ipaddress
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent
REQUIRED = (
    "README.md", "LICENSE", "AGENTS.md", "CHANGELOG.md", "vpn_subscription.py",
    "deployment/hkg/unified_sub_service.py", "deployment/hkg/monitor.py",
    "deployment/hkg/mac_latency_monitor.py", "deployment/cf-edge-switcher/src/index.mjs",
    "deployment/cf-edge-switcher/src/decision.mjs", "deployment/cf-edge-switcher/schema.sql",
    "deployment/gatus/gatus_orca_config.py", "scripts/set-gatus-orca-webhook.sh",
    "deployment/notify-hub/app.py", "deployment/mobile-drop/app.py",
    "deployment/de/de_backup.py", "deployment/de/verify_restore.py",
    "deployment/ds423/ds423-ops-guard.sh",
)
# Scan even untracked sources. Only development tooling is outside the release tree.
SKIP = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache",
        ".mypy_cache", ".ruff_cache"}
PRIVATE = {"private", "backups", "archive", ".env", ".dev.vars", "secrets.json",
           "config.json", "cookies.json", "subscription.json", ".DS_Store"}
BINARY = {".pem", ".key", ".p12", ".pfx", ".crt", ".db", ".sqlite", ".sqlite3",
          ".cms", ".pyc", ".log", ".zip", ".gz"}
IP = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
V6 = re.compile(r"(?<![\w:])(?:[\da-fA-F]{0,4}:){2,7}[\da-fA-F]{0,4}(?![\w:])")
EXAMPLES = tuple(map(ipaddress.ip_network, (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.0/8",
    "192.168.10.0/24", "100.64.0.0/24", "2001:db8::/32", "::1/128",
)))
SSH = re.compile(r"(?i)(?:\bssh\s+.*?-p\s+|\b\w*ssh_port[\s=:\"',-]+)(\d{2,5})\b")
UNSAFE = (
    (re.compile(r"/Users/[A-Za-z0-9._-]+/|/home/(?!opsuser/|nasadmin/)[a-z0-9_-]+/"), "个人目录"),
    (re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----|\b(?:gh[pousr]_|sk-)[\w-]{24,}"), "疑似密钥"),
    (re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)"), "疑似手机号"),
    (re.compile(r"(?i)\b[\w.+-]+@(?:gmail|outlook|qq|163)\.com\b"), "个人邮箱"),
)
HOST = re.compile(r"^\s*server_name\s+([^;]+);", re.M)
SAMPLE_NAME = re.compile(r"(?:[\w.-]+\.)?example\.(?:com|net|org|internal)\Z")


def scan_text(name, text):
    for number, line in enumerate(text.splitlines(), 1):
        location = f"{name}:{number}"
        for pattern, reason in UNSAFE:
            if pattern.search(line):
                yield f"{location} {reason}"
        for match in SSH.finditer(line):
            if int(match[1]) not in {22, 2222, 8443, 22022}:
                yield f"{location} 非示例登录端口"
        for pattern in (IP, V6):
            for match in pattern.finditer(line):
                try:
                    value = ipaddress.ip_address(match[0])
                except ValueError:
                    continue
                if any(value in block for block in EXAMPLES) or value.is_unspecified:
                    continue
                # Network boundaries and negative tests for non-routable addresses.
                suffix = line[match.end():]
                if value.version == 6 and str(value).startswith(("64:ff9b:", "::ffff:", "2002:", "ff00:")):
                    continue
                if re.match(r"/\d{1,3}\b", suffix) and not value.is_global:
                    continue
                if value.version == 4 and str(value) in {"224.0.0.0", "240.0.0.0", "198.18.0.1"}:
                    continue
                if Path(name).name.startswith("test_") and (not value.is_global or value.is_multicast):
                    continue
                yield f"{location} 地址不在示例范围内"
    if name.endswith(".template"):
        for group in HOST.findall(text):
            if not all(SAMPLE_NAME.fullmatch(site) for site in group.split()):
                yield f"{name} 站点名称必须使用示例域名"


def scan_files(root):
    for item in sorted(root.iterdir()):
        if item.name in SKIP:
            continue
        if item.is_symlink() or item.name in PRIVATE or item.suffix in BINARY or (
                item.name.startswith((".env.", ".dev.vars.")) and not item.name.endswith(".example")):
            yield f"{item.name} 禁止提交私密文件、链接或运行产物"
        elif item.is_dir():
            yield from scan_files(item)
        else:
            try:
                text = item.read_text(encoding="utf-8")
            except (OSError, UnicodeError):
                yield f"{item.name} 文件不可读或不是文本"
                continue
            yield from scan_text(item.name, text)


def check(root=ROOT):
    problems = [f"{name} 必需文件缺失" for name in REQUIRED
                if not (root / name).is_file() or not (root / name).stat().st_size]
    problems.extend(scan_files(root))
    return problems


if __name__ == "__main__":
    failures = check()
    if failures:
        print("\n".join(failures), file=sys.stderr)
        sys.exit(1)
    print("公开目录检查通过")
