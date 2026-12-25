"""Generate production and silent dual-run configs from unexpanded Gatus YAML."""
from __future__ import annotations

import argparse
from decimal import Decimal, InvalidOperation
import json
from copy import deepcopy
from datetime import datetime, timezone
from pathlib import Path
import re
import sys

import yaml

if __package__:
    from . import gatus_orca_config as base
else:
    import gatus_orca_config as base

DESCRIPTION = "站点监控告警"


def roundtrip(raw, source, target):
    """Retain untouched YAML tokens and comments in LA's block-style config."""
    edits = []
    def end_of_entry(node):
        if isinstance(node, yaml.MappingNode) and node.value:
            return end_of_entry(node.value[-1][1])
        if isinstance(node, yaml.SequenceNode) and node.value:
            return end_of_entry(node.value[-1])
        pos = node.end_mark.index
        if pos and raw[pos-1] == "\n":
            return pos
        end = raw.find("\n", pos)
        return len(raw) if end < 0 else end + 1

    def visit(node, before, after, depth):
        if before == after:
            return
        if isinstance(node, (yaml.MappingNode, yaml.SequenceNode)) and not node.flow_style and node.value:
            if isinstance(node, yaml.MappingNode):
                for k, v in node.value:
                    visit(v, before[k.value], after[k.value], depth+1)
                extra = {k: v for k, v in after.items() if k not in before}
            else:
                for i, value in enumerate(node.value):
                    visit(value, before[i], after[i], depth+1)
                extra = after[len(before):]
            if extra:
                pos = end_of_entry(node)
                indent = " " * node.start_mark.column
                chunk = "".join(indent + line for line in base.dump_yaml(extra).splitlines(keepends=True))
                edits.append((pos, pos, depth, chunk))
        else:
            # Flow-style subtrees are replaced locally. Other sections retain their original bytes.
            chunk = yaml.dump(after, Dumper=base.Dumper, allow_unicode=True, default_flow_style=True,
                              sort_keys=False, width=4096).removesuffix("...\n").rstrip("\n")
            edits.append((node.start_mark.index, node.end_mark.index, depth, chunk))
    visit(yaml.compose(raw), source, target, 0)
    text = raw
    # Insert parent additions first so child additions at the same offset end up before them.
    for start, end, depth, chunk in sorted(edits, key=lambda e: (-e[0], -e[1], e[2])):
        if start == end == len(raw) and not raw.endswith("\n"):
            chunk = "\n" + chunk
        text = text[:start] + chunk + text[end:]
    if base.load_config(text) != target:
        raise ValueError("配置含有不能安全修改的别名或合并，已停止")
    return text


def transform(raw, silent=False):
    source = base.load_config(raw)
    base.check_baseline(source)
    defaults = source["alerting"]["custom"].get("default-alert", {})
    for key, value in base.DEFAULT_ALERT.items():
        base.require(type(defaults.get(key)) is type(value) and defaults[key] == value,
                     "方糖默认告警配置发生变化")
    doc = deepcopy(source)
    eps = [ep for ep in doc["endpoints"] if ep.get("enabled", True) is not False]
    base.require(eps, "至少启用一个监控对象")
    base.require(doc["web"].get("address") == "127.0.0.1" and doc["web"].get("port") == 8082 and
                 doc["storage"].get("type") == "sqlite" and doc["storage"].get("path") == "/var/lib/gatus/data.db",
                 "监听或历史库路径与现场不符")
    provider = doc["alerting"].setdefault("n8n", deepcopy(base.PROVIDER))
    base.require(provider.get("webhook-url") == base.URL, "告警地址必须引用环境变量")
    for ep in eps:
        alerts = ep.setdefault("alerts", [])
        pair = [a for a in alerts if a["type"] == "n8n"]
        base.require(len(pair) <= 1, "重复告警")
        if not pair:
            pair = [base.alert_for(ep["name"])]
            alerts.extend(pair)
        standard = base.alert_for(ep["name"])
        pair[0].update(standard, description=DESCRIPTION)
        if silent:
            for rule in alerts:
                rule["enabled"] = False
    if silent:
        # Provider-level defaults also cover inherited alerts.
        for provider in doc["alerting"].values():
            provider.setdefault("default-alert", {})["enabled"] = False
    out = roundtrip(raw, source, doc)
    base.require(len(base.WEBHOOK_QUOTED_RE.findall(out)) == 1, "缺少带引号的告警地址")
    if not silent:
        base.require(len(base.ENABLED_UNQUOTED_RE.findall(out)) >= len(eps) and not base.ENABLED_QUOTED_RE.search(out), "告警开关格式异常")
    return out


def verify_de_config(raw):
    base.require(transform(raw) == raw, "监控配置未经完整转换")


def build_staged_config(raw, port, db):
    verify_de_config(raw)
    base.require(type(port) is int and 1024 <= port <= 65535 and port != 8082, "隔离监听端口无效")
    base.require(Path(db).is_absolute() and Path(db).name == "trial.db" and ".." not in Path(db).parts,
                 "隔离数据库路径无效")
    config = base.load_config(raw)
    config["web"]["port"] = port
    config["storage"]["path"] = db
    return base.dump_yaml(config)


def green(config, rows, since, now=None):
    """Historical/imported or stale results are insufficient for a handover."""
    now = now or datetime.now(timezone.utc)
    expected = {(ep["group"], ep["name"]): ep for ep in base.load_config(config)["endpoints"]
                if ep.get("enabled", True) is not False}
    if not expected or len(rows) != len(expected) or {(r.get("group"), r.get("name")) for r in rows} != set(expected):
        return False
    for r in rows:
        results = r.get("results")
        if not results or results[-1].get("success") is not True:
            return False
        stamp = results[-1].get("timestamp", "")
        try:
            # Go uses RFC3339Nano. Python 3.9 only accepts 3 or 6 fractional digits.
            fraction = re.search(r"\.(\d{1,9})(?=Z$|[+-]\d{2}:\d{2}$)", stamp)
            stamp = re.sub(r"\.(\d{1,9})(?=Z$|[+-]\d{2}:\d{2}$)",
                           lambda match: "." + match[1][:6].ljust(6, "0"), stamp)
            dt = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            interval = re.fullmatch(r"(\d+)(s|m|h)", expected[(r["group"], r["name"])]["interval"])
            seconds = int(interval[1]) * {"s": 1, "m": 60, "h": 3600}[interval[2]]
            instant = Decimal(int(dt.replace(microsecond=0).timestamp())) + Decimal("0." + (fraction[1] if fraction else "0"))
            if instant < Decimal(str(since)) or not 0 <= (now - dt).total_seconds() <= seconds * 2 + 30:
                return False
        except (TypeError, ValueError, AttributeError, InvalidOperation):
            return False
    return True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--silent", action="store_true")
    args = parser.parse_args()
    raw = args.input.read_text()
    out = transform(raw, args.silent)
    if args.verify:
        base.require(out == raw, "配置与预期不符")
    elif args.output:
        base._atomic_write(args.output, out, 0o600)
    else:
        parser.error("请选择输出或验证")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError):
        sys.exit("监控配置校验失败")
