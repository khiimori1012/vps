#!/usr/bin/env python3
"""站点监控（Gatus v5）配置的幂等补丁、隔离预演生成与严格不变量校验。

仅处理尚未展开环境变量的原始 YAML 文本；兼容 Python 3.9+ 与 Python 3.12+。
"""

from __future__ import annotations

import argparse
import copy
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
from typing import Any, Dict, List, Optional

import yaml


URL = "${ORCA_ALERT_WEBHOOK_URL}"
SWITCH = "${ORCA_ALERT_ENABLED}"
BLOG = "示例博客 blog.example.com"
DAILY = "示例数据站 daily.example.com"
FAST_PROBE = "快速告警示例"
DEFAULT_ALERT: Dict[str, Any] = {
    "enabled": True,
    "failure-threshold": 3,
    "success-threshold": 2,
    "send-on-resolved": True,
}
PROVIDER: Dict[str, Any] = {
    "webhook-url": URL,
    "title": "Gatus 看门狗告警",
    "default-alert": DEFAULT_ALERT,
}
SENSITIVE = re.compile(
    r"\bSCT\d+[A-Za-z0-9_-]{12,}\b|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|"
    r"(?i:Authorization:\s*(?:Basic|Bearer)\s+(?!\$\{)\S|https?://[^/\s@]+:[^/\s@]+@|"
    r"[?&](?:token|key|secret|password)=(?!\$\{)[^\s&]+|"
    r"^\s*(?:SC_SENDKEY|DTOK|ORCA_ALERT_WEBHOOK_URL)\s*[:=]|"
    r"^\s*(?:api[-_]?key|access[-_]?token|password|client[-_]?secret)\s*:\s*(?![ \t]*['\"]?\$\{)\S)",
    re.M,
)
WEBHOOK_QUOTED_RE = re.compile(r"(?m)^\s*webhook-url:\s*'(\$\{ORCA_ALERT_WEBHOOK_URL\})'\s*$")
ENABLED_UNQUOTED_RE = re.compile(r"(?m)^\s*enabled:\s*(\$\{ORCA_ALERT_ENABLED\})\s*$")
ENABLED_QUOTED_RE = re.compile(r"""(?m)^\s*enabled:\s*['"]\$\{ORCA_ALERT_ENABLED\}['"]\s*$""")


class InvalidConfig(ValueError):
    """对外仅携带不含原文与密文的中文结构诊断。"""


def require(condition: object, message: str) -> None:
    if not condition:
        raise InvalidConfig(message)


def _exact_mapping_equal(actual: Any, expected: Dict[str, Any], label: str) -> None:
    require(isinstance(actual, dict), f"{label} 结构必须为映射")
    require(set(actual.keys()) == set(expected.keys()), f"{label} 字段集合不匹配")
    for key, exp_val in expected.items():
        act_val = actual[key]
        if isinstance(exp_val, dict):
            _exact_mapping_equal(act_val, exp_val, f"{label}.{key}")
        else:
            require(
                type(act_val) is type(exp_val) and act_val == exp_val,
                f"{label}.{key} 类型或取值不匹配",
            )


class UniqueLoader(yaml.SafeLoader):
    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> Dict[Any, Any]:
        result = super().construct_mapping(node, deep)
        require(len(result) == len(node.value), "YAML 存在重复字段")
        return result


class Dumper(yaml.SafeDumper):
    def ignore_aliases(self, data: Any) -> bool:
        return True


def _represent_string(dumper: yaml.SafeDumper, value: str) -> yaml.ScalarNode:
    return dumper.represent_scalar("tag:yaml.org,2002:str", value, style="'" if value == URL else None)


Dumper.add_representer(str, _represent_string)


def dump_yaml(doc: Dict[str, Any]) -> str:
    return yaml.dump(doc, Dumper=Dumper, allow_unicode=True, sort_keys=False, width=4096)


def load_config(text: str) -> Dict[str, Any]:
    require(isinstance(text, str) and bool(text.strip()), "配置文本为空")
    require(not SENSITIVE.search(text), "配置文本中检测到疑似明文凭据或密钥")
    try:
        doc = yaml.load(text, Loader=UniqueLoader)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        if mark is not None:
            raise InvalidConfig(f"YAML 语法错误（第 {mark.line + 1} 行，第 {mark.column + 1} 列）") from None
        raise InvalidConfig("YAML 语法解析失败") from None
    require(isinstance(doc, dict), "配置根节点必须为映射")
    return doc


def check_baseline(doc: Dict[str, Any]) -> None:
    def inspect(obj):
        if isinstance(obj, dict):
            for k, val in obj.items():
                if re.search(r"(?i)^(?:authorization|cookie|password|api[-_]?key|.*token|.*secret)$", str(k)):
                    require(isinstance(val, str) and bool(re.fullmatch(r"(?:Bearer |Basic )?\$\{\w+\}", val)), "检测到未引用变量的凭据")
                inspect(val)
        elif isinstance(obj, list):
            for val in obj:
                inspect(val)
    inspect(doc)

    for section in ("web", "storage", "ui", "alerting"):
        require(isinstance(doc.get(section), dict) and bool(doc[section]), f"缺少必要顶层配置段：{section}")
    custom = doc["alerting"].get("custom")
    require(
        isinstance(custom, dict) and custom.get("url") == "https://sctapi.ftqq.com/${SC_SENDKEY}.send",
        "alerting.custom 缺失或地址占位符 ${SC_SENDKEY} 异常",
    )
    if "n8n" in doc["alerting"]:
        provider = doc["alerting"]["n8n"]
        require(
            isinstance(provider, dict) and provider.get("webhook-url", URL) == URL,
            "已有 alerting.n8n 包含非占位 webhook-url",
        )
    endpoints = doc.get("endpoints")
    require(isinstance(endpoints, list) and len(endpoints) >= 1, "endpoints 必须为非空列表")
    require(
        all(isinstance(ep, dict) and isinstance(ep.get("name"), str) and bool(ep["name"].strip()) for ep in endpoints),
        "endpoints 中存在非映射或缺少名称的项",
    )
    seen_identities = set()
    for idx, ep in enumerate(endpoints, start=1):
        name = ep["name"]
        for field in ("group", "url", "interval"):
            require(isinstance(ep.get(field), str) and bool(ep[field]), f"第 {idx} 个监控对象缺少字段：{field}")
        identity = (ep["group"], name)
        require(identity not in seen_identities, f"第 {idx} 个监控对象存在重复的 (group, name) 身份")
        seen_identities.add(identity)
        conditions = ep.get("conditions")
        require(
            isinstance(conditions, list) and bool(conditions) and all(isinstance(c, str) for c in conditions),
            f"第 {idx} 个监控对象缺少有效 conditions",
        )
        alerts = ep.get("alerts", [])
        require(
            isinstance(alerts, list) and all(isinstance(a, dict) and bool(a.get("type")) for a in alerts),
            f"第 {idx} 个监控对象 alerts 结构异常",
        )
        custom_alerts = [a for a in alerts if a["type"] == "custom"]
        require(len(custom_alerts) <= 1, f"第 {idx} 个监控对象存在多条重复 custom 告警")
        if name == BLOG:
            require("[RESPONSE_TIME] < 8000" in conditions, "示例博客响应时间条件 [RESPONSE_TIME] < 8000 发生漂移")
        if name == DAILY:
            require(
                ep["url"] == "https://daily.example.com/${DTOK}/health.json",
                "数据站探针地址占位符 ${DTOK} 发生漂移",
            )
        if name == FAST_PROBE:
            require(len(custom_alerts) == 1, "快速告警 原方糖告警缺失")
            ft = custom_alerts[0].get("failure-threshold")
            st = custom_alerts[0].get("success-threshold")
            require(type(ft) is int and type(st) is int and (ft, st) == (2, 1), "快速告警 原方糖阈值必须保持 2/1")


def alert_for(name: str) -> Dict[str, Any]:
    home = name == FAST_PROBE
    return {
        "type": "n8n",
        "enabled": SWITCH,
        "failure-threshold": 2 if home else 3,
        "success-threshold": 1 if home else 2,
        "send-on-resolved": True,
        "description": "站点监控告警",
    }


def render(doc: Dict[str, Any]) -> str:
    check_baseline(doc)
    result = copy.deepcopy(doc)
    result["alerting"]["n8n"] = copy.deepcopy(PROVIDER)
    for ep in result["endpoints"]:
        wanted = alert_for(ep["name"])
        merged: List[Dict[str, Any]] = []
        placed = False
        for item in ep.get("alerts", []):
            if item["type"] != "n8n":
                merged.append(item)
            elif not placed:
                merged.append(wanted)
                placed = True
        if not placed:
            merged.append(wanted)
        ep["alerts"] = merged
    return dump_yaml(result)


def without_orca(doc: Dict[str, Any]) -> Dict[str, Any]:
    result = copy.deepcopy(doc)
    result["alerting"].pop("n8n", None)
    for ep in result["endpoints"]:
        kept = [a for a in ep.pop("alerts", []) if a["type"] != "n8n"]
        if kept:
            ep["alerts"] = kept
    return result


def _simulate_gatus_expand(text: str, values: Dict[str, str]) -> str:
    return re.sub(
        r"\$\{([^}]*)\}|\$([A-Za-z_0-9]+)",
        lambda m: values.get(m.group(1) or m.group(2), ""),
        text,
    )


def verify_patched(output: str) -> None:
    """对已补丁配置文本执行不依赖改前文件的完整结构、引号、双态展开与幂等校验。"""
    patched = load_config(output)
    check_baseline(patched)
    _exact_mapping_equal(patched["alerting"].get("n8n"), PROVIDER, "alerting.n8n")
    for idx, ep in enumerate(patched["endpoints"], start=1):
        rules = [a for a in ep.get("alerts", []) if a["type"] == "n8n"]
        require(len(rules) == 1, f"第 {idx} 个监控对象的 n8n 告警条目数量必须为 1")
        _exact_mapping_equal(rules[0], alert_for(ep["name"]), f"endpoints[{idx}].alerts[n8n]")
    ep_count = len(patched["endpoints"])
    require(len(WEBHOOK_QUOTED_RE.findall(output)) == 1, "webhook-url 必须精确输出为单引号包裹的 '${ORCA_ALERT_WEBHOOK_URL}'")
    require(not ENABLED_QUOTED_RE.search(output), "endpoints.alerts.enabled 严禁加引号包裹 ${ORCA_ALERT_ENABLED}")
    require(len(ENABLED_UNQUOTED_RE.findall(output)) == ep_count, f"全部 {ep_count} 个监控对象的 n8n 告警必须含无引号 enabled: ${{ORCA_ALERT_ENABLED}}")
    require(render(patched) == output, "补丁配置二次渲染未能保持逐字节幂等")
    for enabled, sample_url in (
        (False, ""),
        (True, "https://hooks.example.org:8443/test?a=1&b=2%20c#frag"),
    ):
        values = {
            "ORCA_ALERT_WEBHOOK_URL": sample_url,
            "ORCA_ALERT_ENABLED": str(enabled).lower(),
            "SC_SENDKEY": "stage-only",
            "DTOK": "stage-only",
        }
        expanded = _simulate_gatus_expand(output, values)
        parsed = yaml.load(expanded, Loader=UniqueLoader)
        require(isinstance(parsed, dict), "模拟环境变量展开后 YAML 解析失败")
        require(parsed["alerting"]["n8n"]["webhook-url"] == sample_url, "webhook-url 环境变量展开结果异常")
        for idx, ep in enumerate(parsed["endpoints"], start=1):
            rule = next(a for a in ep["alerts"] if a["type"] == "n8n")
            require(rule["enabled"] is enabled, f"第 {idx} 个监控对象 enabled 展开后不是精确布尔值")


def verify(before: str, output: str) -> None:
    """在完整结构/引号/双态校验之外，对照改前原件确认零漂移与逐字节一致。"""
    original = load_config(before)
    check_baseline(original)
    verify_patched(output)
    patched = load_config(output)
    # JSON 序列化能严格区分 Python 中相等的 True/1 并锁定原字段顺序。
    require(
        json.dumps(without_orca(original), ensure_ascii=False)
        == json.dumps(without_orca(patched), ensure_ascii=False),
        "原有配置、11 个监控对象参数或方糖告警发生漂移",
    )
    require(render(original) == output, "由改前原件重新渲染的结果与目标文本不一致")


def patch(before: str) -> str:
    output = render(load_config(before))
    verify(before, output)
    return output


def build_staged_config(patched_text: str, stage_port: int, stage_db: str) -> str:
    """从已通过校验的配置生成隔离预演配置（仅替换 web.port 与 storage.path，保持全部引号契约）。"""
    require(type(stage_port) is int and 1024 <= stage_port <= 65535 and stage_port != 8082, "预演端口必须在 1024..65535 且非 8082")
    require(
        isinstance(stage_db, str) and bool(stage_db.strip()) and stage_db != "/var/lib/gatus/data.db",
        "预演数据库路径必须非空且严禁指向现役 /var/lib/gatus/data.db",
    )
    verify_patched(patched_text)
    doc = load_config(patched_text)
    doc["web"]["port"] = stage_port
    doc["storage"]["path"] = stage_db
    staged = dump_yaml(doc)
    ep_count = len(doc["endpoints"])
    require(len(WEBHOOK_QUOTED_RE.findall(staged)) == 1, "预演配置 webhook-url 引号契约异常")
    require(not ENABLED_QUOTED_RE.search(staged) and len(ENABLED_UNQUOTED_RE.findall(staged)) == ep_count, "预演配置 enabled 引号契约异常")
    parsed = yaml.load(
        _simulate_gatus_expand(
            staged,
            {
                "ORCA_ALERT_WEBHOOK_URL": "",
                "ORCA_ALERT_ENABLED": "false",
                "SC_SENDKEY": "stage-only",
                "DTOK": "stage-only",
            },
        ),
        Loader=UniqueLoader,
    )
    require(parsed["web"]["port"] == stage_port and parsed["storage"]["path"] == stage_db, "预演配置端口或数据库路径写回校验失败")
    return staged


def _atomic_write(target: Path, content: str, default_mode: int) -> None:
    mode = stat.S_IMODE(target.stat().st_mode) if target.exists() else default_mode
    fd, name = tempfile.mkstemp(prefix=".gatus-cfg-", dir=target.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        os.replace(name, target)
        try:
            dir_fd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    finally:
        Path(name).unlink(missing_ok=True)


def main(argv: Optional[List[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="站点监控（Gatus）配置的幂等补丁与严格校验工具")
    parser.add_argument("--input", required=True, type=Path, help="输入配置文件路径")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--output", type=Path, help="输出补丁后的配置文件路径（新建文件默认 0644）")
    mode.add_argument("--in-place", action="store_true", help="原子原地更新输入文件（保留原权限）")
    mode.add_argument("--verify", action="store_true", help="校验输入配置（可选配合 --before 对照原件）")
    parser.add_argument("--before", type=Path, help="配合 --verify 使用的改前原件路径")
    parser.add_argument("--stage-port", type=int, help="配合 --output 生成指定隔离端口的预演配置")
    parser.add_argument("--stage-db", type=str, help="配合 --stage-port 指定隔离 SQLite 路径")
    args = parser.parse_args(argv)

    if args.before and not args.verify:
        parser.error("--before 只能与 --verify 搭配使用")
    if bool(args.stage_port is not None) != bool(args.stage_db):
        parser.error("--stage-port 与 --stage-db 必须成对指定")
    if args.stage_port is not None and not args.output:
        parser.error("--stage-port/--stage-db 仅支持与 --output 搭配使用")

    text = args.input.read_text(encoding="utf-8")
    if args.verify:
        if args.before:
            verify(args.before.read_text(encoding="utf-8"), text)
        else:
            verify_patched(text)
        return

    if args.stage_port is not None:
        staged = build_staged_config(text, args.stage_port, args.stage_db)
        _atomic_write(args.output, staged, 0o600)
        return

    output = patch(text)
    target = args.output or args.input
    _atomic_write(target, output, 0o644)


if __name__ == "__main__":
    try:
        main()
    except InvalidConfig as exc:
        sys.exit(f"配置校验失败：{exc}")
    except OSError:
        sys.exit("读取或写入配置文件失败，请检查文件路径与权限。")
