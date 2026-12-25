"""Render client files locally. No network, refresh or live service required."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from deployment.hkg import unified_sub_service as subscription


def profiles_for(config):
    token = config["token"]
    if not re.fullmatch(r"[a-zA-Z0-9_-]{24,128}", token):
        raise ValueError("请提供安全的订阅口令")
    regions = config["regions"]
    if not {"la", "de"} <= regions.keys() <= subscription.REGIONS.keys():
        raise ValueError("地区列表无效")
    data = {"token_sha256": hashlib.sha256(token.encode()).hexdigest(), "hosts": {}}
    for code, entry in regions.items():
        domain = subscription.node_domain(code)
        data[code + "_normal"] = subscription.client(code, entry)
        if code not in ("de", "la"):
            data["hosts"][domain] = entry["ip"]
    if "extra_proxies" in config:
        data["extra_proxies"] = config["extra_proxies"]
    return data


def render(config, target):
    data = profiles_for(config)
    managed = f'https://{subscription.DOMAIN}/s/{config["token"]}.conf'
    clash = subscription.build_clash_config(data, [])
    rocket = subscription.build_shadowrocket_conf(data, [], managed)
    files = {"profile": json.dumps(data, ensure_ascii=False, indent=2),
             "clash.yaml": yaml.safe_dump(clash, allow_unicode=True, sort_keys=False),
             "shadowrocket.conf": rocket}
    target.mkdir(mode=0o700)
    for name, text in files.items():
        fd = os.open(target / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(text)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    sample = Path(__file__).with_name("regions.example.json")
    if args.input.is_symlink() or (not args.input.samefile(sample) and args.input.stat().st_mode & 0o077):
        parser.error("私有输入文件权限必须仅限自己访问")
    render(json.loads(args.input.read_text()), args.output)


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, TypeError, ValueError):
        sys.exit("无法生成，请检查输入、节点配置和输出目录是否已存在")
