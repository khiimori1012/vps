"""Validate public hostnames before connecting to Gatus."""
import sys
import ipaddress
import re
import subprocess


class Stop(RuntimeError):
    pass


def public_host(host, resolve=False):
    try:
        ip = ipaddress.IPv4Address(host)
    except ValueError:
        labels = host.lower().split(".")
        reserved = ("localhost", "local", "internal", "invalid", "test", "example", "localdomain",
                    "home.arpa", "example.com", "example.net", "example.org")
        if (len(host) > 253 or len(labels) < 2 or not re.fullmatch(r"[a-z]{2,63}", labels[-1])
                or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels)
                or any(host.lower() == suffix or host.lower().endswith("." + suffix) for suffix in reserved)):
            raise Stop("目标须为公开主机名或公网 IPv4")
        if not resolve:
            return host
        answers = subprocess.check_output(["dig", "+short", "A", host], timeout=12).decode().split()
        try:
            addresses = [public_host(str(ipaddress.IPv4Address(value))) for value in answers if not value.endswith(".")]
        except ValueError:
            raise Stop("目标解析结果不是 IPv4 地址") from None
        if not addresses:
            raise Stop("目标没有可核实的公网 IPv4")
        return addresses[0]
    if not ip.is_global or ip.is_multicast or ip.is_reserved or ip in ipaddress.IPv4Network("192.0.0.0/24"):
        raise Stop("拒绝内网、保留或占位地址")
    return str(ip)


if __name__ == "__main__":
    try:
        if len(sys.argv) != 3 or sys.argv[1] not in ("check-host", "resolve-host"):
            sys.exit(2)
        print(public_host(sys.argv[2], sys.argv[1] == "resolve-host"))
    except (Stop, OSError, subprocess.SubprocessError, ValueError):
        sys.exit(2)
