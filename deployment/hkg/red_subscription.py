"""Keep only the private backup nodes needed by the HKG subscription."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import tempfile
import time
from threading import Lock
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

import yaml

from vpn_subscription import save_atomic


SOURCE_HOST = os.environ.get('VPS_BACKUP_SOURCE_HOST', 'backup.example.com')
SOURCE_AGENT = 'clash-verge/v2.5.10'
SERVER_IP = os.environ.get('VPS_LA_IP', '192.0.2.10')
BACKUP_NAME = re.compile(r'(美国|日本|新加坡)-([A-Z0-9]+(?:-[A-Z0-9]+)*)(?=-|$)')
US_LABEL = re.compile(r'(?:(FW)-)?US-?([0-9]{1,3})')
HOST_LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', re.I)
PASSWORD = re.compile(r'[A-Za-z0-9_.~@:%+/=!?-]{1,256}')
MAX_SIZE = 1024 * 1024
MAX_NODES_PER_REGION = 12
MAX_PARALLEL_CHECKS = 6
CANDIDATE_VERSION = 2
REFRESH_SECONDS = 6 * 60 * 60
CHECK_SECONDS = 10 * 60
TEST_URL = 'https://cp.cloudflare.com/generate_204'
SING_BOX = '/usr/bin/sing-box'
CURL = '/usr/bin/curl'


def check_source(url):
    parsed = urlsplit(url)
    if (parsed.scheme != 'https' or parsed.netloc != SOURCE_HOST or not parsed.path
            or parsed.fragment or any(ord(c) <= 32 or ord(c) == 127 for c in url)):
        raise ValueError('invalid backup subscription URL')
    return url


class SameHostRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return super().redirect_request(req, fp, code, msg, headers, check_source(newurl))


def valid_endpoint(host):
    if not isinstance(host, str) or len(host) > 253:
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        labels = host.split('.')
        return (len(labels) >= 2 and labels[-1].isalpha()
                and all(HOST_LABEL.fullmatch(label) for label in labels))
    return address.version == 4 and address.is_global


def backup_nodes(raw):
    # Bound the input and discard every field that cannot be used by all clients.
    profile = yaml.load(raw, Loader=getattr(yaml, 'CSafeLoader', yaml.SafeLoader))
    if not isinstance(profile, dict) or not isinstance(profile.get('proxies'), list):
        raise ValueError('backup subscription format changed')
    regions = {}
    for item in profile['proxies']:
        if not isinstance(item, dict) or item.get('type') != 'trojan':
            continue
        name = BACKUP_NAME.match(str(item.get('name', '')))
        host, port, password = (item.get(field) for field in ('server', 'port', 'password'))
        sni = item.get('sni') or host
        if (not name or not valid_endpoint(host) or not valid_endpoint(sni)
                or type(port) is not int or not 1 <= port <= 65535
                or not isinstance(password, str) or not PASSWORD.fullmatch(password)
                or item.get('skip-cert-verify', False) is not False
                or item.get('network', 'tcp') not in ('tcp', 'raw')):
            continue
        region, label = name.groups()
        existing_label = US_LABEL.fullmatch(label) if region == '美国' else None
        if existing_label:
            label = ('FW-' if existing_label[1] else 'US-') + existing_label[2]
        alpn = item.get('alpn', [])
        protocols = [value for value in ('h2', 'http/1.1')
                     if isinstance(alpn, list) and value in alpn]
        node = {'name': f'外部{region} {label}', 'type': 'trojan', 'server': host, 'port': port,
                'password': password, 'sni': sni, 'udp': item.get('udp') is True,
                'skip-cert-verify': False}
        if protocols:
            node['alpn'] = protocols
        regions.setdefault(region, {}).setdefault(label, node)
    if not regions:
        raise ValueError('no usable backup nodes')
    return [nodes[key] for nodes in regions.values() for key in sorted(nodes)[:MAX_NODES_PER_REGION]]


def probe_nodes(nodes):
    proxy_password = secrets.token_urlsafe(20)

    def measurement(port):
        start = time.monotonic()
        args = [CURL, '-q', '--config', '-', '--silent', '--fail', '--noproxy', '',
                '--proxy', f'http://127.0.0.1:{port}', '--connect-timeout', '4', '--max-time', '8',
                '--proto', '=https', '--output', '/dev/null', '--write-out', '%{http_code}', TEST_URL]
        try:
            result = subprocess.run(args, input=f'proxy-user = "probe:{proxy_password}"\n'.encode(),
                                    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10)
        except subprocess.TimeoutExpired:
            return None
        return time.monotonic() - start if result.returncode == 0 and result.stdout == b'204' else None

    with tempfile.TemporaryDirectory(prefix='hkg-red-health-') as work:
        path = Path(work) / 'config.json'
        # Give every candidate its own authenticated loopback connection and block private/self egress.
        with ExitStack() as sockets:
            ports = []
            for _ in nodes:
                listener = sockets.enter_context(socket.socket())
                listener.bind(('127.0.0.1', 0))
                ports.append(listener.getsockname()[1])
            inbounds, outbounds, rules = [], [], [
                {'action': 'resolve', 'strategy': 'ipv4_only'},
                {'ip_is_private': True, 'action': 'reject'},
                {'ip_cidr': [f'{SERVER_IP}/32', '100.64.0.0/10', '169.254.0.0/16'], 'action': 'reject'},
            ]
            for number, (port, node) in enumerate(zip(ports, nodes)):
                tag = f'red-{number}'
                inbounds.append({'type': 'mixed', 'tag': tag, 'listen': '127.0.0.1', 'listen_port': port,
                                 'users': [{'username': 'probe', 'password': proxy_password}]})
                tls = {'enabled': True, 'insecure': False, 'server_name': node['sni']}
                if node.get('alpn'):
                    tls['alpn'] = node['alpn']
                outbounds.append({'type': 'trojan', 'tag': tag, 'server': node['server'],
                                  'server_port': node['port'], 'password': node['password'], 'tls': tls})
                rules.append({'inbound': [tag], 'action': 'route', 'outbound': tag})
            config = {
                'log': {'disabled': True}, 'inbounds': inbounds, 'outbounds': outbounds,
                'route': {'rules': rules + [{'action': 'reject'}], 'default_domain_resolver': 'system-dns'},
                'dns': {'servers': [{'type': 'local', 'tag': 'system-dns'}], 'strategy': 'ipv4_only'},
            }
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as output:
                json.dump(config, output)
        with subprocess.Popen([SING_BOX, 'run', '-c', str(path)], stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
            try:
                for _ in range(35):
                    try:
                        for port in ports:
                            with socket.create_connection(('127.0.0.1', port), timeout=.15):
                                pass
                        break
                    except OSError:
                        if process.poll() is not None:
                            raise RuntimeError('backup checker could not start')
                        time.sleep(.1)
                else:
                    raise RuntimeError('backup checker port did not start')
                with ThreadPoolExecutor(max_workers=min(MAX_PARALLEL_CHECKS, len(nodes))) as pool:
                    return dict(zip((node['name'] for node in nodes), pool.map(measurement, ports)))
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(3)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()


def _region_of(node):
    name = node.get('name', '')
    for region in ('日本', '新加坡', '美国'):
        if region in name:
            return region
    return '其他'


def choose_backups(nodes, timings, previous):
    reachable = [node for node in nodes if timings[node['name']] is not None]
    if not reachable:
        return ([previous] if previous else []), 0
    ordered = sorted(reachable, key=lambda node: timings[node['name']])
    picked = []
    seen_regions = set()
    if previous:
        prev_match = next((n for n in ordered if n['name'] == previous['name']), None)
        if prev_match:
            picked.append(prev_match)
            seen_regions.add(_region_of(prev_match))
    for node in ordered:
        region = _region_of(node)
        if region not in seen_regions:
            picked.append(node)
            seen_regions.add(region)
        if len(picked) >= 3:
            break
    if len(picked) < 3:
        for node in ordered:
            if node not in picked:
                picked.append(node)
            if len(picked) >= 3:
                break
    return picked, len(reachable)


def choose_backup(nodes, timings, previous):
    picked, count = choose_backups(nodes, timings, previous)
    return (picked[0] if picked else previous), count


class RedSubscription:
    def __init__(self, source_path, cache_path):
        self.source_path = source_path
        self.cache_path = cache_path
        self.lock = Lock()
        self.snapshot = None
        try:
            saved = json.loads(cache_path.read_text())
            if saved['nodes'] and type(saved['updated_at']) in (int, float):
                self.snapshot = saved
        except (OSError, KeyError, TypeError, ValueError):
            pass

    def get(self):
        with self.lock:
            return self.snapshot

    def publish(self, value):
        save_atomic(self.cache_path, value)
        with self.lock:
            self.snapshot = value
        return value

    def refresh(self):
        url = check_source(self.source_path.read_text().strip())
        opener = build_opener(ProxyHandler({}), SameHostRedirect())
        request = Request(url, headers={'User-Agent': SOURCE_AGENT, 'Accept-Encoding': 'identity'})
        with opener.open(request, timeout=15) as response:
            check_source(response.geturl())
            data = response.read(MAX_SIZE + 1)
        if len(data) > MAX_SIZE:
            raise ValueError('backup subscription too large')
        updated = {**(self.get() or {}), 'nodes': backup_nodes(data), 'updated_at': time.time(),
                   'candidate_version': CANDIDATE_VERSION}
        return self.publish(updated)

    def check_routes(self):
        saved = self.get()
        timings = probe_nodes(saved['nodes'])
        selected_list, count = choose_backups(saved['nodes'], timings, saved.get('selected'))
        selected = selected_list[0] if selected_list else saved.get('selected')
        if not selected_list and saved.get('selected_list'):
            selected_list = saved['selected_list']
        return self.publish({**saved, 'selected': selected, 'selected_list': selected_list,
                             'checked_at': time.time(), 'healthy': count})

    def periodic(self):
        while True:
            cached = self.get()
            refresh_due = (not cached or cached.get('candidate_version') != CANDIDATE_VERSION
                           or time.time() - cached['updated_at'] >= REFRESH_SECONDS)
            if refresh_due:
                try:
                    updated = self.refresh()
                    logging.info('刷新外部备用节点成功，候选数 %d', len(updated['nodes']))
                except (OSError, ValueError, yaml.YAMLError, RecursionError) as error:
                    logging.warning('刷新外部失败，保留已有节点，错误类型 %s', type(error).__name__)
            current = self.get()
            if current and (refresh_due or 'selected_list' not in current or time.time() - current.get('checked_at', 0) >= CHECK_SECONDS):
                try:
                    checked = self.check_routes()
                    if not checked['healthy']:
                        logging.warning('本轮外部候选均未通过联网检测，保留上次选择')
                except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                    logging.warning('外部联网检测失败，错误类型 %s', type(error).__name__)
            time.sleep(CHECK_SECONDS)
