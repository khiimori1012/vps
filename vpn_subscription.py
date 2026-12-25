"""按月保存服务器网卡流量，并给私有订阅附带用量。仅使用 Python 标准库。"""

import argparse
import calendar
import datetime as dt
import fcntl
import hashlib
import hmac
import json
import os
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

UTC = dt.timezone.utc


def month_start(year, month, day, timezone=UTC):
    return dt.datetime(year, month, min(day, calendar.monthrange(year, month)[1]), tzinfo=timezone)


def period(timestamp, reset_day, timezone=UTC):
    now = dt.datetime.fromtimestamp(timestamp, timezone)
    start = month_start(now.year, now.month, reset_day, timezone)
    if now < start:
        year, month = (now.year - 1, 12) if now.month == 1 else (now.year, now.month - 1)
        start = month_start(year, month, reset_day, timezone)
    year, month = (start.year + 1, 1) if start.month == 12 else (start.year, start.month + 1)
    return start.timestamp(), month_start(year, month, reset_day, timezone).timestamp()


def period_key(timestamp, reset_day, timezone=UTC):
    start, _ = period(timestamp, reset_day, timezone)
    return dt.datetime.fromtimestamp(start, timezone).strftime('%Y-%m-%d')


def accumulate(state, sample, reset_day, timezone=UTC):
    """同次启动用计数差；重启后计入本次启动值；跨月按采样间隔分配。"""
    previous = state['last_sample']
    if sample['time'] < previous['time']:
        raise ValueError('系统时间倒退，暂不更新流量')
    reset = sample['boot_id'] != previous['boot_id']
    delta = {}
    for direction in ('rx', 'tx'):
        current, old = sample[direction], previous[direction]
        delta[direction] = current if reset or current < old else current - old
    if reset:
        state['restart_count'] = state.get('restart_count', 0) + 1

    start, end = previous['time'], sample['time']
    assigned = {'rx': 0, 'tx': 0}
    segments = []
    cursor = start
    while cursor < end:
        _, boundary = period(cursor, reset_day, timezone)
        stop = min(end, boundary)
        segments.append((cursor, stop))
        cursor = stop
    if not segments:
        segments = [(end, end)]
    for index, (left, right) in enumerate(segments):
        key = period_key(left, reset_day, timezone)
        entry = state['periods'].setdefault(key, {'rx': 0, 'tx': 0})
        for direction in ('rx', 'tx'):
            amount = (delta[direction] - assigned[direction] if index == len(segments) - 1
                      else round(delta[direction] * (right - left) / (end - start)))
            entry[direction] += amount
            assigned[direction] += amount
    # 零点恰好采样时，新周期也应存在，且不继承上期用量。
    state['periods'].setdefault(period_key(end, reset_day, timezone), {'rx': 0, 'tx': 0})
    state['last_sample'] = sample
    state['periods'] = dict(sorted(state['periods'].items())[-24:])
    return state


def read_sample(interface):
    root = Path('/sys/class/net') / interface / 'statistics'
    return {
        'time': dt.datetime.now(UTC).timestamp(),
        'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
        'rx': int((root / 'rx_bytes').read_text()),
        'tx': int((root / 'tx_bytes').read_text()),
    }


def save_atomic(path, value, mode=0o600):
    path = Path(path)
    fd, temporary = tempfile.mkstemp(prefix='.usage-', dir=path.parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as target:
            os.fchmod(target.fileno(), mode)
            json.dump(value, target, ensure_ascii=False, indent=2)
            target.write('\n')
            target.flush()
            os.fsync(target.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


class Meter:
    def __init__(self, config):
        self.config = config
        self.offset_hours = config.get('reset_utc_offset_hours', 0)
        self.timezone = dt.timezone(dt.timedelta(hours=self.offset_hours))
        self.path = Path(config['state_file'])
        self.lock = self.path.with_suffix('.lock')

    def _result_from_state(self, state, timestamp):
        key = period_key(timestamp, self.config['reset_day'], self.timezone)
        entry = state['periods'].get(key, {'rx': 0, 'tx': 0})
        return {**entry, 'sample_time': timestamp, 'period': key,
                'total': self.config['total_bytes']}

    def sample(self, initialize=False):
        with self.lock.open('a') as lock:
            os.chmod(self.lock, 0o600)
            fcntl.flock(lock, fcntl.LOCK_EX)
            sample = read_sample(self.config['interface'])
            if initialize:
                if self.path.exists():
                    raise ValueError('已有流量记录，拒绝重新初始化')
                baseline = self.config['baseline']
                if period_key(sample['time'], self.config['reset_day'], self.timezone) != baseline['period']:
                    raise ValueError('面板起点不属于当前计费周期')
                state = {
                    'version': 1,
                    'interface': self.config['interface'],
                    'baseline': baseline,
                    'last_sample': baseline['sample'],
                    'periods': {baseline['period']: {'rx': baseline['rx'], 'tx': baseline['tx']}},
                    'restart_count': 0,
                }
            else:
                state = json.loads(self.path.read_text())
            if state['interface'] != self.config['interface']:
                raise ValueError('网卡已变化，需要人工确认统计起点')
            state = accumulate(state, sample, self.config['reset_day'], self.timezone)
            save_atomic(self.path, state)
            return self._result_from_state(state, sample['time'])

    def latest(self, max_age=90):
        """优先复用近期已保存计数，避免每次请求触发同步写盘或被时钟微调中断。"""
        if self.path.exists():
            try:
                state = json.loads(self.path.read_text())
                saved_time = state['last_sample']['time']
                now = dt.datetime.now(UTC).timestamp()
                if -60 <= now - saved_time <= max_age:
                    return self._result_from_state(state, saved_time)
            except (OSError, KeyError, ValueError, TypeError):
                pass
        try:
            return self.sample()
        except ValueError:
            if self.path.exists():
                state = json.loads(self.path.read_text())
                return self._result_from_state(state, state['last_sample']['time'])
            raise


def make_handler(config, meter):
    # 只保存订阅口令的摘要；访问日志不记录 URL、口令或配置内容。
    devices = config['devices']
    offset = config.get('reset_utc_offset_hours', 0)
    tz_label = 'UTC' if offset == 0 else f'UTC{offset:+g}'

    class SubscriptionHandler(BaseHTTPRequestHandler):
        server_version = 'Subscription'
        sys_version = ''
        timeout = 10

        def log_message(self, format, *args):
            pass

        def do_HEAD(self):
            self.do_GET()

        def do_GET(self):
            if not self.path.startswith('/s/') or not self.path.endswith('.yaml'):
                self.send_error(404)
                return
            token = self.path[3:-5]
            digest = hashlib.sha256(token.encode()).hexdigest()
            selected = next((item for item in devices
                             if hmac.compare_digest(item['token_sha256'], digest)), None)
            if selected is None:
                self.send_error(404)
                return
            try:
                usage = meter.latest() if hasattr(meter, 'latest') else meter.sample()
                content = Path(selected['file']).read_bytes()
                timestamp = dt.datetime.fromtimestamp(usage['sample_time'], UTC).isoformat()
                remaining = max(0, usage['total'] - usage['rx'] - usage['tx'])
                prefix = (f'# 全机流量估算：包含网站和所有 VPN 设备；官方账单以服务商面板为准。\n'
                          f'# 本次统计 {timestamp}；周期从 {usage["period"]} 00:00 {tz_label} 开始。\n'
                          f'# 已用 {(usage["rx"] + usage["tx"]) / 2**30:.3f} GiB；'
                          f'剩余 {remaining / 2**30:.3f} GiB；总量 {usage["total"] / 2**30:.0f} GiB。\n')
                body = prefix.encode() + content
            except Exception:
                # 不返回旧余额，也不向访问者泄露配置路径或异常细节。
                self.send_error(503, 'Traffic statistics temporarily unavailable')
                return
            self.send_response(200)
            self.send_header('Content-Type', 'text/yaml; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Content-Disposition', f'attachment; filename="GreenCloud-JP-{selected["device"]}.yaml"')
            self.send_header('Subscription-Userinfo', f'upload={usage["rx"]}; download={usage["tx"]}; total={usage["total"]}; expire=0')
            self.send_header('Profile-Update-Interval', '6')
            self.send_header('Profile-Web-Page-Url', config['provider_url'])
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('X-Traffic-Estimated', 'true')
            self.send_header('X-Traffic-Updated-At', timestamp)
            self.send_header('X-Traffic-Remaining-Bytes', str(remaining))
            self.end_headers()
            if self.command != 'HEAD':
                self.wfile.write(body)

    return SubscriptionHandler


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('command', choices=['init', 'sample', 'serve'])
    parser.add_argument('--config', default='/etc/greencloud-vpn-sub/config.json')
    args = parser.parse_args()
    config = json.loads(Path(args.config).read_text())
    meter = Meter(config)
    if args.command in ('init', 'sample'):
        print(json.dumps(meter.sample(initialize=args.command == 'init')))
    else:
        server = ThreadingHTTPServer(('127.0.0.1', config['port']), make_handler(config, meter))
        server.daemon_threads = True
        server.serve_forever()


if __name__ == '__main__':
    main()
