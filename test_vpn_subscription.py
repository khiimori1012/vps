"""验证重启、跨月与计数回退不会把流量错误清零或重复计入。"""

import copy
import datetime as dt
import unittest

from vpn_subscription import accumulate, period, period_key


def timestamp(value):
    return dt.datetime.fromisoformat(value).replace(tzinfo=dt.timezone.utc).timestamp()


class TrafficTests(unittest.TestCase):
    def state(self, time='2026-10-30T00:00:00'):
        value = timestamp(time)
        return {'interface': 'eth0', 'periods': {period_key(value, 29): {'rx': 1000, 'tx': 2000}},
                'last_sample': {'time': value, 'boot_id': 'a', 'rx': 100, 'tx': 200}}

    def test_normal_and_duplicate_sample(self):
        state = self.state()
        sample = {'time': timestamp('2026-10-30T00:01:00'), 'boot_id': 'a', 'rx': 140, 'tx': 280}
        accumulate(state, sample, 29)
        self.assertEqual(state['periods']['2026-10-29'], {'rx': 1040, 'tx': 2080})
        accumulate(state, sample, 29)
        self.assertEqual(state['periods']['2026-10-29'], {'rx': 1040, 'tx': 2080})

    def test_reboot_keeps_previous_usage(self):
        state = self.state()
        sample = {'time': timestamp('2026-10-30T00:01:00'), 'boot_id': 'b', 'rx': 20, 'tx': 30}
        accumulate(state, sample, 29)
        self.assertEqual(state['periods']['2026-10-29'], {'rx': 1020, 'tx': 2030})

    def test_counter_reset_without_reboot(self):
        state = self.state()
        sample = {'time': timestamp('2026-10-30T00:01:00'), 'boot_id': 'a', 'rx': 10, 'tx': 20}
        accumulate(state, sample, 29)
        self.assertEqual(state['periods']['2026-10-29'], {'rx': 1010, 'tx': 2020})

    def test_cycle_boundary(self):
        state = self.state('2026-11-28T23:59:30')
        sample = {'time': timestamp('2026-11-29T00:00:30'), 'boot_id': 'a', 'rx': 200, 'tx': 400}
        accumulate(state, sample, 29)
        self.assertEqual(state['periods']['2026-10-29'], {'rx': 1050, 'tx': 2100})
        self.assertEqual(state['periods']['2026-11-29'], {'rx': 50, 'tx': 100})

    def test_exact_boundary(self):
        state = self.state('2026-11-28T23:59:00')
        sample = {'time': timestamp('2026-11-29T00:00:00'), 'boot_id': 'a', 'rx': 200, 'tx': 400}
        accumulate(state, sample, 29)
        self.assertEqual(state['periods']['2026-11-29'], {'rx': 0, 'tx': 0})

    def test_february_and_year_end(self):
        self.assertEqual(period_key(timestamp('2027-02-28T12:00:00'), 29), '2027-02-28')
        self.assertEqual(period_key(timestamp('2028-02-28T12:00:00'), 29), '2028-01-29')
        _, end = period(timestamp('2026-12-30T00:00:00'), 29)
        self.assertEqual(end, timestamp('2027-01-29T00:00:00'))

    def test_time_goes_back_rejected(self):
        state = self.state()
        previous = copy.deepcopy(state)
        sample = {'time': timestamp('2026-10-29T23:59:59'), 'boot_id': 'a', 'rx': 200, 'tx': 300}
        with self.assertRaises(ValueError):
            accumulate(state, sample, 29)
        self.assertEqual(state, previous)


if __name__ == '__main__':
    unittest.main()
