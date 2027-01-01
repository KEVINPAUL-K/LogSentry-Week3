import csv
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from alerts import detect
from log_parser import parse_line, read_log
from report import export_alerts

ROOT = Path(__file__).resolve().parent


class Week3Tests(unittest.TestCase):
    def test_both_formats_normalize(self):
        a, bad_a, total_a = read_log(ROOT / 'samples/logsentry_auth.log', 'logsentry', 2026)
        b, bad_b, total_b = read_log(ROOT / 'samples/linux_auth.log', 'linux', 2026)
        self.assertEqual(a, b)
        self.assertEqual((bad_a, bad_b, total_a, total_b), ([12], [12], 12, 12))

    def test_linux_success_and_invalid_user(self):
        line = 'Jan 15 10:00:00 labhost sshd[12]: Failed password for invalid user demo from 192.168.1.9 port 1234 ssh2'
        self.assertEqual(parse_line(line, 'linux', 2026)['status'], 'FAILED')
        line = line.replace('Failed password for invalid user', 'Accepted publickey for')
        self.assertEqual(parse_line(line, 'linux', 2026)['status'], 'SUCCESS')

    def test_invalid_dates_and_ips(self):
        for line in ['2026-02-30 10:00:00 user=a ip=192.168.1.1 status=FAILED',
                     '2026-01-01 10:00:00 user=a ip=999.1.1.1 status=FAILED']:
            self.assertIsNone(parse_line(line, 'logsentry', 2026))

    def test_detection_and_spread(self):
        records, _, _ = read_log(ROOT / 'samples/linux_auth.log', 'linux', 2026)
        result = detect(list(reversed(records)))
        self.assertEqual(len(result), 1)
        self.assertEqual((result[0]['ip'], result[0]['count']), ('192.168.1.99', 5))
        self.assertEqual(detect(records, threshold=6), [])

    def test_window_boundary(self):
        records = [{'timestamp': t, 'ip': '192.168.1.1', 'username': 'a', 'status': 'FAILED'}
                   for t in ['2026-01-15 10:00:00', '2026-01-15 10:02:00']]
        self.assertEqual(len(detect(records, 2, 120)), 1)
        self.assertEqual(detect(records, 2, 119), [])

    def test_exports(self):
        records, _, _ = read_log(ROOT / 'samples/linux_auth.log', 'linux', 2026)
        alerts = detect(records)
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            export_alerts(alerts, folder)
            self.assertEqual(json.loads((folder / 'alerts.json').read_text()), alerts)
            with (folder / 'alerts.csv').open(newline='', encoding='utf-8') as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(rows[0]['count'], '5')

    def test_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = subprocess.run([sys.executable, str(ROOT / 'report.py'), str(Path(tmp) / 'missing.log')],
                               capture_output=True, text=True)
            self.assertEqual(p.returncode, 1)
            self.assertIn('not found', p.stderr)
            self.assertNotIn('Traceback', p.stderr)

    def test_empty_and_bad_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'input.log'
            path.write_bytes(b'')
            self.assertEqual(read_log(path, 'linux', 2026), ([], [], 0))
            path.write_bytes(b'\xff\ninvalid\n')
            self.assertEqual(read_log(path, 'linux', 2026), ([], [1, 2], 2))


if __name__ == '__main__':
    unittest.main()
