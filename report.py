"""Analyze a local authentication log and export alerts."""
import argparse
import csv
from datetime import datetime
import json
from pathlib import Path
import sys

from alerts import detect
from log_parser import read_log

FIELDS = ['time', 'ip', 'user', 'count', 'rule']


def export_alerts(alerts, directory):
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / 'alerts.csv').open('w', encoding='utf-8', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(alerts)
    with (directory / 'alerts.json').open('w', encoding='utf-8') as f:
        json.dump(alerts, f, indent=2)
        f.write('\n')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('logfile', type=Path)
    parser.add_argument('--format', choices=['logsentry', 'linux'], default='logsentry')
    parser.add_argument('--year', type=int, default=datetime.now().year,
                        help='Year for Linux syslog timestamps, which omit the year')
    parser.add_argument('--output', type=Path, default=Path('reports'))
    args = parser.parse_args(argv)
    if not 1 <= args.year <= 9999:
        parser.error('--year must be between 1 and 9999')
    try:
        records, skipped, total = read_log(args.logfile, args.format, args.year)
    except FileNotFoundError:
        print(f'Log file not found: {args.logfile}', file=sys.stderr)
        return 1
    except OSError as exc:
        print(f'Cannot read log: {exc}', file=sys.stderr)
        return 1
    if total == 0:
        print('Warning: log file is empty.')
    if skipped:
        print('Skipped malformed or unreadable lines:', ', '.join(map(str, skipped)))
    alerts = detect(records)
    try:
        export_alerts(alerts, args.output)
    except OSError as exc:
        print(f'Cannot write reports: {exc}', file=sys.stderr)
        return 1
    print(f'\nLines: {total} | Valid: {len(records)} | Skipped: {len(skipped)} | Alerts: {len(alerts)}')
    print(f"{'TIME':19}  {'IP':15}  {'USER':12}  {'COUNT':>5}  RULE")
    print('-' * 78)
    for a in alerts:
        print(f"{a['time']:19}  {a['ip']:15}  {a['user']:12}  {a['count']:5}  {a['rule']}")
    if not alerts:
        print('No alerts found.')
    print(f'Reports: {args.output / "alerts.csv"} and {args.output / "alerts.json"}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
