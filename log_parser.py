"""Parse local LogSentry and Linux sshd authentication logs."""
from datetime import datetime
from ipaddress import ip_address
import re

APP = re.compile(r"(?P<timestamp>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) "
                 r"user=(?P<username>[\w.-]+) ip=(?P<ip>[\d.]+) status=(?P<status>SUCCESS|FAILED)")
SSHD = re.compile(
    r"(?P<stamp>[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d) \S+ sshd\[\d+\]: "
    r"(?P<result>Failed|Accepted) (?:password|publickey) for (?:invalid user )?"
    r"(?P<username>[\w.-]+) from (?P<ip>[0-9a-fA-F:.]+) port \d+ ssh2(?::.*|\s.*)?")


def parse_line(line, fmt, year):
    """Return a normalized event or None for an unsupported or invalid line."""
    if fmt not in ('logsentry', 'linux'):
        raise ValueError('Format must be logsentry or linux')
    match = (APP if fmt == 'logsentry' else SSHD).fullmatch(line.strip())
    if not match:
        return None
    row = match.groupdict()
    try:
        ip_address(row['ip'])
        if fmt == 'linux':
            stamp = datetime.strptime(f"{year} {row['stamp']}", '%Y %b %d %H:%M:%S')
            row['status'] = 'FAILED' if row['result'] == 'Failed' else 'SUCCESS'
        else:
            stamp = datetime.strptime(row['timestamp'], '%Y-%m-%d %H:%M:%S')
    except ValueError:
        return None
    return {'timestamp': stamp.isoformat(' '), 'username': row['username'],
            'ip': row['ip'], 'status': row['status']}


def read_log(path, fmt, year):
    """Skip malformed or non-UTF-8 lines while preserving line numbers."""
    records, skipped, total = [], [], 0
    with open(path, 'rb') as log:
        for total, raw in enumerate(log, 1):
            try:
                row = parse_line(raw.decode('utf-8'), fmt, year)
            except UnicodeDecodeError:
                row = None
            if row is None:
                skipped.append(total)
            else:
                records.append(row)
    return records, skipped, total
