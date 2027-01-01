"""Create repeated-failure alerts from normalized local events."""
from collections import defaultdict, deque
from datetime import datetime, timedelta

FAILURE_THRESHOLD = 5
WINDOW_SECONDS = 120
RULE_NAME = 'repeated_failed_logins'


def detect(records, threshold=FAILURE_THRESHOLD, window_seconds=WINDOW_SECONDS):
    if threshold < 1 or window_seconds < 1:
        raise ValueError('Threshold and window must be positive')
    events = sorted((datetime.strptime(r['timestamp'], '%Y-%m-%d %H:%M:%S'),
                     r['ip'], r['username']) for r in records if r['status'] == 'FAILED')
    windows, flagged, result = defaultdict(deque), set(), []
    duration = timedelta(seconds=window_seconds)
    for stamp, ip, user in events:
        queue = windows[ip]
        while queue and stamp - queue[0] > duration:
            queue.popleft()
        queue.append(stamp)
        if len(queue) >= threshold and ip not in flagged:
            result.append({'time': stamp.isoformat(' '), 'ip': ip, 'user': user,
                           'count': len(queue), 'rule': RULE_NAME})
            flagged.add(ip)
    return result
