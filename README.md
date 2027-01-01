# LogSentry — Week 3

Local authentication log analysis with Linux sshd and LogSentry formats, repeated-failure detection, and CSV and JSON alert reports.

## Ethics and privacy

Analyse only logs from systems you own or have written permission to use. Unauthorized scanning or attacks are illegal. All included hostnames, usernames, addresses and events are fictional. The program reads local files and makes no network requests.

## Requirements

Python 3. No third-party packages are required.

## Run

From this directory:

```bash
python report.py samples/linux_auth.log --format linux --year 2026
python report.py samples/logsentry_auth.log --format logsentry --output reports-app
python -m unittest -v test_week3
```

On Windows, use `py` instead of `python` if that is your installed launcher. The default output directory is `reports`. Existing alert files in the selected output directory are overwritten.

Linux traditional syslog timestamps omit the year. Supply `--year` for the year of the input; otherwise the current year is used. Dates are treated as local times. Split logs across year boundaries before analysis. The Linux parser supports common sshd Failed/Accepted password and publickey messages with IPv4 or IPv6 addresses. Other messages are skipped.

## Example result

```text
Skipped malformed or unreadable lines: 12
Lines: 12 | Valid: 11 | Skipped: 1 | Alerts: 1
TIME                 IP               USER          COUNT  RULE
------------------------------------------------------------------------------
2026-01-15 10:01:20  192.168.1.99     demo1             5  repeated_failed_logins
```

The sample has five failures from `192.168.1.99` within 80 seconds. Another IP has five failures spread over an hour and is not flagged. The alert records the triggering user and time. The CSV and JSON files in `reports` are the Linux sample output.

## How it works

- `log_parser.py` validates dates and IP addresses and normalizes both formats. Invalid lines are counted and skipped, including lines with invalid UTF-8.
- `alerts.py` sorts failures and checks a sliding window per IP. The first window with at least 5 failures in 120 seconds creates an alert. Both endpoints are included. Change `FAILURE_THRESHOLD` and `WINDOW_SECONDS` in this module to adjust the rule.
- `report.py` prints a summary and writes `alerts.csv` and `alerts.json` with time, IP, user, count and rule. Empty files produce empty reports with a warning. Missing or unreadable files produce a clear error.
- `test_week3.py` checks both formats, detection boundaries, exports, malformed input and missing files.

## Demonstration

Run the Linux command above, then open `reports/alerts.csv` or `reports/alerts.json`. Capture the terminal and report for your internship post.
