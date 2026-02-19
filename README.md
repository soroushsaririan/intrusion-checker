# Intrusion Checker

A live, log based intrusion detection system for the terminal. It tails an Apache style access log, matches requests against a set of regex rules, tracks brute force attempts per IP, and renders a live dashboard using `rich`.

## Setup

```bash
pip install rich
```

## Usage

Start the log generator in one terminal, then run the sentinel in another.

```bash
python generator.py        # starts writing to access.log
python sentinel.py         # monitors access.log and displays the dashboard
```

Custom paths:

```bash
python generator.py /tmp/test.log
python sentinel.py --log /tmp/test.log --rules rules.json
```

## Detection rules

Rules live in `rules.json`. Each pattern has a name, a risk level (`HIGH` or `MEDIUM`), and a regex that is matched against the request path. 

The brute force rule is separate, it tracks 401 responses per each IP over a rolling time window and fires when a configurable threshold is passed.

| Attack type       | Risk   | Method              |
|-------------------|--------|---------------------|
| SQL Injection      | HIGH   | regex on path       |
| Path Traversal     | HIGH   | regex on path       |
| Command Injection  | HIGH   | regex on path       |
| XSS Attempt        | MEDIUM | regex on path       |
| Brute Force        | HIGH   | 401 count / 60 s    |

## Files

```
sentinel.py      main engine
generator.py     writes mock traffic to a log file
rules.json       detection patterns and brute-force config
```
