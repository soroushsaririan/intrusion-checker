#!/usr/bin/env python3
import argparse
import json
import re
import sys
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional

from rich import box
from rich.align import Align
from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

_LOG_RE = re.compile(
    r'^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"(?:\S+)\s+(\S+)\s+\S+"\s+(\d{3})'
)


@dataclass
class Alert:
    timestamp: str
    source_ip: str
    attack_type: str
    risk: str


@dataclass
class _Rule:
    name: str
    risk: str
    pattern: re.Pattern


@dataclass
class _BFConfig:
    threshold: int
    window: int
    risk: str


class RuleEngine:
    def __init__(self, path: str):
        self._rules: list[_Rule] = []
        self.bf: _BFConfig = _BFConfig(threshold=5, window=60, risk="HIGH")
        self._load(path)

    def _load(self, path: str) -> None:
        try:
            raw = json.loads(Path(path).read_text())
        except FileNotFoundError:
            raise SystemExit(f"[!] Rules file not found: {path}")
        except json.JSONDecodeError as exc:
            raise SystemExit(f"[!] Malformed rules JSON: {exc}")

        for entry in raw.get("patterns", []):
            try:
                compiled = re.compile(entry["regex"], re.IGNORECASE)
                self._rules.append(
                    _Rule(entry["name"], entry["risk"], compiled)
                )
            except re.error as exc:
                print(
                    f"[!] Skipping '{entry.get('name', '?')}'"
                    f" — invalid regex: {exc}",
                    file=sys.stderr,
                )

        bf = raw.get("brute_force", {})
        self.bf = _BFConfig(
            threshold=bf.get("threshold", 5),
            window=bf.get("window_seconds", 60),
            risk=bf.get("risk", "HIGH"),
        )

    def match(self, request_path: str) -> Optional[_Rule]:
        for rule in self._rules:
            if rule.pattern.search(request_path):
                return rule
        return None


class BruteForceTracker:
    def __init__(self, threshold: int, window: int):
        self._threshold = threshold
        self._window = window
        self._history: dict[str, deque[float]] = defaultdict(deque)
        self._alerted: set[str] = set()

    def check(self, ip: str, status: int, ts: float) -> bool:
        if status != 401:
            return False

        dq = self._history[ip]
        dq.append(ts)
        cutoff = ts - self._window
        while dq and dq[0] < cutoff:
            dq.popleft()

        if len(dq) > self._threshold:
            if ip not in self._alerted:
                self._alerted.add(ip)
                return True
        else:
            self._alerted.discard(ip)

        return False


def _tail(path: str):
    """Yield log lines as they are appended; yield None on idle ticks."""
    p = Path(path)
    while not p.exists():
        yield None
        time.sleep(0.2)

    with p.open("r") as fh:
        fh.seek(0, 2)
        while True:
            line = fh.readline()
            if line:
                yield line.rstrip()
            else:
                time.sleep(0.08)
                yield None


_RISK_STYLE = {
    "HIGH": "bold red",
    "MEDIUM": "bold yellow",
    "LOW": "bold green",
}


def _risk_text(level: str) -> Text:
    return Text(f"  {level}  ", style=_RISK_STYLE.get(level, "white"))


def _build_table(alerts: list[Alert]) -> Table:
    tbl = Table(
        box=box.SIMPLE_HEAVY,
        show_header=True,
        header_style="bold bright_white",
        border_style="bright_black",
        row_styles=["", "dim"],
        expand=True,
        pad_edge=True,
    )
    tbl.add_column("Timestamp", style="cyan", no_wrap=True, width=10)
    tbl.add_column("Source IP", style="bright_white", width=18)
    tbl.add_column("Attack Type", width=22)
    tbl.add_column("Risk", justify="center", width=10)

    for alert in alerts[-40:]:
        tbl.add_row(
            alert.timestamp,
            alert.source_ip,
            alert.attack_type,
            _risk_text(alert.risk),
        )

    return tbl


def _build_dashboard(
    alerts: list[Alert],
    lines: int,
    threats: int,
    log_file: str,
    uptime: str,
    waiting: bool,
) -> Layout:
    layout = Layout()
    layout.split_column(
        Layout(name="header", size=3),
        Layout(name="body"),
        Layout(name="footer", size=3),
    )

    title = Text(
        "⚡  INTRUSION CHECKER  ·  Log-Based Intrusion Detection System",
        style="bold white",
        justify="center",
    )
    layout["header"].update(
        Panel(
            Align.center(title),
            style="on dark_blue",
            border_style="blue",
        )
    )

    if waiting:
        body_content = Panel(
            Align.center(
                Text(
                    f"Waiting for log file: {log_file} …",
                    style="dim italic",
                )
            ),
            border_style="bright_black",
        )
    elif not alerts:
        body_content = Panel(
            Align.center(
                Text(
                    "Monitoring — no threats detected yet.",
                    style="dim italic",
                )
            ),
            title="[bold green]● All Clear[/bold green]",
            border_style="green",
        )
    else:
        body_content = Panel(
            _build_table(alerts),
            title=(
                f"[bold red]🚨 Threat Detections"
                f" ({len(alerts)} total)[/bold red]"
            ),
            border_style="red",
        )
    layout["body"].update(body_content)

    stats = Text(justify="center")
    stats.append("Lines Processed ", style="dim")
    stats.append(f"{lines:,}", style="bold cyan")
    stats.append("   │   ", style="bright_black")
    stats.append("Threats Detected ", style="dim")
    stats.append(f"{threats:,}", style="bold red")
    stats.append("   │   ", style="bright_black")
    stats.append("Log ", style="dim")
    stats.append(log_file, style="bold yellow")
    stats.append("   │   ", style="bright_black")
    stats.append("Uptime ", style="dim")
    stats.append(uptime, style="bold green")

    layout["footer"].update(
        Panel(Align.center(stats), border_style="bright_black")
    )

    return layout


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Intrusion Checker — real-time log-based IDS"
    )
    parser.add_argument(
        "--log",
        default="access.log",
        metavar="FILE",
        help="Log file to monitor",
    )
    parser.add_argument(
        "--rules",
        default="rules.json",
        metavar="FILE",
        help="Rules JSON file",
    )
    args = parser.parse_args()

    engine = RuleEngine(args.rules)
    bf_tracker = BruteForceTracker(engine.bf.threshold, engine.bf.window)

    alerts: list[Alert] = []
    lines_seen = 0
    start = time.monotonic()
    console = Console()

    def uptime_str() -> str:
        s = int(time.monotonic() - start)
        h, rem = divmod(s, 3600)
        m, sec = divmod(rem, 60)
        return f"{h:02d}:{m:02d}:{sec:02d}"

    waiting = not Path(args.log).exists()
    initial = _build_dashboard(
        alerts, 0, 0, args.log, "00:00:00", waiting
    )

    try:
        with Live(
            initial,
            refresh_per_second=8,
            console=console,
            screen=True,
        ) as live:
            for raw in _tail(args.log):
                waiting = False
                if raw is None:
                    live.update(
                        _build_dashboard(
                            alerts,
                            lines_seen,
                            len(alerts),
                            args.log,
                            uptime_str(),
                            False,
                        )
                    )
                    continue

                lines_seen += 1
                m = _LOG_RE.match(raw)
                if not m:
                    continue

                ip, _ts, path, status_str = m.groups()
                status = int(status_str)
                now = time.time()

                rule = engine.match(path)
                if rule:
                    alerts.append(
                        Alert(
                            timestamp=datetime.now().strftime("%H:%M:%S"),
                            source_ip=ip,
                            attack_type=rule.name,
                            risk=rule.risk,
                        )
                    )

                if bf_tracker.check(ip, status, now):
                    alerts.append(
                        Alert(
                            timestamp=datetime.now().strftime("%H:%M:%S"),
                            source_ip=ip,
                            attack_type="Brute Force",
                            risk=engine.bf.risk,
                        )
                    )

                live.update(
                    _build_dashboard(
                        alerts,
                        lines_seen,
                        len(alerts),
                        args.log,
                        uptime_str(),
                        False,
                    )
                )

    except KeyboardInterrupt:
        console.print("\n[bold yellow]  Monitoring stopped.[/bold yellow]")


if __name__ == "__main__":
    main()
