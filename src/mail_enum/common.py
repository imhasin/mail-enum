"""Shared output/finding plumbing used by both the POP3 and IMAP scan paths,
and by cli.py. Kept separate from cli.py so scanner.py is testable without
going through argparse."""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, List, Optional

SCHEMA_VERSION = "1.0"
TOOL_NAME = "mail-enum"

# Strip C0/C1 control characters from anything that came off the wire (banners,
# capability strings, error text) before it reaches a terminal or a report -
# a hostile/honeypot server could otherwise inject ANSI/OSC escape sequences.
_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def clean(text) -> str:
    return _CTRL.sub("", str(text))


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class RateLimiter:
    """Paces calls to at most `rate` per second, shared across threads if needed.
    None/0 means unlimited (today's default, no throttling)."""

    def __init__(self, rate: Optional[float]):
        self.interval = (1.0 / rate) if rate and rate > 0 else 0.0
        self._lock = threading.Lock()
        self._next = 0.0

    def wait(self) -> None:
        if self.interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            start = self._next if self._next > now else now
            self._next = start + self.interval
        delay = start - now
        if delay > 0:
            time.sleep(delay)


@dataclass
class Finding:
    target: str
    finding_type: str
    severity: str
    evidence: object
    timestamp: str = field(default_factory=utc_now_iso)
    description: Optional[str] = None
    recommendation: Optional[str] = None
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = {
            "target": self.target,
            "finding_type": self.finding_type,
            "severity": self.severity,
            "evidence": self.evidence,
            "timestamp": self.timestamp,
        }
        if self.description is not None:
            d["description"] = self.description
        if self.recommendation is not None:
            d["recommendation"] = self.recommendation
        d["metadata"] = self.metadata
        return d


# ANSI colours as constants: a backslash inside an f-string expression is a
# SyntaxError before Python 3.12, and this package supports 3.9+.
_CYAN, _GREEN, _RED, _YELLOW, _BOLD = "\033[96m", "\033[92m", "\033[91m", "\033[93m", "\033[1m"


class Reporter:
    """Collects findings and prints human-readable narration, in one place so
    scanner.py never talks to stdout/stderr directly. `json_mode`/`report_mode`
    suppress the [*]/[+]/[-]/[!] narration the same way the sibling tools do."""

    def __init__(self, json_mode: bool = False, report_mode: bool = False, no_color: bool = False,
                 print_fn: Callable[[str], None] = print, err_fn: Optional[Callable[[str], None]] = None):
        self.json_mode = json_mode
        self.report_mode = report_mode
        self.no_color = no_color
        self._print = print_fn
        self._err = err_fn or (lambda s: None)
        self.findings: List[Finding] = []
        self._lock = threading.Lock()

    def _suppressed(self) -> bool:
        return self.json_mode or self.report_mode

    def _c(self, text: str, color: str) -> str:
        if self.no_color:
            return text
        return f"{color}{text}\033[0m"

    def display(self, msg: str) -> None:
        if not self._suppressed():
            self._print(f"{self._c('[*]', _CYAN)} {clean(msg)}")

    def success(self, msg: str) -> None:
        if not self._suppressed():
            self._print(f"{self._c('[+]', _GREEN)} {clean(msg)}")

    def fail(self, msg: str) -> None:
        if not self._suppressed():
            self._print(f"{self._c('[-]', _RED)} {clean(msg)}")

    def highlight(self, msg: str) -> None:
        if not self._suppressed():
            self._print(f"{self._c('[!]', _YELLOW)} {self._c(clean(msg), _BOLD)}")

    def warn_stderr(self, msg: str) -> None:
        self._err(f"[!] {clean(msg)}")

    def add_finding(self, target: str, finding_type: str, severity: str, evidence,
                     description: Optional[str] = None, recommendation: Optional[str] = None,
                     metadata: Optional[dict] = None) -> Finding:
        f = Finding(target=target, finding_type=finding_type, severity=severity, evidence=evidence,
                     description=description, recommendation=recommendation, metadata=metadata or {})
        with self._lock:
            self.findings.append(f)
        return f

    def build_json_document(self, target: str, tool_version: str) -> dict:
        with self._lock:
            findings = [f.to_dict() for f in self.findings]
        return {
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "tool_version": tool_version,
            "target": target,
            "generated_at": utc_now_iso(),
            "findings": findings,
        }


_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def render_markdown_report(doc: dict) -> str:
    lines = [
        f"# {doc['tool']} findings - {doc['target']}",
        "",
        f"- Tool version: `{doc['tool_version']}`",
        f"- Generated: {doc['generated_at']}",
        f"- Findings: {len(doc['findings'])}",
        "",
    ]
    if not doc["findings"]:
        lines.append("No findings recorded for this run.")
        return "\n".join(lines) + "\n"

    grouped: dict = {}
    for f in doc["findings"]:
        grouped.setdefault(f["finding_type"], []).append(f)

    for finding_type in sorted(grouped, key=lambda ft: _SEVERITY_ORDER.get(grouped[ft][0]["severity"], 9)):
        entries = grouped[finding_type]
        lines.append(f"## {finding_type}")
        lines.append("")
        for f in entries:
            lines.append(f"### {f['target']}")
            lines.append("")
            lines.append(f"- **Severity:** {f['severity']}")
            evidence = f["evidence"]
            if isinstance(evidence, (dict, list)):
                import json as _json

                evidence = _json.dumps(evidence, indent=2, default=str)
                lines.append(f"- **Evidence:**\n  ```\n  {evidence}\n  ```")
            else:
                # Plain-string evidence (banner/greeting/etc.) comes straight off
                # the wire from the target server - clean() it so a hostile
                # server can't inject ANSI/OSC terminal escapes into a report
                # that gets `cat`'d later (dict/list evidence above is safe
                # because json.dumps(..., default=str) already \u-escapes
                # control characters).
                lines.append(f"- **Evidence:** {clean(evidence)}")
            if f.get("description"):
                lines.append(f"- **Description:** {f['description']}")
            if f.get("recommendation"):
                lines.append(f"- **Recommendation:** {f['recommendation']}")
            lines.append(f"- **Timestamp:** {f['timestamp']}")
            lines.append("")
    return "\n".join(lines) + "\n"
