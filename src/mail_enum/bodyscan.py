"""Secret detection over mail fetched after a successful login.

A mailbox on a lab or engagement target is a common place for the next
credential: "here are your ssh credentials", a password-reset thread in Sent
Items, a forwarded config. mail-enum reads (never changes) a bounded number of
recent messages and runs them through scansecret-core - the same rule table
smb-sharesift, scansecret and snmp-pentest-tool use - so a rule fix there
reaches mail too.

scansecret-core is an optional dependency (``pip install 'mail-enum[secrets]'``);
without it ``--scan-bodies`` explains how to get it and does nothing else.

Hostile-input bounds: every message arrives through the IMAP/POP3 readers'
own caps (1 MiB literal, bounded line count); here the decoded text handed to
the engine is capped per message and per run, MIME walking is capped by part
count, and parse errors drop the message rather than the scan.
"""

from __future__ import annotations

import email
import email.policy
import html
import re
from dataclasses import dataclass, field
from typing import List, Optional

MAX_TEXT_PER_MESSAGE = 512 * 1024
MAX_TEXT_PER_RUN = 16 * 1024 * 1024
MAX_PARTS = 64
MAX_MESSAGES_HARD = 200

_TAG = re.compile(r"<[^>]{0,2000}>")


class EngineUnavailable(RuntimeError):
    pass


@dataclass
class BodyFinding:
    where: str
    rule_id: str
    name: str
    severity: str
    category: str
    shown: str
    user: str = ""
    notes: List[str] = field(default_factory=list)
    line: str = ""


def message_text(raw: bytes) -> str:
    """Subject + every text part of a raw RFC 5322 message, decoded
    (quoted-printable/base64/charset), HTML reduced to text. Never raises."""
    try:
        msg = email.message_from_bytes(raw, policy=email.policy.default)
    except Exception:
        return raw[:MAX_TEXT_PER_MESSAGE].decode("utf-8", "replace")
    out: List[str] = []
    try:
        subj = msg.get("subject")
        if subj:
            out.append(f"Subject: {subj}")
    except Exception:
        pass
    n = 0
    try:
        parts = msg.walk()
        for part in parts:
            n += 1
            if n > MAX_PARTS:
                break
            if part.is_multipart() or part.get_content_maintype() != "text":
                continue
            try:
                body = part.get_content()
            except Exception:
                payload = part.get_payload(decode=True) or b""
                body = payload.decode("utf-8", "replace") if isinstance(payload, bytes) else str(payload)
            if not isinstance(body, str):
                continue
            if part.get_content_subtype() == "html":
                body = html.unescape(_TAG.sub(" ", body[:MAX_TEXT_PER_MESSAGE]))
            out.append(body)
            if sum(len(x) for x in out) >= MAX_TEXT_PER_MESSAGE:
                break
    except Exception:
        if not out:
            return raw[:MAX_TEXT_PER_MESSAGE].decode("utf-8", "replace")
    return "\n".join(out)[:MAX_TEXT_PER_MESSAGE]


class BodyScanner:
    def __init__(self, reveal: bool = False):
        try:
            from scansecret_core.detectors.engine import Engine, EngineOptions, FileCtx
            from scansecret_core.detectors.rules import load_ruleset
        except ImportError as e:  # pragma: no cover - exercised via the CLI message
            raise EngineUnavailable(
                "--scan-bodies needs scansecret-core: pipx inject mail-enum "
                "'scansecret-core @ git+https://github.com/imhasin/scansecret-core.git'"
            ) from e
        self._FileCtx = FileCtx
        self._reveal = reveal
        # the engine masks both the value and any recovered plaintext in its notes
        self._engine = Engine(load_ruleset(), EngineOptions(mode="deep", reveal=reveal))
        self._budget = MAX_TEXT_PER_RUN

    def scan(self, target: str, where: str, raw: bytes) -> List[BodyFinding]:
        if self._budget <= 0 or not raw:
            return []
        text = message_text(raw)[: self._budget]
        self._budget -= len(text)
        if not text.strip():
            return []
        # ".eml" so the prose / label rules that are gated to documents and mail apply
        safe = re.sub(r"[^\w.\-]", "_", where)[:120] or "message"
        ctx = self._FileCtx(target, "mail", f"mail\\{safe}.eml", len(text))
        out: List[BodyFinding] = []
        for f in self._engine.scan_text(ctx, text):
            if f.category == "pii":
                continue  # every mail is full of addresses; secrets only
            shown = f.secret or ""
            out.append(BodyFinding(
                where=where, rule_id=f.rule_id, name=f.rule_name, severity=f.severity, category=f.category,
                shown=shown, user=f.paired_user or "", notes=[n for n in (f.notes or []) if n],
            ))
        return out
