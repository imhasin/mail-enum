"""
Golden-file tests on transcripts captured from real daemons (Dovecot 2.3.21
with Pigeonhole, Postfix 3.8.6) configured by benchmark/services.py. Each
transcript is parsed with the same functions the scanner uses, and the result
is compared with tests/golden/expected/<name>.json.

    UPDATE_GOLDEN=1 pytest tests/test_golden_transcripts.py   # after an intended change
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from mail_enum import imap as imapmod
from mail_enum import pop3 as pop3mod
from mail_enum import sieve as sievemod
from mail_enum import smtp as smtpmod

GOLDEN = Path(__file__).parent / "golden"
UPDATE = os.environ.get("UPDATE_GOLDEN") == "1"


def _lines(name: str) -> list[str]:
    return (GOLDEN / "transcripts" / f"{name}.txt").read_text(encoding="utf-8").replace("\r\n", "\n").splitlines()


def parse_imap(lines):
    greeting = lines[0]
    resp = imapmod.ImapResponse(ok=True, status="OK", text="", untagged=[ln for ln in lines[1:] if ln.startswith("* CAPABILITY")])
    caps = imapmod.parse_capabilities(resp, greeting)
    return {"capabilities": caps, "auth_mechanisms": imapmod.auth_mechanisms(caps),
            "logindisabled": "LOGINDISABLED" in [c.upper() for c in caps]}


def parse_pop3(lines):
    start = lines.index("+OK", 1) + 1
    end = lines.index(".", start)
    caps, sasl = pop3mod.parse_capa(lines[start:end])
    return {"capabilities": caps, "sasl": sasl}


def parse_sieve(lines):
    caps, sasl = sievemod.parse_capabilities(lines)
    return {"capabilities": caps, "sasl": sasl}


def parse_smtp(lines):
    ehlo = [ln[4:] for ln in lines if ln.startswith("250")]
    resp = smtpmod.SmtpResponse(code=250, ok=True, text="", lines=ehlo)
    exts, auth = smtpmod.parse_ehlo(resp)
    return {"extensions": exts, "auth_mechanisms": auth}


CASES = [
    ("dovecot_imap_hardened", parse_imap, {"logindisabled": True, "auth_mechanisms": []}),
    ("dovecot_imap_plainauth", parse_imap, {"logindisabled": False, "auth_mechanisms": ["PLAIN", "LOGIN"]}),
    ("dovecot_pop3_hardened", parse_pop3, {"sasl": []}),
    ("dovecot_pop3_plainauth", parse_pop3, {"sasl": ["PLAIN", "LOGIN"]}),
    ("dovecot_sieve_hardened", parse_sieve, {"sasl": []}),
    ("dovecot_sieve_plainauth", parse_sieve, {"sasl": ["PLAIN", "LOGIN"]}),
    ("postfix_ehlo_hardened", parse_smtp, {"auth_mechanisms": []}),
    ("postfix_ehlo_notls_auth", parse_smtp, {"auth_mechanisms": ["PLAIN", "LOGIN"]}),
    ("postfix_ehlo_vrfy", parse_smtp, {"auth_mechanisms": []}),
]


@pytest.mark.parametrize("name,parser,must", CASES, ids=[c[0] for c in CASES])
def test_transcript_golden(name, parser, must):
    parsed = parser(_lines(name))
    for key, value in must.items():  # the security-relevant bits, asserted explicitly
        assert parsed[key] == value, key
    path = GOLDEN / "expected" / f"{name}.json"
    text = json.dumps(parsed, indent=1, sort_keys=True) + "\n"
    if UPDATE:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return
    assert path.is_file(), f"missing {path}; run with UPDATE_GOLDEN=1"
    assert text == path.read_text(encoding="utf-8")
