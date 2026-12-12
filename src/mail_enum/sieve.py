"""Minimal, bounded ManageSieve (RFC 5804) client, port 4190: capability
greeting, STARTTLS, AUTHENTICATE "PLAIN", LISTSCRIPTS, LOGOUT.

Scope is deliberately narrow - ManageSieve has no username-enumeration oracle
worth testing (SASL failure doesn't usefully distinguish "no such user" from
"wrong password" the way POP3/IMAP/SMTP do) and no bulk mailbox-style data to
walk, so this covers discovery/TLS/capabilities/a safe credential verify and
a bounded listing of script names - not every corner of the RFC.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from typing import List, Tuple

from .wire import LineSocket, ProtocolError

MAX_RESPONSE_LINES = 2000
MAX_LITERAL = 65536
_LITERAL_TAIL = re.compile(r"\{(\d+)\+?\}$")


@dataclass
class SieveResponse:
    ok: bool
    text: str
    lines: List[str] = field(default_factory=list)


class SieveClient:
    def __init__(self, host: str, port: int, connect_timeout: float = 10.0, read_timeout: float = 15.0):
        self.sock = LineSocket(host, port, connect_timeout, read_timeout)

    def connect(self) -> None:
        self.sock.connect()

    def close(self) -> None:
        self.sock.close()

    def _read_one_line(self, deadline, max_literal: int = MAX_LITERAL) -> str:
        raw = self.sock.read_line(deadline=deadline)
        text = raw.decode("utf-8", "replace")
        m = _LITERAL_TAIL.search(text)
        if m:
            n = int(m.group(1))
            self.sock.read_literal(n, max_len=max_literal, deadline=deadline)
            rest = self.sock.read_line(deadline=deadline).decode("utf-8", "replace")
            text = text[: m.start()] + f"<<{n}-byte literal>>" + rest
        return text

    def _read_until_completion(self, deadline=None, max_lines: int = MAX_RESPONSE_LINES) -> SieveResponse:
        lines: List[str] = []
        for _ in range(max_lines):
            line = self._read_one_line(deadline)
            upper = line.upper()
            if upper.startswith("OK"):
                return SieveResponse(ok=True, text=line, lines=lines)
            if upper.startswith("NO") or upper.startswith("BYE"):
                return SieveResponse(ok=False, text=line, lines=lines)
            lines.append(line)
        raise ProtocolError(f"ManageSieve response exceeded {max_lines} lines - aborting")

    def read_greeting(self, deadline=None) -> SieveResponse:
        return self._read_until_completion(deadline)

    def _cmd(self, line: str, deadline=None) -> SieveResponse:
        self.sock.send_line(line.encode("utf-8", "replace"))
        return self._read_until_completion(deadline)

    def capability(self, deadline=None) -> SieveResponse:
        return self._cmd("CAPABILITY", deadline=deadline)

    def starttls(self, deadline=None) -> SieveResponse:
        return self._cmd("STARTTLS", deadline=deadline)

    def authenticate_plain(self, user: str, password: str, deadline=None) -> SieveResponse:
        token = base64.b64encode(b"\x00" + user.encode("utf-8") + b"\x00" + password.encode("utf-8")).decode("ascii")
        # base64 output is only [A-Za-z0-9+/=] - always safe inside a quoted string, no escaping needed.
        return self._cmd(f'AUTHENTICATE "PLAIN" "{token}"', deadline=deadline)

    def listscripts(self, deadline=None) -> SieveResponse:
        return self._cmd("LISTSCRIPTS", deadline=deadline)

    def logout(self, deadline=None) -> SieveResponse:
        try:
            return self._cmd("LOGOUT", deadline=deadline)
        except Exception:
            return SieveResponse(ok=False, text="")


def parse_script_name(line: str) -> str:
    """LISTSCRIPTS returns one quoted script name per line (optionally followed
    by an ACTIVE atom); strip the quoting rather than reporting it verbatim."""
    m = re.match(r'^"((?:[^"\\]|\\.)*)"', line.strip())
    if not m:
        return line.strip()
    return m.group(1).replace('\\"', '"').replace("\\\\", "\\")


def parse_capabilities(lines: List[str]) -> Tuple[List[str], List[str]]:
    """Returns (capability_names, sasl_mechanisms) from greeting/CAPABILITY lines
    shaped like `"NAME"` or `"NAME" "VALUE"`."""
    names: List[str] = []
    sasl: List[str] = []
    for line in lines:
        m = re.match(r'^"([A-Za-z0-9_.]+)"(?:\s+"((?:[^"\\]|\\.)*)")?\s*$', line.strip())
        if not m:
            continue
        name = m.group(1).upper()
        names.append(name)
        if name == "SASL" and m.group(2):
            sasl.extend(m.group(2).split())
    return names, sasl
