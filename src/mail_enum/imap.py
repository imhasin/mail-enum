"""Minimal, bounded IMAP4rev1 (RFC 3501) client: greeting, CAPABILITY,
STARTTLS, LOGIN, LIST, STATUS, SELECT, a bounded FETCH of header text, LOGOUT.

Every string argument we send that didn't originate in this module's own
fixed command vocabulary (credentials, mailbox names - including ones the
*server* handed back to us via LIST, which are untrusted input) is sent as
an IMAP literal (``{N}<N bytes>``) rather than interpolated into a quoted
string. A literal needs no escaping at all, so there is no quoting bug to
get wrong and no way for a crafted mailbox name or password to break out
of its argument.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import List, Optional, Union

from . import ntlm
from .wire import LineSocket, ProtocolError

MAX_UNTAGGED_LINES = 20000
MAX_LITERAL = 1_048_576  # 1 MiB cap on any single literal we'll read (e.g. a FETCH body)

_LITERAL_TAIL = re.compile(r"\{(\d+)\+?\}$")


@dataclass
class ImapResponse:
    ok: bool
    status: str
    text: str
    untagged: List[str] = field(default_factory=list)
    literals: List[bytes] = field(default_factory=list)


class ImapClient:
    def __init__(self, host: str, port: int, connect_timeout: float = 10.0, read_timeout: float = 15.0):
        self.sock = LineSocket(host, port, connect_timeout, read_timeout)
        self._tag_counter = 0
        self.greeting = ""

    def connect(self) -> None:
        self.sock.connect()

    def close(self) -> None:
        self.sock.close()

    def _next_tag(self) -> str:
        self._tag_counter += 1
        return f"A{self._tag_counter:03d}"

    def _read_one_server_line(self, deadline: Optional[float], max_literal: int = MAX_LITERAL):
        raw = self.sock.read_line(deadline=deadline)
        text = raw.decode("utf-8", "replace")
        literal_data = b""
        m = _LITERAL_TAIL.search(text)
        if m:
            n = int(m.group(1))
            literal_data = self.sock.read_literal(n, max_len=max_literal, deadline=deadline)
            rest = self.sock.read_line(deadline=deadline).decode("utf-8", "replace")
            text = text[: m.start()] + f"<<{n}-byte literal>>" + rest
        return text, literal_data

    def read_greeting(self, deadline: Optional[float] = None) -> str:
        text, _ = self._read_one_server_line(deadline)
        self.greeting = text
        return text

    def _send_with_literals(self, tag: str, parts: List[Union[str, bytes]], deadline: Optional[float] = None) -> None:
        pending = tag
        for part in parts:
            if isinstance(part, bytes):
                pending += f" {{{len(part)}}}"
                self.sock.send(pending.encode("utf-8", "replace") + b"\r\n")
                cont = self.sock.read_line(deadline=deadline)
                if not cont.startswith(b"+"):
                    raise ProtocolError(f"server rejected literal continuation: {cont!r}")
                self.sock.send(part)
                pending = ""
            else:
                if "\r" in part or "\n" in part:
                    raise ProtocolError("refusing to send a command argument containing CR or LF")
                # Always a separating space, even right after a literal (where `pending`
                # is "" but the literal bytes just sent still need separating from this).
                pending += " " + part
        self.sock.send(pending.encode("utf-8", "replace") + b"\r\n")

    def command(
        self,
        name: str,
        args: Optional[List[Union[str, bytes]]] = None,
        deadline: Optional[float] = None,
        max_lines: int = MAX_UNTAGGED_LINES,
    ) -> ImapResponse:
        tag = self._next_tag()
        self._send_with_literals(tag, [name] + list(args or []), deadline=deadline)
        untagged: List[str] = []
        literals: List[bytes] = []
        tag_prefix = (tag + " ").upper()
        for _ in range(max_lines):
            text, literal = self._read_one_server_line(deadline)
            if literal:
                literals.append(literal)
            if text.upper().startswith(tag_prefix):
                parts = text.split(None, 2)
                status = parts[1].upper() if len(parts) > 1 else "BAD"
                status_text = parts[2] if len(parts) > 2 else ""
                return ImapResponse(ok=(status == "OK"), status=status, text=status_text, untagged=untagged, literals=literals)
            untagged.append(text)
        raise ProtocolError(f"no tagged response for {tag} within {max_lines} lines")

    # -- high level commands --------------------------------------------------

    def capability(self, deadline: Optional[float] = None) -> ImapResponse:
        return self.command("CAPABILITY", deadline=deadline)

    def starttls(self, deadline: Optional[float] = None) -> ImapResponse:
        return self.command("STARTTLS", deadline=deadline)

    def login(self, user: str, password: str, deadline: Optional[float] = None) -> ImapResponse:
        return self.command("LOGIN", [user.encode("utf-8", "replace"), password.encode("utf-8", "replace")], deadline=deadline)

    def list_(self, reference: str = "", pattern: str = "*", deadline: Optional[float] = None) -> ImapResponse:
        return self.command("LIST", [reference.encode("utf-8"), pattern.encode("utf-8")], deadline=deadline)

    def status(self, mailbox: str, items=("MESSAGES", "UNSEEN", "RECENT"), deadline: Optional[float] = None) -> ImapResponse:
        return self.command("STATUS", [mailbox.encode("utf-8", "replace"), "(" + " ".join(items) + ")"], deadline=deadline)

    def select(self, mailbox: str, deadline: Optional[float] = None) -> ImapResponse:
        return self.command("SELECT", [mailbox.encode("utf-8", "replace")], deadline=deadline)

    def examine(self, mailbox: str, deadline: Optional[float] = None) -> ImapResponse:
        """Read-only SELECT: never changes \\Seen/\\Recent state."""
        return self.command("EXAMINE", [mailbox.encode("utf-8", "replace")], deadline=deadline)

    def fetch_bodies(self, seq_range: str, deadline: Optional[float] = None) -> ImapResponse:
        """Whole messages via BODY.PEEK[] (PEEK: does not set \\Seen)."""
        return self.command("FETCH", [seq_range, "(BODY.PEEK[])"], deadline=deadline)

    def fetch_headers(self, seq_range: str, deadline: Optional[float] = None) -> ImapResponse:
        return self.command("FETCH", [seq_range, "(BODY.PEEK[HEADER])"], deadline=deadline)

    def authenticate_ntlm_challenge(self, deadline: Optional[float] = None) -> Optional[bytes]:
        """Send a credential-free ``AUTHENTICATE NTLM`` negotiate (RFC 3501 SASL) and
        return the server's raw Type-2 challenge bytes, or None. The exchange is
        cancelled with a ``*`` continuation - no Type-3 (which would carry a
        response) is ever sent, so this can neither authenticate nor guess a password.

        This drives the SASL continuation dance directly rather than through
        ``command()``: ``AUTHENTICATE NTLM`` -> ``+`` (send base64 Type-1) ->
        ``+ <base64 Type-2>`` -> ``*`` to abort -> tagged ``NO``."""
        tag = self._next_tag()
        self.sock.send(f"{tag} AUTHENTICATE NTLM\r\n".encode("ascii"))
        line = self.sock.read_line(deadline=deadline).decode("utf-8", "replace")
        if not line.startswith("+"):  # server declined the mechanism (tagged NO/BAD)
            return None
        self.sock.send(ntlm.build_negotiate().encode("ascii") + b"\r\n")
        line2 = self.sock.read_line(deadline=deadline).decode("utf-8", "replace")
        challenge = ntlm.decode_b64_challenge(line2[1:]) if line2.startswith("+") else None
        try:
            self.sock.send(b"*\r\n")  # abort the AUTHENTICATE
            tag_prefix = (tag + " ").upper().encode("ascii")
            for _ in range(10):  # drain to the tagged response, bounded
                if self.sock.read_line(deadline=deadline).upper().startswith(tag_prefix):
                    break
        except Exception:
            pass
        return challenge

    def logout(self, deadline: Optional[float] = None) -> ImapResponse:
        try:
            return self.command("LOGOUT", deadline=deadline)
        except Exception:
            return ImapResponse(ok=False, status="BAD", text="")


def parse_capabilities(resp: ImapResponse, greeting: str = "") -> List[str]:
    """CAPABILITY can arrive as an untagged '* CAPABILITY ...' line, or pre-advertised
    in the greeting as '* OK [CAPABILITY ...] ...' - check both."""
    for line in resp.untagged + [greeting]:
        m = re.search(r"CAPABILITY\s+(.*?)(\]|$)", line, re.IGNORECASE)
        if m:
            return m.group(1).split()
    return []


def auth_mechanisms(caps: List[str]) -> List[str]:
    return [c.split("=", 1)[1].upper() for c in caps if c.upper().startswith("AUTH=")]


_LIST_LINE = re.compile(r'^\*\s+LIST\s+\(([^)]*)\)\s+(?:"([^"]*)"|(\S+))\s+(?:"((?:[^"\\]|\\.)*)"|(\S+)|(<<\d+-byte literal>>))\s*$', re.IGNORECASE)


def parse_list_line(line: str) -> Optional[dict]:
    m = _LIST_LINE.match(line.strip())
    if not m:
        return None
    flags = m.group(1).split()
    name = m.group(4) or m.group(5)
    if name is None:
        return {"flags": flags, "name": None, "unsupported": "literal-encoded mailbox name"}
    name = name.replace('\\"', '"').replace("\\\\", "\\")
    return {"flags": flags, "name": name, "unsupported": None}


def parse_status_line(line: str) -> Optional[dict]:
    m = re.match(r'^\*\s+STATUS\s+(?:"((?:[^"\\]|\\.)*)"|(\S+))\s+\(([^)]*)\)\s*$', line.strip(), re.IGNORECASE)
    if not m:
        return None
    name = (m.group(1) or m.group(2) or "").replace('\\"', '"').replace("\\\\", "\\")
    kv = m.group(3).split()
    stats = {}
    for i in range(0, len(kv) - 1, 2):
        try:
            stats[kv[i].upper()] = int(kv[i + 1])
        except ValueError:
            continue
    return {"name": name, "stats": stats}


_EXISTS = re.compile(r"^\*\s+(\d+)\s+EXISTS\b", re.IGNORECASE)


def parse_exists(untagged: List[str]) -> Optional[int]:
    for line in untagged:
        m = _EXISTS.match(line)
        if m:
            return int(m.group(1))
    return None
