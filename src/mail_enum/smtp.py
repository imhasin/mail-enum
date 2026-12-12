"""Minimal, bounded SMTP (RFC 5321) client: greeting, EHLO/HELO, STARTTLS,
AUTH PLAIN/LOGIN, MAIL FROM/RCPT TO (stopping before DATA - see scanner.py's
open-relay test, which never actually sends a message body), VRFY/EXPN,
RSET/QUIT.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from . import ntlm
from .wire import LineSocket, ProtocolError

MAX_RESPONSE_LINES = 2000  # bound on a multi-line EHLO/VRFY/EXPN response from a hostile server


@dataclass
class SmtpResponse:
    code: int
    ok: bool
    text: str
    lines: List[str] = field(default_factory=list)


class SmtpClient:
    def __init__(self, host: str, port: int, connect_timeout: float = 10.0, read_timeout: float = 15.0):
        self.sock = LineSocket(host, port, connect_timeout, read_timeout)
        self.banner: str = ""

    def connect(self) -> None:
        self.sock.connect()

    def close(self) -> None:
        self.sock.close()

    def _read_response(self, deadline: Optional[float] = None) -> SmtpResponse:
        """SMTP multi-line replies use 'CODE-text' for continuation lines and
        'CODE text' (or 'CODE') for the final line - RFC 5321 §4.2.1."""
        lines: List[str] = []
        code = 0
        for _ in range(MAX_RESPONSE_LINES):
            raw = self.sock.read_line(deadline=deadline).decode("utf-8", "replace")
            if len(raw) < 3 or not raw[:3].isdigit():
                raise ProtocolError(f"malformed SMTP response line: {raw!r}")
            code = int(raw[:3])
            lines.append(raw[4:] if len(raw) > 3 else "")
            if len(raw) == 3 or raw[3] == " ":
                break
            if raw[3] != "-":
                raise ProtocolError(f"malformed SMTP response continuation: {raw!r}")
        else:
            raise ProtocolError(f"SMTP response exceeded {MAX_RESPONSE_LINES} lines - aborting")
        return SmtpResponse(code=code, ok=(200 <= code < 400), text=lines[-1], lines=lines)

    def read_banner(self, deadline: Optional[float] = None) -> SmtpResponse:
        resp = self._read_response(deadline=deadline)
        self.banner = resp.lines[0] if resp.lines else ""
        return resp

    def _cmd(self, line: str, deadline: Optional[float] = None) -> SmtpResponse:
        self.sock.send_line(line.encode("utf-8", "replace"))
        return self._read_response(deadline=deadline)

    def ehlo(self, domain: str = "mail-enum.invalid", deadline: Optional[float] = None) -> SmtpResponse:
        return self._cmd(f"EHLO {domain}", deadline=deadline)

    def helo(self, domain: str = "mail-enum.invalid", deadline: Optional[float] = None) -> SmtpResponse:
        return self._cmd(f"HELO {domain}", deadline=deadline)

    def starttls(self, deadline: Optional[float] = None) -> SmtpResponse:
        return self._cmd("STARTTLS", deadline=deadline)

    def vrfy(self, name: str, deadline: Optional[float] = None) -> SmtpResponse:
        return self._cmd(f"VRFY {name}", deadline=deadline)

    def expn(self, name: str, deadline: Optional[float] = None) -> SmtpResponse:
        return self._cmd(f"EXPN {name}", deadline=deadline)

    def mail_from(self, address: str, deadline: Optional[float] = None) -> SmtpResponse:
        return self._cmd(f"MAIL FROM:<{address}>", deadline=deadline)

    def rcpt_to(self, address: str, deadline: Optional[float] = None) -> SmtpResponse:
        return self._cmd(f"RCPT TO:<{address}>", deadline=deadline)

    def rset(self, deadline: Optional[float] = None) -> SmtpResponse:
        return self._cmd("RSET", deadline=deadline)

    def auth_plain(self, user: str, password: str, deadline: Optional[float] = None) -> SmtpResponse:
        token = base64.b64encode(b"\x00" + user.encode("utf-8") + b"\x00" + password.encode("utf-8")).decode("ascii")
        return self._cmd(f"AUTH PLAIN {token}", deadline=deadline)

    def auth_login(self, user: str, password: str, deadline: Optional[float] = None) -> SmtpResponse:
        resp = self._cmd("AUTH LOGIN", deadline=deadline)
        if resp.code != 334:
            return resp
        resp = self._cmd(base64.b64encode(user.encode("utf-8")).decode("ascii"), deadline=deadline)
        if resp.code != 334:
            return resp
        return self._cmd(base64.b64encode(password.encode("utf-8")).decode("ascii"), deadline=deadline)

    def auth_ntlm_challenge(self, deadline: Optional[float] = None) -> Optional[bytes]:
        """Send a credential-free ``AUTH NTLM`` negotiate (RFC 4954) and return the
        server's raw Type-2 challenge bytes, or None. The SASL exchange is cancelled
        with a ``*`` line - a Type-3 (which would carry a response) is never sent."""
        resp = self._cmd(f"AUTH NTLM {ntlm.build_negotiate()}", deadline=deadline)
        if resp.code != 334:
            return None
        challenge = ntlm.decode_b64_challenge(resp.text)
        try:
            self._cmd("*", deadline=deadline)  # abort the exchange
        except Exception:
            pass
        return challenge

    def quit(self, deadline: Optional[float] = None) -> SmtpResponse:
        try:
            return self._cmd("QUIT", deadline=deadline)
        except Exception:
            return SmtpResponse(code=0, ok=False, text="")


def parse_ehlo(resp: SmtpResponse) -> Tuple[List[str], List[str]]:
    """Returns (extension_keywords, auth_mechanisms) from an EHLO response."""
    exts: List[str] = []
    auth: List[str] = []
    for line in resp.lines[1:]:  # lines[0] is the greeting/domain echo
        parts = line.split()
        if not parts:
            continue
        exts.append(parts[0].upper())
        if parts[0].upper() == "AUTH":
            auth.extend(p.upper() for p in parts[1:])
    return exts, auth
