"""Minimal, bounded POP3 (RFC 1939) client: just enough to enumerate a
server (banner, CAPA/STLS, USER/PASS/APOP, STAT/LIST/UIDL/TOP) without
pulling in a general-purpose mail library."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from . import ntlm
from .wire import LineSocket, ProtocolError

MAX_MULTILINE_LINES = 20000  # bound on a LIST/UIDL/TOP response from a hostile/huge mailbox


@dataclass
class Pop3Response:
    ok: bool
    text: str
    lines: List[str] = field(default_factory=list)


class Pop3Client:
    def __init__(self, host: str, port: int, connect_timeout: float = 10.0, read_timeout: float = 15.0):
        self.sock = LineSocket(host, port, connect_timeout, read_timeout)
        self.banner: str = ""
        self.apop_challenge: Optional[str] = None

    def connect(self) -> None:
        self.sock.connect()

    def close(self) -> None:
        self.sock.close()

    def read_banner(self, deadline: Optional[float] = None) -> str:
        line = self.sock.read_line(deadline=deadline).decode("utf-8", "replace")
        self.banner = line
        if line.startswith("+OK") and "<" in line and ">" in line:
            start = line.find("<")
            end = line.find(">", start)
            if end > start:
                self.apop_challenge = line[start:end + 1]
        return line

    def _cmd(self, line: str, deadline: Optional[float] = None) -> Pop3Response:
        self.sock.send_line(line.encode("utf-8", "replace"))
        resp = self.sock.read_line(deadline=deadline).decode("utf-8", "replace")
        ok = resp.startswith("+OK")
        return Pop3Response(ok=ok, text=resp)

    def _multiline(self, cmd: str, deadline: Optional[float] = None, max_lines: int = MAX_MULTILINE_LINES) -> Pop3Response:
        resp = self._cmd(cmd, deadline=deadline)
        if not resp.ok:
            return resp
        lines: List[str] = []
        while True:
            raw = self.sock.read_line(deadline=deadline).decode("utf-8", "replace")
            if raw == ".":
                break
            if raw.startswith(".."):
                raw = raw[1:]  # RFC 1939 byte-stuffing
            lines.append(raw)
            if len(lines) > max_lines:
                raise ProtocolError(f"multiline response exceeded {max_lines} lines - aborting")
        resp.lines = lines
        return resp

    def capa(self, deadline: Optional[float] = None) -> Optional[List[str]]:
        resp = self._multiline("CAPA", deadline=deadline)
        return resp.lines if resp.ok else None

    def stls(self, deadline: Optional[float] = None) -> Pop3Response:
        return self._cmd("STLS", deadline=deadline)

    def user(self, name: str, deadline: Optional[float] = None) -> Pop3Response:
        return self._cmd(f"USER {name}", deadline=deadline)

    def pass_(self, password: str, deadline: Optional[float] = None) -> Pop3Response:
        return self._cmd(f"PASS {password}", deadline=deadline)

    def apop(self, name: str, digest_hex: str, deadline: Optional[float] = None) -> Pop3Response:
        return self._cmd(f"APOP {name} {digest_hex}", deadline=deadline)

    def stat(self, deadline: Optional[float] = None) -> Pop3Response:
        return self._cmd("STAT", deadline=deadline)

    def list_(self, deadline: Optional[float] = None) -> Pop3Response:
        return self._multiline("LIST", deadline=deadline)

    def uidl(self, deadline: Optional[float] = None) -> Pop3Response:
        return self._multiline("UIDL", deadline=deadline)

    def top(self, msg_num: int, lines: int, deadline: Optional[float] = None) -> Pop3Response:
        return self._multiline(f"TOP {msg_num} {lines}", deadline=deadline)

    def auth_ntlm_challenge(self, deadline: Optional[float] = None) -> Optional[bytes]:
        """Send a credential-free ``AUTH NTLM`` SASL negotiate and return the server's
        raw Type-2 challenge bytes, or None. Cancels with ``*`` - no Type-3 is sent.

        Flow (RFC 5034 SASL): ``AUTH NTLM`` -> ``+ <challenge>`` continuation ->
        client sends the base64 Type-1 -> ``+ <base64 Type-2>`` -> client aborts."""
        r1 = self._cmd("AUTH NTLM", deadline=deadline)
        if not r1.text.startswith("+"):  # server declined the mechanism
            return None
        self.sock.send_line(ntlm.build_negotiate().encode("ascii"))
        line = self.sock.read_line(deadline=deadline).decode("utf-8", "replace")
        challenge = ntlm.decode_b64_challenge(line[1:]) if line.startswith("+") else None
        try:
            self.sock.send_line(b"*")  # abort the exchange
            self.sock.read_line(deadline=deadline)
        except Exception:
            pass
        return challenge

    def quit(self, deadline: Optional[float] = None) -> Pop3Response:
        try:
            return self._cmd("QUIT", deadline=deadline)
        except Exception:
            return Pop3Response(ok=False, text="")


def apop_digest(challenge: str, password: str) -> str:
    import hashlib

    return hashlib.md5((challenge + password).encode("utf-8")).hexdigest()


def parse_capa(lines: List[str]) -> Tuple[List[str], List[str]]:
    """Returns (capability_names, sasl_mechanisms)."""
    caps = []
    sasl: List[str] = []
    for line in lines:
        parts = line.split()
        if not parts:
            continue
        caps.append(parts[0])
        if parts[0].upper() == "SASL":
            sasl.extend(p.upper() for p in parts[1:])
    return caps, sasl
