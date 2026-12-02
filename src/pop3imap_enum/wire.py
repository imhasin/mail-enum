"""Low-level, bounded line-oriented socket I/O shared by the POP3 and IMAP
clients, plus the TLS upgrade path (implicit and STARTTLS/STLS).

Every read here is bounded (max line length, max total bytes for a literal,
a hard wall-clock deadline per logical operation) so a hostile or broken
server - garbage bytes, no CRLF ever, a huge declared IMAP literal, a slow
drip of one byte at a time - can only make this time out or raise a clean
error, never allocate unbounded memory or block forever.
"""

from __future__ import annotations

import socket
import ssl
import time
from dataclasses import dataclass, field
from typing import Optional


class ProtocolError(Exception):
    """The server said something we won't parse further (oversized line,
    malformed literal, etc.) - never a reason to keep reading."""


class ConnectionClosed(Exception):
    pass


MAX_LINE = 8192  # a capability/status/tagged-response line has no business being bigger
MAX_LITERAL_DEFAULT = 65536  # bound on an IMAP {N} literal (e.g. a fetched header block)


@dataclass
class TLSInfo:
    active: bool = False
    method: str = "none"  # "implicit", "starttls", "none"
    verified: bool = False
    verify_error: Optional[str] = None
    protocol: Optional[str] = None
    cipher: Optional[str] = None
    peer_cert_der: Optional[bytes] = None
    injected_plaintext_detected: bool = False
    injected_plaintext_preview: Optional[str] = None


class LineSocket:
    """A TCP (optionally TLS-wrapped) socket with bounded, buffered line reads.

    Deliberately reads only as much as it needs: it never speculatively
    recv()s ahead of what the current read_line()/read_literal() call asked
    for beyond one recv() buffer's worth, and anything left over after a
    STARTTLS/STLS upgrade is explicitly surfaced via `take_pending_plaintext()`
    rather than silently carried into the TLS session - see `upgrade_tls()`.
    """

    def __init__(self, host: str, port: int, connect_timeout: float = 10.0, read_timeout: float = 15.0):
        self.host = host
        self.port = port
        self.connect_timeout = connect_timeout
        self.read_timeout = read_timeout
        self._sock: Optional[socket.socket] = None
        self._buf = b""
        self.tls = TLSInfo()

    # -- connection lifecycle -------------------------------------------------

    def connect(self) -> None:
        self._sock = socket.create_connection((self.host, self.port), timeout=self.connect_timeout)
        self._sock.settimeout(self.read_timeout)

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # -- raw byte I/O ---------------------------------------------------------

    def _recv_chunk(self) -> bytes:
        try:
            chunk = self._sock.recv(4096)
        except socket.timeout as e:
            raise TimeoutError(f"timed out waiting for data from {self.host}:{self.port}") from e
        except OSError as e:
            raise ConnectionClosed(f"connection error: {e}") from e
        if not chunk:
            raise ConnectionClosed("connection closed by remote host")
        return chunk

    def send(self, data: bytes) -> None:
        if self._sock is None:
            raise ConnectionClosed("not connected")
        try:
            self._sock.sendall(data)
        except OSError as e:
            raise ConnectionClosed(f"send failed: {e}") from e

    def send_line(self, line: bytes) -> None:
        if b"\r" in line or b"\n" in line:
            # CRLF injection into a command (e.g. from a username/password that embeds
            # one) would let a caller smuggle a second command into the session -
            # never allow this, regardless of what produced the line.
            raise ProtocolError("refusing to send a command line containing CR or LF")
        self.send(line + b"\r\n")

    def read_line(self, max_len: int = MAX_LINE, deadline: Optional[float] = None) -> bytes:
        """Read one CRLF- (or bare LF-) terminated line, bounded to `max_len` bytes
        and to `deadline` (a time.monotonic() timestamp) if given."""
        while b"\n" not in self._buf:
            if len(self._buf) > max_len:
                raise ProtocolError(f"line exceeded {max_len} bytes with no terminator - aborting")
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("deadline exceeded waiting for a line")
                self._sock.settimeout(min(self.read_timeout, remaining))
            self._buf += self._recv_chunk()
        line, _, rest = self._buf.partition(b"\n")
        if len(line) > max_len:
            raise ProtocolError(f"line exceeded {max_len} bytes - aborting")
        self._buf = rest
        return line[:-1] if line.endswith(b"\r") else line

    def read_literal(self, nbytes: int, max_len: int = MAX_LITERAL_DEFAULT, deadline: Optional[float] = None) -> bytes:
        """Read exactly `nbytes` of an IMAP literal (RFC 3501 {N}), refusing
        anything the server claims is larger than `max_len` instead of trying
        to honor an arbitrarily large declared length."""
        if nbytes < 0 or nbytes > max_len:
            raise ProtocolError(f"literal of {nbytes} bytes exceeds the {max_len}-byte cap - refusing to read it")
        while len(self._buf) < nbytes:
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("deadline exceeded waiting for literal data")
                self._sock.settimeout(min(self.read_timeout, remaining))
            self._buf += self._recv_chunk()
        data, self._buf = self._buf[:nbytes], self._buf[nbytes:]
        return data

    def take_pending_plaintext(self) -> bytes:
        """Drain and return whatever is left in the pre-TLS read buffer. Called
        right before `upgrade_tls()` so leftover bytes are surfaced as evidence
        of a possible STARTTLS command-injection/response-stuffing attempt
        rather than silently fed into (or lost across) the TLS session."""
        pending, self._buf = self._buf, b""
        return pending

    # -- TLS --------------------------------------------------------------

    def upgrade_tls(self, server_hostname: str, verify: bool = True, method: str = "starttls") -> None:
        """Wrap the current socket in TLS. Any bytes already buffered from
        before the upgrade are dropped (see `take_pending_plaintext()`; callers
        should fetch and record them as a finding before calling this) so a
        MITM that pipelines plaintext data ahead of the STARTTLS/STLS ack can
        never have it treated as authenticated post-upgrade traffic."""
        self._buf = b""
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        verify_error = None
        verified = verify
        try:
            wrapped = ctx.wrap_socket(self._sock, server_hostname=server_hostname)
        except ssl.SSLCertVerificationError as e:
            if verify:
                # Re-handshake without verification purely to recover certificate
                # metadata for the report; this connection is NOT used to send
                # credentials - see cli.py / scanner.py gating on tls.verified.
                verify_error = str(e)
                verified = False
                raw = socket.create_connection((self.host, self.port), timeout=self.connect_timeout)
                raw.settimeout(self.read_timeout)
                insecure_ctx = ssl.create_default_context()
                insecure_ctx.check_hostname = False
                insecure_ctx.verify_mode = ssl.CERT_NONE
                wrapped = insecure_ctx.wrap_socket(raw, server_hostname=server_hostname)
            else:
                raise
        self._sock = wrapped
        self._sock.settimeout(self.read_timeout)
        self.tls = TLSInfo(
            active=True,
            method=method,
            verified=verified,
            verify_error=verify_error,
            protocol=wrapped.version(),
            cipher=(wrapped.cipher() or (None,))[0],
            peer_cert_der=wrapped.getpeercert(binary_form=True),
        )
