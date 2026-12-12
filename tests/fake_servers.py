"""Minimal scripted POP3/IMAP servers for tests, run in a background thread
on an ephemeral localhost port. Not protocol-complete - just enough wire
behavior (plus a few deliberately hostile variants) to exercise the client.
"""

from __future__ import annotations

import base64
import datetime
import re
import socket
import ssl
import struct
import threading
from typing import Callable

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


def make_self_signed_cert(common_name: str = "mail.test.invalid"):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(common_name)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_key_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    ) if hasattr(key, "private_key_bytes") else key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    return cert_pem, key_pem


class ScriptedServer:
    """Runs `handler(conn)` for exactly one connection per accept, in a daemon
    thread, on 127.0.0.1:<ephemeral port>."""

    def __init__(self, handler: Callable[[socket.socket], None]):
        self.handler = handler
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self.port = self._sock.getsockname()[1]
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop:
            self._sock.settimeout(0.5)
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            t = threading.Thread(target=self._run_one, args=(conn,), daemon=True)
            t.start()

    def _run_one(self, conn: socket.socket):
        conn.settimeout(5)
        try:
            self.handler(conn)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def stop(self):
        self._stop = True
        try:
            self._sock.close()
        except OSError:
            pass


def _sendall(conn, text: str):
    conn.sendall(text.encode("utf-8"))


def _recv_line(conn, max_len=8192) -> str:
    buf = b""
    while b"\n" not in buf:
        chunk = conn.recv(4096)
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
        if len(buf) > max_len:
            raise ValueError("line too long")
    line, _, _ = buf.partition(b"\n")
    return line.decode("utf-8", "replace").rstrip("\r")


_LITERAL_TAIL = re.compile(r"\{(\d+)\+?\}$")


def _recv_command(conn, max_len=8192) -> str:
    """Like `_recv_line`, but understands the client's IMAP literal syntax
    (`{N}` -> send `+ OK`, read exactly N bytes, then keep reading the rest
    of the logical command line) - the test IMAP handlers need this because
    the real client always sends LOGIN's username/password as literals."""
    text = _recv_line(conn, max_len)
    while True:
        m = _LITERAL_TAIL.search(text)
        if not m:
            return text
        n = int(m.group(1))
        conn.sendall(b"+ OK\r\n")
        data = b""
        while len(data) < n:
            chunk = conn.recv(min(4096, n - len(data)))
            if not chunk:
                raise ConnectionError("closed mid-literal")
            data += chunk
        rest = _recv_line(conn, max_len)
        text = text[: m.start()] + data.decode("utf-8", "replace") + rest


# --------------------------------------------------------------------------- #
# POP3 fakes
# --------------------------------------------------------------------------- #

def pop3_basic_handler(users=None, stls=True, apop=True, messages=None):
    users = users or {"alice": "Summer2024!"}
    messages = list(messages or [])

    def handler(conn: socket.socket):
        banner = "+OK POP3 ready" + (" <1234.1700000000@test.invalid>" if apop else "") + "\r\n"
        _sendall(conn, banner)
        authed_user = None
        while True:
            line = _recv_line(conn)
            cmd, _, rest = line.partition(" ")
            cmd = cmd.upper()
            if cmd == "CAPA":
                caps = ["TOP", "UIDL", "USER"]
                if stls:
                    caps.append("STLS")
                caps.append("SASL PLAIN LOGIN")
                _sendall(conn, "+OK Capability list follows\r\n" + "".join(f"{c}\r\n" for c in caps) + ".\r\n")
            elif cmd == "STLS" and stls:
                _sendall(conn, "+OK Begin TLS negotiation\r\n")
                cert_pem, key_pem = make_self_signed_cert()
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                import tempfile, os

                with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as cf, tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as kf:
                    cf.write(cert_pem)
                    kf.write(key_pem)
                    cf.flush()
                    kf.flush()
                    ctx.load_cert_chain(cf.name, kf.name)
                os.unlink(cf.name)
                os.unlink(kf.name)
                conn = ctx.wrap_socket(conn, server_side=True)
                conn.settimeout(5)
                continue
            elif cmd == "USER":
                name = rest.strip()
                if name in users:
                    authed_user = name
                    _sendall(conn, f"+OK {name} welcome\r\n")
                else:
                    _sendall(conn, "-ERR no such user\r\n")
            elif cmd == "PASS":
                if authed_user and users.get(authed_user) == rest.strip():
                    _sendall(conn, "+OK Logged in\r\n")
                    authed_user = ("OK", authed_user)
                else:
                    _sendall(conn, "-ERR authentication failed\r\n")
                    authed_user = None
            elif cmd == "STAT":
                _sendall(conn, f"+OK {len(messages)} 320\r\n" if messages else "+OK 2 320\r\n")
            elif cmd == "UIDL":
                _sendall(conn, "+OK\r\n1 uid-aaa\r\n2 uid-bbb\r\n.\r\n")
            elif cmd == "TOP":
                num = int(rest.split()[0]) if rest.split() and rest.split()[0].isdigit() else 0
                if messages and 1 <= num <= len(messages):
                    body = messages[num - 1].replace("\r\n", "\n").split("\n")
                    stuffed = "".join(("." + ln if ln.startswith(".") else ln) + "\r\n" for ln in body)
                    _sendall(conn, "+OK\r\n" + stuffed + ".\r\n")
                else:
                    _sendall(conn, "+OK\r\nSubject: hello\r\nFrom: a@b.test\r\n.\r\n")
            elif cmd == "QUIT":
                _sendall(conn, "+OK bye\r\n")
                return
            else:
                _sendall(conn, "-ERR unknown command\r\n")

    return handler


def pop3_userenum_leaky_handler(valid_users=("alice", "bob")):
    """USER responds +OK only for valid_users, -ERR otherwise - a leaky server."""

    def handler(conn: socket.socket):
        _sendall(conn, "+OK ready\r\n")
        while True:
            line = _recv_line(conn)
            cmd, _, rest = line.partition(" ")
            cmd = cmd.upper()
            if cmd == "CAPA":
                _sendall(conn, "+OK\r\nUSER\r\n.\r\n")
            elif cmd == "USER":
                if rest.strip() in valid_users:
                    _sendall(conn, "+OK send PASS\r\n")
                else:
                    _sendall(conn, "-ERR no such user\r\n")
            elif cmd == "QUIT":
                _sendall(conn, "+OK bye\r\n")
                return
            else:
                _sendall(conn, "-ERR\r\n")

    return handler


def pop3_lockout_handler():
    # Shared across connections, like a real server's per-account lockout counter -
    # this tool reconnects for every credential attempt, so the fixture must track
    # failures independently of the TCP session to be a realistic lockout simulation.
    state = {"failures": 0}

    def handler(conn: socket.socket):
        _sendall(conn, "+OK ready\r\n")
        while True:
            line = _recv_line(conn)
            cmd, _, rest = line.partition(" ")
            cmd = cmd.upper()
            if cmd == "CAPA":
                _sendall(conn, "+OK\r\nUSER\r\n.\r\n")
            elif cmd == "USER":
                _sendall(conn, "+OK\r\n")
            elif cmd == "PASS":
                state["failures"] += 1
                if state["failures"] >= 2:
                    _sendall(conn, "-ERR too many failed attempts, try again later\r\n")
                else:
                    _sendall(conn, "-ERR authentication failed\r\n")
            elif cmd == "QUIT":
                _sendall(conn, "+OK bye\r\n")
                return
            else:
                _sendall(conn, "-ERR\r\n")

    return handler


def pop3_stls_injection_handler():
    """Right after the STLS ack, immediately pipelines an extra plaintext line
    before the TLS handshake begins - the POP3 analogue of the IMAP STARTTLS
    injection fixture below."""

    def handler(conn: socket.socket):
        _sendall(conn, "+OK ready\r\n")
        _recv_line(conn)  # CAPA
        _sendall(conn, "+OK\r\nSTLS\r\n.\r\n")
        _recv_line(conn)  # STLS
        conn.sendall(b"+OK Begin TLS negotiation\r\n" + b"-ERR INJECTED PLAINTEXT LINE\r\n")
        cert_pem, key_pem = make_self_signed_cert()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        import tempfile, os

        with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as cf, tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as kf:
            cf.write(cert_pem)
            kf.write(key_pem)
            cf.flush()
            kf.flush()
            ctx.load_cert_chain(cf.name, kf.name)
        os.unlink(cf.name)
        os.unlink(kf.name)
        try:
            tls_conn = ctx.wrap_socket(conn, server_side=True)
        except ssl.SSLError:
            return
        tls_conn.settimeout(5)
        try:
            while True:
                line = _recv_line(tls_conn)
                cmd = line.split(None, 1)[0].upper() if line else ""
                if cmd == "CAPA":
                    tls_conn.sendall(b"+OK\r\n.\r\n")
                elif cmd == "QUIT":
                    tls_conn.sendall(b"+OK bye\r\n")
                    return
                else:
                    tls_conn.sendall(b"-ERR\r\n")
        except Exception:
            pass

    return handler


def pop3_hostile_noeol_handler():
    """Sends a huge blob with no CRLF ever - must make the client raise, not hang/OOM."""

    def handler(conn: socket.socket):
        _sendall(conn, "+OK ready\r\n")
        try:
            while True:
                conn.sendall(b"A" * 4096)
        except OSError:
            pass

    return handler


def pop3_hostile_slowloris_handler():
    """Dribbles the banner one byte at a time, slower than the client's read timeout."""

    def handler(conn: socket.socket):
        import time

        for ch in b"+OK ready\r\n":
            conn.sendall(bytes([ch]))
            time.sleep(0.3)

    return handler


# --------------------------------------------------------------------------- #
# IMAP fakes
# --------------------------------------------------------------------------- #

def imap_basic_handler(users=None, starttls=True, mailboxes=None, messages=None):
    users = users or {"alice": "Summer2024!"}
    messages = list(messages or [])
    mailboxes = mailboxes if mailboxes is not None else {"INBOX": {"MESSAGES": 3, "UNSEEN": 1, "RECENT": 0}}

    def send_capability(conn, tag):
        caps = "IMAP4rev1"
        if starttls:
            caps += " STARTTLS LOGINDISABLED"
        else:
            caps += " AUTH=PLAIN"
        _sendall(conn, f"* CAPABILITY {caps}\r\n{tag} OK CAPABILITY completed\r\n")

    def handler(conn: socket.socket):
        _sendall(conn, "* OK IMAP4rev1 Service Ready\r\n")
        tls_active = not starttls
        while True:
            line = _recv_command(conn)
            parts = line.split(None, 2)
            if len(parts) < 2:
                continue
            tag, cmd = parts[0], parts[1].upper()
            rest = parts[2] if len(parts) > 2 else ""
            if cmd == "CAPABILITY":
                send_capability(conn, tag)
            elif cmd == "STARTTLS" and starttls and not tls_active:
                _sendall(conn, f"{tag} OK Begin TLS negotiation\r\n")
                cert_pem, key_pem = make_self_signed_cert()
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                import tempfile, os

                with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as cf, tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as kf:
                    cf.write(cert_pem)
                    kf.write(key_pem)
                    cf.flush()
                    kf.flush()
                    ctx.load_cert_chain(cf.name, kf.name)
                os.unlink(cf.name)
                os.unlink(kf.name)
                conn = ctx.wrap_socket(conn, server_side=True)
                conn.settimeout(5)
                tls_active = True
            elif cmd == "LOGIN":
                import shlex

                try:
                    toks = shlex.split(rest)
                except ValueError:
                    toks = rest.split()
                if len(toks) >= 2 and toks[0] in users and users[toks[0]] == toks[1] and (tls_active or not starttls):
                    _sendall(conn, f"{tag} OK LOGIN completed\r\n")
                else:
                    _sendall(conn, f"{tag} NO [AUTHENTICATIONFAILED] authentication failed\r\n")
            elif cmd == "LIST":
                for name in mailboxes:
                    _sendall(conn, f'* LIST (\\HasNoChildren) "/" "{name}"\r\n')
                _sendall(conn, f"{tag} OK LIST completed\r\n")
            elif cmd == "STATUS":
                import shlex

                toks = shlex.split(rest)
                name = toks[0] if toks else ""
                stats = mailboxes.get(name, {})
                kv = " ".join(f"{k} {v}" for k, v in stats.items())
                _sendall(conn, f'* STATUS "{name}" ({kv})\r\n{tag} OK STATUS completed\r\n')
            elif cmd == "SELECT":
                _sendall(conn, f"{tag} OK [READ-WRITE] SELECT completed\r\n")
            elif cmd == "EXAMINE":
                _sendall(conn, f"* {len(messages)} EXISTS\r\n{tag} OK [READ-ONLY] EXAMINE completed\r\n")
            elif cmd == "FETCH" and "BODY.PEEK[]" in rest.upper():
                seq = rest.split()[0]
                num = int(seq) if seq.isdigit() else 0
                if 1 <= num <= len(messages):
                    body = messages[num - 1].encode()
                    _sendall(conn, f"* {num} FETCH (BODY[] {{{len(body)}}}\r\n")
                    conn.sendall(body)
                    _sendall(conn, ")\r\n")
                _sendall(conn, f"{tag} OK FETCH completed\r\n")
            elif cmd == "FETCH":
                header = b"Subject: hi\r\nFrom: a@b.test\r\n\r\n"
                _sendall(conn, f"* 1 FETCH (BODY[HEADER] {{{len(header)}}}\r\n")
                conn.sendall(header)
                _sendall(conn, f")\r\n{tag} OK FETCH completed\r\n")
            elif cmd == "LOGOUT":
                _sendall(conn, f"* BYE logging out\r\n{tag} OK LOGOUT completed\r\n")
                return
            else:
                _sendall(conn, f"{tag} BAD unknown command\r\n")

    return handler


def imap_userenum_leaky_handler(valid_users=("alice", "bob")):
    def handler(conn: socket.socket):
        _sendall(conn, "* OK ready\r\n")
        while True:
            line = _recv_command(conn)
            parts = line.split(None, 2)
            if len(parts) < 2:
                continue
            tag, cmd = parts[0], parts[1].upper()
            rest = parts[2] if len(parts) > 2 else ""
            if cmd == "CAPABILITY":
                _sendall(conn, f"* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n{tag} OK done\r\n")
            elif cmd == "LOGIN":
                import shlex

                toks = shlex.split(rest) if rest else []
                user = toks[0] if toks else ""
                if user in valid_users:
                    _sendall(conn, f"{tag} NO [AUTHENTICATIONFAILED] wrong password\r\n")
                else:
                    _sendall(conn, f"{tag} NO [AUTHENTICATIONFAILED] no such user\r\n")
            elif cmd == "LOGOUT":
                _sendall(conn, f"{tag} OK bye\r\n")
                return
            else:
                _sendall(conn, f"{tag} BAD\r\n")

    return handler


def imap_starttls_injection_handler():
    """Right after the STARTTLS ack, immediately pipelines extra plaintext bytes
    before the TLS handshake - simulates a MITM trying to sneak a command past
    the upgrade boundary."""

    def handler(conn: socket.socket):
        _sendall(conn, "* OK ready\r\n")
        line = _recv_line(conn)  # CAPABILITY
        tag = line.split()[0]
        _sendall(conn, f"* CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED\r\n{tag} OK done\r\n")
        line = _recv_line(conn)  # STARTTLS
        tag = line.split()[0]
        conn.sendall(f"{tag} OK Begin TLS negotiation\r\n".encode() + b"* INJECTED UNTAGGED LINE\r\n")
        cert_pem, key_pem = make_self_signed_cert()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        import tempfile, os

        with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as cf, tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as kf:
            cf.write(cert_pem)
            kf.write(key_pem)
            cf.flush()
            kf.flush()
            ctx.load_cert_chain(cf.name, kf.name)
        os.unlink(cf.name)
        os.unlink(kf.name)
        try:
            tls_conn = ctx.wrap_socket(conn, server_side=True)
        except ssl.SSLError:
            return
        tls_conn.settimeout(5)
        tls_conn.sendall(b"* CAPABILITY IMAP4rev1\r\n")
        try:
            line = _recv_line(tls_conn)
            tag = line.split()[0]
            tls_conn.sendall(f"{tag} OK bye\r\n".encode())
        except Exception:
            pass

    return handler


# --------------------------------------------------------------------------- #
# SMTP fakes
# --------------------------------------------------------------------------- #

def _smtp_tls_wrap(conn):
    cert_pem, key_pem = make_self_signed_cert()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    import tempfile, os

    with tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as cf, tempfile.NamedTemporaryFile(suffix=".pem", delete=False) as kf:
        cf.write(cert_pem)
        kf.write(key_pem)
        cf.flush()
        kf.flush()
        ctx.load_cert_chain(cf.name, kf.name)
    os.unlink(cf.name)
    os.unlink(kf.name)
    wrapped = ctx.wrap_socket(conn, server_side=True)
    wrapped.settimeout(5)
    return wrapped


def smtp_basic_handler(starttls=True, users=None, mailboxes=("alice", "bob"), relay_open=False):
    users = users or {"alice": "Summer2024!"}

    def handler(conn: socket.socket):
        _sendall(conn, "220 mail.test.invalid ESMTP ready\r\n")
        tls_active = not starttls
        while True:
            line = _recv_line(conn)
            parts = line.split(None, 1)
            if not parts:
                continue
            cmd = parts[0].upper()
            rest = parts[1] if len(parts) > 1 else ""
            if cmd in ("EHLO", "HELO"):
                exts = ["PIPELINING", "8BITMIME"]
                if starttls and not tls_active:
                    exts.append("STARTTLS")
                exts.append("AUTH PLAIN LOGIN" if tls_active or not starttls else "AUTH")
                if cmd == "HELO":
                    _sendall(conn, "250 mail.test.invalid\r\n")
                else:
                    body = "\r\n".join(["250-mail.test.invalid"] + [f"250-{e}" for e in exts[:-1]] + [f"250 {exts[-1]}"])
                    _sendall(conn, body + "\r\n")
            elif cmd == "STARTTLS" and starttls and not tls_active:
                _sendall(conn, "220 Ready to start TLS\r\n")
                conn = _smtp_tls_wrap(conn)
                tls_active = True
            elif cmd == "VRFY":
                name = rest.strip()
                if name in mailboxes:
                    _sendall(conn, f"250 {name}@mail.test.invalid\r\n")
                else:
                    _sendall(conn, "550 No such user here\r\n")
            elif cmd == "EXPN":
                name = rest.strip()
                if name in mailboxes:
                    _sendall(conn, f"250 {name}@mail.test.invalid\r\n")
                else:
                    _sendall(conn, "550 No such user here\r\n")
            elif cmd == "AUTH":
                auth_parts = rest.split(None, 1)
                mech = auth_parts[0].upper() if auth_parts else ""
                if mech == "PLAIN":
                    token = auth_parts[1] if len(auth_parts) > 1 else _recv_line(conn)
                    try:
                        decoded = base64.b64decode(token).split(b"\x00")
                        user = decoded[1].decode(); password = decoded[2].decode()
                    except Exception:
                        user, password = "", ""
                    if users.get(user) == password:
                        _sendall(conn, "235 Authentication successful\r\n")
                    else:
                        _sendall(conn, "535 Authentication failed\r\n")
                elif mech == "LOGIN":
                    _sendall(conn, "334 VXNlcm5hbWU6\r\n")
                    user = base64.b64decode(_recv_line(conn)).decode("utf-8", "replace")
                    _sendall(conn, "334 UGFzc3dvcmQ6\r\n")
                    password = base64.b64decode(_recv_line(conn)).decode("utf-8", "replace")
                    if users.get(user) == password:
                        _sendall(conn, "235 Authentication successful\r\n")
                    else:
                        _sendall(conn, "535 Authentication failed\r\n")
                else:
                    _sendall(conn, "504 Unrecognized authentication type\r\n")
            elif cmd == "MAIL":
                _sendall(conn, "250 OK\r\n")
            elif cmd == "RCPT":
                # rest looks like "TO:<name@domain>"
                import re as _re

                m = _re.search(r"<([^@>]+)@([^>]+)>", rest)
                if not m:
                    _sendall(conn, "501 Syntax error\r\n")
                    continue
                local, domain = m.group(1), m.group(2)
                if relay_open:
                    _sendall(conn, "250 OK\r\n")
                elif domain == "mail.test.invalid" and local in mailboxes:
                    _sendall(conn, "250 OK\r\n")
                elif domain == "mail.test.invalid":
                    _sendall(conn, "550 No such user here\r\n")
                else:
                    _sendall(conn, "554 Relay access denied\r\n")
            elif cmd == "RSET":
                _sendall(conn, "250 OK\r\n")
            elif cmd == "QUIT":
                _sendall(conn, "221 Bye\r\n")
                return
            else:
                _sendall(conn, "502 Command not implemented\r\n")

    return handler


def smtp_lockout_handler():
    state = {"failures": 0}

    def handler(conn: socket.socket):
        _sendall(conn, "220 ready\r\n")
        while True:
            line = _recv_line(conn)
            parts = line.split(None, 1)
            cmd = parts[0].upper() if parts else ""
            rest = parts[1] if len(parts) > 1 else ""
            if cmd in ("EHLO", "HELO"):
                _sendall(conn, "250-mail.test.invalid\r\n250 AUTH PLAIN\r\n")
            elif cmd == "AUTH":
                auth_parts = rest.split(None, 1)
                if auth_parts and auth_parts[0].upper() == "PLAIN":
                    state["failures"] += 1
                    if state["failures"] >= 2:
                        _sendall(conn, "421 4.7.0 too many failed attempts, try again later\r\n")
                    else:
                        _sendall(conn, "535 Authentication failed\r\n")
                else:
                    _sendall(conn, "504 Unrecognized authentication type\r\n")
            elif cmd == "QUIT":
                _sendall(conn, "221 Bye\r\n")
                return
            else:
                _sendall(conn, "502 Command not implemented\r\n")

    return handler


def smtp_starttls_injection_handler():
    def handler(conn: socket.socket):
        _sendall(conn, "220 ready\r\n")
        _recv_line(conn)  # EHLO
        _sendall(conn, "250-mail.test.invalid\r\n250 STARTTLS\r\n")
        _recv_line(conn)  # STARTTLS
        conn.sendall(b"220 Ready to start TLS\r\n" + b"250 INJECTED UNTAGGED LINE\r\n")
        try:
            tls_conn = _smtp_tls_wrap(conn)
        except ssl.SSLError:
            return
        try:
            _recv_line(tls_conn)  # EHLO, post-TLS
            tls_conn.sendall(b"250-mail.test.invalid\r\n250 OK\r\n")
            _recv_line(tls_conn)
            tls_conn.sendall(b"221 Bye\r\n")
        except Exception:
            pass

    return handler


def smtp_hostile_malformed_response_handler():
    """Sends a banner that doesn't even look like an SMTP reply code - the
    client must raise cleanly, not crash trying to parse it."""

    def handler(conn: socket.socket):
        conn.sendall(b"NOT-AN-SMTP-RESPONSE\r\n")

    return handler


# --------------------------------------------------------------------------- #
# ManageSieve fakes
# --------------------------------------------------------------------------- #

def sieve_basic_handler(starttls=True, users=None, scripts=("vacation", "spam-filter"), rfc5804_post_tls_caps=True):
    users = users or {"alice": "Summer2024!"}

    def greeting(conn, tls_active):
        lines = [
            '"IMPLEMENTATION" "mail-enum-fake-sieve"',
            '"VERSION" "1.0"',
        ]
        if starttls and not tls_active:
            lines.append('"STARTTLS"')
        if tls_active or not starttls:
            lines.append('"SASL" "PLAIN"')
        for l in lines:
            _sendall(conn, l + "\r\n")
        _sendall(conn, "OK\r\n")

    def handler(conn: socket.socket):
        tls_active = not starttls
        greeting(conn, tls_active)
        while True:
            line = _recv_line(conn)
            cmd, _, rest = line.partition(" ")
            cmd = cmd.upper()
            if cmd == "CAPABILITY":
                greeting(conn, tls_active)
            elif cmd == "STARTTLS" and starttls and not tls_active:
                _sendall(conn, "OK\r\n")
                conn = _smtp_tls_wrap(conn)
                tls_active = True
                if rfc5804_post_tls_caps:
                    greeting(conn, tls_active)  # RFC 5804 2.2: capabilities re-sent unprompted after TLS
            elif cmd == "AUTHENTICATE":
                # AUTHENTICATE "PLAIN" "<b64>"
                import re as _re

                m = _re.match(r'"PLAIN"\s+"([^"]*)"', rest.strip())
                ok = False
                if m:
                    try:
                        decoded = base64.b64decode(m.group(1)).split(b"\x00")
                        user = decoded[1].decode(); password = decoded[2].decode()
                        ok = users.get(user) == password
                    except Exception:
                        ok = False
                _sendall(conn, "OK\r\n" if ok else 'NO "Authentication failed"\r\n')
            elif cmd == "LISTSCRIPTS":
                for s in scripts:
                    _sendall(conn, f'"{s}"\r\n')
                _sendall(conn, "OK\r\n")
            elif cmd == "LOGOUT":
                _sendall(conn, "OK\r\n")
                return
            else:
                _sendall(conn, 'NO "unknown command"\r\n')

    return handler


# --------------------------------------------------------------------------- #
# NTLM info-disclosure fakes (SMTP/IMAP/POP3 AUTH NTLM -> Type-2 challenge)
# --------------------------------------------------------------------------- #

def make_ntlm_type2(netbios_domain="CORP", netbios_computer="DC01",
                    dns_domain="corp.local", dns_computer="DC01.corp.local",
                    dns_tree="corp.local", os_version=(10, 0, 17763)):
    """Build a base64 NTLM Type-2 (CHALLENGE) with a TargetName, Version field
    and a full MsvAv* TargetInfo block - the shape a real Exchange/hMailServer
    hands back to a credential-free negotiate."""
    sig = b"NTLMSSP\x00"

    def av(av_id, text):
        raw = text.encode("utf-16-le")
        return struct.pack("<HH", av_id, len(raw)) + raw

    target_info = (
        av(2, netbios_domain) + av(1, netbios_computer)
        + av(4, dns_domain) + av(3, dns_computer) + av(5, dns_tree)
        + struct.pack("<HH", 0, 0)  # MsvAvEOL
    )
    target_name = netbios_domain.encode("utf-16-le")
    flags = 0x00000001 | 0x00800000 | 0x02000000  # UNICODE | TARGET_INFO | VERSION
    tn_off = 56                 # header (48) + Version (8)
    ti_off = tn_off + len(target_name)
    version = struct.pack("<BBHBBBB", os_version[0], os_version[1], os_version[2], 0, 0, 0, 0x0F)

    msg = bytearray()
    msg += sig
    msg += struct.pack("<I", 2)                                   # MessageType = CHALLENGE
    msg += struct.pack("<HHI", len(target_name), len(target_name), tn_off)
    msg += struct.pack("<I", flags)
    msg += b"\x01\x02\x03\x04\x05\x06\x07\x08"                    # ServerChallenge
    msg += b"\x00" * 8                                            # Reserved
    msg += struct.pack("<HHI", len(target_info), len(target_info), ti_off)
    msg += version
    msg += target_name
    msg += target_info
    return base64.b64encode(bytes(msg)).decode("ascii")


def smtp_ntlm_handler(type2_b64=None, advertise=True):
    type2_b64 = type2_b64 or make_ntlm_type2()

    def handler(conn: socket.socket):
        _sendall(conn, "220 mail.corp.local ESMTP\r\n")
        while True:
            line = _recv_line(conn)
            parts = line.split()
            cmd = parts[0].upper() if parts else ""
            if cmd in ("EHLO", "HELO"):
                exts = ["250-mail.corp.local", "250-PIPELINING", "250-SIZE 10240000"]
                exts.append("250-AUTH PLAIN LOGIN NTLM" if advertise else "250-AUTH PLAIN LOGIN")
                exts.append("250 HELP")
                _sendall(conn, "\r\n".join(exts) + "\r\n")
            elif cmd == "AUTH" and len(parts) >= 2 and parts[1].upper() == "NTLM":
                _sendall(conn, f"334 {type2_b64}\r\n")
            elif cmd == "*":
                _sendall(conn, "501 5.7.0 authentication cancelled\r\n")
            elif cmd == "RSET":
                _sendall(conn, "250 2.0.0 ok\r\n")
            elif cmd == "QUIT":
                _sendall(conn, "221 bye\r\n")
                return
            else:
                _sendall(conn, "250 2.0.0 ok\r\n")

    return handler


def pop3_ntlm_handler(type2_b64=None, advertise=True):
    type2_b64 = type2_b64 or make_ntlm_type2()

    def handler(conn: socket.socket):
        _sendall(conn, "+OK POP3 ready\r\n")
        while True:
            line = _recv_line(conn)
            cmd, _, rest = line.partition(" ")
            cmd = cmd.upper()
            if cmd == "CAPA":
                caps = ["USER", "TOP", "UIDL"]
                caps.append("SASL PLAIN LOGIN NTLM" if advertise else "SASL PLAIN LOGIN")
                _sendall(conn, "+OK caps\r\n" + "".join(f"{c}\r\n" for c in caps) + ".\r\n")
            elif cmd == "AUTH" and rest.strip().upper() == "NTLM":
                _sendall(conn, "+ \r\n")      # continuation: expect base64 Type-1
                _recv_line(conn)              # client's Type-1
                _sendall(conn, f"+ {type2_b64}\r\n")
                _recv_line(conn)              # client's "*" abort
                _sendall(conn, "-ERR authentication cancelled\r\n")
            elif cmd == "QUIT":
                _sendall(conn, "+OK bye\r\n")
                return
            else:
                _sendall(conn, "-ERR unknown command\r\n")

    return handler


def imap_ntlm_handler(type2_b64=None, advertise=True):
    type2_b64 = type2_b64 or make_ntlm_type2()

    def handler(conn: socket.socket):
        _sendall(conn, "* OK IMAP4rev1 ready\r\n")
        while True:
            line = _recv_command(conn)
            parts = line.split(" ", 2)
            if len(parts) < 2:
                continue
            tag, cmd = parts[0], parts[1].upper()
            if cmd == "CAPABILITY":
                caps = "IMAP4rev1 STARTTLS AUTH=PLAIN" + (" AUTH=NTLM" if advertise else "")
                _sendall(conn, f"* CAPABILITY {caps}\r\n{tag} OK done\r\n")
            elif cmd == "AUTHENTICATE" and len(parts) >= 3 and parts[2].upper().startswith("NTLM"):
                _sendall(conn, "+ \r\n")      # continuation: expect base64 Type-1
                _recv_line(conn)              # client's Type-1
                _sendall(conn, f"+ {type2_b64}\r\n")
                _recv_line(conn)              # client's "*" abort
                _sendall(conn, f"{tag} NO authentication cancelled\r\n")
            elif cmd == "LOGOUT":
                _sendall(conn, f"* BYE\r\n{tag} OK logout\r\n")
                return
            else:
                _sendall(conn, f"{tag} OK done\r\n")

    return handler
