"""Hostile/malformed-server behavior: every one of these must raise a clean,
bounded exception (ProtocolError/TimeoutError/ConnectionClosed) - never hang,
never allocate unbounded memory, never crash with something unexpected."""

import socket
import time

import pytest

from pop3imap_enum.pop3 import Pop3Client
from pop3imap_enum.wire import ConnectionClosed, ProtocolError
from pop3imap_enum.imap import ImapClient

from fake_servers import ScriptedServer, pop3_hostile_noeol_handler, pop3_hostile_slowloris_handler, _sendall, _recv_command


def test_no_eol_flood_is_bounded_not_unbounded_memory(start_server):
    """The banner is well-formed; the flood (no CRLF, ever) starts on the next
    read (e.g. a CAPA response) - that read must raise cleanly, not hang or
    grow its buffer without bound."""
    server = start_server(pop3_hostile_noeol_handler())
    client = Pop3Client("127.0.0.1", server.port, connect_timeout=2, read_timeout=2)
    client.connect()
    client.read_banner()
    with pytest.raises(ProtocolError):
        client.capa()
    client.close()


def test_slow_drip_under_read_timeout_still_times_out_cleanly(start_server):
    server = start_server(pop3_hostile_slowloris_handler())
    # read_timeout shorter than the server's per-byte delay -> must time out, not hang.
    client = Pop3Client("127.0.0.1", server.port, connect_timeout=2, read_timeout=0.05)
    client.connect()
    with pytest.raises(TimeoutError):
        client.read_banner()
    client.close()


def test_connection_closed_mid_response_raises_clean_error(start_server):
    def handler(conn):
        conn.sendall(b"+OK partial")  # no CRLF, then just close
        conn.close()

    server = start_server(handler)
    client = Pop3Client("127.0.0.1", server.port, connect_timeout=2, read_timeout=2)
    client.connect()
    with pytest.raises(ConnectionClosed):
        client.read_banner()
    client.close()


def test_pop3_command_line_refuses_crlf_injection():
    from pop3imap_enum.wire import LineSocket

    sock = LineSocket("127.0.0.1", 1, connect_timeout=1, read_timeout=1)
    with pytest.raises(ProtocolError):
        sock.send_line(b"USER alice\r\nPASS hunter2")


def test_imap_literal_oversized_is_refused(start_server):
    """A server declaring a literal bigger than our cap must be refused, not
    trusted to actually send that many bytes (resource-exhaustion guard)."""

    def handler(conn):
        _sendall(conn, "* OK ready\r\n")
        line = _recv_command(conn)
        tag = line.split()[0]
        _sendall(conn, f"* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n{tag} OK done\r\n")
        line = _recv_command(conn)
        tag = line.split()[0]
        # Declares a 50 MiB literal for a FETCH response - the client must refuse
        # this outright rather than trying to read 50 MiB from a FETCH of a list.
        conn.sendall(f"* 1 FETCH (BODY[HEADER] {{{50 * 1024 * 1024}}}\r\n".encode())

    server = start_server(handler)
    client = ImapClient("127.0.0.1", server.port, connect_timeout=2, read_timeout=2)
    client.connect()
    client.read_greeting()
    client.capability()
    with pytest.raises(ProtocolError):
        client.fetch_headers("1:1")
    client.close()


def test_imap_no_tagged_response_ever_is_bounded(start_server):
    """A server that only ever sends untagged lines, never the tagged completion,
    must not be read forever - the per-command line cap must kick in."""

    def handler(conn):
        _sendall(conn, "* OK ready\r\n")
        _recv_command(conn)
        while True:
            try:
                conn.sendall(b"* 1 EXISTS\r\n")
            except OSError:
                return

    server = start_server(handler)
    client = ImapClient("127.0.0.1", server.port, connect_timeout=2, read_timeout=2)
    client.connect()
    client.read_greeting()
    with pytest.raises(ProtocolError):
        client.command("CAPABILITY", max_lines=50)
    client.close()


def test_garbage_binary_banner_does_not_crash(start_server):
    def handler(conn):
        conn.sendall(bytes(range(256)) + b"\r\n")

    server = start_server(handler)
    client = Pop3Client("127.0.0.1", server.port, connect_timeout=2, read_timeout=2)
    client.connect()
    banner = client.read_banner()
    assert isinstance(banner, str)
    client.close()
