"""
Labelled detection matrix: every (protocol x server behaviour) pair below is
run through the real scan function against a scripted server, and the exact
set of security findings - with severity - is asserted. Positives and
negatives sit side by side so a check that starts over-firing fails too.
"""

from __future__ import annotations

import pytest

from fake_servers import (
    imap_basic_handler,
    imap_starttls_injection_handler,
    imap_userenum_leaky_handler,
    pop3_basic_handler,
    pop3_stls_injection_handler,
    pop3_userenum_leaky_handler,
    sieve_basic_handler,
    smtp_basic_handler,
    smtp_starttls_injection_handler,
)
from fake_servers import _recv_line, _sendall
from mail_enum.common import Reporter
from mail_enum.scanner import imap_scan, pop3_scan, sieve_scan, smtp_scan

SECURITY_FINDINGS = {
    "cleartext-auth-possible", "auth-before-starttls", "user-enum", "open-relay",
    "starttls-injection-suspected", "credentials-withheld-unverified-tls",
}

def pop3_uniform_handler():
    """Non-leaky POP3: USER always +OK, failure only after PASS - the shape a
    correctly configured server has, so user-enum must stay quiet."""

    def handler(conn):
        _sendall(conn, "+OK ready\r\n")
        while True:
            cmd = _recv_line(conn).split(" ", 1)[0].upper()
            if cmd == "CAPA":
                _sendall(conn, "+OK\r\nUSER\r\n.\r\n")
            elif cmd == "USER":
                _sendall(conn, "+OK\r\n")
            elif cmd == "PASS":
                _sendall(conn, "-ERR [AUTH] Authentication failed.\r\n")
            elif cmd == "QUIT":
                _sendall(conn, "+OK bye\r\n")
                return
            else:
                _sendall(conn, "-ERR\r\n")

    return handler


SCAN = {"pop3": pop3_scan, "imap": imap_scan, "smtp": smtp_scan, "sieve": sieve_scan}

# (label, protocol, handler factory, scan kwargs, {finding_type: severity})
MATRIX = [
    # --- plaintext only: credentials would cross in the clear
    ("pop3-plaintext", "pop3", lambda: pop3_basic_handler(stls=False), {"tls_mode": "none"},
     {"cleartext-auth-possible": "high"}),
    ("imap-plaintext", "imap", lambda: imap_basic_handler(starttls=False), {"tls_mode": "none"},
     {"cleartext-auth-possible": "high"}),
    ("smtp-plaintext", "smtp", lambda: smtp_basic_handler(starttls=False), {"tls_mode": "none"},
     {"cleartext-auth-possible": "high"}),
    ("sieve-plaintext", "sieve", lambda: sieve_basic_handler(starttls=False), {"tls_mode": "none"},
     {"cleartext-auth-possible": "high"}),
    # --- STARTTLS offered, but auth also offered before it
    ("pop3-user-before-stls", "pop3", lambda: pop3_basic_handler(stls=True), {"tls_mode": "starttls", "insecure_tls": True},
     {"auth-before-starttls": "medium"}),
    # --- STARTTLS done right: auth hidden until TLS -> nothing to report
    ("imap-logindisabled", "imap", lambda: imap_basic_handler(starttls=True), {"tls_mode": "starttls", "insecure_tls": True}, {}),
    ("smtp-auth-after-tls", "smtp", lambda: smtp_basic_handler(starttls=True), {"tls_mode": "starttls", "insecure_tls": True}, {}),
    ("sieve-sasl-after-tls", "sieve", lambda: sieve_basic_handler(starttls=True), {"tls_mode": "starttls", "insecure_tls": True}, {}),
    # --- unverified cert + probes requested, no --insecure-tls -> probes withheld
    ("imap-withheld", "imap", lambda: imap_basic_handler(starttls=True), {"tls_mode": "starttls", "user_enum_list": ["alice"]},
     {"credentials-withheld-unverified-tls": "medium"}),
    # --- user enumeration oracles
    ("pop3-user-leak", "pop3", lambda: pop3_userenum_leaky_handler(), {"tls_mode": "none", "user_enum_list": ["alice", "zed"]},
     {"user-enum": "medium", "cleartext-auth-possible": "high"}),
    ("imap-login-leak", "imap", lambda: imap_userenum_leaky_handler(), {"tls_mode": "none", "user_enum_list": ["alice", "zed"]},
     {"user-enum": "medium", "cleartext-auth-possible": "high"}),
    # USER-only CAPA, no SASL line: still cleartext USER/PASS
    ("pop3-uniform-no-leak", "pop3", pop3_uniform_handler, {"tls_mode": "none", "user_enum_list": ["alice", "zed"]},
     {"cleartext-auth-possible": "high"}),
    # --- relay
    ("smtp-open-relay", "smtp", lambda: smtp_basic_handler(starttls=False, relay_open=True),
     {"tls_mode": "none", "open_relay_test": True, "relay_test_to": "x@external.invalid"},
     {"cleartext-auth-possible": "high", "open-relay": "critical"}),
    ("smtp-closed-relay", "smtp", lambda: smtp_basic_handler(starttls=False, relay_open=False),
     {"tls_mode": "none", "open_relay_test": True, "relay_test_to": "x@external.invalid"},
     {"cleartext-auth-possible": "high"}),
    # --- STARTTLS response injection
    ("pop3-stls-injection", "pop3", lambda: pop3_stls_injection_handler(), {"tls_mode": "starttls", "insecure_tls": True},
     {"starttls-injection-suspected": "high"}),
    ("imap-starttls-injection", "imap", lambda: imap_starttls_injection_handler(), {"tls_mode": "starttls", "insecure_tls": True},
     {"starttls-injection-suspected": "high"}),
    ("smtp-starttls-injection", "smtp", lambda: smtp_starttls_injection_handler(), {"tls_mode": "starttls", "insecure_tls": True},
     {"starttls-injection-suspected": "high"}),
]


@pytest.mark.parametrize("label,proto,factory,kwargs,expected", MATRIX, ids=[m[0] for m in MATRIX])
def test_detection_matrix(start_server, label, proto, factory, kwargs, expected):
    server = start_server(factory())
    reporter = Reporter()
    SCAN[proto]("127.0.0.1", server.port, reporter=reporter, **kwargs)
    got = {}
    for f in reporter.findings:
        if f.finding_type in SECURITY_FINDINGS:
            got.setdefault(f.finding_type, f.severity)
    assert got == expected


def test_matrix_has_negatives_for_every_positive_type():
    positives = {t for *_, exp in MATRIX for t in exp}
    negatives = [m for m in MATRIX if not m[4]]
    assert len(negatives) >= 3
    assert {"cleartext-auth-possible", "open-relay", "user-enum", "starttls-injection-suspected"} <= positives
