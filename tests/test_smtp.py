from mail_enum.common import Reporter
from mail_enum.scanner import smtp_scan

import pytest

from fake_servers import (
    smtp_basic_handler, smtp_lockout_handler, smtp_starttls_injection_handler,
    smtp_hostile_malformed_response_handler,
)
from mail_enum.wire import ProtocolError


def test_basic_discovery_and_ehlo(start_server):
    server = start_server(smtp_basic_handler(starttls=False))
    reporter = Reporter()
    summary = smtp_scan("127.0.0.1", server.port, tls_mode="none", reporter=reporter)
    assert "PIPELINING" in summary["extensions"]
    assert summary["tls"] is False
    cleartext = [f for f in reporter.findings if f.finding_type == "cleartext-auth-possible"]
    assert cleartext


def test_starttls_upgrade_and_cert(start_server):
    server = start_server(smtp_basic_handler(starttls=True))
    reporter = Reporter()
    summary = smtp_scan("127.0.0.1", server.port, tls_mode="starttls", insecure_tls=True, reporter=reporter)
    assert summary["tls"] is True
    tls_findings = [f for f in reporter.findings if f.finding_type == "tls-info"]
    assert tls_findings
    assert tls_findings[0].evidence["cert"]["self_signed"] is True


def test_credential_verify_success_plain(start_server):
    server = start_server(smtp_basic_handler(starttls=False, users={"alice": "Summer2024!"}))
    reporter = Reporter()
    summary = smtp_scan("127.0.0.1", server.port, tls_mode="none", creds=[("alice", "Summer2024!")], reporter=reporter)
    assert summary["valid_creds"] == ["alice"]
    assert any(f.finding_type == "credential-verified" for f in reporter.findings)


def test_credential_verify_failure(start_server):
    server = start_server(smtp_basic_handler(starttls=False, users={"alice": "Summer2024!"}))
    reporter = Reporter()
    summary = smtp_scan("127.0.0.1", server.port, tls_mode="none", creds=[("alice", "wrong")], reporter=reporter)
    assert summary["valid_creds"] == []


def test_lockout_detection(start_server):
    server = start_server(smtp_lockout_handler())
    reporter = Reporter()
    pairs = [("a", "1"), ("a", "2"), ("a", "3")]
    summary = smtp_scan("127.0.0.1", server.port, tls_mode="none", creds=pairs, allow_bruteforce=True, reporter=reporter)
    assert summary["valid_creds"] == []
    assert any(f.finding_type == "lockout-detected" for f in reporter.findings)


def test_user_enum_vrfy_leak(start_server):
    server = start_server(smtp_basic_handler(starttls=False, mailboxes=("alice", "bob")))
    reporter = Reporter()
    summary = smtp_scan("127.0.0.1", server.port, tls_mode="none", user_enum_list=["alice", "carol", "bob"],
                         user_enum_method="vrfy", reporter=reporter)
    assert set(summary["user_enum_hits"]) == {"alice", "bob"}


def test_user_enum_expn_leak(start_server):
    server = start_server(smtp_basic_handler(starttls=False, mailboxes=("alice",)))
    reporter = Reporter()
    summary = smtp_scan("127.0.0.1", server.port, tls_mode="none", user_enum_list=["alice", "carol"],
                         user_enum_method="expn", reporter=reporter)
    assert summary["user_enum_hits"] == ["alice"]


def test_user_enum_rcpt_leak(start_server):
    server = start_server(smtp_basic_handler(starttls=False, mailboxes=("alice", "bob")))
    reporter = Reporter()
    summary = smtp_scan("127.0.0.1", server.port, tls_mode="none", user_enum_list=["alice", "carol", "bob"],
                         user_enum_method="rcpt", mail_domain="mail.test.invalid", reporter=reporter)
    assert set(summary["user_enum_hits"]) == {"alice", "bob"}


def test_open_relay_detected(start_server):
    server = start_server(smtp_basic_handler(starttls=False, relay_open=True))
    reporter = Reporter()
    summary = smtp_scan("127.0.0.1", server.port, tls_mode="none", open_relay_test=True, reporter=reporter)
    assert summary["open_relay"] is True
    assert any(f.finding_type == "open-relay" and f.severity == "critical" for f in reporter.findings)


def test_relay_refused_when_not_open(start_server):
    server = start_server(smtp_basic_handler(starttls=False, relay_open=False))
    reporter = Reporter()
    summary = smtp_scan("127.0.0.1", server.port, tls_mode="none", open_relay_test=True, reporter=reporter)
    assert summary["open_relay"] is False
    assert not any(f.finding_type == "open-relay" for f in reporter.findings)


def test_starttls_injection_detected(start_server):
    server = start_server(smtp_starttls_injection_handler())
    reporter = Reporter()
    smtp_scan("127.0.0.1", server.port, tls_mode="starttls", insecure_tls=True, reporter=reporter)
    injected = [f for f in reporter.findings if f.finding_type == "starttls-injection-suspected"]
    assert injected
    assert "INJECTED" in injected[0].evidence["preview"]


def test_malformed_banner_raises_cleanly(start_server):
    server = start_server(smtp_hostile_malformed_response_handler())
    reporter = Reporter()
    with pytest.raises(ProtocolError):
        smtp_scan("127.0.0.1", server.port, tls_mode="none", reporter=reporter)
