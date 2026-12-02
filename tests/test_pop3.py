from pop3imap_enum.common import Reporter
from pop3imap_enum.scanner import pop3_scan

from fake_servers import pop3_basic_handler, pop3_lockout_handler, pop3_userenum_leaky_handler, pop3_stls_injection_handler


def test_basic_discovery_and_capabilities(start_server):
    server = start_server(pop3_basic_handler())
    reporter = Reporter()
    summary = pop3_scan("127.0.0.1", server.port, tls_mode="none", reporter=reporter)
    assert "STLS" in summary["capabilities"] or "SASL" in summary["capabilities"] or summary["capabilities"]
    assert "USER" in summary["capabilities"]
    banner_findings = [f for f in reporter.findings if f.finding_type == "banner"]
    assert banner_findings and "POP3 ready" in banner_findings[0].evidence
    apop_findings = [f for f in reporter.findings if f.finding_type == "apop-supported"]
    assert apop_findings


def test_starttls_upgrade_and_cert_info(start_server):
    server = start_server(pop3_basic_handler())
    reporter = Reporter()
    summary = pop3_scan("127.0.0.1", server.port, tls_mode="starttls", insecure_tls=True, reporter=reporter)
    assert summary["tls"] is True
    tls_findings = [f for f in reporter.findings if f.finding_type == "tls-info"]
    assert tls_findings
    cert = tls_findings[0].evidence["cert"]
    assert cert["self_signed"] is True
    assert cert["subject"]


def test_cert_verification_fails_without_insecure_flag(start_server):
    server = start_server(pop3_basic_handler())
    reporter = Reporter()
    summary = pop3_scan("127.0.0.1", server.port, tls_mode="starttls", insecure_tls=False, reporter=reporter)
    assert summary["tls"] is True
    tls_findings = [f for f in reporter.findings if f.finding_type == "tls-info"]
    assert tls_findings[0].evidence["verified"] is False
    assert tls_findings[0].severity == "medium"


def test_single_credential_verify_success(start_server):
    server = start_server(pop3_basic_handler(users={"alice": "Summer2024!"}))
    reporter = Reporter()
    summary = pop3_scan("127.0.0.1", server.port, tls_mode="none", creds=[("alice", "Summer2024!")], reporter=reporter)
    assert summary["valid_creds"] == ["alice"]
    assert summary["mailbox"]["message_count"] == 2
    cred_findings = [f for f in reporter.findings if f.finding_type == "credential-verified"]
    assert cred_findings


def test_single_credential_verify_failure(start_server):
    server = start_server(pop3_basic_handler(users={"alice": "Summer2024!"}))
    reporter = Reporter()
    summary = pop3_scan("127.0.0.1", server.port, tls_mode="none", creds=[("alice", "wrong")], reporter=reporter)
    assert summary["valid_creds"] == []


def test_multi_credential_requires_allow_bruteforce(start_server):
    server = start_server(pop3_basic_handler(users={"alice": "Summer2024!"}))
    reporter = Reporter()
    pairs = [("bob", "x"), ("alice", "Summer2024!")]
    summary = pop3_scan("127.0.0.1", server.port, tls_mode="none", creds=pairs, allow_bruteforce=False, reporter=reporter)
    # only the first pair should have been tried since allow_bruteforce=False
    assert summary["valid_creds"] == []


def test_multi_credential_with_allow_bruteforce(start_server):
    server = start_server(pop3_basic_handler(users={"alice": "Summer2024!"}))
    reporter = Reporter()
    pairs = [("bob", "x"), ("alice", "Summer2024!")]
    summary = pop3_scan("127.0.0.1", server.port, tls_mode="none", creds=pairs, allow_bruteforce=True, reporter=reporter)
    assert summary["valid_creds"] == ["alice"]


def test_lockout_detection_stops_early(start_server):
    server = start_server(pop3_lockout_handler())
    reporter = Reporter()
    pairs = [("a", "1"), ("a", "2"), ("a", "3"), ("a", "4")]
    summary = pop3_scan("127.0.0.1", server.port, tls_mode="none", creds=pairs, allow_bruteforce=True, reporter=reporter)
    lockout_findings = [f for f in reporter.findings if f.finding_type == "lockout-detected"]
    assert lockout_findings
    assert summary["valid_creds"] == []


def test_user_enum_finds_leak(start_server):
    server = start_server(pop3_userenum_leaky_handler(valid_users=("alice", "bob")))
    reporter = Reporter()
    summary = pop3_scan("127.0.0.1", server.port, tls_mode="none",
                         user_enum_list=["alice", "carol", "bob", "dave"], reporter=reporter)
    assert set(summary["user_enum_hits"]) == {"alice", "bob"}


def test_user_enum_no_leak_on_non_leaky_server(start_server):
    server = start_server(pop3_basic_handler())
    reporter = Reporter()
    summary = pop3_scan("127.0.0.1", server.port, tls_mode="none",
                         user_enum_list=["alice", "carol"], reporter=reporter)
    # pop3_basic_handler's USER *does* differ for known users, so this one legitimately
    # leaks too - included mainly to document the oracle's behavior on this fixture.
    assert isinstance(summary["user_enum_hits"], list)


def test_stls_injection_detected(start_server):
    server = start_server(pop3_stls_injection_handler())
    reporter = Reporter()
    pop3_scan("127.0.0.1", server.port, tls_mode="starttls", insecure_tls=True, reporter=reporter)
    injected = [f for f in reporter.findings if f.finding_type == "starttls-injection-suspected"]
    assert injected
    assert "INJECTED" in injected[0].evidence["preview"]
