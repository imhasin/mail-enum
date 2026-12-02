from pop3imap_enum.common import Reporter
from pop3imap_enum.scanner import imap_scan

from fake_servers import imap_basic_handler, imap_userenum_leaky_handler, imap_starttls_injection_handler


def test_basic_discovery_and_capabilities_plaintext(start_server):
    server = start_server(imap_basic_handler(starttls=False))
    reporter = Reporter()
    summary = imap_scan("127.0.0.1", server.port, tls_mode="none", reporter=reporter)
    assert "AUTH=PLAIN" in summary["auth_mechanisms"] or summary["auth_mechanisms"] == ["PLAIN"]
    assert summary["tls"] is False
    cleartext = [f for f in reporter.findings if f.finding_type == "cleartext-auth-possible"]
    assert cleartext


def test_starttls_upgrade_and_logindisabled(start_server):
    server = start_server(imap_basic_handler(starttls=True))
    reporter = Reporter()
    summary = imap_scan("127.0.0.1", server.port, tls_mode="starttls", insecure_tls=True, reporter=reporter)
    assert summary["tls"] is True
    tls_findings = [f for f in reporter.findings if f.finding_type == "tls-info"]
    assert tls_findings
    assert tls_findings[0].evidence["cert"]["self_signed"] is True
    # before TLS, LOGINDISABLED was advertised; this must not be reported as a vuln.
    cleartext = [f for f in reporter.findings if f.finding_type == "cleartext-auth-possible"]
    assert not cleartext


def test_credential_verify_requires_tls_when_logindisabled(start_server):
    server = start_server(imap_basic_handler(starttls=True, users={"alice": "Summer2024!"}))
    reporter = Reporter()
    summary = imap_scan("127.0.0.1", server.port, tls_mode="none", creds=[("alice", "Summer2024!")], reporter=reporter)
    # tls_mode=none means LOGINDISABLED stays in effect and the scan must refuse to try LOGIN
    assert summary["valid_creds"] == []


def test_credential_verify_success_over_starttls(start_server):
    server = start_server(imap_basic_handler(starttls=True, users={"alice": "Summer2024!"}))
    reporter = Reporter()
    summary = imap_scan("127.0.0.1", server.port, tls_mode="starttls", insecure_tls=True,
                         creds=[("alice", "Summer2024!")], reporter=reporter)
    assert summary["valid_creds"] == ["alice"]
    assert summary["mailboxes"]
    assert summary["mailboxes"][0]["name"] == "INBOX"
    assert summary["mailboxes"][0]["stats"]["MESSAGES"] == 3


def test_credentials_withheld_when_cert_unverified(start_server):
    server = start_server(imap_basic_handler(starttls=True, users={"alice": "Summer2024!"}))
    reporter = Reporter()
    summary = imap_scan("127.0.0.1", server.port, tls_mode="starttls", insecure_tls=False,
                         creds=[("alice", "Summer2024!")], reporter=reporter)
    assert summary["valid_creds"] == []
    withheld = [f for f in reporter.findings if f.finding_type == "credentials-withheld-unverified-tls"]
    assert withheld


def test_user_enum_leak_via_login(start_server):
    server = start_server(imap_userenum_leaky_handler(valid_users=("alice", "bob")))
    reporter = Reporter()
    summary = imap_scan("127.0.0.1", server.port, tls_mode="none",
                         user_enum_list=["alice", "carol", "bob"], reporter=reporter)
    assert set(summary["user_enum_hits"]) == {"alice", "bob"}


def test_starttls_injection_detected(start_server):
    server = start_server(imap_starttls_injection_handler())
    reporter = Reporter()
    summary = imap_scan("127.0.0.1", server.port, tls_mode="starttls", insecure_tls=True, reporter=reporter)
    injected = [f for f in reporter.findings if f.finding_type == "starttls-injection-suspected"]
    assert injected
    assert "INJECTED" in injected[0].evidence["preview"]
