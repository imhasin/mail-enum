from mail_enum.common import Reporter
from mail_enum.scanner import sieve_scan

from fake_servers import sieve_basic_handler


def test_basic_discovery_plaintext(start_server):
    server = start_server(sieve_basic_handler(starttls=False))
    reporter = Reporter()
    summary = sieve_scan("127.0.0.1", server.port, tls_mode="none", reporter=reporter)
    assert "SASL" in summary["capabilities"]
    assert summary["tls"] is False
    assert any(f.finding_type == "cleartext-auth-possible" for f in reporter.findings)


def test_starttls_upgrade_and_cert(start_server):
    server = start_server(sieve_basic_handler(starttls=True))
    reporter = Reporter()
    summary = sieve_scan("127.0.0.1", server.port, tls_mode="starttls", insecure_tls=True, reporter=reporter)
    assert summary["tls"] is True
    tls_findings = [f for f in reporter.findings if f.finding_type == "tls-info"]
    assert tls_findings
    assert tls_findings[0].evidence["cert"]["self_signed"] is True


def test_credential_verify_and_listscripts(start_server):
    server = start_server(sieve_basic_handler(starttls=True, users={"alice": "Summer2024!"}, scripts=("vacation",)))
    reporter = Reporter()
    summary = sieve_scan("127.0.0.1", server.port, tls_mode="starttls", insecure_tls=True,
                          creds=[("alice", "Summer2024!")], reporter=reporter)
    assert summary["valid_creds"] == ["alice"]
    assert summary["scripts"] == ["vacation"]


def test_credential_verify_failure(start_server):
    server = start_server(sieve_basic_handler(starttls=True, users={"alice": "Summer2024!"}))
    reporter = Reporter()
    summary = sieve_scan("127.0.0.1", server.port, tls_mode="starttls", insecure_tls=True,
                          creds=[("alice", "wrong")], reporter=reporter)
    assert summary["valid_creds"] == []


def test_credentials_withheld_when_cert_unverified(start_server):
    server = start_server(sieve_basic_handler(starttls=True, users={"alice": "Summer2024!"}))
    reporter = Reporter()
    summary = sieve_scan("127.0.0.1", server.port, tls_mode="starttls", insecure_tls=False,
                          creds=[("alice", "Summer2024!")], reporter=reporter)
    assert summary["valid_creds"] == []
    assert any(f.finding_type == "credentials-withheld-unverified-tls" for f in reporter.findings)


def test_wrong_password_after_starttls_is_not_reported_valid(start_server):
    """Regression: RFC 5804 servers re-send capabilities after STARTTLS. The scanner
    used to also send CAPABILITY, leaving a stray OK that AUTHENTICATE then read as
    its own reply - so a wrong password was reported as valid (seen against Dovecot)."""
    server = start_server(sieve_basic_handler(starttls=True))
    reporter = Reporter()
    summary = sieve_scan("127.0.0.1", server.port, tls_mode="starttls", insecure_tls=True,
                         creds=[("alice", "definitely-wrong")], reporter=reporter)
    assert not [f for f in reporter.findings if f.finding_type == "credential-verified"]
    assert summary["valid_creds"] == []


def test_pre_rfc5804_server_that_stays_silent_after_tls_still_works(start_server):
    server = start_server(sieve_basic_handler(starttls=True, rfc5804_post_tls_caps=False))
    reporter = Reporter()
    sieve_scan("127.0.0.1", server.port, tls_mode="starttls", insecure_tls=True,
               creds=[("alice", "Summer2024!")], reporter=reporter)
    assert [f for f in reporter.findings if f.finding_type == "credential-verified"]
