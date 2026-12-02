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
