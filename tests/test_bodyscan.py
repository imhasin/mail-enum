"""--scan-bodies: secrets in mail read after login (needs scansecret-core)."""

import base64

import pytest

pytest.importorskip("scansecret_core")

from mail_enum.bodyscan import BodyScanner, message_text  # noqa: E402
from mail_enum.common import Reporter  # noqa: E402
from mail_enum.scanner import imap_scan, pop3_scan  # noqa: E402

from fake_servers import imap_basic_handler, pop3_basic_handler  # noqa: E402

# synthetic stand-ins for the "here are your credentials" mails often left in mailboxes
CREDS_MAIL = (
    "From: admin@corp.test\r\nTo: user@corp.test\r\nSubject: Your Access\r\n\r\n"
    "Here are your ssh credentials to access the system.\r\n\r\n"
    "username: jdoe\r\npass: Zx9!kLm2pQ7w\r\n\r\nRegards\r\n"
)
RESET_MAIL = (
    "From: p@corp.test\r\nTo: root@corp.test\r\nSubject: Password reset\r\n"
    "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n"
    "Hello administrator, I want to change this password for the developer accou=\r\nnt\r\n\r\n"
    "Username: developer\r\nOriginal-Password: k7#Rq2vWz+Lp9{XMB%@Tf\r\n"
)
B64_MAIL = (
    "From: a@corp.test\r\nSubject: vpn\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\n"
    "Content-Transfer-Encoding: base64\r\n\r\n"
    + base64.encodebytes(b"The VPN password is Qw3rty!Vpn2024 for everyone.\n").decode().replace("\n", "\r\n")
)
BORING = "From: a@corp.test\r\nSubject: lunch\r\n\r\nPizza on Friday?\r\n"


def test_message_text_decodes_qp_and_base64():
    assert "developer account" in message_text(RESET_MAIL.encode())
    assert "Qw3rty!Vpn2024" in message_text(B64_MAIL.encode())


def test_message_text_survives_garbage():
    for raw in (b"", b"\x00\xff" * 5000, b"Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n" * 2000):
        assert isinstance(message_text(raw), str)


@pytest.mark.parametrize("raw,secret", [(CREDS_MAIL, "Zx9!kLm2pQ7w"), (RESET_MAIL, "k7#Rq2vWz+Lp9{XMB%@Tf"), (B64_MAIL, "Qw3rty!Vpn2024")])
def test_engine_flags_creds_in_mail(raw, secret):
    found = BodyScanner(reveal=True).scan("t", "INBOX #1", raw.encode())
    assert any(f.shown == secret for f in found), [(f.rule_id, f.shown) for f in found]


def test_masked_by_default_and_no_pii_noise():
    found = BodyScanner().scan("t", "INBOX #1", CREDS_MAIL.encode())
    assert found and all("Zx9!kLm2pQ7w" not in f.shown for f in found)
    assert not BodyScanner().scan("t", "INBOX #2", BORING.encode())


def test_imap_scan_bodies_end_to_end(start_server):
    server = start_server(imap_basic_handler(starttls=False, users={"alice": "Summer2024!"}, messages=[BORING, CREDS_MAIL]))
    reporter = Reporter()
    summary = imap_scan("127.0.0.1", server.port, tls_mode="none", creds=[("alice", "Summer2024!")],
                        scan_bodies=5, reveal=True, reporter=reporter)
    hits = [f for f in reporter.findings if f.finding_type == "secret-in-mail"]
    assert summary["secrets_in_mail"] >= 1
    assert any(f.evidence["value"] == "Zx9!kLm2pQ7w" for f in hits)


def test_pop3_scan_bodies_end_to_end(start_server):
    server = start_server(pop3_basic_handler(stls=False, users={"alice": "Summer2024!"}, messages=[RESET_MAIL, BORING]))
    reporter = Reporter()
    summary = pop3_scan("127.0.0.1", server.port, tls_mode="none", creds=[("alice", "Summer2024!")],
                        scan_bodies=5, reporter=reporter)
    hits = [f for f in reporter.findings if f.finding_type == "secret-in-mail"]
    assert summary["secrets_in_mail"] >= 1 and hits
    assert all("k7#Rq2vWz" not in str(f.evidence["value"]) for f in hits)  # masked without --reveal


def test_without_flag_nothing_is_read(start_server):
    server = start_server(imap_basic_handler(starttls=False, users={"alice": "Summer2024!"}, messages=[CREDS_MAIL]))
    reporter = Reporter()
    summary = imap_scan("127.0.0.1", server.port, tls_mode="none", creds=[("alice", "Summer2024!")], reporter=reporter)
    assert "secrets_in_mail" not in summary


def test_decoded_plaintext_in_notes_is_masked_without_reveal():
    enc = base64.b64encode(b"Hx7!kLm2pQ9z").decode()
    raw = f"From: a@corp.test\r\nSubject: deploy\r\n\r\nRun: deploytool --user svc --password {enc}\r\n".encode()
    masked = BodyScanner(reveal=False).scan("t", "INBOX #1", raw)
    assert masked and all("Hx7!kLm2pQ9z" not in " ".join(f.notes) and f.shown != enc for f in masked)
    shown = BodyScanner(reveal=True).scan("t", "INBOX #1", raw)
    assert any("Hx7!kLm2pQ9z" in " ".join(f.notes) for f in shown)
