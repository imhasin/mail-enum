import pytest

from mail_enum.credsfile import CredsFileError, load_creds_file
from mail_enum.imap import parse_capabilities, auth_mechanisms, parse_list_line, parse_status_line, ImapResponse
from mail_enum.pop3 import parse_capa, apop_digest
from mail_enum.tlsinfo import parse_cert

from fake_servers import make_self_signed_cert
import ssl


def test_parse_capa_extracts_sasl():
    caps, sasl = parse_capa(["TOP", "UIDL", "SASL PLAIN LOGIN CRAM-MD5", "STLS"])
    assert caps == ["TOP", "UIDL", "SASL", "STLS"]
    assert sasl == ["PLAIN", "LOGIN", "CRAM-MD5"]


def test_apop_digest_is_md5_of_challenge_plus_password():
    import hashlib

    challenge = "<1896.697170952@dbc.mtview.ca.us>"
    digest = apop_digest(challenge, "tanstaaf")
    assert digest == hashlib.md5((challenge + "tanstaaf").encode()).hexdigest()


def test_parse_capabilities_from_untagged_line():
    resp = ImapResponse(ok=True, status="OK", text="done", untagged=["* CAPABILITY IMAP4rev1 STARTTLS AUTH=PLAIN"])
    caps = parse_capabilities(resp)
    assert "STARTTLS" in caps
    assert "AUTH=PLAIN" in caps
    assert auth_mechanisms(caps) == ["PLAIN"]


def test_parse_capabilities_from_greeting_when_no_untagged_line():
    resp = ImapResponse(ok=True, status="OK", text="done", untagged=[])
    caps = parse_capabilities(resp, greeting="* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] ready")
    assert "AUTH=PLAIN" in caps


def test_parse_list_line_quoted_mailbox():
    parsed = parse_list_line('* LIST (\\HasNoChildren) "/" "INBOX"')
    assert parsed == {"flags": ["\\HasNoChildren"], "name": "INBOX", "unsupported": None}


def test_parse_list_line_escaped_quotes_in_name():
    parsed = parse_list_line('* LIST () "/" "Sent \\"Items\\""')
    assert parsed["name"] == 'Sent "Items"'


def test_parse_list_line_literal_mailbox_name_is_flagged_unsupported():
    parsed = parse_list_line('* LIST () "/" <<5-byte literal>>')
    assert parsed["name"] is None
    assert parsed["unsupported"]


def test_parse_status_line():
    parsed = parse_status_line('* STATUS "INBOX" (MESSAGES 3 UNSEEN 1 RECENT 0)')
    assert parsed["name"] == "INBOX"
    assert parsed["stats"] == {"MESSAGES": 3, "UNSEEN": 1, "RECENT": 0}


def test_creds_file_reads_mail_section(tmp_path):
    p = tmp_path / "creds.yml"
    p.write_text("mail:\n  username: alice\n  password: Summer2024!\nsmb:\n  username: bob\n")
    p.chmod(0o600)
    creds = load_creds_file(str(p))
    assert creds.username == "alice"
    assert creds.password == "Summer2024!"


def test_creds_file_warns_on_group_readable(tmp_path):
    p = tmp_path / "creds.yml"
    p.write_text("mail:\n  username: alice\n  password: x\n")
    p.chmod(0o644)
    warnings = []
    load_creds_file(str(p), warn=warnings.append)
    assert warnings and "group/world readable" in warnings[0]


def test_creds_file_rejects_non_yaml_mapping(tmp_path):
    p = tmp_path / "creds.yml"
    p.write_text("- just\n- a\n- list\n")
    with pytest.raises(CredsFileError):
        load_creds_file(str(p))


def test_creds_file_missing_mail_section_is_not_an_error(tmp_path):
    p = tmp_path / "creds.yml"
    p.write_text("smb:\n  username: bob\n")
    creds = load_creds_file(str(p))
    assert creds.username is None
    assert creds.password is None


def test_creds_file_safe_load_only_rejects_unsafe_yaml_tags(tmp_path):
    """yaml.safe_load must be used, never yaml.load - a python-object tag
    must fail to parse rather than instantiate anything."""
    p = tmp_path / "creds.yml"
    p.write_text("mail: !!python/object:os.system ['echo pwned']\n")
    with pytest.raises(CredsFileError):
        load_creds_file(str(p))


def test_parse_cert_extracts_subject_and_self_signed():
    cert_pem, _key_pem = make_self_signed_cert("mail.example.test")
    der = ssl.PEM_cert_to_DER_cert(cert_pem.decode())
    info = parse_cert(der)
    assert info.subject == "mail.example.test"
    assert info.self_signed is True
    assert info.days_until_expiry > 300
    assert len(info.sha256_fingerprint) == 64


def test_parse_cert_returns_none_for_empty_bytes():
    assert parse_cert(b"") is None
    assert parse_cert(None) is None


def test_parse_ehlo_extracts_auth():
    from mail_enum.smtp import parse_ehlo, SmtpResponse

    resp = SmtpResponse(code=250, ok=True, text="HELP",
                         lines=["mail.test.invalid", "STARTTLS", "AUTH PLAIN LOGIN", "HELP"])
    exts, auth = parse_ehlo(resp)
    assert exts == ["STARTTLS", "AUTH", "HELP"]
    assert auth == ["PLAIN", "LOGIN"]


def test_sieve_parse_script_name_unescapes():
    from mail_enum.sieve import parse_script_name

    assert parse_script_name('"vacation"') == "vacation"
    assert parse_script_name('"my \\"quoted\\" script"') == 'my "quoted" script'


def test_sieve_parse_capabilities():
    from mail_enum.sieve import parse_capabilities

    caps, sasl = parse_capabilities(['"IMPLEMENTATION" "Foo"', '"SASL" "PLAIN LOGIN"', '"STARTTLS"'])
    assert caps == ["IMPLEMENTATION", "SASL", "STARTTLS"]
    assert sasl == ["PLAIN", "LOGIN"]


def test_render_markdown_report_strips_escapes_from_string_evidence():
    """A hostile server's banner/greeting is stored as raw string Finding
    evidence; render_markdown_report must strip ANSI/OSC escape sequences
    from it (dict/list evidence is already safe via json.dumps' \\u-escaping
    of control characters)."""
    from mail_enum.common import render_markdown_report

    hostile_banner = "+OK \x1b]0;pwned\x07 hello\x1b[31mred\x1b[0m"
    doc = {
        "tool": "mail-enum",
        "tool_version": "0.0.0",
        "target": "10.0.0.1:110",
        "generated_at": "2026-01-01T00:00:00Z",
        "findings": [
            {
                "target": "10.0.0.1:110",
                "finding_type": "banner",
                "severity": "info",
                "evidence": hostile_banner,
                "timestamp": "2026-01-01T00:00:00Z",
            }
        ],
    }
    out = render_markdown_report(doc)
    assert "\x1b" not in out
    assert "\x07" not in out
    assert "hello" in out and "red" in out
