import json
import re

from mail_enum.cli import main

from fake_servers import pop3_basic_handler, imap_basic_handler

ISO_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def test_json_output_matches_shared_schema(start_server, capsys):
    server = start_server(pop3_basic_handler())
    rc = main(["127.0.0.1", "--port", str(server.port), "--tls", "none", "--json"])
    assert rc == 0
    out = capsys.readouterr().out
    doc = json.loads(out)
    assert doc["schema_version"] == "1.0"
    assert doc["tool"] == "mail-enum"
    assert ISO_UTC.match(doc["generated_at"])
    assert isinstance(doc["findings"], list) and doc["findings"]
    for f in doc["findings"]:
        assert set(f) >= {"target", "finding_type", "severity", "evidence", "timestamp", "metadata"}
        assert f["severity"] in ("critical", "high", "medium", "low", "info")


def test_report_output_is_markdown(start_server, capsys):
    server = start_server(pop3_basic_handler())
    rc = main(["127.0.0.1", "--port", str(server.port), "--tls", "none", "--report"])
    assert rc == 0
    out = capsys.readouterr().out
    assert out.startswith("# mail-enum findings")


def test_json_and_report_mutually_exclusive(capsys):
    try:
        main(["127.0.0.1", "--json", "--report"])
        assert False, "expected SystemExit"
    except SystemExit as e:
        assert e.code == 2
    err = capsys.readouterr().err
    assert "mutually exclusive" in err


def test_imap_protocol_via_cli(start_server, capsys):
    server = start_server(imap_basic_handler(starttls=False))
    rc = main(["127.0.0.1", "--protocol", "imap", "--port", str(server.port), "--tls", "none", "--json"])
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert any(f["finding_type"] == "banner" for f in doc["findings"])


def test_password_env_var_used_when_no_flag(start_server, capsys, monkeypatch):
    server = start_server(pop3_basic_handler(users={"alice": "Summer2024!"}))
    monkeypatch.setenv("MAIL_ENUM_PASSWORD", "Summer2024!")
    rc = main(["127.0.0.1", "--port", str(server.port), "--tls", "none", "-u", "alice", "--json"])
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert any(f["finding_type"] == "credential-verified" for f in doc["findings"])


def test_multi_cred_file_requires_allow_bruteforce_flag(start_server, capsys, tmp_path):
    server = start_server(pop3_basic_handler(users={"alice": "Summer2024!"}))
    pairs_file = tmp_path / "pairs.txt"
    pairs_file.write_text("bob:wrong\nalice:Summer2024!\n")
    rc = main(["127.0.0.1", "--port", str(server.port), "--tls", "none",
               "--user-pass-list", str(pairs_file), "--json"])
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    # only the first pair (bob:wrong) should have been tried
    assert not any(f["finding_type"] == "credential-verified" for f in doc["findings"])


def test_multi_cred_file_with_allow_bruteforce(start_server, capsys, tmp_path):
    server = start_server(pop3_basic_handler(users={"alice": "Summer2024!"}))
    pairs_file = tmp_path / "pairs.txt"
    pairs_file.write_text("bob:wrong\nalice:Summer2024!\n")
    rc = main(["127.0.0.1", "--port", str(server.port), "--tls", "none",
               "--user-pass-list", str(pairs_file), "--allow-bruteforce", "--json"])
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert any(f["finding_type"] == "credential-verified" for f in doc["findings"])


def test_smtp_protocol_via_cli_json(start_server, capsys):
    from fake_servers import smtp_basic_handler

    server = start_server(smtp_basic_handler(starttls=False, relay_open=True))
    rc = main(["127.0.0.1", "--protocol", "smtp", "--port", str(server.port), "--tls", "none",
               "--open-relay-test", "--json"])
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert any(f["finding_type"] == "open-relay" for f in doc["findings"])


def test_sieve_protocol_via_cli_json(start_server, capsys):
    from fake_servers import sieve_basic_handler

    server = start_server(sieve_basic_handler(starttls=False))
    rc = main(["127.0.0.1", "--protocol", "sieve", "--port", str(server.port), "--tls", "none", "--json"])
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert any(f["finding_type"] == "capabilities" for f in doc["findings"])


def test_smtp_user_enum_method_flag(start_server, capsys, tmp_path):
    from fake_servers import smtp_basic_handler

    server = start_server(smtp_basic_handler(starttls=False, mailboxes=("alice",)))
    wordlist = tmp_path / "users.txt"
    wordlist.write_text("alice\ncarol\n")
    rc = main(["127.0.0.1", "--protocol", "smtp", "--port", str(server.port), "--tls", "none",
               "--user-enum", str(wordlist), "--user-enum-method", "vrfy", "--json"])
    assert rc == 0
    doc = json.loads(capsys.readouterr().out)
    assert any(f["finding_type"] == "user-enum" and f["evidence"]["username"] == "alice" for f in doc["findings"])
