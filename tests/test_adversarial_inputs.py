"""
Adversarial / crash-safety: hostile certificates, pathological protocol lines
fed straight to the parsers, and hostile local input files (FIFOs, /dev/zero,
huge or binary lists, YAML bombs). Complements test_hostile.py, which covers
hostile servers on the wire.
"""

from __future__ import annotations

import datetime as dt
import os
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from mail_enum import imap as imapmod
from mail_enum import pop3 as pop3mod
from mail_enum import sieve as sievemod
from mail_enum import smtp as smtpmod
from mail_enum.cli import MAX_LIST_LINES, read_lines, read_pairs
from mail_enum.credsfile import CredsFileError, load_creds_file
from mail_enum.tlsinfo import parse_cert

pytestmark = pytest.mark.adversarial
posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX special files")


def _cert(build):
    k = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.timezone.utc)
    b = (x509.CertificateBuilder().public_key(k.public_key()).serial_number(1)
         .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=1)))
    return build(b).sign(k, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


# ------------------------------------------------------------- certificates
def test_duplicate_san_extension_does_not_crash():
    der = _cert(lambda b: b.subject_name(_name("x")).issuer_name(_name("x"))
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("a.test")]), False)
                .add_extension(x509.IssuerAlternativeName([x509.DNSName("b.test")]), False))
    i = der.find(bytes.fromhex("0603551d12"))  # rewrite the IAN OID into a second SAN
    hostile = der[:i] + bytes.fromhex("0603551d11") + der[i + 5:]
    info = parse_cert(hostile)
    assert info is not None and info.san_dns_names == []


def test_cert_with_thousands_of_sans_and_hostile_cn():
    sans = [x509.DNSName(f"h{i}.test") for i in range(3000)]
    cn = "evil‮\u0000\nCN=" + "A" * 50
    der = _cert(lambda b: b.subject_name(_name(cn)).issuer_name(_name("ca"))
                .add_extension(x509.SubjectAlternativeName(sans), False))
    t0 = time.perf_counter()
    info = parse_cert(der)
    assert time.perf_counter() - t0 < 2
    assert len(info.san_dns_names) == 3000 and info.self_signed is False


@pytest.mark.parametrize("blob", [b"", b"\x30", b"\x30\x82\xff\xff" + b"\x00" * 10, os.urandom(4096), b"\x30" * 100_000])
def test_garbage_der_returns_none(blob):
    assert parse_cert(blob) is None


# ------------------------------------------------- pathological protocol lines
LONG = 200_000


@pytest.mark.parametrize("line", [
    "* OK [CAPABILITY " + "X " * LONG,
    "* CAPABILITY" + " " * LONG + "]",
    "* OK " + "CAPABILITY " * 20_000,
])
def test_imap_capability_regex_is_linear(line):
    t0 = time.perf_counter()
    imapmod.parse_capabilities(imapmod.ImapResponse(ok=True, status="OK", text="", untagged=[line]), line)
    assert time.perf_counter() - t0 < 2


@pytest.mark.parametrize("line", [
    '* LIST (' + "\\X " * 50_000 + ') "/" "a"',
    '* LIST () "/" "' + '\\"' * 100_000,
    '* LIST () "/" ' + '"a' * 50_000,
])
def test_imap_list_regex_is_linear(line):
    t0 = time.perf_counter()
    imapmod.parse_list_line(line)
    assert time.perf_counter() - t0 < 2


@pytest.mark.parametrize("line", ['"SASL" "' + '\\"' * 100_000, '"' + "A" * LONG, '"X" "' + "\\\\" * LONG + '"x'])
def test_sieve_capability_regex_is_linear(line):
    t0 = time.perf_counter()
    sievemod.parse_capabilities([line])
    assert time.perf_counter() - t0 < 2


def test_smtp_and_pop3_parsers_handle_junk():
    junk = ["", " ", "\x00\xff", "AUTH", "AUTH " + "X " * 10_000, "SASL"]
    smtpmod.parse_ehlo(smtpmod.SmtpResponse(code=250, ok=True, text="", lines=["host"] + junk))
    caps, sasl = pop3mod.parse_capa(junk)
    assert "AUTH" not in sasl


# --------------------------------------------------------- hostile local files
@posix_only
def test_wordlist_fifo_rejected_not_blocking(tmp_path):
    fifo = tmp_path / "users.fifo"
    os.mkfifo(fifo)
    with pytest.raises(SystemExit):
        read_lines(str(fifo))


@posix_only
@pytest.mark.skipif(not os.path.exists("/dev/zero"), reason="no /dev/zero")
def test_dev_zero_wordlist_rejected():
    with pytest.raises(SystemExit):
        read_lines("/dev/zero")


def test_wordlist_line_cap(tmp_path):
    p = tmp_path / "big.txt"
    p.write_text("\n".join(f"u{i}" for i in range(MAX_LIST_LINES + 500)))
    assert len(read_lines(str(p))) == MAX_LIST_LINES


def test_overlong_line_rejected(tmp_path):
    p = tmp_path / "long.txt"
    p.write_text("a" * 100_000)
    with pytest.raises(SystemExit):
        read_pairs(str(p))


def test_binary_pairs_file(tmp_path):
    p = tmp_path / "pairs.txt"
    p.write_bytes(b"\xff\xfe\x00alice:pw\nno-colon\n:emptyuser\nbob::colon:pw\n")
    pairs = read_pairs(str(p))
    assert ("bob", ":colon:pw") in pairs


@posix_only
def test_creds_file_fifo_and_dev_zero_rejected(tmp_path):
    fifo = tmp_path / "creds.fifo"
    os.mkfifo(fifo)
    with pytest.raises(CredsFileError):
        load_creds_file(str(fifo))
    if os.path.exists("/dev/zero"):
        with pytest.raises(CredsFileError):
            load_creds_file("/dev/zero")


def test_creds_file_size_cap(tmp_path):
    p = tmp_path / "creds.yml"
    p.write_text("mail:\n  username: a\n  password: " + "x" * 200_000 + "\n")
    os.chmod(p, 0o600)
    with pytest.raises(CredsFileError):
        load_creds_file(str(p))


def test_creds_file_yaml_alias_bomb_is_bounded(tmp_path):
    lines = ["a0: &a0 ['x']"] + [f"a{i}: &a{i} [*a{i-1},*a{i-1},*a{i-1},*a{i-1}]" for i in range(1, 30)]
    p = tmp_path / "bomb.yml"
    p.write_text("\n".join(lines) + "\nmail: {username: u, password: p}\n")
    os.chmod(p, 0o600)
    t0 = time.perf_counter()
    creds = load_creds_file(str(p))
    assert time.perf_counter() - t0 < 2
    assert creds.username == "u"
