"""NTLM information-disclosure probe: the ntlm Type-1/Type-2 codec, and the
SMTP/IMAP/POP3 scan paths surfacing an `ntlm-info` finding end-to-end against
a fake server that answers AUTH NTLM with a canned Type-2 challenge."""

import base64
import struct

import pytest

from mail_enum import ntlm
from mail_enum.common import Reporter
from mail_enum.scanner import smtp_scan, imap_scan, pop3_scan
from fake_servers import (
    make_ntlm_type2, smtp_ntlm_handler, pop3_ntlm_handler, imap_ntlm_handler,
    smtp_basic_handler, pop3_basic_handler, imap_basic_handler,
)


# --- codec ------------------------------------------------------------------

def test_build_negotiate_is_valid_type1():
    raw = base64.b64decode(ntlm.build_negotiate())
    assert raw[:8] == b"NTLMSSP\x00"
    assert struct.unpack_from("<I", raw, 8)[0] == 1  # MessageType = NEGOTIATE


def test_parse_challenge_recovers_identity():
    t2 = base64.b64decode(make_ntlm_type2(
        netbios_domain="CORP", netbios_computer="DC01",
        dns_domain="corp.local", dns_computer="DC01.corp.local",
        dns_tree="corp.local", os_version=(10, 0, 17763)))
    info = ntlm.parse_challenge(t2)
    assert info["netbios_domain"] == "CORP"
    assert info["netbios_computer"] == "DC01"
    assert info["dns_domain"] == "corp.local"
    assert info["dns_computer"] == "DC01.corp.local"
    assert info["dns_tree"] == "corp.local"
    assert info["os_version"] == "10.0.17763"
    assert info["target_name"] == "CORP"


@pytest.mark.parametrize("data", [
    b"", b"not ntlm at all", b"NTLMSSP\x00",            # too short / wrong sig
    b"NTLMSSP\x00" + struct.pack("<I", 1) + b"\x00" * 40,  # Type-1, not a challenge
    b"NTLMSSP\x00" + struct.pack("<I", 2) + b"\xff" * 40,  # lengths/offsets past buffer
])
def test_parse_challenge_rejects_bad_input(data):
    assert ntlm.parse_challenge(data) is None


def test_parse_challenge_bounds_hostile_offsets():
    # TargetName claims a huge length at an in-bounds offset: must not read past
    # the buffer or raise, just drop the field.
    msg = bytearray(b"NTLMSSP\x00")
    msg += struct.pack("<I", 2)
    msg += struct.pack("<HHI", 0xFFFF, 0xFFFF, 48)  # TargetName len 65535 @ off 48
    msg += struct.pack("<I", 0x00000001)            # flags: UNICODE
    msg += b"\x00" * 8 + b"\x00" * 8                 # challenge + reserved
    msg += struct.pack("<HHI", 0, 0, 0)             # TargetInfo empty
    assert ntlm.parse_challenge(bytes(msg)) is None


def test_decode_b64_challenge_handles_garbage():
    assert ntlm.decode_b64_challenge("!!!not base64!!!") is None or isinstance(
        ntlm.decode_b64_challenge("!!!not base64!!!"), bytes)
    assert ntlm.decode_b64_challenge("") is None
    assert ntlm.decode_b64_challenge("A" * 100_000) is None  # oversized


# --- scan integration -------------------------------------------------------

def _ntlm_findings(reporter):
    return [f for f in reporter.findings if f.finding_type == "ntlm-info"]


def test_smtp_ntlm_info_default_on(start_server):
    server = start_server(smtp_ntlm_handler())
    reporter = Reporter()
    summary = smtp_scan("127.0.0.1", server.port, tls_mode="none", reporter=reporter)
    assert summary["ntlm_info"]["dns_domain"] == "corp.local"
    hits = _ntlm_findings(reporter)
    assert hits and hits[0].evidence["netbios_domain"] == "CORP"


def test_pop3_ntlm_info_default_on(start_server):
    server = start_server(pop3_ntlm_handler())
    reporter = Reporter()
    summary = pop3_scan("127.0.0.1", server.port, tls_mode="none", reporter=reporter)
    assert summary["ntlm_info"]["dns_computer"] == "DC01.corp.local"
    assert _ntlm_findings(reporter)


def test_imap_ntlm_info_default_on(start_server):
    server = start_server(imap_ntlm_handler())
    reporter = Reporter()
    summary = imap_scan("127.0.0.1", server.port, tls_mode="none", reporter=reporter)
    assert summary["ntlm_info"]["os_version"] == "10.0.17763"
    assert _ntlm_findings(reporter)


def test_ntlm_info_can_be_disabled(start_server):
    server = start_server(smtp_ntlm_handler())
    reporter = Reporter()
    summary = smtp_scan("127.0.0.1", server.port, tls_mode="none", ntlm_info=False, reporter=reporter)
    assert summary["ntlm_info"] is None
    assert not _ntlm_findings(reporter)


def test_no_probe_when_ntlm_not_advertised(start_server):
    # Basic handlers advertise only PLAIN/LOGIN - the probe must not fire.
    for handler, scan in ((pop3_basic_handler(), pop3_scan), (imap_basic_handler(), imap_scan)):
        server = start_server(handler)
        reporter = Reporter()
        summary = scan("127.0.0.1", server.port, tls_mode="none", reporter=reporter)
        assert summary.get("ntlm_info") is None
        assert not _ntlm_findings(reporter)
