"""NTLM (NTLMSSP) negotiation helpers for mail-service information disclosure.

Windows mail servers - Microsoft Exchange most of all - frequently advertise
``NTLM`` as a SASL/AUTH mechanism on SMTP, IMAP and POP3. A single,
credential-free NTLM Type-1 (NEGOTIATE) message elicits a Type-2 (CHALLENGE)
whose target-info block leaks the host's NetBIOS and DNS domain names, the
computer FQDN and, when the server fills in the Version field, the Windows
build number - the same information nmap's ``smtp-ntlm-info`` /
``imap-ntlm-info`` / ``pop3-ntlm-info`` scripts recover. On an OSCP-style
Active Directory box the internal AD domain name very often turns up here
first (e.g. HTB Mailing's hMailServer on Windows).

This module only *builds* the Type-1 and *parses* the Type-2. It never emits a
Type-3 (the message that would carry a credential/response), so nothing here
can authenticate or be used for password guessing - it is pure information
disclosure the server volunteers.

Parsing is fully bounded: every length and offset in the
(attacker-controlled) Type-2 is validated against the actual buffer length,
string fields are capped, and the AV-pair walk is bounded, so a hostile server
can only ever produce a short dict or ``None`` - never an unbounded
allocation, an index error, or a hang.
"""

from __future__ import annotations

import base64
import struct
from typing import Dict, Optional

_SIGNATURE = b"NTLMSSP\x00"

# NegotiateFlags asserted in the Type-1 so the server returns a rich Type-2:
# Unicode + OEM strings, request the target name, NTLM, always-sign, extended
# session security, the TargetInfo AV-pair block, and its own Version field.
_NEG_UNICODE = 0x00000001
_NEG_OEM = 0x00000002
_NEG_REQUEST_TARGET = 0x00000004
_NEG_NTLM = 0x00000200
_NEG_ALWAYS_SIGN = 0x00008000
_NEG_EXTENDED_SEC = 0x00080000
_NEG_TARGET_INFO = 0x00800000
_NEG_VERSION = 0x02000000

_TYPE1_FLAGS = (
    _NEG_UNICODE | _NEG_OEM | _NEG_REQUEST_TARGET | _NEG_NTLM
    | _NEG_ALWAYS_SIGN | _NEG_EXTENDED_SEC | _NEG_TARGET_INFO | _NEG_VERSION
)

# AV-pair ids (MsvAv*) -> friendly key. Id 0 is EOL; the timestamp (7), flags
# (6), single-host (8), channel-bindings (10) etc. are not identity strings and
# are ignored.
_AV_KEYS = {
    1: "netbios_computer",
    2: "netbios_domain",
    3: "dns_computer",
    4: "dns_domain",
    5: "dns_tree",
}

# Hostile-input bounds.
_MAX_FIELD = 1024          # a single TargetName payload
_MAX_AV_VALUE = 512        # a single AV-pair string
_MAX_AV_PAIRS = 64         # AV pairs we'll walk before giving up
_MAX_CHALLENGE = 16384     # a Type-2 larger than this is not worth parsing


def build_negotiate() -> str:
    """Return the base64 of a fixed, credential-free NTLM Type-1 message."""
    msg = bytearray()
    msg += _SIGNATURE
    msg += struct.pack("<I", 1)                 # MessageType = NEGOTIATE
    msg += struct.pack("<I", _TYPE1_FLAGS)
    msg += struct.pack("<HHI", 0, 0, 0)         # DomainName fields (empty)
    msg += struct.pack("<HHI", 0, 0, 0)         # Workstation fields (empty)
    # Version: 0.0.0, NTLMSSP revision 15 - purely cosmetic for the client side.
    msg += struct.pack("<BBHBBBB", 0, 0, 0, 0, 0, 0, 0x0F)
    return base64.b64encode(bytes(msg)).decode("ascii")


def _clean_str(raw: bytes, unicode: bool) -> str:
    text = raw.decode("utf-16-le" if unicode else "latin-1", "replace")
    # Drop NULs and any control characters a hostile server might embed, so a
    # value can never carry an ANSI/OSC escape into a terminal or report.
    return "".join(ch for ch in text if ch.isprintable())


def _parse_av_pairs(buf: bytes) -> Dict[str, str]:
    out: Dict[str, str] = {}
    i = 0
    for _ in range(_MAX_AV_PAIRS):
        if i + 4 > len(buf):
            break
        av_id, av_len = struct.unpack_from("<HH", buf, i)
        i += 4
        if av_id == 0:  # MsvAvEOL
            break
        if av_len > _MAX_AV_VALUE or i + av_len > len(buf):
            break
        value = buf[i:i + av_len]
        i += av_len
        key = _AV_KEYS.get(av_id)
        if key and key not in out:
            # AV-pair string values are always UTF-16LE, independent of the flags.
            out[key] = _clean_str(value, unicode=True)
    return out


def parse_challenge(data: Optional[bytes]) -> Optional[Dict[str, str]]:
    """Parse an NTLM Type-2 (CHALLENGE). Returns a dict of the identity fields
    the server disclosed, or ``None`` if the bytes aren't a usable challenge.

    The header is 48 bytes through the TargetInfo fields; the optional Version
    field (present when the server sets ``NEGOTIATE_VERSION``) occupies bytes
    48-56.
    """
    if not data or len(data) < 48 or len(data) > _MAX_CHALLENGE:
        return None
    if data[:8] != _SIGNATURE:
        return None
    if struct.unpack_from("<I", data, 8)[0] != 2:  # MessageType = CHALLENGE
        return None

    tn_len = struct.unpack_from("<H", data, 12)[0]
    tn_off = struct.unpack_from("<I", data, 16)[0]
    flags = struct.unpack_from("<I", data, 20)[0]
    ti_len = struct.unpack_from("<H", data, 40)[0]
    ti_off = struct.unpack_from("<I", data, 44)[0]

    result: Dict[str, str] = {}

    unicode = bool(flags & _NEG_UNICODE)
    if 0 < tn_len <= _MAX_FIELD and 0 < tn_off and tn_off + tn_len <= len(data):
        name = _clean_str(data[tn_off:tn_off + tn_len], unicode)
        if name:
            result["target_name"] = name

    if flags & _NEG_VERSION and len(data) >= 56:
        major, minor = data[48], data[49]
        build = struct.unpack_from("<H", data, 50)[0]
        result["os_version"] = f"{major}.{minor}.{build}"

    if 0 < ti_len <= _MAX_CHALLENGE and 0 < ti_off and ti_off + ti_len <= len(data):
        result.update(_parse_av_pairs(data[ti_off:ti_off + ti_len]))

    return result or None


def decode_b64_challenge(text: str) -> Optional[bytes]:
    """Decode a base64 challenge token from a server continuation line, bounded.
    Returns the raw Type-2 bytes or ``None`` for empty/malformed/oversized input."""
    token = (text or "").strip()
    if not token or len(token) > _MAX_CHALLENGE * 2:
        return None
    try:
        return base64.b64decode(token, validate=False)
    except Exception:  # binascii.Error / ValueError - not a usable challenge
        return None
