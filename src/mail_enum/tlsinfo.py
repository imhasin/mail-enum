"""Certificate metadata extraction for the --tls-info findings. Uses the
`cryptography` library rather than `ssl.getpeercert()`'s text form because
the text form is only populated when verification succeeded - we want the
same subject/issuer/SAN/validity detail whether or not the cert verified."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timezone
from typing import List, Optional

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.x509.oid import ExtensionOID, NameOID


@dataclass
class CertInfo:
    subject: str
    issuer: str
    not_before: str
    not_after: str
    days_until_expiry: int
    expired: bool
    self_signed: bool
    signature_algorithm: str
    san_dns_names: List[str]
    san_ip_addresses: List[str]
    sha256_fingerprint: str


def _name_str(name: x509.Name) -> str:
    try:
        cn = name.get_attributes_for_oid(NameOID.COMMON_NAME)
        if cn:
            return cn[0].value
    except Exception:
        pass
    return name.rfc4514_string()


def parse_cert(der_bytes: bytes, now=None) -> Optional[CertInfo]:
    if not der_bytes:
        return None
    try:
        cert = x509.load_der_x509_certificate(der_bytes, default_backend())
    except Exception:
        return None

    from datetime import datetime

    now = now or datetime.now(timezone.utc)
    not_after = cert.not_valid_after_utc
    not_before = cert.not_valid_before_utc
    days_left = (not_after - now).days

    dns_names: List[str] = []
    ip_addrs: List[str] = []
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        dns_names = san.get_values_for_type(x509.DNSName)
        ip_addrs = [str(ip) for ip in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        pass
    except (x509.DuplicateExtension, ValueError, TypeError):
        # a hostile/broken cert (duplicate or malformed SAN) must not kill the
        # scan - report the rest of the cert without SANs
        dns_names, ip_addrs = [], []

    return CertInfo(
        subject=_name_str(cert.subject),
        issuer=_name_str(cert.issuer),
        not_before=not_before.isoformat(),
        not_after=not_after.isoformat(),
        days_until_expiry=days_left,
        expired=now > not_after,
        self_signed=(cert.subject == cert.issuer),
        signature_algorithm=cert.signature_algorithm_oid._name,
        san_dns_names=dns_names,
        san_ip_addresses=ip_addrs,
        sha256_fingerprint=cert.fingerprint(SHA256()).hex(),
    )
