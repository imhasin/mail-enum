"""
Real mail daemons for integration tests and the benchmark: several Dovecot
instances (IMAP/POP3/ManageSieve) and one Postfix instance with one smtpd per
profile, each deliberately configured with a known set of weaknesses.

    sudo python benchmark/services.py up   --workdir /tmp/mailbench   # writes profiles.json
    sudo python benchmark/services.py down --workdir /tmp/mailbench

Needs root (both daemons drop privileges themselves), and the packages
dovecot-imapd dovecot-pop3d dovecot-managesieved postfix, plus a system user
`mailbench`. Every listener binds 127.0.0.1 only; Postfix's transports are all
`error`, so nothing can ever be delivered or relayed off the box even on the
open-relay profile. Intended for CI runners and throwaway VMs.

Everything lives under --workdir: configs, certs, queues, logs, mail. Nothing
under /etc is modified.
"""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

HOST = "127.0.0.1"
# Dovecot treats a connection as already secure when remote IP == local IP
# (so disable_plaintext_auth wouldn't bite on plain loopback). Its listeners
# bind 127.0.0.2; the kernel still picks 127.0.0.1 as the client source
# address, so the two differ and Dovecot behaves as it would for a remote client.
DOVECOT_HOST = "127.0.0.2"
SYSTEM_USER = "mailbench"
MAIL_USERS = {"alice": "Winter2026!", "bob": "Summer2026!"}  # throwaway, loopback-only lab creds
RELAY_PROBE_TO = "probe@external.invalid"

# Dovecot profiles: (name, ssl, disable_plaintext_auth, cert kind, base port)
DOVECOT_PROFILES = [
    ("d-hardened", "required", True, "valid", 21000),
    ("d-plainauth", "yes", False, "valid", 21100),
    ("d-notls", "no", False, None, 21200),
    ("d-selfsigned", "yes", True, "selfsigned", 21300),
    ("d-expired", "yes", True, "expired", 21400),
    ("d-mismatch", "yes", True, "mismatch", 21500),
]

# Postfix smtpd profiles: (name, port, overrides, facts)
POSTFIX_PROFILES = [
    ("s-hardened", 22025, {"cert": "valid", "tls": "may", "vrfy": False, "unlisted": False, "auth": "tls-only"}),
    # VRFY only discloses anything when unlisted recipients are rejected too
    ("s-vrfy", 22125, {"cert": "valid", "tls": "may", "vrfy": True, "unlisted": True, "auth": None}),
    ("s-rcpt-leak", 22225, {"cert": "valid", "tls": "may", "vrfy": False, "unlisted": True, "auth": None}),
    ("s-open-relay", 22325, {"cert": "valid", "tls": "may", "vrfy": False, "unlisted": False, "auth": None, "relay": True}),
    ("s-notls-auth", 22425, {"cert": None, "tls": "none", "vrfy": False, "unlisted": False, "auth": "cleartext"}),
    ("s-selfsigned", 22525, {"cert": "selfsigned", "tls": "may", "vrfy": False, "unlisted": False, "auth": None}),
    ("s-expired", 22625, {"cert": "expired", "tls": "may", "vrfy": False, "unlisted": False, "auth": None}),
    ("s-smtps", 22765, {"cert": "valid", "tls": "wrapper", "vrfy": False, "unlisted": False, "auth": "tls-only"}),
]


# ------------------------------------------------------------------ certificates
def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _pem_key(k) -> bytes:
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                           serialization.NoEncryption())


def make_certs(d: Path) -> dict:
    d.mkdir(parents=True, exist_ok=True)
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = _key()
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mail-enum bench CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=2))
          .not_valid_after(now + dt.timedelta(days=30))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, content_commitment=False,
                                       key_encipherment=False, data_encipherment=False, key_agreement=False,
                                       encipher_only=False, decipher_only=False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    (d / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))

    def leaf(name, sans, not_before, not_after, self_signed=False):
        k = _key()
        subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, sans[0] if isinstance(sans[0], str) else "127.0.0.1")])
        alt = [x509.DNSName(s) if isinstance(s, str) else x509.IPAddress(s) for s in sans]
        b = (x509.CertificateBuilder().subject_name(subj).issuer_name(subj if self_signed else ca_name)
             .public_key(k.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(not_before).not_valid_after(not_after)
             .add_extension(x509.SubjectAlternativeName(alt), critical=False)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False)
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                 k.public_key() if self_signed else ca_key.public_key()), critical=False))
        cert = b.sign(k if self_signed else ca_key, hashes.SHA256())
        (d / f"{name}.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM)
                                        + (b"" if self_signed else ca.public_bytes(serialization.Encoding.PEM)))
        kp = d / f"{name}.key"
        kp.write_bytes(_pem_key(k))
        os.chmod(kp, 0o600)

    lo, lo2 = ipaddress.ip_address(HOST), ipaddress.ip_address(DOVECOT_HOST)
    leaf("valid", ["localhost", lo, lo2], now - dt.timedelta(days=1), now + dt.timedelta(days=20))
    leaf("selfsigned", ["localhost", lo, lo2], now - dt.timedelta(days=1), now + dt.timedelta(days=20), self_signed=True)
    leaf("expired", ["localhost", lo, lo2], now - dt.timedelta(days=40), now - dt.timedelta(days=5))
    leaf("mismatch", ["mail.elsewhere.invalid"], now - dt.timedelta(days=1), now + dt.timedelta(days=20))
    return {k: (str(d / f"{k}.crt"), str(d / f"{k}.key")) for k in ("valid", "selfsigned", "expired", "mismatch")}


# ------------------------------------------------------------------------ dovecot
def dovecot_conf(work: Path, name: str, ssl: str, no_plain: bool, cert, base: int, auth_socket: bool) -> Path:
    root = work / name
    for sub in ("run", "state", "log"):
        (root / sub).mkdir(parents=True, exist_ok=True)
    tls = ssl != "no"
    imaps = base + 93 if tls else 0
    pop3s = base + 95 if tls else 0
    lines = [
        f"base_dir = {root}/run",
        f"state_dir = {root}/state",
        f"log_path = {root}/log/dovecot.log",
        "protocols = imap pop3 sieve",
        f"listen = {DOVECOT_HOST}",
        f"ssl = {ssl}",
        f"disable_plaintext_auth = {'yes' if no_plain else 'no'}",
        "auth_mechanisms = plain login",
        "first_valid_uid = 1",
        f"mail_location = maildir:{work}/mail/%u/Maildir",
        "passdb {", "  driver = passwd-file", f"  args = scheme=PLAIN username_format=%u {work}/users", "}",
        "userdb {", "  driver = static", f"  args = uid={SYSTEM_USER} gid={SYSTEM_USER} home={work}/mail/%u", "}",
        "service imap-login {", f"  inet_listener imap {{\n    port = {base + 43}\n  }}",
        f"  inet_listener imaps {{\n    port = {imaps}\n    ssl = yes\n  }}", "}",
        "service pop3-login {", f"  inet_listener pop3 {{\n    port = {base + 10}\n  }}",
        f"  inet_listener pop3s {{\n    port = {pop3s}\n    ssl = yes\n  }}", "}",
        "service managesieve-login {", f"  inet_listener sieve {{\n    port = {base + 90}\n  }}", "}",
        "protocol sieve {", "}",
        "plugin {", "  sieve = file:~/sieve;active=~/.dovecot.sieve", "}",
    ]
    if tls:
        lines += [f"ssl_cert = <{cert[0]}", f"ssl_key = <{cert[1]}"]
    if auth_socket:
        lines += ["service auth {", f"  unix_listener {work}/postfix-auth {{", "    mode = 0666", "  }", "}"]
    p = root / "dovecot.conf"
    p.write_text("\n".join(lines) + "\n")
    return p


def dovecot_targets(name, ssl, no_plain, cert_kind, base) -> list[dict]:
    tls = ssl != "no"
    cert_bad = cert_kind in ("selfsigned", "expired", "mismatch")
    common = {"host": DOVECOT_HOST, "profile": name, "backend": "dovecot", "user_enum": False, "open_relay": False, "starttls_injection": False}
    out = []
    for proto, port, mode in (("imap", base + 43, "starttls" if tls else "none"),
                              ("pop3", base + 10, "starttls" if tls else "none"),
                              ("sieve", base + 90, "starttls" if tls else "none")):
        out.append({**common, "protocol": proto, "port": port, "tls_mode": mode,
                    "facts": {"tls": tls, "cert_untrusted": tls and cert_bad, "cert_expired": tls and cert_kind == "expired",
                              "cleartext_auth": not no_plain, "user_enum": False, "open_relay": False,
                              "starttls_injection": False}})
    if tls:
        for proto, port in (("imap", base + 93), ("pop3", base + 95)):
            out.append({**common, "protocol": proto, "port": port, "tls_mode": "implicit",
                        "facts": {"tls": True, "cert_untrusted": cert_bad, "cert_expired": cert_kind == "expired",
                                  "cleartext_auth": False, "user_enum": False, "open_relay": False,
                                  "starttls_injection": False}})
    return out


# ------------------------------------------------------------------------ postfix
def postfix_conf(work: Path, certs: dict) -> Path:
    d = work / "postfix"
    for sub in ("conf", "queue", "data"):
        (d / sub).mkdir(parents=True, exist_ok=True)
    (d / "recipients").write_text("".join(f"{u}@bench.test OK\n{u} OK\n" for u in MAIL_USERS))
    main = [
        f"queue_directory = {d}/queue",
        f"data_directory = {d}/data",
        "mail_owner = postfix",
        "setgid_group = postdrop",
        "compatibility_level = 3.6",
        "myhostname = mail.bench.test",
        "mydomain = bench.test",
        "mydestination = bench.test",
        "inet_interfaces = 127.0.0.1",
        "inet_protocols = ipv4",
        "mynetworks = 192.0.2.1/32",  # loopback is deliberately NOT trusted
        f"local_recipient_maps = texthash:{d}/recipients",
        "alias_maps =",
        "alias_database =",
        "smtpd_relay_restrictions = permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination",
        "default_transport = error:bench host never delivers",
        "relay_transport = error:bench host never delivers",
        "local_transport = discard:bench host never delivers",
        "myorigin = bench.test",
        "maillog_file_prefixes = " + str(d),
        "maillog_file = " + str(d / "postfix.log"),
        "smtpd_sasl_type = dovecot",
        f"smtpd_sasl_path = {work}/postfix-auth",
        "smtpd_banner = $myhostname ESMTP",
        "smtpd_tls_cert_file = " + certs["valid"][0],
        "smtpd_tls_key_file = " + certs["valid"][1],
    ]
    (d / "conf" / "main.cf").write_text("\n".join(main) + "\n")
    master = [
        "pickup    unix  n       -       n       60      1       pickup",
        "cleanup   unix  n       -       n       -       0       cleanup",
        "qmgr      unix  n       -       n       300     1       qmgr",
        "tlsmgr    unix  -       -       n       1000?   1       tlsmgr",
        "rewrite   unix  -       -       n       -       -       trivial-rewrite",
        "bounce    unix  -       -       n       -       0       bounce",
        "defer     unix  -       -       n       -       0       bounce",
        "trace     unix  -       -       n       -       0       bounce",
        "verify    unix  -       -       n       -       1       verify",
        "flush     unix  n       -       n       1000?   0       flush",
        "proxymap  unix  -       -       n       -       -       proxymap",
        "smtp      unix  -       -       n       -       -       smtp",
        "showq     unix  n       -       n       -       -       showq",
        "error     unix  -       -       n       -       -       error",
        "retry     unix  -       -       n       -       -       error",
        "discard   unix  -       -       n       -       -       discard",
        "anvil     unix  -       -       n       -       1       anvil",
        "scache    unix  -       -       n       -       1       scache",
        "postlog   unix-dgram n  -       n       -       1       postlogd",
    ]
    for name, port, o in POSTFIX_PROFILES:
        opts = [f"-o syslog_name=postfix/{name}"]
        if o["cert"]:
            opts += [f"-o smtpd_tls_cert_file={certs[o['cert']][0]}", f"-o smtpd_tls_key_file={certs[o['cert']][1]}"]
        if o["tls"] == "none":
            opts.append("-o smtpd_tls_security_level=none")
        elif o["tls"] == "wrapper":
            opts += ["-o smtpd_tls_wrappermode=yes", "-o smtpd_tls_security_level=encrypt"]
        else:
            opts.append("-o smtpd_tls_security_level=may")
        opts.append(f"-o disable_vrfy_command={'no' if o['vrfy'] else 'yes'}")
        opts.append(f"-o smtpd_reject_unlisted_recipient={'yes' if o['unlisted'] else 'no'}")
        if o.get("relay"):
            # the classic real-world misconfig: mynetworks too broad, so the
            # scanner's own address counts as a trusted relay client
            opts.append("-o mynetworks=127.0.0.0/8")
        if o["auth"]:
            opts.append("-o smtpd_sasl_auth_enable=yes")
            opts.append(f"-o smtpd_tls_auth_only={'yes' if o['auth'] == 'tls-only' else 'no'}")
        else:
            opts.append("-o smtpd_sasl_auth_enable=no")
        master.append(f"{HOST}:{port} inet n - n - - smtpd\n  " + "\n  ".join(opts))
    (d / "conf" / "master.cf").write_text("\n".join(master) + "\n")
    return d / "conf"


def postfix_targets() -> list[dict]:
    out = []
    for name, port, o in POSTFIX_PROFILES:
        tls = o["tls"] != "none"
        out.append({
            "host": HOST, "profile": name, "backend": "postfix", "protocol": "smtp", "port": port,
            "tls_mode": "implicit" if o["tls"] == "wrapper" else ("starttls" if tls else "none"),
            "facts": {"tls": tls, "cert_untrusted": tls and o["cert"] in ("selfsigned", "expired", "mismatch"),
                      "cert_expired": tls and o["cert"] == "expired",
                      "cleartext_auth": o["auth"] == "cleartext",
                      "user_enum": o["vrfy"] or o["unlisted"], "open_relay": bool(o.get("relay")),
                      "starttls_injection": False},
        })
    return out


# ------------------------------------------------------------------------ up/down
def _run(argv):
    # daemons inherit fds: give them a temp file, never a pipe, or whoever
    # reads the pipe (us, or a caller piping this script) waits for EOF forever
    import tempfile
    with tempfile.TemporaryFile() as out:
        proc = subprocess.run(argv, check=False, shell=False, stdin=subprocess.DEVNULL,
                              stdout=out, stderr=subprocess.STDOUT, timeout=60)
        if proc.returncode != 0:
            out.seek(0)
            sys.exit(f"{argv[0]} failed ({proc.returncode}): {out.read().decode(errors='replace')[-2000:]}")


def _wait_port(host: str, port: int, timeout: float = 20.0) -> bool:
    import socket
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def up(work: Path) -> dict:
    if os.geteuid() != 0:
        sys.exit("services.py up needs root (dovecot/postfix drop privileges themselves)")
    for binary in ("dovecot", "postfix"):
        if not shutil.which(binary) and not os.path.exists(f"/usr/sbin/{binary}"):
            sys.exit(f"{binary} not installed")
    work.mkdir(parents=True, exist_ok=True)
    os.chmod(work, 0o711)  # traverse-only: the daemons' unprivileged users reach their own subpaths
    certs = make_certs(work / "certs")
    # dovecot reads keys as root before dropping privileges; postfix likewise
    users = work / "users"
    users.write_text("".join(f"{u}:{{PLAIN}}{p}\n" for u, p in MAIL_USERS.items()))
    shutil.chown(users, user="dovecot", group="dovecot")  # throwaway lab creds; only dovecot's auth reads it
    os.chmod(users, 0o600)
    for u in MAIL_USERS:
        md = work / "mail" / u
        md.mkdir(parents=True, exist_ok=True)
        shutil.chown(md, user=SYSTEM_USER, group=SYSTEM_USER)
    os.chmod(work / "mail", 0o711)

    targets: list[dict] = []
    for i, (name, ssl, no_plain, cert_kind, base) in enumerate(DOVECOT_PROFILES):
        conf = dovecot_conf(work, name, ssl, no_plain, certs.get(cert_kind) if cert_kind else None, base, auth_socket=(i == 0))
        _run(["dovecot", "-c", str(conf)])
        targets += dovecot_targets(name, ssl, no_plain, cert_kind, base)
    pf_conf = postfix_conf(work, certs)
    shutil.chown(work / "postfix" / "data", user="postfix", group="postfix")
    _run(["postfix", "-c", str(pf_conf), "check"])
    _run(["postfix", "-c", str(pf_conf), "start"])
    targets += postfix_targets()

    missing = [t for t in targets if not _wait_port(t["host"], t["port"])]
    if missing:
        sys.exit(f"services did not come up on ports {[t['port'] for t in missing]}; see logs under {work}")
    doc = {"host": HOST, "ca_file": str(work / "certs" / "ca.pem"), "relay_probe_to": RELAY_PROBE_TO,
           "mail_domain": "bench.test", "valid_users": sorted(MAIL_USERS), "targets": targets}
    (work / "profiles.json").write_text(json.dumps(doc, indent=1) + "\n")
    print(f"{len(targets)} targets up; manifest {work / 'profiles.json'}")
    return doc


def down(work: Path) -> None:
    for name, *_ in DOVECOT_PROFILES:
        conf = work / name / "dovecot.conf"
        if conf.exists():
            subprocess.run(["doveadm", "-c", str(conf), "stop"], shell=False, check=False)
    pf = work / "postfix" / "conf"
    if pf.exists():
        subprocess.run(["postfix", "-c", str(pf), "stop"], shell=False, check=False)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("action", choices=("up", "down"))
    ap.add_argument("--workdir", default="/tmp/mail-enum-bench")
    a = ap.parse_args()
    work = Path(a.workdir).resolve()
    if a.action == "up":
        up(work)
    else:
        down(work)
    return 0


if __name__ == "__main__":
    sys.exit(main())
