"""Scan phases for POP3, IMAP, SMTP and ManageSieve, shared enumeration/
credential-check logic, and lockout-aware throttled login testing. Pure
functions over the wire clients + a Reporter - no argparse here, so this is
unit-testable directly against the fake servers in tests/.
"""

from __future__ import annotations

import secrets
import time
from typing import Callable, Dict, List, Optional, Tuple

from . import pop3 as pop3mod
from . import imap as imapmod
from . import smtp as smtpmod
from . import sieve as sievemod
from . import ntlm as ntlmmod
from .common import Reporter, RateLimiter
from .tlsinfo import parse_cert
from .wire import ConnectionClosed, ProtocolError

SIEVE_POST_TLS_CAPS_WAIT = 3.0  # seconds to wait for the RFC 5804 unsolicited post-TLS capabilities

# NTLM negotiate dispatch per protocol. Each client method sends one
# credential-free NTLM Type-1 and returns the raw Type-2 challenge (or None),
# never a Type-3 - see mail_enum.ntlm.
_NTLM_PROBE = {
    "smtp": lambda c: c.auth_ntlm_challenge(),
    "pop3": lambda c: c.auth_ntlm_challenge(),
    "imap": lambda c: c.authenticate_ntlm_challenge(),
}


def report_ntlm_info(reporter: Reporter, target: str, protocol: str, connect_fn: Callable[[], object],
                     mechanisms: Optional[List[str]], enabled: bool = True) -> Optional[Dict]:
    """When the server advertises NTLM, open one fresh connection (matching the
    main scan's TLS state), send a credential-free NTLM negotiate, and report the
    Active Directory identity its Type-2 challenge discloses (NetBIOS/DNS domain,
    FQDN, OS build) - the same leak nmap's ``*-ntlm-info`` scripts recover.

    Dedicated short-lived connection so the main scan session is never desynced;
    always non-fatal."""
    if not enabled or not any(m.upper() == "NTLM" for m in (mechanisms or [])):
        return None
    probe = _NTLM_PROBE.get(protocol)
    if probe is None:
        return None
    challenge = None
    client = None
    try:
        client = connect_fn()
        challenge = probe(client)
    except Exception as e:  # noqa: BLE001 - a probe failure must never abort the scan
        reporter.warn_stderr(f"NTLM info probe failed: {e}")
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass
    info = ntlmmod.parse_challenge(challenge)
    if not info:
        return None
    labelled = [f"{label}={info[key]}" for label, key in (
        ("NetBIOS domain", "netbios_domain"), ("DNS domain", "dns_domain"),
        ("FQDN", "dns_computer"), ("OS build", "os_version")) if info.get(key)]
    reporter.highlight("NTLM info: " + (", ".join(labelled) if labelled else "identity disclosed"))
    reporter.add_finding(
        target, "ntlm-info", "info", info,
        description="The server disclosed Active Directory identity details in an NTLM Type-2 challenge "
                    "(credential-free AUTH/AUTHENTICATE NTLM negotiate, never completed). The NetBIOS/DNS "
                    "domain name is frequently the internal AD domain.",
        recommendation="Inherent to NTLM auth over the mail protocols; restrict NTLM to trusted networks "
                       "or prefer modern auth where the deployment allows it.")
    return info


def sieve_post_tls_capabilities(client):
    """RFC 5804 2.2: after TLS the server re-sends its capabilities unprompted.
    Sending CAPABILITY on top of that leaves a stray "OK" queued, which the next
    command (AUTHENTICATE) then reads as its own reply - a wrong password gets
    reported as valid (seen against Dovecot/Pigeonhole). Read the unsolicited
    response; only ask explicitly if a pre-RFC server stays quiet."""
    try:
        return client.read_greeting(deadline=time.monotonic() + SIEVE_POST_TLS_CAPS_WAIT)
    except TimeoutError:
        return client.capability()

LOCKOUT_PHRASES = (
    "too many", "temporarily disabled", "try again later", "account locked",
    "account is locked", "blocked", "rate limit", "throttle", "suspended",
    "temporarily blocked", "temporarily unavailable due to",
)


def _is_lockout_text(text: str) -> bool:
    low = text.lower()
    return any(p in low for p in LOCKOUT_PHRASES)


def _random_username() -> str:
    return "nx-" + secrets.token_hex(8)


# --------------------------------------------------------------------------- #
# TLS phase - shared decision/upgrade logic
# --------------------------------------------------------------------------- #

def decide_tls(protocol: str, port: int, tls_mode: str) -> str:
    """tls_mode: 'auto' | 'implicit' | 'starttls' | 'none' -> resolved to 'implicit'/'starttls'/'none'.
    ManageSieve (RFC 5804) has no standardized implicit-TLS port, so 'auto' always
    resolves it to 'starttls' there unless the caller explicitly asks for 'implicit'."""
    if tls_mode != "auto":
        return tls_mode
    implicit_ports = {"pop3": 995, "imap": 993, "smtp": 465}
    return "implicit" if port == implicit_ports.get(protocol) else "starttls"


def report_tls(reporter: Reporter, target: str, sock, cert_days_warn: int = 30) -> None:
    tls = sock.tls
    if not tls.active:
        return
    cert = parse_cert(tls.peer_cert_der)
    evidence = {
        "method": tls.method,
        "protocol": tls.protocol,
        "cipher": tls.cipher,
        "verified": tls.verified,
    }
    if tls.verify_error:
        evidence["verify_error"] = tls.verify_error
    if cert:
        evidence["cert"] = {
            "subject": cert.subject,
            "issuer": cert.issuer,
            "not_before": cert.not_before,
            "not_after": cert.not_after,
            "days_until_expiry": cert.days_until_expiry,
            "self_signed": cert.self_signed,
            "signature_algorithm": cert.signature_algorithm,
            "san_dns_names": cert.san_dns_names,
            "sha256_fingerprint": cert.sha256_fingerprint,
        }
    severity = "info"
    if not tls.verified:
        severity = "medium"
    elif cert and cert.expired:
        severity = "high"
    elif cert and cert.days_until_expiry < cert_days_warn:
        severity = "low"
    reporter.highlight(f"TLS active ({tls.method}): {tls.protocol} {tls.cipher}, verified={tls.verified}")
    if cert:
        reporter.display(f"  cert subject={cert.subject!r} issuer={cert.issuer!r} expires_in={cert.days_until_expiry}d self_signed={cert.self_signed}")
    if not tls.verified:
        reporter.fail(f"  certificate did NOT verify: {tls.verify_error}")
    reporter.add_finding(target, "tls-info", severity, evidence,
                          description=f"TLS session established via {tls.method}",
                          recommendation=None if tls.verified else
                          "Install a certificate chain that validates against a public/trusted CA "
                          "(or the client's trust store), and keep it renewed before expiry.")
    if tls.injected_plaintext_detected:
        reporter.highlight("  leftover plaintext bytes were buffered right before the TLS upgrade - possible STARTTLS command/response injection")
        reporter.add_finding(target, "starttls-injection-suspected", "high",
                              {"preview": tls.injected_plaintext_preview},
                              description="Data arrived on the plaintext channel immediately before the TLS handshake "
                                           "began; it was discarded rather than trusted, but its presence suggests a "
                                           "STARTTLS command-injection/response-stuffing attempt (CVE-2011-0411-class) "
                                           "either by the server or by something on the path to it.",
                              recommendation="Investigate the network path and server STARTTLS implementation for "
                                             "buffering/ordering bugs around the plaintext-to-TLS transition.")


def report_auth_before_starttls(reporter: Reporter, target: str, sock, pre_tls_auth: bool, evidence: dict) -> None:
    """STARTTLS was negotiated, but the server had already offered authentication
    on the plaintext channel. Any client that doesn't upgrade (or is downgraded
    by a STRIPTLS-style MITM) sends credentials in the clear."""
    tls = getattr(sock, "tls", None)
    if not pre_tls_auth or tls is None or not tls.active or tls.method != "starttls":
        return
    reporter.highlight("  authentication was offered BEFORE STARTTLS - plaintext login is not refused")
    reporter.add_finding(target, "auth-before-starttls", "medium", evidence,
                          description="The server offers authentication on the plaintext channel before STARTTLS. "
                                      "It supports TLS, but doesn't require it before credentials are sent, so a client "
                                      "that skips the upgrade (or an on-path attacker stripping STARTTLS) exposes them.",
                          recommendation="Refuse plaintext authentication until TLS is active (Dovecot: "
                                         "disable_plaintext_auth = yes; Postfix: smtpd_tls_auth_only = yes).")


def probe_tls_verification(predance: Callable[[], object], host: str, method: str) -> Tuple[bool, Optional[str]]:
    """One throwaway connection, handshaked in strict (CERT_REQUIRED) mode, purely
    to learn whether the certificate would validate - kept entirely separate from
    the connection the scan actually uses (see `upgrade_main`), so a verification
    failure here never costs the main connection or forces a confusing retry on
    the same, already-torn-down socket."""
    client = predance()
    try:
        client.sock.upgrade_tls(host, verify=True, method=method)
        return True, None
    except Exception as e:  # ssl.SSLError and friends
        return False, str(e)
    finally:
        client.close()


def upgrade_main(sock, host: str, method: str, verified: bool, verify_error: Optional[str]) -> None:
    """Upgrades the connection the scan will actually keep using. Always
    handshakes in permissive (CERT_NONE) mode so a bad certificate never raises
    here - the real verification result (from `probe_tls_verification`) is
    attached afterward, and callers gate anything sensitive (credentials) on
    `sock.tls.verified`, not on whether this call happened to raise."""
    pending = sock.take_pending_plaintext()
    sock.upgrade_tls(host, verify=False, method=method)
    sock.tls.verified = verified
    sock.tls.verify_error = verify_error
    if pending:
        sock.tls.injected_plaintext_detected = True
        sock.tls.injected_plaintext_preview = pending[:200].decode("utf-8", "replace")


# --------------------------------------------------------------------------- #
# Generic username-enumeration oracle (shared by POP3 and IMAP)
# --------------------------------------------------------------------------- #

def enum_candidates(
    reporter: Reporter,
    target: str,
    candidates: List[str],
    probe: Callable[[str], Tuple[bool, str, float]],
    rate_limiter: Optional[RateLimiter] = None,
    max_candidates: int = 2000,
) -> List[str]:
    """`probe(username)` performs one isolated probe (its own connect/disconnect)
    and returns (accepted, response_text, elapsed_seconds). Flags a candidate as
    a hit only when its outcome differs from a same-shaped probe against a
    random, essentially-guaranteed-invalid control username - a plain
    always-"+OK"/always-"NO" server (the common, non-vulnerable case) produces
    no hits."""
    candidates = candidates[:max_candidates]
    if rate_limiter:
        rate_limiter.wait()
    baseline_name = _random_username()
    baseline_ok, baseline_text, baseline_elapsed = probe(baseline_name)
    baseline_text_norm = baseline_text.replace(baseline_name, "<candidate>")
    hits: List[str] = []
    for name in candidates:
        if rate_limiter:
            rate_limiter.wait()
        try:
            ok, text, elapsed = probe(name)
        except (ConnectionClosed, TimeoutError, ProtocolError) as e:
            reporter.display(f"'{name}' - probe failed ({e}); skipping")
            continue
        # Compare response *text* too, not just the ok/fail code - a server can return
        # the same code (e.g. IMAP "NO") with different text for "no such user" vs
        # "wrong password". Each candidate's own name is redacted out of both sides
        # first so a server that echoes the attempted username back doesn't make
        # every single candidate look like a false "hit".
        text_norm = text.replace(name, "<candidate>")
        timing_hint = abs(elapsed - baseline_elapsed) > max(0.25, baseline_elapsed * 2)
        if ok != baseline_ok or text_norm != baseline_text_norm:
            reporter.success(f"Possible valid username: '{name}' (response differed from a random control username)")
            hits.append(name)
            reporter.add_finding(target, "user-enum", "medium", {"username": name, "response": text},
                                  description=f"USER/LOGIN response for '{name}' differs from the control probe, "
                                               "suggesting the server leaks username validity pre-authentication",
                                  recommendation="Make the authentication failure response identical (text, code and "
                                                 "timing) regardless of whether the username exists.")
        elif timing_hint:
            reporter.display(f"'{name}' - same response as control, but {elapsed:.2f}s vs baseline {baseline_elapsed:.2f}s (weak timing signal, not reported as a finding)")
        else:
            reporter.display(f"'{name}' - no difference from control")
    if not hits:
        reporter.fail("No username-enumeration oracle detected (every candidate behaved like the control)")
    return hits


# --------------------------------------------------------------------------- #
# Generic, lockout-aware credential verification
# --------------------------------------------------------------------------- #

def verify_credentials(
    reporter: Reporter,
    target: str,
    pairs: List[Tuple[str, str]],
    attempt: Callable[[str, str], Tuple[bool, str]],
    allow_bruteforce: bool = False,
    rate_limiter: Optional[RateLimiter] = None,
    max_consecutive_failures: int = 5,
) -> List[Tuple[str, str]]:
    if not pairs:
        return []
    if len(pairs) > 1 and not allow_bruteforce:
        reporter.fail(f"{len(pairs)} credential pairs supplied but --allow-bruteforce was not passed - "
                      "only testing the first pair. Pass --allow-bruteforce to test the rest (rate-limited).")
        pairs = pairs[:1]

    valid: List[Tuple[str, str]] = []
    consecutive_failures = 0
    for user, password in pairs:
        if rate_limiter:
            rate_limiter.wait()
        ok, text = attempt(user, password)
        if ok:
            reporter.success(f"Valid credentials: {user!r} / (password not echoed)")
            valid.append((user, password))
            reporter.add_finding(target, "credential-verified", "high", {"username": user},
                                  description=f"Supplied credentials for '{user}' authenticated successfully",
                                  recommendation="Rotate this credential and enforce MFA or client certificates for mail access.")
            consecutive_failures = 0
            continue
        if _is_lockout_text(text):
            reporter.fail(f"{user!r} - server response suggests a lockout/rate-limit: {text!r}. Stopping credential testing.")
            reporter.add_finding(target, "lockout-detected", "info", {"username": user, "response": text},
                                  description="Server response suggested an account lockout or rate limit; "
                                               "stopped testing further credentials to avoid making it worse")
            break
        consecutive_failures += 1
        reporter.display(f"{user!r} - authentication failed: {text!r}")
        if consecutive_failures >= max_consecutive_failures:
            reporter.fail(f"{consecutive_failures} consecutive failures - stopping to avoid triggering a lockout policy "
                          f"(raise with --max-consecutive-failures if this is expected).")
            break
    return valid


# --------------------------------------------------------------------------- #
# POP3
# --------------------------------------------------------------------------- #

def pop3_connect_and_greet(host: str, port: int, connect_timeout: float, read_timeout: float, deadline=None):
    client = pop3mod.Pop3Client(host, port, connect_timeout, read_timeout)
    client.connect()
    client.read_banner(deadline=deadline)
    return client


def pop3_capabilities(reporter: Reporter, target: str, client) -> Tuple[List[str], List[str]]:
    caps_lines = client.capa()
    if caps_lines is None:
        reporter.display("CAPA not supported by this server (pre-RFC2449 implementation, or disabled)")
        return [], []
    caps, sasl = pop3mod.parse_capa(caps_lines)
    reporter.highlight(f"Capabilities: {', '.join(caps)}")
    if sasl:
        reporter.display(f"  SASL mechanisms: {', '.join(sasl)}")
    reporter.add_finding(target, "capabilities", "info", {"capabilities": caps, "sasl": sasl},
                          description="POP3 CAPA response")
    return caps, sasl


def pop3_scan(
    host: str, port: int, *,
    tls_mode: str = "auto",
    insecure_tls: bool = False,
    connect_timeout: float = 10.0,
    read_timeout: float = 15.0,
    rate_limiter: Optional[RateLimiter] = None,
    user_enum_list: Optional[List[str]] = None,
    creds: Optional[List[Tuple[str, str]]] = None,
    allow_bruteforce: bool = False,
    max_consecutive_failures: int = 5,
    fetch_top: int = 0,
    scan_bodies: int = 0,
    reveal: bool = False,
    ntlm_info: bool = True,
    reporter: Optional[Reporter] = None,
) -> Dict:
    reporter = reporter or Reporter()
    target = f"{host}:{port}"
    tls_method = decide_tls("pop3", port, tls_mode)
    summary: Dict = {"target": target, "protocol": "pop3"}

    def raw_connect():
        c = pop3mod.Pop3Client(host, port, connect_timeout, read_timeout)
        c.connect()
        return c

    verified, verify_error = True, None
    stls_offered = False

    if tls_method == "implicit":
        # Implicit TLS (995): the server speaks TLS from byte zero - there is no
        # plaintext banner to read first, unlike STARTTLS.
        verified, verify_error = probe_tls_verification(raw_connect, host, "implicit")
        client = raw_connect()
        upgrade_main(client.sock, host, "implicit", verified, verify_error)
        client.read_banner()
    else:
        client = raw_connect()
        client.read_banner()

    reporter.display(f"Connected to {target}/pop3")
    reporter.highlight(f"Banner: {client.banner}")
    summary["banner"] = client.banner
    reporter.add_finding(target, "banner", "info", client.banner, description="POP3 greeting banner")
    if client.apop_challenge:
        reporter.display(f"  APOP challenge offered: {client.apop_challenge} (MD5 challenge-response auth)")
        reporter.add_finding(target, "apop-supported", "info", client.apop_challenge,
                              description="Server offers APOP (challenge-response), avoiding a cleartext password on the wire")

    caps, sasl = pop3_capabilities(reporter, target, client)
    stls_offered = "STLS" in caps
    pre_tls_auth = bool(sasl) or "USER" in [c.upper() for c in caps]
    pre_tls_evidence = {"capabilities": caps, "sasl": sasl}

    if tls_method == "starttls":
        if stls_offered:
            def starttls_predance():
                c = raw_connect()
                c.read_banner()
                c.stls()
                return c

            verified, verify_error = probe_tls_verification(starttls_predance, host, "starttls")
            resp = client.stls()
            if resp.ok:
                upgrade_main(client.sock, host, "starttls", verified, verify_error)
                caps, sasl = pop3_capabilities(reporter, target, client)  # must re-fetch post-STLS
            else:
                reporter.fail(f"STLS command failed: {resp.text}")
        else:
            reporter.display("STLS not offered - continuing in plaintext (pass --tls implicit/none to change this)")
    report_tls(reporter, target, client.sock)
    report_auth_before_starttls(reporter, target, client.sock, pre_tls_auth, pre_tls_evidence)

    # USER/PASS is cleartext auth too, even when no SASL mechanism is listed
    user_pass = "USER" in [c.upper() for c in caps]
    if not client.sock.tls.active and (sasl or user_pass):
        reporter.add_finding(target, "cleartext-auth-possible", "high", {"sasl": sasl, "user_pass": user_pass},
                              description="SASL mechanisms are offered with no TLS active; credentials sent via "
                                           "AUTH PLAIN/LOGIN (or USER/PASS) would cross the network in the clear",
                              recommendation="Require STARTTLS (or implicit TLS) before allowing authentication.")
    summary["capabilities"] = caps
    summary["sasl"] = sasl
    summary["tls"] = client.sock.tls.active

    tls = client.sock.tls
    if tls.active and not tls.verified and not insecure_tls and (user_enum_list or creds):
        reporter.fail("TLS certificate did not verify and --insecure-tls was not passed - refusing to send any "
                      "username-enumeration probes or credentials over this channel.")
        reporter.add_finding(target, "credentials-withheld-unverified-tls", "medium", {"verify_error": tls.verify_error},
                              description="Username-enumeration/credential testing was skipped because the TLS "
                                           "certificate did not validate and --insecure-tls was not given",
                              recommendation="Fix the certificate, or re-run with --insecure-tls once you've confirmed "
                                             "out-of-band that this is the right server.")
        user_enum_list = None
        creds = None

    def connect_like_main():
        c = raw_connect()
        if tls_method == "implicit":
            upgrade_main(c.sock, host, "implicit", verified, verify_error)
            c.read_banner()
        else:
            c.read_banner()
            if stls_offered and tls_method == "starttls":
                sresp = c.stls()
                if sresp.ok:
                    upgrade_main(c.sock, host, "starttls", verified, verify_error)
        return c

    summary["ntlm_info"] = report_ntlm_info(reporter, target, "pop3", connect_like_main, sasl, ntlm_info)

    hits: List[str] = []
    if user_enum_list:
        def probe(name: str):
            c = connect_like_main()
            start = time.monotonic()
            try:
                resp = c.user(name)
            finally:
                elapsed = time.monotonic() - start
                c.quit()
                c.close()
            return resp.ok, resp.text, elapsed

        reporter.display(f"Enumerating {len(user_enum_list)} candidate username(s) via USER (one connection per attempt)...")
        hits = enum_candidates(reporter, target, user_enum_list, probe, rate_limiter)
    summary["user_enum_hits"] = hits

    valid_creds: List[Tuple[str, str]] = []
    if creds:
        def attempt(user: str, password: str):
            c = connect_like_main()
            try:
                u_resp = c.user(user)
                if not u_resp.ok:
                    return False, u_resp.text
                p_resp = c.pass_(password)
                return p_resp.ok, p_resp.text
            finally:
                c.quit()
                c.close()

        valid_creds = verify_credentials(reporter, target, creds, attempt, allow_bruteforce, rate_limiter, max_consecutive_failures)
    summary["valid_creds"] = [u for u, _ in valid_creds]

    if valid_creds:
        user, password = valid_creds[0]
        auth_client = connect_like_main()
        try:
            auth_client.user(user)
            auth_client.pass_(password)
            summary["mailbox"] = pop3_post_auth(reporter, target, auth_client, fetch_top)
            if scan_bodies > 0:
                summary["secrets_in_mail"] = pop3_scan_bodies(
                    reporter, target, auth_client, summary["mailbox"].get("message_count"), scan_bodies, reveal)
        finally:
            auth_client.quit()
            auth_client.close()

    client.quit()
    client.close()
    return summary


def pop3_post_auth(reporter: Reporter, target: str, client, fetch_top: int = 0) -> Dict:
    info: Dict = {}
    stat_resp = client.stat()
    if stat_resp.ok:
        # resp.text is the full response line ("+OK 2 320"); drop the status word.
        parts = stat_resp.text.split()[1:]
        count = int(parts[0]) if parts and parts[0].isdigit() else None
        size = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
        info["message_count"] = count
        info["mailbox_size_bytes"] = size
        reporter.highlight(f"Mailbox: {count} message(s), {size} bytes total")
        reporter.add_finding(target, "mailbox-stat", "info", {"count": count, "size": size},
                              description="POP3 STAT after successful authentication")
    uidl_resp = client.uidl()
    if uidl_resp.ok:
        info["uidl_count"] = len(uidl_resp.lines)
    if fetch_top > 0 and info.get("message_count"):
        n = min(info["message_count"], 5)
        headers = []
        for i in range(1, n + 1):
            top_resp = client.top(i, 0)
            if top_resp.ok:
                headers.append({"message": i, "header": top_resp.lines[:fetch_top]})
        info["headers"] = headers
        if headers:
            reporter.add_finding(target, "mailbox-headers", "info", {"count": len(headers)},
                                  description=f"Fetched headers for {len(headers)} message(s) with TOP")
    return info


# --------------------------------------------------------------------------- #
# IMAP
# --------------------------------------------------------------------------- #

def imap_connect_and_greet(host: str, port: int, connect_timeout: float, read_timeout: float):
    client = imapmod.ImapClient(host, port, connect_timeout, read_timeout)
    client.connect()
    client.read_greeting()
    return client


def imap_scan(
    host: str, port: int, *,
    tls_mode: str = "auto",
    insecure_tls: bool = False,
    connect_timeout: float = 10.0,
    read_timeout: float = 15.0,
    rate_limiter: Optional[RateLimiter] = None,
    user_enum_list: Optional[List[str]] = None,
    creds: Optional[List[Tuple[str, str]]] = None,
    allow_bruteforce: bool = False,
    max_consecutive_failures: int = 5,
    fetch_headers_n: int = 0,
    max_mailboxes: Optional[int] = None,
    scan_bodies: int = 0,
    reveal: bool = False,
    ntlm_info: bool = True,
    reporter: Optional[Reporter] = None,
) -> Dict:
    reporter = reporter or Reporter()
    target = f"{host}:{port}"
    tls_method = decide_tls("imap", port, tls_mode)
    summary: Dict = {"target": target, "protocol": "imap"}

    def raw_connect():
        c = imapmod.ImapClient(host, port, connect_timeout, read_timeout)
        c.connect()
        return c

    verified, verify_error = True, None
    starttls_offered = False

    if tls_method == "implicit":
        # Implicit TLS (993): the server speaks TLS from byte zero - there is no
        # plaintext greeting to read first, unlike STARTTLS.
        verified, verify_error = probe_tls_verification(raw_connect, host, "implicit")
        client = raw_connect()
        upgrade_main(client.sock, host, "implicit", verified, verify_error)
        client.read_greeting()
    else:
        client = raw_connect()
        client.read_greeting()

    reporter.display(f"Connected to {target}/imap")
    reporter.highlight(f"Greeting: {client.greeting}")
    summary["banner"] = client.greeting
    reporter.add_finding(target, "banner", "info", client.greeting, description="IMAP greeting")

    cap_resp = client.capability()
    caps = imapmod.parse_capabilities(cap_resp, client.greeting)
    starttls_offered = any(c.upper() == "STARTTLS" for c in caps)

    def log_caps(caps_list):
        auth_mechs = imapmod.auth_mechanisms(caps_list)
        reporter.highlight(f"Capabilities: {', '.join(caps_list)}")
        reporter.add_finding(target, "capabilities", "info",
                              {"capabilities": caps_list, "auth_mechanisms": auth_mechs,
                               "logindisabled": "LOGINDISABLED" in [c.upper() for c in caps_list]},
                              description="IMAP CAPABILITY response")
        return auth_mechs

    auth_mechs = log_caps(caps)
    pre_tls_auth = bool(auth_mechs) or "LOGINDISABLED" not in [c.upper() for c in caps]
    pre_tls_evidence = {"capabilities": caps, "auth_mechanisms": auth_mechs}

    if tls_method == "starttls":
        if starttls_offered:
            def starttls_predance():
                c = raw_connect()
                c.read_greeting()
                c.capability()
                c.starttls()
                return c

            verified, verify_error = probe_tls_verification(starttls_predance, host, "starttls")
            resp = client.starttls()
            if resp.ok:
                upgrade_main(client.sock, host, "starttls", verified, verify_error)
                cap_resp = client.capability()  # RFC 3501: capabilities MUST be re-fetched after STARTTLS
                caps = imapmod.parse_capabilities(cap_resp, "")
                auth_mechs = log_caps(caps)
            else:
                reporter.fail(f"STARTTLS failed: {resp.text}")
        else:
            reporter.display("STARTTLS not offered - continuing in plaintext (pass --tls implicit/none to change this)")
    report_tls(reporter, target, client.sock)
    report_auth_before_starttls(reporter, target, client.sock, pre_tls_auth, pre_tls_evidence)

    logindisabled = "LOGINDISABLED" in [c.upper() for c in caps]
    if not client.sock.tls.active and (auth_mechs or not logindisabled):
        reporter.add_finding(target, "cleartext-auth-possible", "high",
                              {"auth_mechanisms": auth_mechs, "logindisabled": logindisabled},
                              description="No TLS active and LOGIN/AUTH is not disabled; credentials would cross "
                                           "the network in the clear (or lightly obfuscated for AUTH PLAIN/LOGIN)",
                              recommendation="Set LOGINDISABLED until STARTTLS, or require implicit TLS (port 993).")
    summary["capabilities"] = caps
    summary["auth_mechanisms"] = auth_mechs
    summary["tls"] = client.sock.tls.active
    summary["logindisabled"] = logindisabled

    tls = client.sock.tls
    if tls.active and not tls.verified and not insecure_tls and (user_enum_list or creds):
        reporter.fail("TLS certificate did not verify and --insecure-tls was not passed - refusing to send any "
                      "username-enumeration probes or credentials over this channel.")
        reporter.add_finding(target, "credentials-withheld-unverified-tls", "medium", {"verify_error": tls.verify_error},
                              description="Username-enumeration/credential testing was skipped because the TLS "
                                           "certificate did not validate and --insecure-tls was not given",
                              recommendation="Fix the certificate, or re-run with --insecure-tls once you've confirmed "
                                             "out-of-band that this is the right server.")
        user_enum_list = None
        creds = None

    def fresh_authed_client():
        c = raw_connect()
        if tls_method == "implicit":
            upgrade_main(c.sock, host, "implicit", verified, verify_error)
            c.read_greeting()
        else:
            c.read_greeting()
            if starttls_offered and tls_method == "starttls":
                c.capability()
                sresp = c.starttls()
                if sresp.ok:
                    upgrade_main(c.sock, host, "starttls", verified, verify_error)
                    c.capability()
        return c

    summary["ntlm_info"] = report_ntlm_info(reporter, target, "imap", fresh_authed_client, auth_mechs, ntlm_info)

    hits: List[str] = []
    if user_enum_list:
        if logindisabled and not client.sock.tls.active:
            reporter.fail("LOGINDISABLED and no TLS available - cannot attempt LOGIN-based username enumeration")
        else:
            dummy_password = secrets.token_urlsafe(16)

            def probe(name: str):
                c = fresh_authed_client()
                start = time.monotonic()
                try:
                    resp = c.login(name, dummy_password)
                finally:
                    elapsed = time.monotonic() - start
                    c.logout()
                    c.close()
                return resp.ok, f"{resp.status} {resp.text}", elapsed

            reporter.display(f"Enumerating {len(user_enum_list)} candidate username(s) via LOGIN (one connection per attempt)...")
            hits = enum_candidates(reporter, target, user_enum_list, probe, rate_limiter)
    summary["user_enum_hits"] = hits

    valid_creds: List[Tuple[str, str]] = []
    if creds:
        if logindisabled and not client.sock.tls.active:
            reporter.fail("LOGINDISABLED and no TLS available - refusing to attempt LOGIN")
        else:
            def attempt(user: str, password: str):
                c = fresh_authed_client()
                try:
                    resp = c.login(user, password)
                    return resp.ok, f"{resp.status} {resp.text}"
                finally:
                    c.logout()
                    c.close()

            valid_creds = verify_credentials(reporter, target, creds, attempt, allow_bruteforce, rate_limiter, max_consecutive_failures)
    summary["valid_creds"] = [u for u, _ in valid_creds]

    if valid_creds:
        user, password = valid_creds[0]
        auth_client = fresh_authed_client()
        try:
            resp = auth_client.login(user, password)
            if resp.ok:
                summary["mailboxes"] = imap_post_auth(reporter, target, auth_client, max_mailboxes, fetch_headers_n)
                if scan_bodies > 0:
                    summary["secrets_in_mail"] = imap_scan_bodies(
                        reporter, target, auth_client, [m["name"] for m in summary["mailboxes"]], scan_bodies, reveal)
        finally:
            auth_client.logout()
            auth_client.close()

    client.logout()
    client.close()
    return summary


IMAP_MAILBOX_HARD_CEILING = 5000  # crash/DoS guard: even with no --max-mailboxes cap,
# never issue more than this many STATUS commands against a single (possibly hostile
# or pathologically large) server in one authenticated session.


def imap_post_auth(reporter: Reporter, target: str, client, max_mailboxes: Optional[int] = None, fetch_headers_n: int = 0) -> List[Dict]:
    list_resp = client.list_("", "*")
    mailboxes = []
    for line in list_resp.untagged:
        parsed = imapmod.parse_list_line(line)
        if parsed and parsed.get("name"):
            mailboxes.append(parsed["name"])
    total_found = len(mailboxes)
    cap = max_mailboxes if max_mailboxes is not None else IMAP_MAILBOX_HARD_CEILING
    cap = min(cap, IMAP_MAILBOX_HARD_CEILING)
    mailboxes = mailboxes[:cap]
    if total_found > len(mailboxes):
        reporter.warn_stderr(
            f"Enumerating {len(mailboxes)} of {total_found} mailbox(es)"
            + (f" (--max-mailboxes {max_mailboxes})" if max_mailboxes is not None
               else f" (hard ceiling {IMAP_MAILBOX_HARD_CEILING})"))
    reporter.highlight(f"Found {len(mailboxes)} mailbox(es)")
    results = []
    for name in mailboxes:
        status_resp = client.status(name)
        stats = {}
        for line in status_resp.untagged:
            parsed = imapmod.parse_status_line(line)
            if parsed and parsed["name"] == name:
                stats = parsed["stats"]
        reporter.display(f"  {name}: {stats}")
        results.append({"name": name, "stats": stats})
    if results:
        reporter.add_finding(target, "mailbox-list", "info", {"mailboxes": results},
                              description=f"Enumerated {len(results)} mailbox(es) and their STATUS after authentication")
    if fetch_headers_n > 0 and mailboxes:
        sel = client.select("INBOX" if "INBOX" in mailboxes else mailboxes[0])
        if sel.ok:
            n = min(fetch_headers_n, 5)
            fetch_resp = client.fetch_headers(f"1:{n}")
            if fetch_resp.ok and fetch_resp.literals:
                reporter.add_finding(target, "mailbox-headers", "info", {"count": len(fetch_resp.literals)},
                                      description=f"Fetched header blocks for {len(fetch_resp.literals)} message(s)")
    return results


# --------------------------------------------------------------------------- #
# Post-auth: secrets in message bodies (opt-in, read-only)
# --------------------------------------------------------------------------- #

def _report_body_findings(reporter: Reporter, target: str, findings) -> None:
    for f in findings:
        who = f" (user: {f.user})" if f.user else ""
        reporter.highlight(f"[secret:{f.severity}] {f.name} in {f.where}: {f.shown}{who}")
        reporter.add_finding(
            target, "secret-in-mail", f.severity,
            {"where": f.where, "rule": f.rule_id, "value": f.shown, "user": f.user or None, "notes": f.notes},
            description=f"{f.name} found in a mail message ({f.where})",
            recommendation="Treat the value as a live credential: try it for the named account and for reuse; "
                           "remove credentials from mail and rotate them.",
        )


def _body_scanner(reporter: Reporter, reveal: bool):
    from .bodyscan import BodyScanner, EngineUnavailable

    try:
        return BodyScanner(reveal=reveal)
    except EngineUnavailable as e:
        reporter.warn_stderr(str(e))
        return None


def pop3_scan_bodies(reporter: Reporter, target: str, client, count: Optional[int], n: int, reveal: bool = False) -> int:
    """TOP (not RETR) the newest `n` messages - TOP never marks anything."""
    from .bodyscan import MAX_MESSAGES_HARD

    scanner = _body_scanner(reporter, reveal)
    if scanner is None or not count:
        return 0
    n = min(n, MAX_MESSAGES_HARD, count)
    hits = 0
    for i in range(count, count - n, -1):
        try:
            resp = client.top(i, 5000)
        except Exception as e:  # noqa: BLE001 - a broken message must not end the scan
            reporter.warn_stderr(f"TOP {i} failed: {e}")
            break
        if not resp.ok:
            continue
        found = scanner.scan(target, f"POP3 message {i}", "\r\n".join(resp.lines).encode("utf-8", "replace"))
        _report_body_findings(reporter, target, found)
        hits += len(found)
    reporter.display(f"Scanned {n} message(s) for secrets: {hits} finding(s)")
    return hits


def imap_scan_bodies(reporter: Reporter, target: str, client, mailboxes: List[str], n: int, reveal: bool = False) -> int:
    """EXAMINE (read-only) each mailbox and FETCH BODY.PEEK[] of its newest `n`
    messages - nothing is marked \\Seen, moved or deleted."""
    from .bodyscan import MAX_MESSAGES_HARD

    scanner = _body_scanner(reporter, reveal)
    if scanner is None:
        return 0
    n = min(n, MAX_MESSAGES_HARD)
    hits, scanned = 0, 0
    for name in mailboxes:
        if scanned >= MAX_MESSAGES_HARD:
            break
        try:
            ex = client.examine(name)
        except Exception as e:  # noqa: BLE001
            reporter.warn_stderr(f"EXAMINE {name!r} failed: {e}")
            continue
        if not ex.ok:
            continue
        exists = imapmod.parse_exists(ex.untagged) or 0
        if exists <= 0:
            continue
        take = min(n, exists, MAX_MESSAGES_HARD - scanned)
        first = exists - take + 1
        for seq in range(exists, first - 1, -1):  # one message per FETCH: each literal stays under the reader's cap
            try:
                resp = client.fetch_bodies(str(seq))
            except Exception as e:  # noqa: BLE001
                reporter.warn_stderr(f"FETCH {seq} in {name!r} failed: {e}")
                break
            scanned += 1
            for lit in resp.literals if resp.ok else []:
                found = scanner.scan(target, f"{name} #{seq}", lit)
                _report_body_findings(reporter, target, found)
                hits += len(found)
    reporter.display(f"Scanned {scanned} message(s) for secrets: {hits} finding(s)")
    return hits


# --------------------------------------------------------------------------- #
# SMTP
# --------------------------------------------------------------------------- #

SMTP_USER_EXISTS_CODES = {250, 251}
SMTP_USER_AMBIGUOUS_CODES = {252}


def _smtp_user_exists_signal(resp) -> bool:
    """True only for an unambiguous "this address/user is deliverable" response
    (250/251). 252 ("cannot VRFY, but will accept and attempt delivery") and any
    5xx are both treated as "not confirmed" - the common, non-leaking posture -
    so only a real differential (vs. the random control) is reported."""
    return resp.code in SMTP_USER_EXISTS_CODES


def smtp_scan(
    host: str, port: int, *,
    tls_mode: str = "auto",
    insecure_tls: bool = False,
    connect_timeout: float = 10.0,
    read_timeout: float = 15.0,
    rate_limiter: Optional[RateLimiter] = None,
    user_enum_list: Optional[List[str]] = None,
    user_enum_method: str = "vrfy",
    mail_domain: Optional[str] = None,
    creds: Optional[List[Tuple[str, str]]] = None,
    allow_bruteforce: bool = False,
    max_consecutive_failures: int = 5,
    open_relay_test: bool = False,
    relay_test_to: str = "relay-test@relay-test.invalid",
    ehlo_domain: str = "mail-enum.invalid",
    ntlm_info: bool = True,
    reporter: Optional[Reporter] = None,
) -> Dict:
    reporter = reporter or Reporter()
    target = f"{host}:{port}"
    tls_method = decide_tls("smtp", port, tls_mode)
    mail_domain = mail_domain or host
    summary: Dict = {"target": target, "protocol": "smtp"}

    def raw_connect():
        c = smtpmod.SmtpClient(host, port, connect_timeout, read_timeout)
        c.connect()
        return c

    verified, verify_error = True, None
    starttls_offered = False

    if tls_method == "implicit":
        # Implicit TLS (465/SMTPS): the server speaks TLS from byte zero.
        verified, verify_error = probe_tls_verification(raw_connect, host, "implicit")
        client = raw_connect()
        upgrade_main(client.sock, host, "implicit", verified, verify_error)
        client.read_banner()
    else:
        client = raw_connect()
        client.read_banner()

    reporter.display(f"Connected to {target}/smtp")
    reporter.highlight(f"Banner: {client.banner}")
    summary["banner"] = client.banner
    reporter.add_finding(target, "banner", "info", client.banner, description="SMTP greeting banner")

    ehlo_resp = client.ehlo(ehlo_domain)
    if not ehlo_resp.ok:
        reporter.display("EHLO not supported - falling back to HELO (no extension/AUTH info available)")
        client.helo(ehlo_domain)
        exts, auth_mechs = [], []
    else:
        exts, auth_mechs = smtpmod.parse_ehlo(ehlo_resp)
    starttls_offered = "STARTTLS" in exts

    def log_caps(exts_list, auth_list):
        reporter.highlight(f"Extensions: {', '.join(exts_list) if exts_list else '(none - no EHLO support)'}")
        if auth_list:
            reporter.display(f"  AUTH mechanisms: {', '.join(auth_list)}")
        reporter.add_finding(target, "capabilities", "info", {"extensions": exts_list, "auth_mechanisms": auth_list},
                              description="SMTP EHLO response")

    log_caps(exts, auth_mechs)
    pre_tls_auth = bool(auth_mechs)
    pre_tls_evidence = {"extensions": exts, "auth_mechanisms": auth_mechs}

    if tls_method == "starttls":
        if starttls_offered:
            def starttls_predance():
                c = raw_connect()
                c.read_banner()
                c.ehlo(ehlo_domain)
                c.starttls()
                return c

            verified, verify_error = probe_tls_verification(starttls_predance, host, "starttls")
            resp = client.starttls()
            if resp.ok:
                upgrade_main(client.sock, host, "starttls", verified, verify_error)
                ehlo_resp = client.ehlo(ehlo_domain)  # must re-fetch post-STARTTLS (RFC 3207)
                exts, auth_mechs = smtpmod.parse_ehlo(ehlo_resp)
                log_caps(exts, auth_mechs)
            else:
                reporter.fail(f"STARTTLS failed: {resp.text}")
        else:
            reporter.display("STARTTLS not offered - continuing in plaintext (pass --tls implicit/none to change this)")
    report_tls(reporter, target, client.sock)
    report_auth_before_starttls(reporter, target, client.sock, pre_tls_auth, pre_tls_evidence)

    if not client.sock.tls.active and auth_mechs:
        reporter.add_finding(target, "cleartext-auth-possible", "high", {"auth_mechanisms": auth_mechs},
                              description="AUTH is offered with no TLS active; credentials sent via AUTH PLAIN/LOGIN "
                                           "would cross the network in the clear (or lightly obfuscated)",
                              recommendation="Require STARTTLS (or implicit TLS) before advertising/accepting AUTH.")
    summary["extensions"] = exts
    summary["auth_mechanisms"] = auth_mechs
    summary["tls"] = client.sock.tls.active

    tls = client.sock.tls
    if tls.active and not tls.verified and not insecure_tls and (user_enum_list or creds or open_relay_test):
        reporter.fail("TLS certificate did not verify and --insecure-tls was not passed - refusing to send any "
                      "username-enumeration probes, credentials, or open-relay test traffic over this channel.")
        reporter.add_finding(target, "credentials-withheld-unverified-tls", "medium", {"verify_error": tls.verify_error},
                              description="Username-enumeration/credential/open-relay testing was skipped because the "
                                           "TLS certificate did not validate and --insecure-tls was not given",
                              recommendation="Fix the certificate, or re-run with --insecure-tls once you've confirmed "
                                             "out-of-band that this is the right server.")
        user_enum_list = None
        creds = None
        open_relay_test = False

    def connect_like_main():
        c = raw_connect()
        if tls_method == "implicit":
            upgrade_main(c.sock, host, "implicit", verified, verify_error)
            c.read_banner()
        else:
            c.read_banner()
            c.ehlo(ehlo_domain)
            if starttls_offered and tls_method == "starttls":
                sresp = c.starttls()
                if sresp.ok:
                    upgrade_main(c.sock, host, "starttls", verified, verify_error)
        c.ehlo(ehlo_domain)
        return c

    summary["ntlm_info"] = report_ntlm_info(reporter, target, "smtp", connect_like_main, auth_mechs, ntlm_info)

    hits: List[str] = []
    if user_enum_list:
        if user_enum_method == "vrfy":
            def probe(name: str):
                c = connect_like_main()
                start = time.monotonic()
                try:
                    resp = c.vrfy(name)
                finally:
                    elapsed = time.monotonic() - start
                    c.quit()
                    c.close()
                return _smtp_user_exists_signal(resp), f"{resp.code} {resp.text}", elapsed
        elif user_enum_method == "expn":
            def probe(name: str):
                c = connect_like_main()
                start = time.monotonic()
                try:
                    resp = c.expn(name)
                finally:
                    elapsed = time.monotonic() - start
                    c.quit()
                    c.close()
                return _smtp_user_exists_signal(resp), f"{resp.code} {resp.text}", elapsed
        else:  # rcpt
            def probe(name: str):
                c = connect_like_main()
                c.mail_from(f"probe@{ehlo_domain}")
                start = time.monotonic()
                try:
                    resp = c.rcpt_to(f"{name}@{mail_domain}")
                finally:
                    elapsed = time.monotonic() - start
                    c.rset()
                    c.quit()
                    c.close()
                return _smtp_user_exists_signal(resp), f"{resp.code} {resp.text}", elapsed

        reporter.display(f"Enumerating {len(user_enum_list)} candidate username(s) via {user_enum_method.upper()} "
                          "(one connection per attempt)...")
        hits = enum_candidates(reporter, target, user_enum_list, probe, rate_limiter)
    summary["user_enum_hits"] = hits

    valid_creds: List[Tuple[str, str]] = []
    if creds:
        def attempt(user: str, password: str):
            c = connect_like_main()
            try:
                if "PLAIN" in auth_mechs or not auth_mechs:
                    resp = c.auth_plain(user, password)
                else:
                    resp = c.auth_login(user, password)
                return resp.ok, f"{resp.code} {resp.text}"
            finally:
                c.quit()
                c.close()

        valid_creds = verify_credentials(reporter, target, creds, attempt, allow_bruteforce, rate_limiter, max_consecutive_failures)
    summary["valid_creds"] = [u for u, _ in valid_creds]

    if open_relay_test:
        reporter.display("Open-relay test: MAIL FROM/RCPT TO an unrelated external address, unauthenticated "
                          "(stops before DATA - no message is ever actually sent)")
        c = connect_like_main()
        try:
            from_resp = c.mail_from(f"relaytest-{secrets.token_hex(4)}@relay-test.invalid")
            rcpt_resp = c.rcpt_to(relay_test_to)
            relay_open = from_resp.ok and rcpt_resp.ok
            c.rset()
            summary["open_relay"] = relay_open
            if relay_open:
                reporter.highlight("Server ACCEPTED an unauthenticated relay to an unrelated external domain - OPEN RELAY")
                reporter.add_finding(target, "open-relay", "critical",
                                      {"mail_from_response": f"{from_resp.code} {from_resp.text}",
                                       "rcpt_to_response": f"{rcpt_resp.code} {rcpt_resp.text}",
                                       "relay_test_to": relay_test_to},
                                      description="MAIL FROM/RCPT TO for an unrelated external domain was accepted "
                                                   "without authentication - this server will relay third-party mail",
                                      recommendation="Restrict relaying to authenticated users and/or known local "
                                                     "domains/networks (smtpd_relay_restrictions or equivalent).")
            else:
                reporter.fail(f"Relay refused: MAIL FROM {from_resp.code}, RCPT TO {rcpt_resp.code}")
        finally:
            c.quit()
            c.close()

    client.quit()
    client.close()
    return summary


# --------------------------------------------------------------------------- #
# ManageSieve (RFC 5804)
# --------------------------------------------------------------------------- #

def sieve_scan(
    host: str, port: int, *,
    tls_mode: str = "auto",
    insecure_tls: bool = False,
    connect_timeout: float = 10.0,
    read_timeout: float = 15.0,
    creds: Optional[List[Tuple[str, str]]] = None,
    allow_bruteforce: bool = False,
    rate_limiter: Optional[RateLimiter] = None,
    max_consecutive_failures: int = 5,
    reporter: Optional[Reporter] = None,
) -> Dict:
    reporter = reporter or Reporter()
    target = f"{host}:{port}"
    tls_method = decide_tls("sieve", port, tls_mode)
    summary: Dict = {"target": target, "protocol": "sieve"}

    def raw_connect():
        c = sievemod.SieveClient(host, port, connect_timeout, read_timeout)
        c.connect()
        return c

    verified, verify_error = True, None

    if tls_method == "implicit":
        verified, verify_error = probe_tls_verification(raw_connect, host, "implicit")
        client = raw_connect()
        upgrade_main(client.sock, host, "implicit", verified, verify_error)
        greeting = client.read_greeting()
    else:
        client = raw_connect()
        greeting = client.read_greeting()

    reporter.display(f"Connected to {target}/sieve")
    caps, sasl = sievemod.parse_capabilities(greeting.lines)
    starttls_offered = "STARTTLS" in caps
    reporter.highlight(f"Capabilities: {', '.join(caps)}")
    if sasl:
        reporter.display(f"  SASL mechanisms: {', '.join(sasl)}")
    reporter.add_finding(target, "capabilities", "info", {"capabilities": caps, "sasl": sasl},
                          description="ManageSieve greeting capabilities")
    summary["banner"] = greeting.lines
    pre_tls_auth = bool(sasl)
    pre_tls_evidence = {"capabilities": caps, "sasl": sasl}

    if tls_method == "starttls":
        if starttls_offered:
            def starttls_predance():
                c = raw_connect()
                c.read_greeting()
                c.starttls()
                return c

            verified, verify_error = probe_tls_verification(starttls_predance, host, "starttls")
            resp = client.starttls()
            if resp.ok:
                upgrade_main(client.sock, host, "starttls", verified, verify_error)
                cap_resp = sieve_post_tls_capabilities(client)  # see docstring: avoids an AUTH desync
                caps, sasl = sievemod.parse_capabilities(cap_resp.lines)
                reporter.highlight(f"Capabilities (post-STARTTLS): {', '.join(caps)}")
                reporter.add_finding(target, "capabilities", "info", {"capabilities": caps, "sasl": sasl},
                                      description="ManageSieve CAPABILITY response after STARTTLS")
            else:
                reporter.fail(f"STARTTLS failed: {resp.text}")
        else:
            reporter.display("STARTTLS not offered - continuing in plaintext (pass --tls implicit/none to change this)")
    report_tls(reporter, target, client.sock)
    report_auth_before_starttls(reporter, target, client.sock, pre_tls_auth, pre_tls_evidence)

    if not client.sock.tls.active and sasl:
        reporter.add_finding(target, "cleartext-auth-possible", "high", {"sasl": sasl},
                              description="SASL mechanisms are offered with no TLS active; credentials sent via "
                                           "AUTHENTICATE would cross the network in the clear",
                              recommendation="Require STARTTLS before allowing AUTHENTICATE.")
    summary["capabilities"] = caps
    summary["sasl"] = sasl
    summary["tls"] = client.sock.tls.active

    tls = client.sock.tls
    if tls.active and not tls.verified and not insecure_tls and creds:
        reporter.fail("TLS certificate did not verify and --insecure-tls was not passed - refusing to send "
                      "credentials over this channel.")
        reporter.add_finding(target, "credentials-withheld-unverified-tls", "medium", {"verify_error": tls.verify_error},
                              description="Credential testing was skipped because the TLS certificate did not "
                                           "validate and --insecure-tls was not given",
                              recommendation="Fix the certificate, or re-run with --insecure-tls once you've confirmed "
                                             "out-of-band that this is the right server.")
        creds = None

    valid_creds: List[Tuple[str, str]] = []
    if creds:
        def connect_like_main():
            c = raw_connect()
            if tls_method == "implicit":
                upgrade_main(c.sock, host, "implicit", verified, verify_error)
                c.read_greeting()
            else:
                c.read_greeting()
                if starttls_offered and tls_method == "starttls":
                    sresp = c.starttls()
                    if sresp.ok:
                        upgrade_main(c.sock, host, "starttls", verified, verify_error)
                        sieve_post_tls_capabilities(c)
            return c

        def attempt(user: str, password: str):
            c = connect_like_main()
            try:
                resp = c.authenticate_plain(user, password)
                return resp.ok, resp.text
            finally:
                c.logout()
                c.close()

        valid_creds = verify_credentials(reporter, target, creds, attempt, allow_bruteforce, rate_limiter, max_consecutive_failures)
    summary["valid_creds"] = [u for u, _ in valid_creds]

    if valid_creds:
        user, password = valid_creds[0]
        c = raw_connect()
        try:
            if tls_method == "implicit":
                upgrade_main(c.sock, host, "implicit", verified, verify_error)
                c.read_greeting()
            else:
                c.read_greeting()
                if starttls_offered and tls_method == "starttls":
                    sresp = c.starttls()
                    if sresp.ok:
                        upgrade_main(c.sock, host, "starttls", verified, verify_error)
                        sieve_post_tls_capabilities(c)
            auth_resp = c.authenticate_plain(user, password)
            if auth_resp.ok:
                list_resp = c.listscripts()
                scripts = [sievemod.parse_script_name(ln) for ln in list_resp.lines]
                summary["scripts"] = scripts
                reporter.highlight(f"Found {len(scripts)} sieve script(s)")
                if scripts:
                    reporter.add_finding(target, "sieve-scripts", "info", {"scripts": scripts},
                                          description=f"Enumerated {len(scripts)} sieve script(s) via LISTSCRIPTS")
        finally:
            c.logout()
            c.close()

    client.logout()
    client.close()
    return summary
