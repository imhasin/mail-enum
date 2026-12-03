#!/usr/bin/env python3
"""
mail-enum - standalone mail-service enumeration tool (POP3/IMAP(S), SMTP(S), ManageSieve)

Enumerates a mail-adjacent service the way an operator actually needs during an
assessment: banner/capability grab, STARTTLS vs implicit TLS detection with
certificate inspection, advertised SASL/AUTH mechanisms, an opt-in username-
enumeration oracle check, a safe single-shot credential *verify* (or an
explicit, rate-limited, lockout-aware multi-credential test when you opt in),
an opt-in SMTP open-relay test, and bounded post-auth enumeration (mailbox
listing for POP3/IMAP, sieve script listing for ManageSieve) once valid creds
are available.

Usage examples:
    # Pre-auth discovery: banner, capabilities, TLS/cert - no credentials needed
    mail-enum mail.example.com --port 995
    mail-enum mail.example.com --protocol smtp --port 25

    # Same, but force STARTTLS on the plaintext port and inspect the cert anyway
    mail-enum mail.example.com --port 143 --protocol imap --tls starttls

    # Verify one credential pair
    mail-enum mail.example.com --port 993 --protocol imap -u alice -p 'Summer2024!'

    # Opt-in username-enumeration oracle check, throttled (SMTP: VRFY/EXPN/RCPT)
    mail-enum mail.example.com --port 110 --user-enum users.txt --rate-limit 2
    mail-enum mail.example.com --protocol smtp --user-enum users.txt --user-enum-method rcpt --mail-domain example.com

    # Explicit, throttled multi-credential test (NOT on by default)
    mail-enum mail.example.com --port 995 --user-pass-list pairs.txt --allow-bruteforce --rate-limit 1

    # SMTP open-relay test (stops before DATA - never actually sends a message)
    mail-enum mail.example.com --protocol smtp --port 25 --open-relay-test

    # Machine-readable output (shared cross-tool finding schema)
    mail-enum mail.example.com --port 993 --protocol imap --json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from importlib import metadata as importlib_metadata
from typing import List, Optional, Tuple

from .common import Reporter, RateLimiter, render_markdown_report
from .credsfile import CredsFileError, load_creds_file
from .scanner import pop3_scan, imap_scan, smtp_scan, sieve_scan


def get_tool_version() -> str:
    try:
        return importlib_metadata.version("mail-enum")
    except importlib_metadata.PackageNotFoundError:
        return "0.0.0+unknown"


def _int_range(lo: int, hi: int):
    def check(value: str) -> int:
        n = int(value)
        if not (lo <= n <= hi):
            raise argparse.ArgumentTypeError(f"must be between {lo} and {hi}")
        return n

    return check


MAX_LIST_LINES = 100_000      # wordlists / user:pass lists
MAX_LINE_CHARS = 4096         # a username or password longer than this isn't one


def _bounded_lines(path: str):
    """Yield stripped lines from a regular file, at most MAX_LIST_LINES of at most
    MAX_LINE_CHARS each - so /dev/zero, a FIFO or a multi-GB file can't hang the
    run or eat memory."""
    if not os.path.isfile(path):
        raise SystemExit(f"mail-enum: {path} is not a regular file")
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for _ in range(MAX_LIST_LINES):
            line = fh.readline(MAX_LINE_CHARS + 1)
            if not line:
                return
            if len(line) > MAX_LINE_CHARS:
                raise SystemExit(f"mail-enum: {path} has a line over {MAX_LINE_CHARS} characters; not a word/credential list")
            yield line.strip()


def read_lines(path: str) -> List[str]:
    return [line for line in _bounded_lines(path) if line and not line.startswith("#")]


def read_pairs(path: str) -> List[Tuple[str, str]]:
    pairs = []
    for line in _bounded_lines(path):
        if not line or line.startswith("#") or ":" not in line:
            continue
        user, _, password = line.partition(":")
        pairs.append((user, password))
    return pairs


def default_port(protocol: str, tls_mode: str) -> int:
    if protocol == "pop3":
        return 995 if tls_mode == "implicit" else 110
    if protocol == "imap":
        return 993 if tls_mode == "implicit" else 143
    if protocol == "smtp":
        return 465 if tls_mode == "implicit" else 25
    return 4190  # sieve - no standardized implicit-TLS port


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mail-enum",
        description="Standalone mail-service enumeration tool (POP3/IMAP(S), SMTP(S), ManageSieve)",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("target", help="Target host/IP")
    parser.add_argument("--protocol", choices=["pop3", "imap", "smtp", "sieve"], default="pop3",
                         help="Which protocol to speak")
    parser.add_argument("--port", type=_int_range(1, 65535), default=None,
                         help="Port (default: 110/995 pop3, 143/993 imap, 25/465 smtp, 4190 sieve, depending on --tls)")
    parser.add_argument("--tls", choices=["auto", "implicit", "starttls", "none"], default="auto",
                         help="auto: implicit TLS on 995/993/465, else try STARTTLS/STLS opportunistically")
    parser.add_argument("--insecure-tls", action="store_true",
                         help="Proceed with TLS even if the certificate fails to verify (cert details are still "
                              "reported either way; this only affects whether credentials/probes are sent over that channel)")
    parser.add_argument("--connect-timeout", type=float, default=10.0, help="TCP connect timeout (seconds)")
    parser.add_argument("--timeout", type=float, default=15.0, help="Per-read timeout (seconds)")
    parser.add_argument("--no-color", action="store_true", help="Disable colored output")
    parser.add_argument("--rate-limit", type=float, default=0, metavar="N",
                         help="Max requests/second for --user-enum and multi-credential testing. "
                              "0 or omitted = unlimited. Strongly recommended against anything live.")
    parser.add_argument("--json", action="store_true", help="Emit one JSON findings document (shared schema) on stdout")
    parser.add_argument("--report", action="store_true", help="Emit a Markdown findings report on stdout")

    cred_group = parser.add_argument_group("credentials")
    cred_group.add_argument("-u", "--user", help="Username for a single credential verify")
    cred_group.add_argument("-p", "--password", default=os.environ.get("MAIL_ENUM_PASSWORD"),
                             help="Password (or set MAIL_ENUM_PASSWORD - a value on the command line is visible "
                                  "to other local users via ps and lands in shell history)")
    cred_group.add_argument("--password-file", metavar="FILE",
                             help="Read the password from the first line of FILE instead of -p/the environment")
    cred_group.add_argument("--user-pass-list", metavar="FILE",
                             help="FILE of 'username:password' pairs for multi-credential testing (requires --allow-bruteforce)")
    cred_group.add_argument("--allow-bruteforce", action="store_true",
                             help="Explicitly allow testing more than one credential pair from --user-pass-list "
                                  "(rate-limited, stops on signs of lockout/consecutive failures - see --max-consecutive-failures)")
    cred_group.add_argument("--max-consecutive-failures", type=_int_range(1, 1000), default=5,
                             help="Abort credential testing after this many consecutive failures with no lockout signal")
    cred_group.add_argument("--creds-file", metavar="FILE",
                             help="Read username/password from the 'mail:' section of a shared YAML credentials file")

    action_group = parser.add_argument_group("actions")
    # Noise labels mirror the sibling SNMP/SMB tools: "quiet" = a handful of
    # probes on one connection; "loud" = one new connection per candidate,
    # which can trip IDS/lockout policies on a real target - use --rate-limit.
    action_group.add_argument("--user-enum", metavar="WORDLIST",
                               help="[LOUD: one connection per candidate] Username-enumeration oracle check "
                                    "(POP3 USER / IMAP LOGIN / SMTP VRFY-EXPN-RCPT response-difference heuristic) "
                                    "against a wordlist. Not supported for --protocol sieve.")
    action_group.add_argument("--user-enum-method", choices=["vrfy", "expn", "rcpt"], default="vrfy",
                               help="SMTP only: which command --user-enum probes with")
    action_group.add_argument("--mail-domain", metavar="DOMAIN",
                               help="SMTP --user-enum-method rcpt only: domain to build <candidate>@DOMAIN from "
                                    "(default: the target hostname)")
    action_group.add_argument("--ehlo-domain", default="mail-enum.invalid", metavar="DOMAIN",
                               help="SMTP only: domain name sent in EHLO/HELO")
    action_group.add_argument("--open-relay-test", action="store_true",
                               help="[quiet: one connection, MAIL FROM/RCPT TO/RSET - never DATA, nothing is ever "
                                    "actually sent] SMTP only: test whether the server relays third-party mail unauthenticated")
    action_group.add_argument("--relay-test-to", default="relay-test@relay-test.invalid", metavar="ADDRESS",
                               help="SMTP --open-relay-test only: the unrelated external recipient address to probe with")
    action_group.add_argument("--fetch-headers", type=_int_range(0, 10000), default=0, metavar="N",
                               help="[moderate] POP3/IMAP only: after a successful login, fetch up to N header "
                                    "lines/messages from the first few messages (0 = don't)")
    action_group.add_argument("--scan-bodies", type=_int_range(0, 200), default=0, metavar="N",
                               help="[moderate, read-only] POP3/IMAP only: after a successful login, read the newest N "
                                    "messages (per mailbox on IMAP; EXAMINE + BODY.PEEK[] / POP3 TOP, nothing is marked "
                                    "read) and flag credentials, keys and hashes in them with the scansecret-core engine "
                                    "(needs the 'secrets' extra). Values are masked unless --reveal")
    action_group.add_argument("--reveal", action="store_true",
                               help="with --scan-bodies: print secrets found in mail unmasked")
    action_group.add_argument("--max-mailboxes", type=_int_range(1, 10000), default=None,
                               help="IMAP only: cap how many mailboxes to run STATUS against after a "
                                    "successful login. Default: all of them (post-auth, single connection, "
                                    "bounded by an internal safety ceiling). Pass a number to dial coverage back.")
    action_group.add_argument("--no-ntlm-info", dest="ntlm_info", action="store_false",
                               help="[quiet: one credential-free, cancelled AUTH NTLM negotiate] Skip the NTLM "
                                    "information-disclosure probe. By default, when the server advertises NTLM, "
                                    "mail-enum reads the Active Directory domain/host/OS it leaks in the Type-2 "
                                    "challenge (like nmap's *-ntlm-info); no credential is ever sent.")

    return parser


def _load_creds(args, reporter: Reporter) -> Tuple[Optional[str], Optional[str]]:
    user, password = args.user, args.password
    if args.password_file:
        if not os.path.isfile(args.password_file):
            raise SystemExit(f"--password-file {args.password_file} is not a regular file")
        with open(args.password_file, "r", encoding="utf-8") as fh:
            password = fh.readline(MAX_LINE_CHARS).rstrip("\r\n")
    if args.creds_file:
        try:
            file_creds = load_creds_file(args.creds_file, warn=reporter.warn_stderr)
        except CredsFileError as e:
            reporter.warn_stderr(str(e))
        else:
            user = user or file_creds.username
            password = password if password is not None else file_creds.password
    return user, password


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.json and args.report:
        parser.error("--json and --report are mutually exclusive - pick one")

    port = args.port if args.port is not None else default_port(args.protocol, args.tls)

    reporter = Reporter(json_mode=args.json, report_mode=args.report, no_color=args.no_color,
                         err_fn=lambda s: print(s, file=sys.stderr))

    user, password = _load_creds(args, reporter)
    creds: List[Tuple[str, str]] = []
    if args.user_pass_list:
        creds = read_pairs(args.user_pass_list)
    elif user and password is not None:
        creds = [(user, password)]
    elif user and password is None:
        reporter.warn_stderr("-u/--user given with no password (-p/--password-file/--creds-file/MAIL_ENUM_PASSWORD) - skipping credential verify")

    user_enum_list = read_lines(args.user_enum) if args.user_enum else None
    rate_limiter = RateLimiter(args.rate_limit) if args.rate_limit else None

    shared_kwargs = dict(
        tls_mode=args.tls,
        insecure_tls=args.insecure_tls,
        connect_timeout=args.connect_timeout,
        read_timeout=args.timeout,
        rate_limiter=rate_limiter,
        creds=creds or None,
        allow_bruteforce=args.allow_bruteforce,
        max_consecutive_failures=args.max_consecutive_failures,
        reporter=reporter,
    )

    try:
        if args.protocol == "pop3":
            pop3_scan(args.target, port, user_enum_list=user_enum_list, fetch_top=args.fetch_headers,
                      scan_bodies=args.scan_bodies, reveal=args.reveal, ntlm_info=args.ntlm_info, **shared_kwargs)
        elif args.protocol == "imap":
            imap_scan(args.target, port, user_enum_list=user_enum_list, fetch_headers_n=args.fetch_headers,
                      max_mailboxes=args.max_mailboxes, scan_bodies=args.scan_bodies, reveal=args.reveal,
                      ntlm_info=args.ntlm_info, **shared_kwargs)
        elif args.protocol == "smtp":
            smtp_scan(args.target, port, user_enum_list=user_enum_list, user_enum_method=args.user_enum_method,
                      mail_domain=args.mail_domain, open_relay_test=args.open_relay_test,
                      relay_test_to=args.relay_test_to, ehlo_domain=args.ehlo_domain,
                      ntlm_info=args.ntlm_info, **shared_kwargs)
        else:
            if user_enum_list:
                reporter.warn_stderr("--user-enum is not supported for --protocol sieve - ignoring")
            sieve_scan(args.target, port, **shared_kwargs)
    except Exception as e:  # noqa: BLE001 - this is the top-level CLI boundary
        reporter.fail(f"Scan failed: {e}")
        if not (args.json or args.report):
            return 1

    target_str = f"{args.target}:{port}"
    if args.json:
        print(json.dumps(reporter.build_json_document(target_str, get_tool_version()), indent=2, default=str))
    elif args.report:
        print(render_markdown_report(reporter.build_json_document(target_str, get_tool_version())), end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
