#!/usr/bin/env python3
"""
pop3imap-enum - standalone POP3/IMAP(S) enumeration tool

Enumerates a POP3 (110/995) or IMAP (143/993) service the way an operator
actually needs during an assessment: banner/CAPA(BILITY) grab, STARTTLS vs
implicit TLS detection with certificate inspection, advertised SASL/AUTH
mechanisms, an opt-in username-enumeration oracle check, a safe single-shot
credential *verify* (or an explicit, rate-limited, lockout-aware multi-credential
test when you opt in), and bounded post-auth mailbox enumeration once valid
creds are available.

Usage examples:
    # Pre-auth discovery: banner, capabilities, TLS/cert - no credentials needed
    pop3imap-enum mail.example.com --port 995

    # Same, but force STARTTLS on the plaintext port and inspect the cert anyway
    pop3imap-enum mail.example.com --port 143 --protocol imap --tls starttls

    # Verify one credential pair (does not touch the mailbox beyond STAT/LIST)
    pop3imap-enum mail.example.com --port 993 --protocol imap -u alice -p 'Summer2024!'

    # Opt-in username-enumeration oracle check, throttled
    pop3imap-enum mail.example.com --port 110 --user-enum users.txt --rate-limit 2

    # Explicit, throttled multi-credential test (NOT on by default)
    pop3imap-enum mail.example.com --port 995 --user-pass-list pairs.txt --allow-bruteforce --rate-limit 1

    # Machine-readable output (shared cross-tool finding schema)
    pop3imap-enum mail.example.com --port 993 --protocol imap --json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from importlib import metadata as importlib_metadata
from typing import List, Optional, Tuple

try:
    import yaml
except ImportError:  # pragma: no cover - PyYAML is a declared dependency; defensive only
    yaml = None

from .common import Reporter, RateLimiter, render_markdown_report
from .credsfile import CredsFileError, load_creds_file
from .scanner import pop3_scan, imap_scan


def get_tool_version() -> str:
    try:
        return importlib_metadata.version("pop3imap-enum")
    except importlib_metadata.PackageNotFoundError:
        return "0.0.0+unknown"


def _int_range(lo: int, hi: int):
    def check(value: str) -> int:
        n = int(value)
        if not (lo <= n <= hi):
            raise argparse.ArgumentTypeError(f"must be between {lo} and {hi}")
        return n

    return check


def read_lines(path: str) -> List[str]:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return [line.strip() for line in fh if line.strip() and not line.startswith("#")]


def read_pairs(path: str) -> List[Tuple[str, str]]:
    pairs = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or ":" not in line:
                continue
            user, _, password = line.partition(":")
            pairs.append((user, password))
    return pairs


def default_port(protocol: str, tls_mode: str) -> int:
    if protocol == "pop3":
        return 995 if tls_mode == "implicit" else 110
    return 993 if tls_mode == "implicit" else 143


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pop3imap-enum",
        description="Standalone POP3/IMAP(S) enumeration tool",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("target", help="Target host/IP")
    parser.add_argument("--protocol", choices=["pop3", "imap"], default="pop3", help="Which protocol to speak")
    parser.add_argument("--port", type=_int_range(1, 65535), default=None,
                         help="Port (default: 110/995 for pop3, 143/993 for imap, depending on --tls)")
    parser.add_argument("--tls", choices=["auto", "implicit", "starttls", "none"], default="auto",
                         help="auto: implicit TLS on 995/993, else try STARTTLS/STLS opportunistically")
    parser.add_argument("--insecure-tls", action="store_true",
                         help="Proceed with TLS even if the certificate fails to verify (cert details are still "
                              "reported either way; this only affects whether credentials are sent over that channel)")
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
    cred_group.add_argument("-p", "--password", default=os.environ.get("POP3IMAP_PASSWORD"),
                             help="Password (or set POP3IMAP_PASSWORD - a value on the command line is visible "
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
                                    "(POP3 USER / IMAP LOGIN response-difference heuristic) against a wordlist")
    action_group.add_argument("--fetch-headers", type=_int_range(0, 10000), default=0, metavar="N",
                               help="[moderate] After a successful login, fetch up to N header lines/messages "
                                    "from the first few messages (0 = don't)")
    action_group.add_argument("--max-mailboxes", type=_int_range(1, 10000), default=50,
                               help="IMAP only: cap on how many mailboxes to run STATUS against")

    return parser


def _load_creds(args, reporter: Reporter) -> Tuple[Optional[str], Optional[str]]:
    user, password = args.user, args.password
    if args.password_file:
        with open(args.password_file, "r", encoding="utf-8") as fh:
            password = fh.readline().rstrip("\n")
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
        reporter.warn_stderr("-u/--user given with no password (-p/--password-file/--creds-file/POP3IMAP_PASSWORD) - skipping credential verify")

    user_enum_list = read_lines(args.user_enum) if args.user_enum else None
    rate_limiter = RateLimiter(args.rate_limit) if args.rate_limit else None

    common_kwargs = dict(
        tls_mode=args.tls,
        insecure_tls=args.insecure_tls,
        connect_timeout=args.connect_timeout,
        read_timeout=args.timeout,
        rate_limiter=rate_limiter,
        user_enum_list=user_enum_list,
        creds=creds or None,
        allow_bruteforce=args.allow_bruteforce,
        max_consecutive_failures=args.max_consecutive_failures,
        reporter=reporter,
    )

    try:
        if args.protocol == "pop3":
            pop3_scan(args.target, port, fetch_top=args.fetch_headers, **common_kwargs)
        else:
            imap_scan(args.target, port, fetch_headers_n=args.fetch_headers, max_mailboxes=args.max_mailboxes, **common_kwargs)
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
