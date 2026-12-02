# Changelog

All notable changes to mail-enum are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project version is derived from
git tags (see the README).

## [Unreleased]

### Added
- Initial release: POP3 (110/995), IMAP (143/993), SMTP (25/465/587), and ManageSieve
  (4190) enumeration.
  - Banner/`CAPA`/`CAPABILITY`/`EHLO` grab, including POP3 APOP challenge detection and
    SMTP `HELO` fallback when `EHLO` isn't supported.
  - Implicit TLS and STARTTLS/STLS, with capability re-fetch after upgrade (required by
    RFC 3501 for IMAP, RFC 3207 for SMTP - capabilities/EHLO output legitimately change
    post-TLS) and full certificate inspection (subject/issuer/SAN/validity/signature
    algorithm/fingerprint) via `cryptography`, reported even when verification fails, via
    a separate throwaway strict-mode probe connection so a bad cert never costs the
    connection the scan keeps using. Username enumeration, the SMTP open-relay test, and
    credential testing are all withheld (discovery still completes) when the certificate
    doesn't verify and `--insecure-tls` wasn't passed.
  - STARTTLS command/response-injection detection on every protocol: any plaintext bytes
    buffered right before the TLS handshake are discarded and flagged, never trusted
    post-upgrade.
  - SASL/`AUTH=`/SMTP `AUTH` mechanism parsing and a `cleartext-auth-possible` finding
    when authentication is available with no TLS active.
  - `--user-enum`: opt-in, rate-limited, one-connection-per-candidate username-enumeration
    oracle check (POP3 `USER` / IMAP `LOGIN` / SMTP `VRFY`-`EXPN`-`RCPT TO` via
    `--user-enum-method`), using a random control username/address as the baseline so a
    non-leaking server reports zero hits. Not available for ManageSieve (no comparable
    oracle).
  - `--open-relay-test`: opt-in SMTP open-relay check. Sends `MAIL FROM` with a random
    local-part and `RCPT TO` an unrelated external address (`--relay-test-to`), then
    `RSET` - the code path never issues `DATA`, so no message is ever actually sent
    regardless of the server's answer.
  - Safe single-credential verify by default; `--user-pass-list` + `--allow-bruteforce`
    for explicit, throttled multi-credential testing that stops on lockout-shaped
    responses (including SMTP `421`) or `--max-consecutive-failures` failures in a row.
    SMTP tries `AUTH PLAIN`/`AUTH LOGIN`; ManageSieve uses `AUTHENTICATE "PLAIN"`.
  - Bounded, read-only post-auth enumeration: POP3 `STAT`/`UIDL`/`TOP`; IMAP
    `LIST`/`STATUS` (capped by `--max-mailboxes`) and a bounded `FETCH BODY.PEEK[HEADER]`;
    ManageSieve `LISTSCRIPTS`.
  - `--json`/`--report`: the same shared cross-tool finding schema (`schema_version
    "1.0"`) as `snmp-pentest-tool` and `sharesift`.
  - `--creds-file`: reads this tool's `mail:` section of the shared YAML credentials
    file format used across the other imhasin pentest tools.
