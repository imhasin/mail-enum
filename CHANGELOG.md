# Changelog

All notable changes to pop3imap-enum are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project version is derived from
git tags (see the README).

## [Unreleased]

### Added
- Initial release: POP3 (110/995) and IMAP (143/993) enumeration.
  - Banner/`CAPA`/`CAPABILITY` grab, including POP3 APOP challenge detection.
  - Implicit TLS and STARTTLS/STLS, with capability re-fetch after upgrade (required by
    RFC 3501 - capabilities legitimately change post-TLS) and full certificate inspection
    (subject/issuer/SAN/validity/signature algorithm/fingerprint) via `cryptography`,
    reported even when verification fails, via a separate throwaway strict-mode probe
    connection so a bad cert never costs the connection the scan keeps using. Username
    enumeration and credential testing are withheld (discovery still completes) when the
    certificate doesn't verify and `--insecure-tls` wasn't passed.
  - STARTTLS command/response-injection detection: any plaintext bytes buffered right
    before the TLS handshake are discarded and flagged, never trusted post-upgrade.
  - SASL/`AUTH=` mechanism parsing and a `cleartext-auth-possible` finding when
    authentication is available with no TLS active.
  - `--user-enum`: opt-in, rate-limited, one-connection-per-candidate username-enumeration
    oracle check (POP3 `USER` / IMAP `LOGIN`), using a random control username as the
    baseline so a non-leaking server reports zero hits.
  - Safe single-credential verify by default; `--user-pass-list` + `--allow-bruteforce`
    for explicit, throttled multi-credential testing that stops on lockout-shaped
    responses or `--max-consecutive-failures` failures in a row.
  - Bounded, read-only post-auth enumeration: POP3 `STAT`/`UIDL`/`TOP`; IMAP
    `LIST`/`STATUS` (capped by `--max-mailboxes`) and a bounded `FETCH BODY.PEEK[HEADER]`.
  - `--json`/`--report`: the same shared cross-tool finding schema (`schema_version
    "1.0"`) as `snmp-pentest-tool` and `sharesift`.
  - `--creds-file`: reads this tool's `mail:` section of the shared YAML credentials
    file format used across the other imhasin pentest tools.
