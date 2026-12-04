# Changelog

All notable changes to mail-enum are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/). The installed version is derived from git tags.

## [Unreleased]

## [0.4.1] - 2026-12-04

### Changed
- scansecret-core pinned to the 0.5.0 release commit (`160cb62`) for `--scan-bodies` (the `secrets` extra), so every tool runs the same engine version. Message-text detection is unchanged from scansecret-core 0.4.1.
- scansecret-core 0.4.1: fewer false positives (unattend.xml pass names, Office document
  properties) and new hits (UltraVNC `passwd`/`passwd2`, passwords in image EXIF/XMP text, real
  documents under `Docs\` folders no longer demoted). No detection lost versus 0.4.0.

## [0.4.0] - 2026-12-03

Minor release: one new on-by-default information-disclosure probe; no flag, JSON key or exit code removed or renamed.

### Added
- **NTLM information disclosure** (`ntlm-info` finding, on by default). When a server advertises
  `NTLM` as a SASL/AUTH mechanism on SMTP, IMAP or POP3 - common on Windows mail servers and
  Microsoft Exchange - mail-enum sends a single credential-free NTLM Type-1 negotiate on a
  dedicated connection and parses the Type-2 challenge for the Active Directory identity it leaks:
  NetBIOS and DNS domain names, the computer FQDN, and the Windows build from the Version field
  (the same leak as nmap's `smtp-ntlm-info` / `imap-ntlm-info` / `pop3-ntlm-info`). On an
  Active Directory host this is frequently where the internal domain name first shows up (for example hMailServer on Windows). A Type-3 is never sent, so nothing authenticates or guesses
  a password. `--no-ntlm-info` skips the probe.

### Security
- The NTLM Type-2 parser treats the challenge as hostile input: every length and offset is
  validated against the actual buffer, the TargetName and each AV-pair value are length-capped,
  the AV-pair walk is bounded (64 pairs), an oversized challenge is rejected outright, and
  decoded strings are stripped of non-printable characters before they reach a terminal or
  report. Malformed input yields `None`, never a crash or an unbounded read. The probe runs on
  its own short-lived connection so a desync can never disturb the main scan.

## [0.3.0] - 2026-12-02

Minor release: one new opt-in action; no flag, JSON key or exit code removed or renamed.

### Added
- `--scan-bodies N` (POP3/IMAP, after a successful login): reads the newest N messages read-only
  (IMAP `EXAMINE` + `BODY.PEEK[]` one message at a time, POP3 `TOP`), decodes MIME
  (quoted-printable, base64, charsets, HTML to text) and runs it through scansecret-core, the
  engine sharesift, scansecret and snmp-pentest-tool use. Findings are reported as
  `secret-in-mail` with the mailbox, rule, paired user and a masked value; `--reveal` shows it.
  Optional `secrets` extra; without it the flag says how to install the engine and does nothing.
  The next credential regularly turns up in a mailbox
  (welcome mails, password-reset threads in Sent); a live Dovecot test found both planted
  credentials over IMAP and POP3 with the message state unchanged.

### Security
- Hostile-input bounds on body scanning: 1 MiB per IMAP literal (existing reader cap), 512 KiB of
  decoded text per message, 16 MiB per run, 64 MIME parts, 200 messages; a malformed message is
  skipped, never fatal. Values and any decoded plaintext in notes are masked unless `--reveal`.
- `cryptography` floor raised to 48.0.1 (the previous `<46` cap held installs on older releases).

## [0.2.0] - 2026-12-02

Minor release. IMAP `STATUS` now covers every mailbox by default, but `--max-mailboxes` still
narrows it, intrusive probes stay opt-in, and no flag, JSON key or exit code was removed or
renamed.

### Changed
- **Deepest passive coverage by default; flags only narrow it.** After a successful IMAP
  login, `STATUS` now runs against *all* mailboxes by default instead of the first 50;
  `--max-mailboxes N` dials that coverage back. This is strictly post-auth (an authenticated
  session the operator controls, single connection), so it adds no load against an
  unauthenticated target. An internal hard ceiling (5000) bounds work against a hostile or
  pathologically large server. Everything that *would* raise target load or risk — username
  enumeration (`--user-enum`), multi-credential testing (`--user-pass-list`/`--allow-bruteforce`),
  the SMTP open-relay probe (`--open-relay-test`) and mailbox header fetching (`--fetch-headers`) —
  stays opt-in by design.
- README trimmed to install, how it works, why it exists and a docs link; manual, methodology,
  benchmark, scope and development notes move to a MkDocs site in `docs/`.

### Added
- `auth-before-starttls` finding (medium): STARTTLS works, but authentication was already
  offered on the plaintext channel (Dovecot `disable_plaintext_auth = no`, Postfix without
  `smtpd_tls_auth_only`).
- Test suites: a detection corpus table (labelled positive and negative servers with
  severity asserted), golden transcripts captured from real Dovecot 2.3 and Postfix 3.8,
  an `adversarial` suite (hostile certs, oversized and non-regular input files), and an
  `integration` suite that runs against real daemons.
- `benchmark/`: real Dovecot and Postfix profiles with planted weaknesses plus scripted
  hostile servers, scored against nmap NSE. `make benchmark` reproduces it, and the method
  is in `benchmark/METHODOLOGY.md`.
- CI: a Python 3.9–3.13 matrix with a coverage gate, an integration job against real
  daemons, and a manually triggered benchmark workflow.

### Fixed
- The package failed to import on Python 3.9–3.11 because of backslashes inside f-string
  expressions in `common.py`. That's a SyntaxError before Python 3.12.
- ManageSieve after STARTTLS: the RFC 5804 unsolicited capability response was left
  queued, and an extra `CAPABILITY` was sent. The next `AUTHENTICATE` then read the stray
  `OK`, so a **wrong password was reported as valid** against Dovecot/Pigeonhole.
- POP3 `USER`/`PASS` without SASL wasn't flagged as `cleartext-auth-possible`.
- A deadline-bounded read left its shortened socket timeout in place for later reads.
- A certificate with a duplicate or malformed SAN extension crashed the scan.
- `--creds-file`, `--password-file`, the user list and the credential list could be a FIFO,
  `/dev/zero` or a multi-GB file. That hung the run or exhausted memory. They now have to
  be regular files, with size, line-count and line-length limits.

### Security
- The ManageSieve wrong-password-reported-as-valid bug above meant false credential hits;
  fixed and covered by golden transcripts.
- Input files (`--creds-file`, password file, user and credential lists) must be regular
  files with size, line-count and line-length limits (no FIFO / `/dev/zero` hangs).
- Workflows: the new docs workflow runs with `contents: read`; Pages write only on its deploy job.

## [0.1.0] - 2026-12-02

First release under the mail-enum name (it started the same day as the unreleased
`pop3imap-enum`, POP3/IMAP only).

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
    `LIST`/`STATUS` (first 50 mailboxes by default, `--max-mailboxes`) and a bounded `FETCH BODY.PEEK[HEADER]`;
    ManageSieve `LISTSCRIPTS`.
  - `--json`/`--report`: the same shared cross-tool finding schema (`schema_version
    "1.0"`) as `snmp-pentest-tool` and `sharesift`.
  - `--creds-file`: reads this tool's `mail:` section of the shared YAML credentials
    file format used across the other imhasin pentest tools.

[Unreleased]: https://github.com/imhasin/mail-enum/compare/v0.4.1...HEAD
[0.4.1]: https://github.com/imhasin/mail-enum/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/imhasin/mail-enum/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/imhasin/mail-enum/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/imhasin/mail-enum/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/imhasin/mail-enum/releases/tag/v0.1.0
