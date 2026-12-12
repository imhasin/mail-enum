# Manual

```bash
# Pre-auth discovery only: banner, capabilities, TLS/cert - no credentials needed
mail-enum mail.example.com --port 995
mail-enum mail.example.com --port 25 --protocol smtp
mail-enum mail.example.com --port 4190 --protocol sieve

# Force the plaintext port and let it try STARTTLS/STLS on its own
mail-enum mail.example.com --port 143 --protocol imap --tls starttls

# Verify one credential pair (touches the mailbox no further than STAT/LIST/LISTSCRIPTS)
mail-enum mail.example.com --port 993 --protocol imap -u alice -p 'Passw0rd!'

# Same, keeping the password out of argv/shell history
MAIL_ENUM_PASSWORD='Passw0rd!' mail-enum mail.example.com --port 993 --protocol imap -u alice

# Opt-in username-enumeration oracle check, throttled to 2 req/s
mail-enum mail.example.com --port 110 --user-enum users.txt --rate-limit 2

# SMTP username enumeration via RCPT TO (instead of the VRFY default) against a specific domain
mail-enum mail.example.com --port 25 --protocol smtp --user-enum users.txt \
  --user-enum-method rcpt --mail-domain example.com --rate-limit 2

# Open-relay check - never sends a message, stops right after RCPT TO/RSET
mail-enum mail.example.com --port 25 --protocol smtp --open-relay-test

# Explicit, throttled multi-credential test - NOT what -u/-p alone does
mail-enum mail.example.com --port 995 --user-pass-list pairs.txt --allow-bruteforce --rate-limit 1

# After a successful login, scan the newest 20 messages for leaked secrets (needs the `secrets` extra)
mail-enum mail.example.com --port 993 --protocol imap -u alice -p 'Passw0rd!' --scan-bodies 20

# Machine-readable output (shared cross-tool finding schema) / Markdown write-up
mail-enum mail.example.com --port 993 --protocol imap --json
mail-enum mail.example.com --port 993 --protocol imap --report
```

## All flags

### General

| Flag | Default | What it does |
|---|---|---|
| `target` (positional) | - | Target host/IP |
| `--protocol {pop3,imap,smtp,sieve}` | `pop3` | Which protocol to speak |
| `--port N` | `None` (resolved) | Port. When omitted: 110 (pop3) / 995 (pop3 implicit), 143 (imap) / 993 (imap implicit), 25 (smtp) / 465 (smtp implicit), 4190 (sieve - no standardized implicit port) |
| `--tls {auto,implicit,starttls,none}` | `auto` | `auto` picks implicit TLS on 995/993/465 and STARTTLS/STLS everywhere else (ManageSieve always resolves to `starttls` under `auto`, since it has no implicit-TLS port). If `starttls`/`implicit` is requested but the server doesn't offer it, the tool falls back to plaintext rather than aborting (surfaced via `cleartext-auth-possible`, never silently) |
| `--insecure-tls` | `False` | Proceed with username-enum/credential/open-relay traffic even if the certificate fails to verify. Cert details are reported either way; without this flag that traffic is withheld (see `credentials-withheld-unverified-tls` below) |
| `--connect-timeout SECONDS` | `10.0` | TCP connect timeout |
| `--timeout SECONDS` | `15.0` | Per-read timeout |
| `--no-color` | `False` | Disable ANSI colour in the human-readable narration |
| `--rate-limit N` | `0` (unlimited) | Max requests/second for `--user-enum` and multi-credential testing |
| `--json` | `False` | Emit one JSON findings document (shared schema) on stdout instead of narration; mutually exclusive with `--report` |
| `--report` | `False` | Emit a Markdown findings report on stdout instead of narration; mutually exclusive with `--json` |

### Credentials

| Flag | Default | What it does |
|---|---|---|
| `-u`, `--user USER` | `None` | Username for a single credential verify |
| `-p`, `--password PASSWORD` | `$MAIL_ENUM_PASSWORD` | Password for `-u`. A value passed on the command line is visible to other local users via `ps` and lands in shell history - prefer the environment variable or `--password-file` |
| `--password-file FILE` | `None` | Read the password from the first line of `FILE` instead of `-p`/the environment |
| `--user-pass-list FILE` | `None` | File of `username:password` pairs (one per line, `#` comments and blank lines skipped) for multi-credential testing. Requires `--allow-bruteforce`; without it, only the first pair is tested |
| `--allow-bruteforce` | `False` | Explicitly allow testing more than one pair from `--user-pass-list` (rate-limited; stops on a lockout-shaped response or `--max-consecutive-failures` failures in a row) |
| `--max-consecutive-failures N` | `5` | Abort credential testing after this many consecutive failures with no lockout signal (range 1-1000) |
| `--creds-file FILE` | `None` | Read username/password from the `mail:` section of a shared YAML credentials file (see [Config files](#config-files)) |

Credential precedence: `-u`/`-p` (or `--password-file`) take priority; `--creds-file` only fills in whichever of username/password wasn't already supplied. If `-u` is given with no password from any source, credential verify is skipped with a warning.

### Actions

| Flag | Default | What it does |
|---|---|---|
| `--user-enum WORDLIST` | `None` | `[LOUD: one connection per candidate]` Username-enumeration oracle check: POP3 `USER`, IMAP `LOGIN`, SMTP `VRFY`/`EXPN`/`RCPT` response-difference heuristic against a wordlist (one username per line, `#` comments skipped, max 100,000 lines of up to 4096 characters). Each candidate's outcome (status, response text, and - informationally only - timing) is compared against a probe using a random, guaranteed-invalid control username; a flat always-accept/always-reject server produces no hits. Not supported for `--protocol sieve` (no comparable oracle) |
| `--user-enum-method {vrfy,expn,rcpt}` | `vrfy` | SMTP only: which command `--user-enum` probes with. `250`/`251` count as "exists"; `252` is ambiguous and never counted as a hit. `rcpt` always sends a benign `MAIL FROM` first and `RSET` after - never `DATA` |
| `--mail-domain DOMAIN` | the target hostname | SMTP `--user-enum-method rcpt` only: domain used to build `<candidate>@DOMAIN` |
| `--ehlo-domain DOMAIN` | `mail-enum.invalid` | SMTP only: domain name sent in `EHLO`/`HELO` |
| `--open-relay-test` | `False` | `[quiet: one connection, MAIL FROM/RCPT TO/RSET]` SMTP only: unauthenticated `MAIL FROM` (random local part) + `RCPT TO` an external address, then `RSET`. Accepting both is flagged `critical` as `open-relay`. `DATA` is never called, so no message is ever actually sent |
| `--relay-test-to ADDRESS` | `relay-test@relay-test.invalid` | SMTP `--open-relay-test` only: the unrelated external recipient address to probe with |
| `--fetch-headers N` | `0` | POP3/IMAP only, after a successful login: fetch headers from up to N messages (internally capped at 5) of the first mailbox. `0` = don't |
| `--scan-bodies N` | `0` | `[moderate, read-only]` POP3/IMAP only, after a successful login: read the newest N messages (per mailbox on IMAP; `N` capped at 200 per run) via POP3 `TOP`/IMAP `EXAMINE` + `BODY.PEEK[]` - nothing is marked read - and flag credentials, keys and hashes with the `scansecret-core` engine. Needs the `secrets` extra: `pipx inject mail-enum 'scansecret-core @ git+https://github.com/imhasin/scansecret-core.git@db3896b0530cbbeffea27964e05ef7feef990144'`. Without the extra installed, this prints how to get it and scans nothing |
| `--reveal` | `False` | With `--scan-bodies`: print secrets found in mail unmasked instead of masked |
| `--max-mailboxes N` | `None` (all, up to an internal ceiling of 5000) | IMAP only: cap how many mailboxes to run `STATUS` against after a successful login |
| `--no-ntlm-info` | (NTLM info probe **on** by default) | Skip the NTLM information-disclosure probe. By default, when the server advertises `NTLM`, mail-enum sends one `[quiet]` credential-free, cancelled `AUTH`/`AUTHENTICATE NTLM` negotiate on its own connection and reports the Active Directory identity its Type-2 challenge discloses (NetBIOS domain, DNS domain, FQDN, OS build) - like nmap's `*-ntlm-info`. No credential is ever sent; a Type-3 is never sent either |

Noise labels in `--help` (`[quiet]`/`[moderate]`/`[LOUD]`) mean the same thing they do in
`snmp-pentest-tool`/`sharesift`: how much traffic and how many new connections an action
makes against a live target, and whether you should pair it with `--rate-limit`.

## Environment variables

| Variable | Used by |
|---|---|
| `MAIL_ENUM_PASSWORD` | Default for `-p`/`--password` when not given on the command line or via `--password-file` |

## Config files

`--creds-file FILE` reads a shared YAML credentials file format used across the sibling tools. Only the tool's own section is read; other tools' sections are ignored:

```yaml
# creds.yml
mail:
  username: alice
  password: Passw0rd!
smb:            # another tool's section; ignored here
  username: alice
```

The file must be a regular file of at most 64 KiB. If it is group- or world-readable (mode has any of `0o077` set), mail-enum warns on stderr but still reads it. Invalid YAML, a non-mapping top level, or a non-mapping `mail:` section raise a warning (for a malformed file) and the username/password are left unset.

## Output formats

With neither `--json` nor `--report`, mail-enum prints human-readable narration to stdout: `[*]` informational, `[+]` success, `[-]` failure, `[!]` highlighted (bold). `--no-color` strips the ANSI codes. All narration (and warnings sent to stderr) has C0/C1 control characters stripped first, so a hostile/honeypot server can't inject terminal escape sequences through a banner or response.

`--json` emits one document instead:

```json
{
  "schema_version": "1.0",
  "tool": "mail-enum",
  "tool_version": "<installed version>",
  "target": "host:port",
  "generated_at": "<UTC ISO-8601>",
  "findings": [
    {
      "target": "host:port",
      "finding_type": "...",
      "severity": "critical|high|medium|low|info",
      "evidence": "...",
      "timestamp": "<UTC ISO-8601>",
      "description": "...",
      "recommendation": "...",
      "metadata": {}
    }
  ]
}
```

This is the same schema version `1.0` document used by the sibling `snmp-pentest-tool` and `sharesift` tools, so a sweep's output from all of them merges into one pipeline/report.

`--report` renders the same findings as a Markdown document instead, grouped by finding type (ordered by severity) with each finding's target, severity, evidence, description, recommendation and timestamp.

### Finding types

| `finding_type` | Severity | Emitted when |
|---|---|---|
| `banner` | info | Always - the initial greeting/banner |
| `apop-supported` | info | POP3: the banner offers an APOP challenge |
| `capabilities` | info | Always - `CAPA`/`CAPABILITY`/`EHLO` response (re-emitted after a TLS upgrade, since the list can legitimately change) |
| `tls-info` | info / low / medium / high | Whenever TLS is active: `info` if verified; `medium` if the certificate didn't verify; `low` if it verifies but expires within 30 days; `high` if it has already expired |
| `starttls-injection-suspected` | high | Bytes were buffered on the plaintext socket immediately before the TLS handshake (STARTTLS command/response-injection, CVE-2011-0411-class) |
| `auth-before-starttls` | medium | STARTTLS is supported, but authentication was also offered before the upgrade (a client that skips STARTTLS, or a STRIPTLS attacker, still gets a plaintext auth) |
| `cleartext-auth-possible` | high | Authentication (SASL/`AUTH`/`USER`+`PASS`/`LOGIN`) is possible with no TLS active |
| `credentials-withheld-unverified-tls` | medium | TLS is active but didn't verify, `--insecure-tls` wasn't passed, and `--user-enum`/credentials/`--open-relay-test` were requested - that traffic was skipped |
| `ntlm-info` | info | The server advertises `NTLM` and the probe (default on) recovered AD identity details from its Type-2 challenge |
| `user-enum` | medium | `--user-enum`: a candidate's response differed from the control probe |
| `lockout-detected` | info | Credential testing stopped because a response looked lockout/rate-limit shaped |
| `credential-verified` | high | A supplied credential pair authenticated successfully |
| `mailbox-stat` | info | POP3 post-auth `STAT` |
| `mailbox-headers` | info | POP3/IMAP post-auth header fetch (`--fetch-headers`) |
| `mailbox-list` | info | IMAP post-auth `LIST`/`STATUS` enumeration |
| `secret-in-mail` | per-rule (from scansecret-core) | `--scan-bodies` found a credential/key/hash in a message |
| `open-relay` | critical | `--open-relay-test`: unauthenticated `MAIL FROM`/`RCPT TO` to an unrelated external address was accepted |
| `sieve-scripts` | info | ManageSieve post-auth `LISTSCRIPTS` |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Scan ran to completion (including when `--json`/`--report` was passed and the scan itself failed - the error is still represented, so the document is still emitted) |
| `1` | The scan raised an exception and neither `--json` nor `--report` was passed, so there was nothing structured to emit; or a local input file (wordlist, pair list, `--password-file`) wasn't a regular file or had an over-length line |
| `2` | Argument parsing failed (unknown flag, invalid value, or `--json`/`--report` given together) - standard `argparse` behaviour |

## Notable behaviours

- **Credential safety by default.** A single `-u`/`-p` pair is always allowed - that's the "safe" case the tool is built around. Testing more than one pair requires the explicit `--allow-bruteforce`, and either way testing stops immediately on a lockout-shaped response or after `--max-consecutive-failures` consecutive plain failures.
- **TLS is re-checked after upgrade.** Capabilities/`EHLO` are re-fetched after STARTTLS/STLS, since the advertised list can legitimately differ (e.g. `AUTH` only appearing once TLS is active).
- **Certificate verification uses a throwaway connection.** A separate, strict-mode (`CERT_REQUIRED`) connection checks whether the certificate verifies, so a bad cert never costs the connection the scan is actually using - you still get full certificate detail (subject/issuer/SAN/validity/signature algorithm/SHA-256 fingerprint) either way.
- **IMAP literal mailbox names are skipped, not guessed.** A mailbox name returned as an IMAP literal (`{N}<N bytes>`) rather than a quoted string is reported but skipped for `STATUS`/`FETCH`.
- **One target per run.** No CIDR/target-list sweep.
