# mail-enum

A standalone mail-service enumeration tool covering the checks every assessment of a mail
stack ends up doing by hand with half a dozen different tools: `nmap --script
pop3-capabilities,imap-capabilities,smtp-commands`, `openssl s_client -starttls
pop3/imap/smtp` to see the cert, a one-off Python/`nc` session to poke `CAPA`/`EHLO`/`VRFY`,
and a careful, manual, rate-limited credential check because `hydra`/`medusa` default to a
brute-force posture you don't always want. This wraps all of that into one tool across
**POP3, IMAP, SMTP, and ManageSieve**: banner/capability grab, STARTTLS-vs-implicit-TLS
detection with full certificate inspection, advertised SASL/AUTH mechanisms, an opt-in
username-enumeration oracle check, an opt-in open-relay test (SMTP), a safe single-credential
*verify* (multi-credential testing is explicit opt-in, throttled, and stops itself on signs
of a lockout), and bounded post-auth enumeration (mailbox list/message counts for POP3/IMAP,
script list for ManageSieve) once valid creds are available.

It emits the same `--json`/`--report` shared finding schema as the sibling
`snmp-pentest-tool` and `sharesift` tools, so output from a mail-service sweep merges
straight into the same pipeline/report.

## Install

```bash
pipx install git+https://github.com/imhasin/mail-enum
# or, from a checkout:
pipx install .
```

Requires Python >= 3.9. `pipx upgrade mail-enum` picks up new commits because the
version is derived from git (every commit is a new version), same as the other tools here.

## Manual

```bash
# Pre-auth discovery only: banner, capabilities, TLS/cert - no credentials needed
mail-enum mail.example.com --port 995
mail-enum mail.example.com --port 25 --protocol smtp
mail-enum mail.example.com --port 4190 --protocol sieve

# Force the plaintext port and let it try STARTTLS/STLS on its own
mail-enum mail.example.com --port 143 --protocol imap --tls starttls

# Verify one credential pair (touches the mailbox no further than STAT/LIST/LISTSCRIPTS)
mail-enum mail.example.com --port 993 --protocol imap -u alice -p 'Summer2024!'

# Same, keeping the password out of argv/shell history
MAIL_ENUM_PASSWORD='Summer2024!' mail-enum mail.example.com --port 993 --protocol imap -u alice

# Opt-in username-enumeration oracle check, throttled to 2 req/s
mail-enum mail.example.com --port 110 --user-enum users.txt --rate-limit 2

# SMTP username enumeration via RCPT TO (instead of the VRFY default) against a specific domain
mail-enum mail.example.com --port 25 --protocol smtp --user-enum users.txt \
  --user-enum-method rcpt --mail-domain example.com --rate-limit 2

# Open-relay check - never sends a message, stops right after RCPT TO/RSET
mail-enum mail.example.com --port 25 --protocol smtp --open-relay-test

# Explicit, throttled multi-credential test - NOT what -u/-p alone does
mail-enum mail.example.com --port 995 --user-pass-list pairs.txt --allow-bruteforce --rate-limit 1

# Machine-readable output (shared cross-tool finding schema) / Markdown write-up
mail-enum mail.example.com --port 993 --protocol imap --json
mail-enum mail.example.com --port 993 --protocol imap --report
```

### Flags at a glance

| Flag | What it does |
|---|---|
| `--protocol {pop3,imap,smtp,sieve}` | Which protocol to speak (default `pop3`) |
| `--port` | Default: 110/995 (pop3), 143/993 (imap), 25/465 (smtp), or 4190 (sieve), depending on `--tls` |
| `--tls {auto,implicit,starttls,none}` | `auto` picks implicit TLS on 995/993/465, else tries STARTTLS/STLS/STARTTLS opportunistically |
| `--insecure-tls` | Proceed even if the cert fails to verify (cert details are reported either way). **Without it, `--user-enum`, `--open-relay-test`, and credential testing are withheld entirely** over a TLS session whose certificate didn't verify - only discovery (banner/capabilities/TLS info) continues. |
| `-u/--user`, `-p/--password` | Single credential verify (password also via `MAIL_ENUM_PASSWORD`, `--password-file`, or `--creds-file`'s `mail:` section) |
| `--user-pass-list FILE` + `--allow-bruteforce` | Multi-credential testing - **opt-in**, rate-limited, stops on lockout signs |
| `--max-consecutive-failures` | Abort credential testing after N failures in a row (default 5) |
| `--user-enum WORDLIST` | `[LOUD]` Username-enumeration oracle check (one connection per candidate). Not supported for `--protocol sieve` |
| `--user-enum-method {vrfy,expn,rcpt}` | SMTP only: which command `--user-enum` probes with (default `vrfy`) |
| `--mail-domain DOMAIN` | SMTP `--user-enum-method rcpt` only: domain to build `<candidate>@DOMAIN` from (default: the target hostname) |
| `--ehlo-domain DOMAIN` | SMTP only: domain name sent in EHLO/HELO (default `mail-enum.invalid`) |
| `--open-relay-test` | `[quiet]` SMTP only: test whether the server relays third-party mail unauthenticated - stops right after `MAIL FROM`/`RCPT TO`/`RSET`, **never sends `DATA`**, so no message is ever actually delivered |
| `--relay-test-to ADDRESS` | SMTP `--open-relay-test` only: the unrelated external recipient address to probe with |
| `--fetch-headers N` | POP3/IMAP only, after a successful login: fetch headers from up to N messages (bounded) |
| `--max-mailboxes N` | IMAP only: cap how many mailboxes to run `STATUS` against after login. Default: **all** of them (post-auth, single connection, bounded by an internal safety ceiling). Pass `N` to narrow. |
| `--rate-limit N` | Max requests/second for `--user-enum` and multi-credential testing |
| `--json` / `--report` | Shared-schema JSON document / Markdown findings write-up |

Noise labels in `--help` (`[quiet]`/`[moderate]`/`[LOUD]`) mean the same thing they do in
`snmp-pentest-tool`/`sharesift`: how much traffic and how many new connections an action
makes against a live target, and whether you should pair it with `--rate-limit`.

## Methodology & what each phase actually checks

1. **Banner / capabilities.** POP3 `CAPA` (RFC 2449) or IMAP `CAPABILITY`; SMTP `EHLO`
   (falling back to `HELO` if `EHLO` isn't supported) per RFC 5321; ManageSieve `CAPABILITY`
   per RFC 5804. Also reads the POP3 banner's APOP challenge (`<...@host>`) when present.
2. **TLS.** Resolves implicit vs STARTTLS/STLS per `--tls` (implicit on 995/993/465, always
   STARTTLS for ManageSieve since it has no implicit-TLS port), upgrades, and - critically -
   re-fetches capabilities *after* the upgrade (capability/EHLO lists legitimately differ
   pre/post-TLS, e.g. `LOGINDISABLED`/`AUTH=...` or SMTP `AUTH` only appearing once TLS is
   active, per RFC 3207 for SMTP). Reports TLS version, cipher, and full certificate detail
   (subject/issuer/SAN/validity/signature algorithm/fingerprint) via `cryptography`,
   regardless of whether verification succeeded, so you still get the cert on a
   self-signed/expired/hostname-mismatched target. If `--tls starttls`/`implicit` is
   requested but the server doesn't offer STLS/STARTTLS, the tool falls back to plaintext
   rather than aborting - this is always surfaced via the `cleartext-auth-possible` finding
   below, never silently. Verification is checked with a separate, throwaway strict-mode
   connection so a bad cert never costs the connection the scan is actually using; if it
   doesn't verify and `--insecure-tls` wasn't passed, username enumeration, the open-relay
   test, and credential testing are all withheld for the rest of the run (discovery still
   completes) - see the flag table above.
3. **STARTTLS injection check.** Any bytes buffered on the plaintext socket in the instant
   before the TLS handshake begins are discarded, never carried into the TLS session, and
   flagged as a `starttls-injection-suspected` finding - the client-side analogue of the
   STARTTLS command/response-injection bug class (CVE-2011-0411 and related). Checked on
   every protocol, including SMTP and ManageSieve.
4. **SASL/AUTH mechanisms** parsed out of the capability/EHLO list; flags
   `cleartext-auth-possible` when mechanisms (or POP3 `USER`/`PASS`, IMAP `LOGIN` without
   `LOGINDISABLED`, or SMTP `AUTH`) are available with no TLS active.
5. **Username enumeration (`--user-enum`, opt-in; not available for ManageSieve, which has
   no comparable oracle).** For POP3/IMAP, probes each candidate and compares the response
   (code and text) against a probe using a random, essentially-guaranteed-invalid control
   username. For SMTP, probes via `VRFY`, `EXPN`, or `RCPT TO` (`--user-enum-method`),
   classifying 250/251 as "exists" and 252 as ambiguous (never counted as a hit) - the
   `rcpt` method always sends a benign `MAIL FROM` first and an `RSET` after, never `DATA`.
   A flat "always accepts"/"always rejects" server - the common, non-vulnerable case -
   produces zero hits in every method.
6. **Open-relay test (`--open-relay-test`, opt-in, SMTP only).** Sends an unauthenticated
   `MAIL FROM` with a random local-part and `RCPT TO` an unrelated external address
   (`--relay-test-to`), then immediately `RSET`. If both are accepted, flags a `critical`
   `open-relay` finding. **The code path never calls `DATA`** - no message body is ever
   sent, so nothing is actually relayed by the test itself, whatever the server's answer.
7. **Credential verify.** A single `-u`/`-p` pair is always allowed (that's the "safe" case
   the tool is built around). More than one pair requires `--allow-bruteforce`; either way,
   testing stops immediately on a lockout-shaped response (`too many attempts`, `temporarily
   disabled`, SMTP `421`, ...) or after `--max-consecutive-failures` plain failures in a
   row. SMTP tries `AUTH PLAIN` when offered, else `AUTH LOGIN`; ManageSieve uses
   `AUTHENTICATE "PLAIN"`.
8. **Post-auth enumeration.** POP3 `STAT`/`UIDL` (+ bounded `TOP` header fetch); IMAP `LIST`
   + `STATUS` per mailbox (all of them by default; narrow with `--max-mailboxes`) + a bounded `FETCH BODY.PEEK[HEADER]`
   on the first few messages of the first mailbox; ManageSieve `LISTSCRIPTS` (script names
   only). Nothing here deletes, flags, or marks anything read/modified - every post-auth
   command used is read-only by design.

Findings use the same `schema_version "1.0"` document (`{tool, tool_version, target,
generated_at, findings: [{target, finding_type, severity, evidence, timestamp, description,
recommendation, metadata}]}`) as `snmp-pentest-tool` and `sharesift`.

## Testing

```bash
pip install -e '.[test]'
make test               # unit, detection-corpus, golden and adversarial suites (no network)
make coverage           # same, with the branch-coverage gate (80%)
make test-adversarial   # only the hostile-input suite
make golden             # regenerate golden transcripts after an intended output change
make services-deps services-up test-integration services-down   # real Dovecot + Postfix (sudo)
```

| Suite | What it covers |
|---|---|
| `test_detection_corpus.py` | A labelled table of 18 positive and negative servers: each finding must or must not appear, at the asserted severity |
| `test_golden_transcripts.py` | Real Dovecot 2.3 and Postfix 3.8 session transcripts replayed and compared with the expected findings JSON |
| `test_adversarial_inputs.py`, `test_hostile.py` | Hostile servers (endless lines, huge literals, STARTTLS injection, broken certs) and hostile local input (FIFOs, `/dev/zero`, oversized lists) |
| `test_integration_daemons.py` | Runs against live daemons in 14 configured profiles. It's skipped unless `MAIL_ENUM_PROFILES` is set, and CI runs it on every push |

CI runs on Python 3.9 to 3.13 and enforces the coverage gate. A separate job installs
Dovecot and Postfix and runs the integration suite.

## Benchmark

There are 41 targets: 36 real Dovecot/Postfix listeners, each configured with known
weaknesses, plus 5 scripted hostile servers. Each target is scored on seven facts
against ground truth that comes from the configs, not from either tool. The full method
is in [`benchmark/METHODOLOGY.md`](benchmark/METHODOLOGY.md). Reproduce it with
`make benchmark`.

| Tool | Precision | Recall | F1 | FPR | Runtime (41 targets) | Median s/target |
|---|---|---|---|---|---|---|
| **mail-enum** | 1.000 | 1.000 | 1.000 | 0.000 | 234 s | 0.33 |
| nmap 7.94 NSE | 0.850 | 0.486 | 0.618 | 0.032 | 1033 s | 16.39 |

| Check (recall / FPR) | mail-enum | nmap |
|---|---|---|
| TLS available | 1.00 / 0.00 | 0.53 / 0.00 |
| Untrusted cert (self-signed, expired, wrong name) | 1.00 / 0.00 | 0.35 / 0.00 |
| Expired cert | 1.00 / 0.00 | 0.50 / 0.00 |
| Cleartext auth possible | 1.00 / 0.00 | 0.71 / 0.00 |
| User enumeration | 1.00 / 0.00 | 0.50 / 0.18 |
| Open relay | 1.00 / 0.00 | 1.00 / 0.00 |
| STARTTLS injection | 1.00 / 0.00 | 0.00 / 0.00 (no NSE script) |

Most of nmap's misses are coverage gaps: it has no ManageSieve scripts, no STARTTLS
injection check, and no POP3/IMAP user enumeration. They aren't parsing errors. Its
output was read generously, so these numbers are an upper bound for nmap. The benchmark
also turned up four mail-enum bugs, all fixed in this release:

- After STARTTLS, a wrong ManageSieve password was reported as valid.
- POP3 `USER`/`PASS` wasn't flagged as cleartext auth.
- A socket timeout leaked into later reads.
- The package didn't import on Python 3.9 to 3.11.

**Scope.** The benchmark runs over loopback against a single version of Dovecot and of
Postfix. It shows that the detection logic is right on configurations that are known to
be correct. It doesn't cover Exchange, Exim, Courier or Zimbra, or real network
conditions. The 100% result applies to this corpus only. It is not a claim about every
mail server.

## Roadmap

- NTLM/SASL mechanism *exercise* (actually completing an `AUTH CRAM-MD5`/`NTLM` exchange,
  not just listing that the server offers it) - today only `LOGIN`/`USER`+`PASS`/`AUTH
  PLAIN`/`AUTH LOGIN`/ManageSieve `PLAIN` are exercised.
- IMAP `IDLE`/`NAMESPACE` enumeration, and mailbox ACL (`GETACL`) checks where supported.
- ManageSieve script *content* retrieval (`GETSCRIPT`) behind its own explicit opt-in -
  today only script *names* are listed.
- A `--creds-file`-driven sweep across a target list (today it's one target per run, like
  the early sharesift/snmp-pentest-tool releases were).

## Limitations

- IMAP mailbox names returned by the server as a literal (`{N}<N bytes>`) rather than a
  quoted string are not resolved to text (most servers use quoted strings for `LIST`); such
  a mailbox is reported but skipped for `STATUS`/`FETCH` rather than guessed at.
- The username-enumeration check (POP3/IMAP/SMTP) is a heuristic oracle, not a guarantee: a
  server that behaves identically for valid and invalid usernames (the correct, hardened
  behavior) will - correctly - produce no hits.
- The open-relay test only checks whether `MAIL FROM`/`RCPT TO` are accepted; a server that
  accepts the envelope but silently discards or bounces the message later (rather than
  actually relaying) will still be flagged, since that acceptance is itself the
  misconfiguration being tested for.
- One target per run; no CIDR/target-list sweep yet (see Roadmap).

## License

MIT - see [LICENSE](LICENSE).
