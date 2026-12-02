# pop3imap-enum

A standalone POP3/IMAP(S) enumeration tool for the checks every assessment of a mail
service ends up doing by hand with three different tools: `nmap --script pop3-capabilities,imap-capabilities`,
`openssl s_client -starttls pop3/imap` to see the cert, a one-off Python/`nc` session to
poke `USER`/`CAPA`, and a careful, manual, rate-limited credential check because `hydra`/`medusa`
default to a brute-force posture you don't always want. This wraps all of that into one
tool: banner/CAPA(BILITY) grab, STARTTLS-vs-implicit-TLS detection with full certificate
inspection, advertised SASL/AUTH mechanisms, an opt-in username-enumeration oracle check,
a safe single-credential *verify* (multi-credential testing is explicit opt-in, throttled,
and stops itself on signs of a lockout), and bounded post-auth mailbox enumeration
(message counts, mailbox list, optionally a few headers) once valid creds are available.

It emits the same `--json`/`--report` shared finding schema as the sibling
`snmp-pentest-tool` and `sharesift` tools, so output from a POP3/IMAP sweep merges
straight into the same pipeline/report.

## Install

```bash
pipx install git+https://github.com/imhasin/pop3-imap-enum
# or, from a checkout:
pipx install .
```

Requires Python >= 3.9. `pipx upgrade pop3imap-enum` picks up new commits because the
version is derived from git (every commit is a new version), same as the other tools here.

## Manual

```bash
# Pre-auth discovery only: banner, capabilities, TLS/cert - no credentials needed
pop3imap-enum mail.example.com --port 995

# Force the plaintext port and let it try STARTTLS/STLS on its own
pop3imap-enum mail.example.com --port 143 --protocol imap --tls starttls

# Verify one credential pair (touches the mailbox no further than STAT/LIST)
pop3imap-enum mail.example.com --port 993 --protocol imap -u alice -p 'Summer2024!'

# Same, keeping the password out of argv/shell history
POP3IMAP_PASSWORD='Summer2024!' pop3imap-enum mail.example.com --port 993 --protocol imap -u alice

# Opt-in username-enumeration oracle check, throttled to 2 req/s
pop3imap-enum mail.example.com --port 110 --user-enum users.txt --rate-limit 2

# Explicit, throttled multi-credential test - NOT what -u/-p alone does
pop3imap-enum mail.example.com --port 995 --user-pass-list pairs.txt --allow-bruteforce --rate-limit 1

# Machine-readable output (shared cross-tool finding schema) / Markdown write-up
pop3imap-enum mail.example.com --port 993 --protocol imap --json
pop3imap-enum mail.example.com --port 993 --protocol imap --report
```

### Flags at a glance

| Flag | What it does |
|---|---|
| `--protocol {pop3,imap}` | Which protocol to speak (default `pop3`) |
| `--port` | Default: 110/995 (pop3) or 143/993 (imap) depending on `--tls` |
| `--tls {auto,implicit,starttls,none}` | `auto` picks implicit TLS on 995/993, else tries STARTTLS/STLS |
| `--insecure-tls` | Proceed even if the cert fails to verify (cert details are reported either way). **Without it, `--user-enum` and credential testing are withheld entirely** over a TLS session whose certificate didn't verify - only discovery (banner/capabilities/TLS info) continues. |
| `-u/--user`, `-p/--password` | Single credential verify (password also via `POP3IMAP_PASSWORD`, `--password-file`, or `--creds-file`'s `mail:` section) |
| `--user-pass-list FILE` + `--allow-bruteforce` | Multi-credential testing - **opt-in**, rate-limited, stops on lockout signs |
| `--max-consecutive-failures` | Abort credential testing after N failures in a row (default 5) |
| `--user-enum WORDLIST` | `[LOUD]` Username-enumeration oracle check (one connection per candidate) |
| `--fetch-headers N` | After a successful login, fetch headers from up to 5 messages (bounded) |
| `--rate-limit N` | Max requests/second for `--user-enum` and multi-credential testing |
| `--json` / `--report` | Shared-schema JSON document / Markdown findings write-up |

Noise labels in `--help` (`[quiet]`/`[moderate]`/`[LOUD]`) mean the same thing they do in
`snmp-pentest-tool`/`sharesift`: how much traffic and how many new connections an action
makes against a live target, and whether you should pair it with `--rate-limit`.

## Methodology & what each phase actually checks

1. **Banner / capabilities.** POP3 `CAPA` (RFC 2449) or IMAP `CAPABILITY`; also reads the
   POP3 banner's APOP challenge (`<...@host>`) when present.
2. **TLS.** Resolves implicit vs STARTTLS/STLS per `--tls`, upgrades, and - critically -
   re-fetches capabilities *after* the upgrade (capability lists legitimately differ
   pre/post-TLS, e.g. `LOGINDISABLED`/`AUTH=...` only appearing once TLS is active). Reports
   TLS version, cipher, and full certificate detail (subject/issuer/SAN/validity/signature
   algorithm/fingerprint) via `cryptography`, regardless of whether verification succeeded,
   so you still get the cert on a self-signed/expired/hostname-mismatched target. If
   `--tls starttls`/`implicit` is requested but the server doesn't offer STLS/STARTTLS, the
   tool falls back to plaintext rather than aborting - this is always surfaced via the
   `cleartext-auth-possible` finding below, never silently. Verification is checked with a
   separate, throwaway strict-mode connection so a bad cert never costs the connection the
   scan is actually using; if it doesn't verify and `--insecure-tls` wasn't passed, username
   enumeration and credential testing are withheld for the rest of the run (discovery still
   completes) - see the flag table above.
3. **STARTTLS injection check.** Any bytes buffered on the plaintext socket in the instant
   before the TLS handshake begins are discarded, never carried into the TLS session, and
   flagged as a `starttls-injection-suspected` finding - the client-side analogue of the
   STARTTLS command/response-injection bug class (CVE-2011-0411 and related).
4. **SASL/AUTH mechanisms** parsed out of the capability list; flags `cleartext-auth-possible`
   when mechanisms (or POP3 `USER`/`PASS`, or IMAP `LOGIN` without `LOGINDISABLED`) are
   available with no TLS active.
5. **Username enumeration (`--user-enum`, opt-in).** Probes each candidate and compares the
   response (code, text, and a weak timing signal) against a probe using a random,
   essentially-guaranteed-invalid control username. A flat "always `+OK`"/"always `NO`"
   server - the common, non-vulnerable case - produces zero hits.
6. **Credential verify.** A single `-u`/`-p` pair is always allowed (that's the "safe" case
   the tool is built around). More than one pair requires `--allow-bruteforce`; either way,
   testing stops immediately on a lockout-shaped response (`too many attempts`, `temporarily
   disabled`, ...) or after `--max-consecutive-failures` plain failures in a row.
7. **Post-auth enumeration.** POP3 `STAT`/`UIDL` (+ bounded `TOP` header fetch); IMAP `LIST`
   + `STATUS` per mailbox (bounded by `--max-mailboxes`) + a bounded `FETCH BODY.PEEK[HEADER]`
   on the first few messages of the first mailbox. Nothing here deletes, flags, or marks
   anything read - `STAT`/`LIST`/`STATUS`/`TOP`/`BODY.PEEK` are all read-only by design.

Findings use the same `schema_version "1.0"` document (`{tool, tool_version, target,
generated_at, findings: [{target, finding_type, severity, evidence, timestamp, description,
recommendation, metadata}]}`) as `snmp-pentest-tool` and `sharesift`.

## Roadmap

- NTLM/SASL mechanism *exercise* (actually completing an `AUTH CRAM-MD5`/`NTLM` exchange,
  not just listing that the server offers it) - today only `LOGIN`/`USER`+`PASS` are exercised.
- IMAP `IDLE`/`NAMESPACE` enumeration, and mailbox ACL (`GETACL`) checks where supported.
- A `--creds-file`-driven sweep across a target list (today it's one target per run, like
  the early sharesift/snmp-pentest-tool releases were).

## Limitations

- IMAP mailbox names returned by the server as a literal (`{N}<N bytes>`) rather than a
  quoted string are not resolved to text (most servers use quoted strings for `LIST`); such
  a mailbox is reported but skipped for `STATUS`/`FETCH` rather than guessed at.
- The username-enumeration check is a heuristic oracle, not a guarantee: a server that
  behaves identically for valid and invalid usernames (the correct, hardened behavior)
  will - correctly - produce no hits, and a server with a *very* subtle timing-only leak
  may only surface as the low-confidence "weak timing signal" note, not a reported finding.
- One target per run; no CIDR/target-list sweep yet (see Roadmap).

## License

MIT - see [LICENSE](LICENSE).
