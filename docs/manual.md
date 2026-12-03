# Manual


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

## Flags at a glance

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
| `--scan-bodies N` | `[moderate]` POP3/IMAP only, after a successful login: read the newest N messages (per mailbox on IMAP, max 200 per run) read-only (`EXAMINE` + `BODY.PEEK[]`, POP3 `TOP`; nothing is marked read) and flag credentials, keys and hashes with the scansecret-core engine. Needs the `secrets` extra: `pipx inject mail-enum 'scansecret-core @ git+https://github.com/imhasin/scansecret-core.git@4f824c3f0f0f3baa3585d96daa4786d4bfa4245d'` |
| `--reveal` | With `--scan-bodies`: print found values unmasked |
| `--max-mailboxes N` | IMAP only: cap how many mailboxes to run `STATUS` against after login. Default: **all** of them (post-auth, single connection, bounded by an internal safety ceiling). Pass `N` to narrow. |
| `--no-ntlm-info` | Skip the NTLM info-disclosure probe. By default, when the server advertises `NTLM`, mail-enum sends one `[quiet]` credential-free, cancelled `AUTH NTLM` negotiate on its own connection and reports the AD domain/host/OS the Type-2 challenge leaks (like nmap's `*-ntlm-info`). No credential is ever sent. |
| `--rate-limit N` | Max requests/second for `--user-enum` and multi-credential testing |
| `--json` / `--report` | Shared-schema JSON document / Markdown findings write-up |

Noise labels in `--help` (`[quiet]`/`[moderate]`/`[LOUD]`) mean the same thing they do in
`snmp-pentest-tool`/`sharesift`: how much traffic and how many new connections an action
makes against a live target, and whether you should pair it with `--rate-limit`.

