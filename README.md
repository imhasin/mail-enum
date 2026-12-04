# mail-enum

A standalone mail-service enumeration tool for POP3, IMAP, SMTP and ManageSieve. It does the banner, TLS, authentication and post-auth checks that an assessment of a mail stack otherwise needs several tools for, and it emits the same finding schema as the sibling `snmp-pentest-tool` and `sharesift`.

**Docs: https://imhasin.github.io/mail-enum/** · [Changelog](CHANGELOG.md)

## Install

```bash
pipx install git+https://github.com/imhasin/mail-enum.git
```

Requires Python >= 3.9. `pipx upgrade mail-enum` picks up new commits, because the version is derived from git.

## Usage

Point `mail-enum` at one host and pick a protocol with `--protocol`; with no credentials it does read-only discovery (banner, capabilities, TLS and certificate, advertised auth mechanisms). Everything noisier is opt-in.

| Flag | What it does |
|---|---|
| `--protocol {pop3,imap,smtp,sieve}` | Protocol to speak (default `pop3`) |
| `--port N` | Port (default: the standard port for the protocol and `--tls` mode) |
| `--tls {auto,implicit,starttls,none}` | TLS mode (default `auto`: implicit on 995/993/465, otherwise try STARTTLS/STLS) |
| `--insecure-tls` | Send probes and credentials even if the certificate fails to verify |
| `-u USER` / `-p PASS` | Verify a single credential pair (`MAIL_ENUM_PASSWORD` or `--password-file` keep the password off the command line) |
| `--user-pass-list FILE` + `--allow-bruteforce` | Test multiple `user:pass` pairs, rate-limited and lockout-aware |
| `--user-enum WORDLIST` | Username-enumeration oracle check (SMTP method set by `--user-enum-method {vrfy,expn,rcpt}`) |
| `--open-relay-test` | SMTP: check whether the server relays third-party mail; stops before `DATA` |
| `--scan-bodies N` | After login, scan the newest N messages for secrets (POP3/IMAP; needs the `secrets` extra) |
| `--rate-limit N` | Max requests per second for enumeration and credential testing |
| `--json` / `--report` | Findings as shared-schema JSON / Markdown on stdout |

```bash
# Pre-auth discovery over implicit-TLS POP3
mail-enum mail.example.com --port 995

# SMTP banner, extensions, STARTTLS and certificate
mail-enum mail.example.com --protocol smtp --port 25

# Verify one credential pair over IMAPS
mail-enum mail.example.com --protocol imap --port 993 -u alice -p 'Passw0rd!'

# SMTP username enumeration via RCPT TO, throttled to 2 requests/s
mail-enum mail.example.com --protocol smtp --user-enum users.txt --user-enum-method rcpt --mail-domain example.com --rate-limit 2

# Open-relay test (never sends a message)
mail-enum mail.example.com --protocol smtp --open-relay-test

# JSON findings for a pipeline
mail-enum mail.example.com --protocol imap --port 993 --json > findings.json
```

Every flag, default, output field and exit code is in the [manual](https://imhasin.github.io/mail-enum/manual/).

## How it works

It grabs the banner and capabilities, upgrades to TLS (implicit or STARTTLS) and inspects the certificate, checks for STARTTLS injection, and parses the advertised SASL/AUTH mechanisms. Username enumeration, the SMTP open-relay test and multi-credential testing are opt-in and throttled, a single credential verify is always safe, and post-auth enumeration is read-only and bounded.

## Why it exists

These checks usually mean `nmap` scripts, `openssl s_client -starttls`, a one-off `nc` session and a careful manual credential check, because `hydra` and `medusa` default to a brute-force posture you don't always want. This puts them in one tool with a safe default posture. In the benchmark of 41 targets, mail-enum scores F1 1.000 against 0.618 for nmap's NSE scripts; the [full write-up](https://imhasin.github.io/mail-enum/benchmark/) states the scope of that result.

## Documentation

- [Manual](https://imhasin.github.io/mail-enum/manual/): usage examples and every flag.
- [How it works](https://imhasin.github.io/mail-enum/how-it-works/): what each phase checks, and the findings schema.
- [Benchmark](https://imhasin.github.io/mail-enum/benchmark/): the comparison against nmap.
- [Scope and limits](https://imhasin.github.io/mail-enum/scope/): roadmap and known limitations.
- [Development](https://imhasin.github.io/mail-enum/development/): running the test suites.

Sources are in [`docs/`](docs/).

## License

MIT - see [LICENSE](LICENSE).
