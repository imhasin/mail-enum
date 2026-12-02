# mail-enum

A standalone mail-service enumeration tool for POP3, IMAP, SMTP and ManageSieve. It does the banner, TLS, authentication and post-auth checks that an assessment of a mail stack otherwise needs several tools for, and it emits the same finding schema as the sibling `snmp-pentest-tool` and `sharesift`.

**Docs: https://imhasin.github.io/mail-enum/** · [Changelog](CHANGELOG.md)

## Install

```bash
pipx install git+https://github.com/imhasin/mail-enum.git
```

Requires Python >= 3.9. `pipx upgrade mail-enum` picks up new commits, because the version is derived from git.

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
