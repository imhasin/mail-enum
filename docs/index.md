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

## Where to go next

- [Manual](manual.md): usage examples and every flag.
- [How it works](how-it-works.md): what each phase checks, and the findings schema.
- [Benchmark](benchmark.md): the 41-target comparison against nmap.
- [Scope and limits](scope.md): roadmap and known limitations.
- [Development](development.md): running the test suites.
- [Changelog](https://github.com/imhasin/mail-enum/blob/main/CHANGELOG.md): every release and what changed.
