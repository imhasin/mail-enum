# Benchmark methodology

## What is measured

For every target the tool's output is reduced to seven yes/no facts, and each fact is
scored against ground truth:

| Fact | Meaning |
|---|---|
| `tls` | TLS is reachable (implicit TLS, or STARTTLS/STLS offered) |
| `cert_untrusted` | the presented certificate fails verification (self-signed, expired, wrong name) |
| `cert_expired` | the certificate is past `notAfter` |
| `cleartext_auth` | a credential can be sent before TLS (SASL PLAIN/LOGIN or POP3 `USER`/`PASS` with no TLS) |
| `user_enum` | the server answers differently for existing and non-existing users |
| `open_relay` | the server accepts `RCPT TO` for an external domain from an outside client |
| `starttls_injection` | plaintext bytes buffered before the TLS handshake are accepted after it |

Per tool: precision, recall, F1 and false-positive rate over all (target, fact) pairs,
plus a per-fact breakdown. Wall-clock runtime, median seconds per target and targets per
minute are recorded too.

## Corpus (v1)

**Real daemons (36 targets)**, set up by `benchmark/services.py`:

- Dovecot 2.3: 6 profiles (`d-hardened`, `d-plainauth`, `d-notls`, `d-selfsigned`,
  `d-expired`, `d-mismatch`). Each exposes IMAP, POP3 and ManageSieve on plaintext with
  STARTTLS, plus IMAPS and POP3S when TLS is enabled. They listen on 127.0.0.2 so that
  Dovecot doesn't treat the client (127.0.0.1) as a local, already-secure peer.
- Postfix 3.8 `smtpd`: 8 profiles (`s-hardened`, `s-vrfy`, `s-rcpt-leak`, `s-open-relay`,
  `s-notls-auth`, `s-selfsigned`, `s-expired`, `s-smtps`). The open relay is a real
  Postfix relay that comes from `mynetworks=127.0.0.0/8`. Mail is never delivered:
  `local_transport=discard`, and relay probes stop at `RCPT TO`.
- A private CA and leaf certificates are generated for every run. The valid leaf is
  trusted through `SSL_CERT_FILE`. The self-signed, expired and wrong-name leaves are not.
- Ground truth comes from how each profile is configured (`dovecot_targets` and
  `postfix_targets` in `services.py`), not from any tool's output.

**Scripted targets (5)**, from `tests/fake_servers.py`. These cover behaviour that a
stock daemon won't produce on demand: POP3 and IMAP user-enumeration oracles, and
STARTTLS response injection on POP3, IMAP and SMTP. Only the fact a target was built for
is scored on it.

The lab credentials (`alice` / `bob`) are throwaway accounts that exist only inside the
generated configs.

## Baselines

| Baseline | How it's run | Notes |
|---|---|---|
| nmap 7.94 NSE | `-sV` plus `imap-capabilities`/`pop3-capabilities`/`smtp-commands`, `ssl-cert`, `smtp-enum-users`, `smtp-open-relay` | Its output is read generously: the facts a human would infer from the capability list count as found. NSE has no ManageSieve script and no STARTTLS-injection check, so those facts score as misses. That reflects a coverage gap, not a parsing problem. |

These baselines were considered and not run:

- **smtp-user-enum** (pentestmonkey): SMTP-only, and it adds nothing that nmap's
  `smtp-enum-users` doesn't already cover. It isn't packaged in this environment.
- **testssl.sh**: certificate and TLS only, so it overlaps the `ssl-cert` comparison and
  adds no mail-specific facts.
- **Metasploit `auxiliary/scanner/*`**: too heavy to install in CI. Left out.

## Reproducing

```bash
make services-deps        # Debian/Ubuntu: dovecot + postfix + a 'mailbench' system user
make benchmark            # sudo: starts the profiles, then writes benchmark/results/latest.{json,md}
make services-down
```

Python 3.9 or newer is needed, plus nmap on `PATH` for the baseline. If nmap is missing,
the run records it as "not run" with the reason instead of dropping it. Each tool gets a
300 s timeout per target.

## Limitations

- The corpus is small (41 targets) and loopback only. It measures detection logic, not
  network behaviour such as latency, packet loss or middleboxes.
- Only one version each of Dovecot and Postfix. Exchange, Courier, Exim and Zimbra aren't
  covered.
- The user-enumeration and STARTTLS-injection positives on POP3 and IMAP come from scripted
  servers. They're faithful to the protocol, but they aren't production code.
- The nmap reading is a heuristic. A stricter reading would only lower its scores.
