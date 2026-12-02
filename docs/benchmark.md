# Benchmark

There are 41 targets: 36 real Dovecot/Postfix listeners, each configured with known
weaknesses, plus 5 scripted hostile servers. Each target is scored on seven facts
against ground truth that comes from the configs, not from either tool. The full method
is in [`benchmark/METHODOLOGY.md`](https://github.com/imhasin/mail-enum/blob/main/benchmark/METHODOLOGY.md).
Reproduce it with `make benchmark`.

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


The raw results are in [`benchmark/results/latest.md`](https://github.com/imhasin/mail-enum/blob/main/benchmark/results/latest.md) and [`latest.json`](https://github.com/imhasin/mail-enum/blob/main/benchmark/results/latest.json). The runner is [`benchmark/run_benchmark.py`](https://github.com/imhasin/mail-enum/blob/main/benchmark/run_benchmark.py).
