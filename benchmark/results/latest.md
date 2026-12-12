| Tool | Precision | Recall | F1 | FPR | Runtime (s) | Median s/target |
|---|---|---|---|---|---|---|
| mail-enum | 1.000 | 1.000 | 1.000 | 0.000 | 233.7 | 0.33 |
| nmap | 0.850 | 0.486 | 0.618 | 0.032 | 1032.6 | 16.39 |

Per check (recall / FPR):

| Check | mail-enum | nmap |
|---|---|---|
| tls | 1.00 / 0.00 | 0.53 / 0.00 |
| cert_untrusted | 1.00 / 0.00 | 0.35 / 0.00 |
| cert_expired | 1.00 / 0.00 | 0.50 / 0.00 |
| cleartext_auth | 1.00 / 0.00 | 0.71 / 0.00 |
| user_enum | 1.00 / 0.00 | 0.50 / 0.18 |
| open_relay | 1.00 / 0.00 | 1.00 / 0.00 |
| starttls_injection | 1.00 / 0.00 | 0.00 / 0.00 |
