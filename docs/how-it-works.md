# How it works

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
   completes) - see the [flag table](manual.md#flags-at-a-glance).
3. **STARTTLS injection check.** Any bytes buffered on the plaintext socket in the instant
   before the TLS handshake begins are discarded, never carried into the TLS session, and
   flagged as a `starttls-injection-suspected` finding - the client-side analogue of the
   STARTTLS command/response-injection bug class (CVE-2011-0411 and related). Checked on
   every protocol, including SMTP and ManageSieve.
4. **SASL/AUTH mechanisms** parsed out of the capability/EHLO list; flags
   `cleartext-auth-possible` when mechanisms (or POP3 `USER`/`PASS`, IMAP `LOGIN` without
   `LOGINDISABLED`, or SMTP `AUTH`) are available with no TLS active.
   When `NTLM` is among them (default on; `--no-ntlm-info` opts out), one credential-free
   NTLM Type-1 negotiate is sent on a dedicated connection and the Type-2 challenge is parsed
   for the Active Directory identity it leaks - NetBIOS/DNS domain, computer FQDN, Windows
   build (`ntlm-info`). A Type-3 is never sent, so nothing authenticates; the Type-2 is parsed
   as hostile input (every offset/length bounds-checked against the buffer).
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

