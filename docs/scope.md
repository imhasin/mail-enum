# Scope and limits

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
- One target per run; no CIDR/target-list sweep yet (see above).

