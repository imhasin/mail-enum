# Development


```bash
pip install -e '.[test]'
make test               # unit, detection-corpus, golden and adversarial suites (no network)
make coverage           # same, with the branch-coverage gate (80%)
make test-adversarial   # only the hostile-input suite
make golden             # regenerate golden transcripts after an intended output change
make services-deps services-up test-integration services-down   # real Dovecot + Postfix (sudo)
```

| Suite | What it covers |
|---|---|
| `test_detection_corpus.py` | A labelled table of 18 positive and negative servers: each finding must or must not appear, at the asserted severity |
| `test_golden_transcripts.py` | Real Dovecot 2.3 and Postfix 3.8 session transcripts replayed and compared with the expected findings JSON |
| `test_adversarial_inputs.py`, `test_hostile.py` | Hostile servers (endless lines, huge literals, STARTTLS injection, broken certs) and hostile local input (FIFOs, `/dev/zero`, oversized lists) |
| `test_integration_daemons.py` | Runs against live daemons in 14 configured profiles. It's skipped unless `MAIL_ENUM_PROFILES` is set, and CI runs it on every push |

CI runs on Python 3.9 to 3.13 and enforces the coverage gate. A separate job installs
Dovecot and Postfix and runs the integration suite.

