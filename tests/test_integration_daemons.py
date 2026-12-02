"""
End-to-end against real Dovecot + Postfix (benchmark/services.py). Skipped
unless MAIL_ENUM_PROFILES points at the profiles.json that `services.py up`
wrote - CI sets it; locally:

    sudo python benchmark/services.py up --workdir /tmp/mail-enum-bench
    MAIL_ENUM_PROFILES=/tmp/mail-enum-bench/profiles.json pytest -m integration
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.integration

PROFILES = os.environ.get("MAIL_ENUM_PROFILES")
if not PROFILES or not Path(PROFILES).is_file():
    pytest.skip("MAIL_ENUM_PROFILES not set; real mail daemons not running", allow_module_level=True)

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "benchmark"))
from run_benchmark import CANDIDATE_USERS, run_mail_enum  # noqa: E402

MANIFEST = json.loads(Path(PROFILES).read_text(encoding="utf-8"))
# user-enum against Dovecot triggers its auth-failure penalty (seconds per probe);
# the benchmark measures that, the per-commit test run skips it for speed
FAST_TARGETS = [t for t in MANIFEST["targets"] if t["backend"] == "postfix" or not t["facts"]["user_enum"]]


@pytest.fixture(scope="module")
def ctx(tmp_path_factory):
    users = tmp_path_factory.mktemp("bench") / "users.txt"
    users.write_text("\n".join(CANDIDATE_USERS) + "\n")
    return {"ca_file": MANIFEST["ca_file"], "relay_probe_to": MANIFEST["relay_probe_to"],
            "mail_domain": MANIFEST["mail_domain"], "userlist": str(users)}


@pytest.mark.parametrize("target", FAST_TARGETS, ids=lambda t: f"{t['profile']}-{t['protocol']}-{t['port']}")
def test_findings_match_planted_ground_truth(target, ctx):
    pred = run_mail_enum(target, ctx)
    truth = target["facts"]
    mismatches = {k: (v, pred.get(k)) for k, v in truth.items() if bool(pred.get(k)) != v}
    assert not mismatches, mismatches


def _cli(*args, env=None):
    return subprocess.run([sys.executable, "-m", "mail_enum.cli", *args], capture_output=True, text=True,
                          timeout=120, env=env, check=False)


def _target(profile, protocol, mode):
    return next(t for t in MANIFEST["targets"] if t["profile"] == profile and t["protocol"] == protocol and t["tls_mode"] == mode)


@pytest.mark.parametrize("protocol,mode", [("imap", "implicit"), ("pop3", "implicit"), ("sieve", "starttls")])
def test_credential_verify_against_dovecot(protocol, mode):
    t = _target("d-hardened", protocol, mode)
    env = dict(os.environ, SSL_CERT_FILE=MANIFEST["ca_file"], MAIL_ENUM_PASSWORD="Winter2026!")
    good = _cli(t["host"], "--protocol", protocol, "--port", str(t["port"]), "--tls", mode, "--json", "-u", "alice", env=env)
    types = {f["finding_type"] for f in json.loads(good.stdout)["findings"]}
    assert "credential-verified" in types
    env["MAIL_ENUM_PASSWORD"] = "wrong-password"
    bad = _cli(t["host"], "--protocol", protocol, "--port", str(t["port"]), "--tls", mode, "--json", "-u", "alice", env=env)
    assert "credential-verified" not in {f["finding_type"] for f in json.loads(bad.stdout)["findings"]}


def test_smtp_auth_after_starttls_against_postfix_with_dovecot_sasl():
    t = _target("s-hardened", "smtp", "starttls")
    env = dict(os.environ, SSL_CERT_FILE=MANIFEST["ca_file"], MAIL_ENUM_PASSWORD="Winter2026!")
    r = _cli(t["host"], "--protocol", "smtp", "--port", str(t["port"]), "--tls", "starttls", "--json", "-u", "alice", env=env)
    types = {f["finding_type"] for f in json.loads(r.stdout)["findings"]}
    assert "credential-verified" in types
    assert "cleartext-auth-possible" not in types and "auth-before-starttls" not in types


def test_unverified_cert_withholds_probes_without_insecure_flag():
    t = _target("d-selfsigned", "imap", "implicit")
    r = _cli(t["host"], "--protocol", "imap", "--port", str(t["port"]), "--tls", "implicit", "--json", "-u", "alice",
             env=dict(os.environ, MAIL_ENUM_PASSWORD="Winter2026!"))
    types = {f["finding_type"] for f in json.loads(r.stdout)["findings"]}
    assert "credentials-withheld-unverified-tls" in types
    assert "credential-verified" not in types
