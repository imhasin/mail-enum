"""
mail-enum benchmark: real Dovecot/Postfix profiles with planted weaknesses
(benchmark/services.py) plus a few scripted hostile servers, scored against
ground truth for mail-enum and nmap's NSE mail scripts.

    sudo python benchmark/services.py up --workdir /tmp/mail-enum-bench
    python benchmark/run_benchmark.py --profiles /tmp/mail-enum-bench/profiles.json

Writes benchmark/results/latest.{json,md}. A baseline whose binary is missing
is reported as "not run" with the reason, never dropped.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET  # parses nmap's own -oX output for a loopback scan, not untrusted XML
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path.insert(0, str(REPO / "tests"))

FACTS = ("tls", "cert_untrusted", "cert_expired", "cleartext_auth", "user_enum", "open_relay", "starttls_injection")
CANDIDATE_USERS = ["alice", "bob", "zed", "admin", "carol"]
TOOL_TIMEOUT = 300


class ToolError(RuntimeError):
    pass


def _run(argv, env=None, timeout=TOOL_TIMEOUT) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(argv, shell=False, capture_output=True, text=True, timeout=timeout, env=env, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ToolError(str(exc)) from exc


# ----------------------------------------------------------------- mail-enum
def run_mail_enum(t: dict, ctx: dict) -> dict:
    env = dict(os.environ, SSL_CERT_FILE=ctx["ca_file"]) if ctx.get("ca_file") else dict(os.environ)
    base = [sys.executable, "-m", "mail_enum.cli", t["host"], "--protocol", t["protocol"], "--port", str(t["port"]),
            "--tls", t["tls_mode"] if t["tls_mode"] in ("implicit", "starttls") else "none",
            "--json", "--insecure-tls", "--timeout", "5", "--connect-timeout", "3",
            "--user-enum", ctx["userlist"]]
    runs = []
    if t["protocol"] == "smtp":
        extra = ["--mail-domain", ctx["mail_domain"], "--open-relay-test", "--relay-test-to", ctx["relay_probe_to"]]
        # both documented SMTP enumeration methods, as nmap's smtp-enum-users tries several
        runs = [base + extra + ["--user-enum-method", "vrfy"], base + ["--mail-domain", ctx["mail_domain"], "--user-enum-method", "rcpt"]]
    else:
        runs = [base]
    findings = []
    for argv in runs:
        proc = _run(argv, env=env)
        try:
            findings += json.loads(proc.stdout).get("findings", [])
        except ValueError as exc:
            raise ToolError(f"mail-enum exit {proc.returncode}: {proc.stderr[-300:]}") from exc
    types = {f["finding_type"] for f in findings}
    tls_ev = [f["evidence"] for f in findings if f["finding_type"] == "tls-info" and isinstance(f.get("evidence"), dict)]
    return {
        "tls": bool(tls_ev),
        "cert_untrusted": any(e.get("verified") is False for e in tls_ev),
        "cert_expired": any(((e.get("cert") or {}).get("days_until_expiry") or 0) < 0 for e in tls_ev),
        "cleartext_auth": bool(types & {"cleartext-auth-possible", "auth-before-starttls"}),
        "user_enum": "user-enum" in types,
        "open_relay": "open-relay" in types,
        "starttls_injection": "starttls-injection-suspected" in types,
    }


# ---------------------------------------------------------------------- nmap
NMAP_SCRIPTS = {
    "smtp": "smtp-commands,smtp-open-relay,smtp-enum-users,ssl-cert",
    "imap": "imap-capabilities,ssl-cert",
    "pop3": "pop3-capabilities,ssl-cert",
    "sieve": "ssl-cert",  # NSE has no ManageSieve script
}


def run_nmap(binary: str, t: dict, ctx: dict) -> dict:
    args = (f"userdb={ctx['userlist']},smtp-open-relay.to={ctx['relay_probe_to']},"
            f"smtp-open-relay.from=probe@bench-source.invalid,smtp-enum-users.domain={ctx['mail_domain']}")
    argv = [binary, "-Pn", "-n", "-sV", "-p", str(t["port"]), "--script", NMAP_SCRIPTS[t["protocol"]],
            "--script-args", args, "-oX", "-", t["host"]]
    proc = _run(argv)
    try:
        root = ET.fromstring(proc.stdout)
    except ET.ParseError as exc:
        raise ToolError(f"nmap output unparsable: {proc.stderr[-300:]}") from exc
    scripts = {s.get("id"): s.get("output", "") for s in root.iter("script")}
    caps = (scripts.get("imap-capabilities", "") + " " + scripts.get("pop3-capabilities", "") + " "
            + scripts.get("smtp-commands", "")).upper()
    cert = scripts.get("ssl-cert", "")
    subject = re.search(r"Subject: (.*)", cert)
    issuer = re.search(r"Issuer: (.*)", cert)
    not_after = re.search(r"Not valid after:\s+(\S+)", cert)
    expired = False
    if not_after:
        try:
            expired = dt.datetime.fromisoformat(not_after.group(1)) < dt.datetime.now()
        except ValueError:
            expired = False
    self_signed = bool(subject and issuer and subject.group(1).strip() == issuer.group(1).strip())
    # Generous reading of nmap's capability output, i.e. what a human would conclude
    if t["protocol"] == "imap":
        cleartext = "LOGINDISABLED" not in caps and bool(re.search(r"AUTH=(PLAIN|LOGIN)", caps)) and t["tls_mode"] != "implicit"
    elif t["protocol"] == "pop3":
        cleartext = t["tls_mode"] != "implicit" and ("USER" in caps.split() or "SASL PLAIN" in caps or "PLAIN" in caps.split())
    elif t["protocol"] == "smtp":
        cleartext = t["tls_mode"] != "implicit" and bool(re.search(r"\bAUTH\b", caps))
    else:
        cleartext = False
    enum_out = scripts.get("smtp-enum-users", "")
    return {
        "tls": bool(cert) or "STARTTLS" in caps or "STLS" in caps.split(),
        "cert_untrusted": bool(cert) and (self_signed or expired),
        "cert_expired": expired,
        "cleartext_auth": cleartext,
        "user_enum": bool(enum_out) and not re.search(r"(?i)couldn't find|failed|not.*vulnerable|error", enum_out),
        "open_relay": "Server is an open relay" in scripts.get("smtp-open-relay", ""),
        "starttls_injection": False,  # no NSE script for this
    }


# ------------------------------------------------------------ scripted targets
def scripted_targets():
    """Hostile/leaky behaviours real daemons won't reproduce on demand. Only the
    fact each one was built for is scored."""
    import fake_servers as fs  # noqa: E402  (tests/ on sys.path)

    return [
        ("x-pop3-userenum", "pop3", "none", fs.pop3_userenum_leaky_handler, {"user_enum": True}),
        ("x-imap-userenum", "imap", "none", fs.imap_userenum_leaky_handler, {"user_enum": True}),
        ("x-pop3-stls-injection", "pop3", "starttls", fs.pop3_stls_injection_handler, {"starttls_injection": True}),
        ("x-imap-starttls-injection", "imap", "starttls", fs.imap_starttls_injection_handler, {"starttls_injection": True}),
        ("x-smtp-starttls-injection", "smtp", "starttls", fs.smtp_starttls_injection_handler, {"starttls_injection": True}),
    ]


# ------------------------------------------------------------------- scoring
def prf(tp, fp, fn, tn):
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": round(p, 4), "recall": round(r, 4),
            "f1": round(2 * p * r / (p + r), 4) if p + r else 0.0, "fpr": round(fp / (fp + tn), 4) if fp + tn else 0.0}


def score(rows: list[tuple[dict, dict]]) -> dict:
    per_fact = {f: [0, 0, 0, 0] for f in FACTS}
    for truth, pred in rows:
        for fact, expected in truth.items():
            got = bool(pred.get(fact))
            c = per_fact[fact]
            if expected and got:
                c[0] += 1
            elif got:
                c[1] += 1
            elif expected:
                c[2] += 1
            else:
                c[3] += 1
    total = [sum(c[i] for c in per_fact.values()) for i in range(4)]
    return {"overall": prf(*total), "per_fact": {f: prf(*c) for f, c in per_fact.items()}}


# ---------------------------------------------------------------------- main
def main() -> int:
    ap = argparse.ArgumentParser(description="Run the mail-enum benchmark")
    ap.add_argument("--profiles", default="/tmp/mail-enum-bench/profiles.json")
    ap.add_argument("--tools", default="mail-enum,nmap")
    ap.add_argument("--nmap", default=shutil.which("nmap"))
    ap.add_argument("--no-scripted", action="store_true", help="real daemons only")
    ap.add_argument("--out", default=str(HERE / "results"))
    a = ap.parse_args()

    manifest = json.loads(Path(a.profiles).read_text(encoding="utf-8"))
    tmp = tempfile.mkdtemp(prefix="mail-enum-bench-")
    userlist = os.path.join(tmp, "users.txt")
    Path(userlist).write_text("\n".join(CANDIDATE_USERS) + "\n", encoding="utf-8")
    ctx = {"ca_file": manifest["ca_file"], "relay_probe_to": manifest["relay_probe_to"],
           "mail_domain": manifest["mail_domain"], "userlist": userlist}

    runners = {"mail-enum": (run_mail_enum, "")}
    runners["nmap"] = ((lambda t, c: run_nmap(a.nmap, t, c)), "") if a.nmap else (None, "nmap not on PATH")

    from fake_servers import ScriptedServer  # noqa: E402

    results = {"targets_real": len(manifest["targets"]),
               "host": {"python": platform.python_version(), "platform": platform.platform(), "cpus": os.cpu_count()},
               "tools": {}}
    for name in [x.strip() for x in a.tools.split(",") if x.strip()]:
        fn, reason = runners[name]
        if fn is None:
            results["tools"][name] = {"status": "not run", "reason": reason}
            print(f"[skip] {name}: {reason}")
            continue
        rows, per_target, timings, errors = [], [], [], 0
        t0 = time.perf_counter()
        for t in manifest["targets"]:
            s = time.perf_counter()
            try:
                pred = fn(t, ctx)
            except ToolError as exc:
                errors += 1
                print(f"  {name} error on {t['profile']}/{t['protocol']}:{t['port']}: {exc}", file=sys.stderr)
                pred = {}
            timings.append(time.perf_counter() - s)
            rows.append((t["facts"], pred))
            per_target.append({"target": f"{t['profile']}/{t['protocol']}:{t['port']}", "truth": t["facts"], "pred": pred,
                               "seconds": round(timings[-1], 2)})
        if not a.no_scripted:
            for label, proto, mode, factory, facts in scripted_targets():
                srv = ScriptedServer(factory())
                t = {"host": "127.0.0.1", "port": srv.port, "protocol": proto, "tls_mode": mode, "profile": label}
                s = time.perf_counter()
                try:
                    pred = fn(t, dict(ctx, ca_file=None))
                except ToolError as exc:
                    errors += 1
                    print(f"  {name} error on {label}: {exc}", file=sys.stderr)
                    pred = {}
                finally:
                    srv.stop()
                timings.append(time.perf_counter() - s)
                rows.append((facts, pred))
                per_target.append({"target": label, "truth": facts, "pred": pred, "seconds": round(timings[-1], 2)})
        wall = time.perf_counter() - t0
        sc = score(rows)
        sc.update({"status": "ok", "targets": len(rows), "errors": errors, "runtime_seconds": round(wall, 1),
                   "median_seconds_per_target": round(statistics.median(timings), 2),
                   "targets_per_minute": round(len(rows) / wall * 60, 1), "per_target": per_target})
        results["tools"][name] = sc
        o = sc["overall"]
        print(f"[done] {name}: P={o['precision']} R={o['recall']} F1={o['f1']} FPR={o['fpr']} {wall:.0f}s")

    shutil.rmtree(tmp, ignore_errors=True)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "latest.json").write_text(json.dumps(results, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    (out / "latest.md").write_text(render(results), encoding="utf-8")
    print(f"wrote {out / 'latest.md'}")
    return 0


def render(r: dict) -> str:
    ok = {k: v for k, v in r["tools"].items() if v.get("status") == "ok"}
    lines = ["| Tool | Precision | Recall | F1 | FPR | Runtime (s) | Median s/target |", "|---|---|---|---|---|---|---|"]
    for name, v in r["tools"].items():
        if v.get("status") != "ok":
            lines.append(f"| {name} | not run: {v['reason']} | | | | | |")
            continue
        o = v["overall"]
        lines.append(f"| {name} | {o['precision']:.3f} | {o['recall']:.3f} | {o['f1']:.3f} | {o['fpr']:.3f} | "
                     f"{v['runtime_seconds']} | {v['median_seconds_per_target']} |")
    lines += ["", "Per check (recall / FPR):", "", "| Check | " + " | ".join(ok) + " |", "|---|" + "---|" * len(ok)]
    for fact in FACTS:
        cells = []
        for v in ok.values():
            m = v["per_fact"][fact]
            cells.append("-" if m["tp"] + m["fn"] + m["fp"] + m["tn"] == 0 else f"{m['recall']:.2f} / {m['fpr']:.2f}")
        lines.append(f"| {fact} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.exit(main())
