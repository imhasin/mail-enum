"""Full-depth-by-default behaviour for mail-enum.

mail-enum is a *network* tool that touches real mail servers, so "full by default"
means deepest passive ANALYSIS and COVERAGE, never more aggressive load on the
target. All intrusive / load-generating probes stay opt-in:

  - username enumeration (--user-enum, one connection per candidate)
  - multi-credential testing (--user-pass-list + --allow-bruteforce)
  - SMTP open-relay test (--open-relay-test)
  - fetching message headers out of a mailbox (--fetch-headers)

These tests pin the one depth-by-default knob that is safe to invert: post-auth
IMAP mailbox coverage. It only runs AFTER a successful login (an authenticated
session the operator controls, single connection), so enumerating every mailbox
by default adds no load against an unauthenticated target. --max-mailboxes now
only dials coverage back, and an internal hard ceiling preserves crash-safety
against a hostile/huge server.
"""

from mail_enum.common import Reporter
from mail_enum.scanner import imap_scan, imap_post_auth, IMAP_MAILBOX_HARD_CEILING

from fake_servers import imap_basic_handler


MANY = {f"Folder{i:03d}": {"MESSAGES": 1, "UNSEEN": 0, "RECENT": 0} for i in range(120)}
MANY["INBOX"] = {"MESSAGES": 3, "UNSEEN": 1, "RECENT": 0}


def _scan(server, **kw):
    reporter = Reporter()
    return imap_scan("127.0.0.1", server.port, tls_mode="starttls", insecure_tls=True,
                     creds=[("alice", "Summer2024!")], reporter=reporter, **kw)


def test_default_enumerates_all_mailboxes(start_server):
    server = start_server(imap_basic_handler(users={"alice": "Summer2024!"}, mailboxes=MANY))
    summary = _scan(server)  # no max_mailboxes -> default is "all"
    assert len(summary["mailboxes"]) == len(MANY)


def test_max_mailboxes_narrows(start_server):
    server = start_server(imap_basic_handler(users={"alice": "Summer2024!"}, mailboxes=MANY))
    summary = _scan(server, max_mailboxes=5)
    assert len(summary["mailboxes"]) == 5


def test_hard_ceiling_bounds_a_hostile_server():
    """Even asked for 'all', imap_post_auth never issues more STATUS commands than
    the hard ceiling, so a server advertising a pathological number of mailboxes
    can't drive unbounded work."""

    class _Resp:
        ok = True
        untagged = [f'* LIST (\\HasNoChildren) "/" "Box{i}"' for i in range(IMAP_MAILBOX_HARD_CEILING + 50)]

    class _StatusResp:
        untagged = []

    class _FakeClient:
        def list_(self, *_):
            return _Resp()

        def status(self, name):
            return _StatusResp()

    res = imap_post_auth(Reporter(), "t:0", _FakeClient(), max_mailboxes=None)
    assert len(res) == IMAP_MAILBOX_HARD_CEILING


if __name__ == "__main__":
    print("run via pytest")
