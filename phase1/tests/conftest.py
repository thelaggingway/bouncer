"""A throwaway desk: box key, keys (fake values only), projects, grants and tokens, built with deskctl."""
import base64
import contextlib
import io
import re
import sqlite3
import sys

import pytest

from bouncer_mitm import deskctl

FAKE = {
    "GH_TOKEN": "ghp_FAKE-githubTOKE-not-a-real-token",
    "BILLING_API_KEY": "FAKEbillingHOSTkey000000000002",  # no sk_live_ prefix: the placeholder adds it
    "TRAINING_API_KEY": "trn-FAKEtrainingKEY0000000000003",
    "SEARCH_API_KEY": "sk_FAKEsearchKEY000000000004",
    "NOTES_API_TOKEN": "nts_FAKEnotesTOKEN0000000005",
    "CANARY_TOKEN": "ghp_FAKE-canaryTOKE-not-a-real-token",
}
KEYS = [  # name, hosts, extra args
    ("GH_TOKEN", "api.github.com,github.com,uploads.github.com", []),
    ("BILLING_API_KEY", "api.billing.test", ["--prefix", "sk_live_"]),
    ("TRAINING_API_KEY", "api.training.test", ["--prefix", "trn-"]),
    ("SEARCH_API_KEY", "*.search.test", []),
    ("NOTES_API_TOKEN", "api.notes.test", []),
    ("CANARY_TOKEN", "canary.github.com", ["--canary"]),
]


def run(*argv, stdin=""):
    out = io.StringIO()
    old = sys.stdin
    sys.stdin = io.StringIO(stdin)
    try:
        with contextlib.redirect_stdout(out):
            deskctl.main(list(argv))
    finally:
        sys.stdin = old
    return out.getvalue()


def basic(user, pw):
    return "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()


class Desk:
    def __init__(self, root):
        self.shared, self.cred = root / "shared", root / "cred"
        self.cred.mkdir()

    def mint(self, project="project-a", box="box-1", ttl="24h"):
        out = run("token", "mint", "--project", project, "--box", box, "--ttl", ttl)
        token = re.search(r"GW_TOKEN=(\S+)", out)[1]
        return token, re.search(r"# token (t_\w+)", out)[1], out

    def events(self):
        con = sqlite3.connect(self.shared / "events.db")
        con.row_factory = sqlite3.Row
        try:
            return [dict(r) for r in con.execute("SELECT * FROM events ORDER BY ts")]
        finally:
            con.close()


@pytest.fixture
def desk(tmp_path, monkeypatch):
    d = Desk(tmp_path)
    monkeypatch.setenv("BOUNCER_SHARED", str(d.shared))
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(d.cred))
    run("init")
    run("box-key", "init", "--key", str(d.cred / "box.key"))
    for name, hosts, extra in KEYS:
        run("key", "set", name, "--hosts", hosts, *extra, stdin=FAKE[name] + "\n")
    run("project", "add", "project-a")
    run("project", "add", "other")
    run("grant", "project-a", "GH_TOKEN", "BILLING_API_KEY", "TRAINING_API_KEY", "SEARCH_API_KEY", "CANARY_TOKEN")
    run("grant", "other", "NOTES_API_TOKEN")
    return d
