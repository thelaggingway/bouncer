"""Pure functions: conventions shared with the Go phase, matching, CA, deskctl."""
import os
import re
import sqlite3
import stat

import pytest
from cryptography import x509

from bouncer_mitm import ca, common
from bouncer_mitm.addon import Key, State, parse_basic

from conftest import FAKE, basic, run


def test_placeholder_formats():
    assert common.make_placeholder("GH_TOKEN") == "gw_ph_GH_TOKEN"
    assert common.make_placeholder("BILLING_API_KEY", "sk_live_") == "sk_live_gwph_BILLING_API_KEY"
    assert common.make_placeholder("TRAINING_API_KEY", "trn-") == "trn-gwph_TRAINING_API_KEY"
    for ph in ("gw_ph_GH_TOKEN", "sk_live_gwph_BILLING_API_KEY", "trn-gwph_TRAINING_API_KEY"):
        (m,) = common.STRAY_RE.findall(f"x {ph} y")
        assert common.marker_name(m) == ph.rsplit("ph_", 1)[1]
    assert not common.STRAY_RE.search("gw_ph_lowercase")


def test_tokens():
    t = common.new_token()
    assert re.fullmatch(r"gwt1_[A-Za-z0-9_-]{43}", t)
    assert common.token_sha(t) == common.token_sha(t) and len(common.token_sha(t)) == 64
    assert common.token_eq(common.token_sha(t), common.token_sha(t))
    assert not common.token_eq(common.token_sha(t), common.token_sha(common.new_token()))


def test_host_matches_keeps_wildcard_semantics():
    assert common.host_matches("search.test", ["*.search.test"])
    assert common.host_matches("a.b.search.test", ["*.search.test"])
    assert not common.host_matches("evilsearch.test", ["*.search.test"])
    assert common.host_matches("API.GitHub.com.", ["api.github.com"])


@pytest.mark.parametrize("host,ok", [
    ("api.github.com:443", True), ("API.GITHUB.COM:443", True), ("sub.search.test:443", True),
    ("search.test:443", True), ("a.b.search.test:8443", True),
    ("evilgithub.com:443", False), ("api.github.com.evil.net:443", False), ("xapi.github.com:443", False),
    ("evilsearch.test:443", False), ("search.test.evil.net:443", False), ("api.github.com", False),
    ("evil.net:443/api.github.com:443", False),
])
def test_allow_hosts_regexes(host, ok):
    # Matched exactly like mitmproxy/addons/next_layer.py does: re.search(rex, "host:port", IGNORECASE).
    keys = [Key("GH_TOKEN", "p1", "r1", ("api.github.com",)), Key("TF", "p2", "r2", ("*.search.test",))]
    rexes = State(keys).allow_hosts()
    assert any(re.search(r, host, re.IGNORECASE) for r in rexes) is ok


def test_allow_hosts_never_empty():
    # An empty list would make mitmproxy intercept everything.
    assert State().allow_hosts() == ["(?!)"]
    assert not re.search("(?!)", "api.github.com:443")


def test_parse_basic():
    assert parse_basic(basic("p", "gwt1_x:y")) == ("p", "gwt1_x:y")
    assert parse_basic("Bearer x") is None
    assert parse_basic("Basic !!!") is None
    assert parse_basic(None) is None


def test_ca_is_name_constrained(tmp_path):
    cert = ca.write_ca(tmp_path, ["api.github.com", "*.search.test", "github.com"])
    ext = cert.extensions
    bc = ext.get_extension_for_class(x509.BasicConstraints)
    assert bc.critical and bc.value.ca and bc.value.path_length == 0
    ku = ext.get_extension_for_class(x509.KeyUsage)
    assert ku.critical and ku.value.key_cert_sign and ku.value.crl_sign
    nc = ext.get_extension_for_class(x509.NameConstraints)
    assert nc.critical
    assert sorted(n.value for n in nc.value.permitted_subtrees) == ["api.github.com", "github.com", "search.test"]
    ext.get_extension_for_class(x509.SubjectKeyIdentifier)
    days = (cert.not_valid_after_utc - cert.not_valid_before_utc).days
    assert 364 <= days <= 366
    both = tmp_path / "mitmproxy-ca.pem"
    assert stat.S_IMODE(os.stat(both).st_mode) == 0o600
    assert b"PRIVATE KEY" in both.read_bytes() and b"CERTIFICATE" in both.read_bytes()
    assert b"PRIVATE KEY" not in (tmp_path / "mitmproxy-ca-cert.pem").read_bytes()


def test_deskctl_never_stores_or_prints_values(desk):
    out = run("key", "set", "EXA_API_KEY", "--hosts", "api.exa.ai", stdin="exa_FAKEvalue000000009\n")
    assert "exa_FAKEvalue000000009" not in out and "…0009" in out
    raw = (desk.shared / "desk.db").read_bytes()
    assert not any(v.encode() in raw for v in FAKE.values())
    _, tid, out = desk.mint()
    assert "export GH_TOKEN=gw_ph_GH_TOKEN" in out
    assert "export BILLING_API_KEY=sk_live_gwph_BILLING_API_KEY" in out
    assert "CANARY_TOKEN" not in out and "NOTES_API_TOKEN" not in out
    assert re.search(r"HTTPS_PROXY=https://project-a:gwt1_[\w-]+@proxy\.example\.com:8443", out)
    assert tid in run("token", "list") and "live" in run("token", "list")
    run("token", "revoke", tid)
    assert "revoked" in run("token", "list")


def test_ca_from_db(desk, tmp_path):
    run("ca", "init", "--out", str(tmp_path / "ca"), "--from-db")
    cert = x509.load_pem_x509_certificate((tmp_path / "ca" / "mitmproxy-ca-cert.pem").read_bytes())
    names = {n.value for n in cert.extensions.get_extension_for_class(x509.NameConstraints).value.permitted_subtrees}
    assert {"api.github.com", "search.test", "api.billing.test"} <= names


def test_loads_panel_created_db(tmp_path):
    # A desk.db created by the old panel has none of the new tables or the canary column.
    db = tmp_path / "desk.db"
    con = sqlite3.connect(db)
    con.executescript("""
        CREATE TABLE keys(name TEXT PRIMARY KEY, placeholder TEXT UNIQUE NOT NULL, sealed BLOB NOT NULL,
          hosts TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, last4 TEXT NOT NULL,
          created REAL NOT NULL, updated REAL NOT NULL, pending INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE hosts(host TEXT PRIMARY KEY, note TEXT, added REAL NOT NULL);
        CREATE TABLE settings(k TEXT PRIMARY KEY, v TEXT NOT NULL);
        INSERT INTO keys VALUES('GH_TOKEN','ghp_legacyRANDOM',x'00','["api.github.com"]',1,'0001',0,0,0);
        INSERT INTO settings VALUES('mode','open');
    """)
    con.close()
    st = State.load(str(db), lambda b: "ghp_FAKE--not-a-real-token")
    assert [k.name for k in st.keys] == ["GH_TOKEN"] and st.mode == "open" and not st.tokens
    # And init_desk upgrades it in place without losing anything.
    con = common.connect(str(db))
    common.init_desk(con)
    common.init_desk(con)
    assert {"canary", "pending"} <= common.columns(con, "keys")
    assert con.execute("SELECT placeholder FROM keys").fetchone()[0] == "ghp_legacyRANDOM"
