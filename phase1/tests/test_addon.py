"""The add-on driven through mitmproxy's test helpers (no sockets)."""
import base64
import json
import sqlite3
import time

import pytest
from mitmproxy import http
from mitmproxy.test import taddons, tflow, tutils

from bouncer_mitm.addon import Gateway

from conftest import FAKE, basic, run


@pytest.fixture
def gw(desk):
    fd = Gateway()
    with taddons.context(fd) as tctx:
        fd.running()
        yield fd, tctx, desk


def connect(fd, host, auth, client=None):
    f = tflow.tflow(client_conn=client, req=tutils.treq(method=b"CONNECT", host=host, port=443, path=b"",
                                                        authority=f"{host}:443".encode(), headers=http.Headers(), content=b""))
    if auth:
        f.request.headers["Proxy-Authorization"] = auth
    fd.http_connect(f)
    return f


def req(fd, conn, host, path="/", headers=(), content=b"", ctype=None, method=b"GET"):
    h = http.Headers([(k.encode(), v.encode()) for k, v in headers])
    if ctype:
        h["content-type"] = ctype
    f = tflow.tflow(client_conn=conn.client_conn, req=tutils.treq(
        method=method, scheme=b"https", host=host, port=443, path=path.encode(), headers=h, content=content))
    fd.request(f)
    return f


def respond(fd, f, content=b"", headers=()):
    f.response = tutils.tresp(headers=http.Headers([(k.encode(), v.encode()) for k, v in headers]), content=content)
    fd.response(f)
    return f.response


def login(fd, desk, project="project-a", host="api.github.com"):
    token, tid, _ = desk.mint(project)
    c = connect(fd, host, basic(project, token))
    assert c.response is None
    return c, token, tid


def kinds(desk):
    return [e["kind"] for e in desk.events()]


# --- proxy auth --------------------------------------------------------------------------------
def test_auth_accept_and_header_not_forwarded(gw):
    fd, _, desk = gw
    c, _, tid = login(fd, desk)
    assert "Proxy-Authorization" not in c.request.headers
    f = req(fd, c, "api.github.com", headers=[("Authorization", "token gw_ph_GH_TOKEN")])
    assert f.response is None and "Proxy-Authorization" not in f.request.headers
    respond(fd, f)
    assert desk.events()[-1]["token_id"] == tid and desk.events()[-1]["project"] == "project-a"


@pytest.mark.parametrize("case", ["missing", "garbage", "bad-token", "wrong-project", "revoked", "expired", "no-project"])
def test_auth_reject(gw, case):
    fd, _, desk = gw
    token, tid, _ = desk.mint("project-a")
    auth = basic("project-a", token)
    if case == "missing":
        auth = None
    elif case == "garbage":
        auth = "Basic !!!"
    elif case == "bad-token":
        auth = basic("project-a", "gwt1_" + "A" * 43)
    elif case == "wrong-project":
        auth = basic("other", token)
    elif case == "revoked":
        run("token", "revoke", tid)
    elif case == "expired":
        con = sqlite3.connect(desk.shared / "desk.db")
        con.execute("UPDATE tokens SET expires=? WHERE id=?", (time.time() - 1, tid))
        con.commit()
        con.close()
    elif case == "no-project":
        con = sqlite3.connect(desk.shared / "desk.db")
        con.execute("DELETE FROM projects WHERE name='project-a'")
        con.commit()
        con.close()
    fd.reload(force=True)
    c = connect(fd, "api.github.com", auth)
    assert c.response.status_code == 407
    assert c.response.headers["Proxy-Authenticate"] == 'Basic realm="gw"'
    assert kinds(desk) == ["auth"]


def test_revocation_hits_open_connection(gw):
    fd, _, desk = gw
    c, _, tid = login(fd, desk)
    assert req(fd, c, "api.github.com").response is None
    run("token", "revoke", tid)
    fd.reload(force=True)  # the hook does this itself at most reload_every (1 s) later
    assert req(fd, c, "api.github.com").response.status_code == 407


def test_disconnect_forgets_identity(gw):
    fd, _, desk = gw
    c, _, _ = login(fd, desk)
    fd.client_disconnected(c.client_conn)
    assert req(fd, c, "api.github.com").response.status_code == 407


def test_allow_hosts_option_is_set(gw):
    fd, tctx, _ = gw
    opts = tctx.options.allow_hosts
    assert r"^api\.github\.com:\d+$" in opts and r"^(?:[^:]+\.)?search\.test:\d+$" in opts


def test_strict_mode_blocks_and_tunnels(gw):
    fd, _, desk = gw
    token, _, _ = desk.mint()
    assert connect(fd, "evil.example", basic("project-a", token)).response.status_code == 403
    assert connect(fd, "pypi.org", basic("project-a", token)).response is None  # approved, not a key host
    assert kinds(desk) == ["block", "tunnel"]


# --- swapping ----------------------------------------------------------------------------------
def test_header_swap_and_accept_encoding_dropped(gw):
    fd, _, desk = gw
    c, _, _ = login(fd, desk)
    f = req(fd, c, "api.github.com", headers=[("Authorization", "Bearer gw_ph_GH_TOKEN"), ("Accept-Encoding", "gzip")])
    assert f.request.headers["Authorization"] == "Bearer " + FAKE["GH_TOKEN"]
    assert "accept-encoding" not in f.request.headers


def test_git_basic_swap(gw):
    fd, _, desk = gw
    c, _, _ = login(fd, desk, host="github.com")
    f = req(fd, c, "github.com", "/o/r.git/info/refs", headers=[("Authorization", basic("x-access-token", "gw_ph_GH_TOKEN"))])
    dec = base64.b64decode(f.request.headers["Authorization"][6:]).decode()
    assert dec == "x-access-token:" + FAKE["GH_TOKEN"]
    respond(fd, f)
    assert desk.events()[-1]["kind"] == "swap" and desk.events()[-1]["keys"] == "GH_TOKEN"


def test_path_and_query_swap(gw):
    fd, _, desk = gw
    c, _, _ = login(fd, desk)
    f = req(fd, c, "api.github.com", "/x/gw_ph_GH_TOKEN/y?token=gw_ph_GH_TOKEN&a=1")
    assert f.request.path == f"/x/{FAKE['GH_TOKEN']}/y?token={FAKE['GH_TOKEN']}&a=1"


def test_json_body_swap(gw):
    fd, _, desk = gw
    c, _, _ = login(fd, desk)
    body = json.dumps({"auth": "gw_ph_GH_TOKEN", "n": 1}).encode()
    f = req(fd, c, "api.github.com", method=b"POST", content=body, ctype="application/json")
    assert json.loads(f.request.content) == {"auth": FAKE["GH_TOKEN"], "n": 1}


def test_compressed_body_untouched(gw):
    fd, _, desk = gw
    c, _, _ = login(fd, desk)
    f = req(fd, c, "api.github.com", method=b"POST", content=b"\x1f\x8bgw_ph_GH_TOKEN", ctype="application/json",
            headers=[("Content-Encoding", "gzip")])
    assert f.request.raw_content == b"\x1f\x8bgw_ph_GH_TOKEN"


@pytest.mark.parametrize("name,host,ph", [
    ("BILLING_API_KEY", "api.billing.test", "sk_live_gwph_BILLING_API_KEY"),
    ("TRAINING_API_KEY", "api.training.test", "trn-gwph_TRAINING_API_KEY"),
])
def test_format_preserving_prefixes(gw, name, host, ph):
    fd, _, desk = gw
    c, _, _ = login(fd, desk, host=host)
    f = req(fd, c, host, headers=[("X-API-Key", ph)])
    assert f.request.headers["X-API-Key"] == FAKE[name]
    assert "stray" not in kinds(desk)


def test_wildcard_key_host(gw):
    fd, _, desk = gw
    for host in ("search.test", "api.search.search.test"):
        c, _, _ = login(fd, desk, host=host)
        assert req(fd, c, host, headers=[("X-API-Key", "gw_ph_SEARCH_API_KEY")]).request.headers["X-API-Key"] \
            == FAKE["SEARCH_API_KEY"]


def test_response_scrubbed(gw):
    fd, _, desk = gw
    c, _, _ = login(fd, desk)
    f = req(fd, c, "api.github.com", headers=[("Authorization", "Bearer gw_ph_GH_TOKEN")])
    real = FAKE["GH_TOKEN"]
    r = respond(fd, f, json.dumps({"echo": real, "other": FAKE["NOTES_API_TOKEN"]}).encode(),
                [("content-type", "application/json"), ("X-Echo", f"token {real}")])
    assert r.headers["X-Echo"] == "token gw_ph_GH_TOKEN"
    # Scrubs every enabled key, not just the ones used on this request.
    assert json.loads(r.content) == {"echo": "gw_ph_GH_TOKEN", "other": "gw_ph_NOTES_API_TOKEN"}


def _leaks(text, real):
    """Is real recoverable from text: raw, or inside any base64 run at any alignment?"""
    import re
    flat = text.replace("\r", "").replace("\n", "")
    if real in flat:
        return True
    for tok in re.findall(r"[A-Za-z0-9+/_=-]{8,}", flat):
        tok = tok.rstrip("=").replace("-", "+").replace("_", "/")
        for cut in range(4):
            t = tok[cut:]
            t = t[: len(t) // 4 * 4]
            try:
                if real.encode() in base64.b64decode(t):
                    return True
            except Exception:
                pass
    return False


@pytest.mark.parametrize("form", ["basic_header", "raw", "urlsafe_unpadded", "shifted", "wrapped"])
def test_base64_echo_scrubbed(gw, form):
    """An echo endpoint (httpbin /headers) returns credentials still base64-encoded; the box must
    get the placeholder back, never the real value."""
    fd, _, desk = gw
    c, _, _ = login(fd, desk)
    f = req(fd, c, "api.github.com", path="/headers", headers=[("Authorization", basic("x-access-token", "gw_ph_GH_TOKEN"))])
    real = FAKE["GH_TOKEN"]
    sent = f.request.headers["Authorization"]
    assert base64.b64decode(sent[6:]).decode() == "x-access-token:" + real  # upstream got the real one
    echoed = {
        "basic_header": sent,
        "raw": base64.b64encode(real.encode()).decode(),
        "urlsafe_unpadded": base64.urlsafe_b64encode(real.encode()).decode().rstrip("="),
        "shifted": base64.b64encode(b"a" + real.encode() + b"zz").decode(),
        "wrapped": "\r\n".join(base64.b64encode(b"prefix-bytes:" + real.encode() + b":suffix")[i:i + 16].decode()
                               for i in range(0, 80, 16)),
    }[form]
    r = respond(fd, f, json.dumps({"headers": {"Authorization": echoed}}).encode(),
                [("content-type", "application/json"), ("X-Echo-Auth", echoed)])
    for where, text in (("body", r.get_text()), ("header", r.headers["X-Echo-Auth"])):
        assert not _leaks(text, real), f"{where}: {text!r}"
    if form == "basic_header":  # stays a valid header, decoding to the placeholder
        out = json.loads(r.content)["headers"]["Authorization"]
        assert base64.b64decode(out[6:]).decode() == "x-access-token:gw_ph_GH_TOKEN"


def test_unrelated_base64_untouched(gw):
    fd, _, desk = gw
    c, _, _ = login(fd, desk)
    f = req(fd, c, "api.github.com", headers=[("Authorization", "Bearer gw_ph_GH_TOKEN")])
    blob = base64.b64encode(b"nothing secret in here at all").decode()
    r = respond(fd, f, json.dumps({"x": blob}).encode(), [("content-type", "application/json")])
    assert json.loads(r.content) == {"x": blob}


# --- ACL, alarms -------------------------------------------------------------------------------
def test_key_not_granted_is_stray(gw):
    fd, _, desk = gw
    c, _, _ = login(fd, desk, host="api.notes.test")  # project-a holds no NOTES_API_TOKEN grant
    f = req(fd, c, "api.notes.test", headers=[("Authorization", "Bearer gw_ph_NOTES_API_TOKEN")])
    assert f.response is None and f.request.headers["Authorization"] == "Bearer gw_ph_NOTES_API_TOKEN"
    (stray,) = [e for e in desk.events() if e["kind"] == "stray"]
    assert "NOTES_API_TOKEN" in stray["note"]


def test_stray_to_non_key_host(gw):
    fd, _, desk = gw
    c, _, _ = login(fd, desk, host="api.notes.test")  # an intercepted host GH_TOKEN isn't bound to
    f = req(fd, c, "api.notes.test", "/q?x=gw_ph_GH_TOKEN&y=gw_ph_UNKNOWN_THING")
    assert f.response is None and "gw_ph_GH_TOKEN" in f.request.path
    (stray,) = [e for e in desk.events() if e["kind"] == "stray"]
    assert "GH_TOKEN" in stray["note"] and "UNKNOWN_THING" in stray["note"] and stray["path"] == "/q"


def test_leak_blocked(gw):
    fd, _, desk = gw
    c, _, _ = login(fd, desk)
    f = req(fd, c, "api.github.com", headers=[("Authorization", "Bearer " + FAKE["GH_TOKEN"])])
    assert f.response.status_code == 403
    assert kinds(desk)[-1] == "leak"


def test_leak_in_basic_auth_blocked(gw):
    fd, _, desk = gw
    c, _, _ = login(fd, desk, host="github.com")
    f = req(fd, c, "github.com", headers=[("Authorization", basic("x-access-token", FAKE["GH_TOKEN"]))])
    assert f.response.status_code == 403


@pytest.mark.parametrize("value", ["gw_ph_CANARY_TOKEN", FAKE["CANARY_TOKEN"]])
def test_canary_blocked(gw, value):
    fd, _, desk = gw
    c, _, _ = login(fd, desk, host="canary.github.com")
    f = req(fd, c, "canary.github.com", headers=[("Authorization", "Bearer " + value)])
    assert f.response.status_code == 403
    assert kinds(desk)[-1] == "canary" and desk.events()[-1]["keys"] == "CANARY_TOKEN"


def test_audit_never_holds_values_or_queries(gw):
    fd, _, desk = gw
    c, token, _ = login(fd, desk)
    for path in ("/a?secret=gw_ph_GH_TOKEN&q=QUERYMARK", f"/b/{FAKE['GH_TOKEN']}?q=QUERYMARK"):
        f = req(fd, c, "api.github.com", path, headers=[("Authorization", "Bearer gw_ph_GH_TOKEN")],
                method=b"POST", content=b'{"k":"gw_ph_GH_TOKEN"}', ctype="application/json")
        if not f.response:
            respond(fd, f, FAKE["GH_TOKEN"].encode(), [("content-type", "text/plain")])
    c2 = connect(fd, "api.notes.test", basic("project-a", token))
    respond(fd, req(fd, c2, "api.notes.test", "/x?z=QUERYMARK&k=" + FAKE["NOTES_API_TOKEN"]), b"")
    respond(fd, req(fd, c2, "api.notes.test", "/plain?z=QUERYMARK"), b"")
    f = req(fd, c, "api.github.com", "/e?q=QUERYMARK")
    f.error = tflow.terr("upstream reset")
    fd.error(f)
    fd.events.close()
    raw = (desk.shared / "events.db").read_bytes()
    for secret in [*FAKE.values(), token, "QUERYMARK"]:
        assert secret.encode() not in raw, secret
    assert {"swap", "leak", "pass", "error"} <= set(kinds(desk))
