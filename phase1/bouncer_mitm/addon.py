"""mitmproxy add-on: the gateway, as a multi-project explicit proxy.

    mitmdump --mode regular@8443 -s bouncer_mitm/addon.py

Boxes send `Proxy-Authorization: Basic base64(<project>:<token>)`. For each connection it
  1. authenticates the box token (407 otherwise) and, in strict mode, refuses unapproved hosts,
  2. intercepts TLS only for hosts some key is bound to (mitmproxy allow_hosts); everything else
     is a blind, still authenticated, tunnel,
  3. swaps the placeholders of keys granted to the project, only towards each key's own hosts
     (headers incl. HTTP Basic as git sends it, path and query, text bodies),
  4. blocks requests carrying a real key (leak) or a canary key, notes stray placeholders,
  5. scrubs real values out of responses, and
  6. logs metadata only (host, method, path without query, status, key names) to events.db.

The logic lives in plain functions and the State class so it is testable without mitmproxy running;
Gateway only wires them to hooks.
"""
import base64
import json
import logging
import os
import re
import sqlite3
import sys
import time
from dataclasses import dataclass
from urllib.parse import quote, unquote

from mitmproxy import ctx, http
from nacl.public import PrivateKey, SealedBox

# `mitmdump -s` loads this file as __mitmproxy_script__.addon, outside its package.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from bouncer_mitm import common  # noqa: E402

log = logging.getLogger("bouncer")
MAX_BODY = 5 * 1024 * 1024
TEXT_TYPES = ("json", "text", "xml", "x-www-form-urlencoded", "javascript", "graphql")
KEEP_DAYS = 30
MIN_LEAK_LEN = 8  # shorter "secrets" would false-positive on ordinary text
NEVER = "(?!)"  # an empty allow_hosts means "intercept everything" to mitmproxy


@dataclass(frozen=True)
class Key:
    name: str
    placeholder: str
    real: str
    hosts: tuple
    canary: bool = False


@dataclass(frozen=True)
class Ident:
    project: str
    box: str
    token_id: str
    sha: str


class State:
    """One consistent snapshot of desk.db, with the real key values unsealed in memory."""

    def __init__(self, keys=(), approved=(), mode="strict", projects=(), grants=None, tokens=None):
        # Longest placeholder first, so gw_ph_GH never eats the front of gw_ph_GH_TOKEN.
        self.keys = sorted(keys, key=lambda k: -len(k.placeholder))
        self.approved, self.mode = list(approved), mode
        self.projects, self.grants, self.tokens = set(projects), grants or {}, tokens or {}

    @classmethod
    def load(cls, path, unseal, warn=lambda m: None):
        con = common.connect(path, readonly=True)
        try:
            tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            canary = "canary" if "canary" in common.columns(con, "keys") else "0"
            keys = []
            for r in con.execute(f"SELECT name, placeholder, sealed, hosts, {canary} AS canary FROM keys WHERE enabled=1"):
                try:
                    real = unseal(r["sealed"])
                except Exception:  # sealed to an old box key; skip it (deskctl key set re-seals it)
                    warn(f"bouncer: cannot unseal key {r['name']}")
                    continue
                keys.append(Key(r["name"], r["placeholder"], real, tuple(common.load_hosts(r["hosts"])), bool(r["canary"])))
            approved = [r[0] for r in con.execute("SELECT host FROM hosts")]
            row = con.execute("SELECT v FROM settings WHERE k='mode'").fetchone()
            projects, grants, tokens = [], {}, {}
            if {"projects", "project_keys", "tokens"} <= tables:  # absent until `deskctl init`
                projects = [r[0] for r in con.execute("SELECT name FROM projects")]
                for r in con.execute("SELECT project, key FROM project_keys"):
                    grants.setdefault(r[0], set()).add(r[1])
                tokens = {r["sha256"]: dict(r) for r in con.execute("SELECT * FROM tokens")}
        finally:
            con.close()
        return cls(keys, approved, row[0] if row else "strict", projects, grants, tokens)

    def _valid(self, row, project, sha, now):
        return (row is not None and common.token_eq(row["sha256"], sha) and row["project"] == project
                and project in self.projects and row["revoked"] is None
                and (row["expires"] is None or row["expires"] > now))

    def authenticate(self, header, now=None):
        creds = parse_basic(header)
        if not creds:
            return None
        project, token = creds
        sha = common.token_sha(token)
        row = self.tokens.get(sha)
        if not self._valid(row, project, sha, now or time.time()):
            return None
        return Ident(project, row["box"], row["id"], sha)

    def still_valid(self, ident, now=None):
        return self._valid(self.tokens.get(ident.sha), ident.project, ident.sha, now or time.time())

    def key_host(self, host):
        return any(common.host_matches(host, k.hosts) for k in self.keys)

    def allowed(self, host):
        return self.mode == "open" or common.host_matches(host, self.approved) or self.key_host(host)

    def granted(self, project, host):
        names = self.grants.get(project, set())
        return [k for k in self.keys if not k.canary and k.name in names and common.host_matches(host, k.hosts)]

    def allow_hosts(self):
        return sorted({common.host_regex(h) for k in self.keys for h in k.hosts}) or [NEVER]


# --- pure request/response helpers ----------------------------------------------------------------
def parse_basic(value):
    if not value or not value[:6].lower() == "basic ":
        return None
    try:
        user, sep, pw = base64.b64decode(value[6:].strip(), validate=True).decode().partition(":")
    except Exception:
        return None
    return (user, pw) if sep else None


def _sub(text, table):
    # Longest needle first: dicts keep insertion order and callers pass keys sorted by length.
    for needle, repl in table.items():
        if needle and needle in text:
            text = text.replace(needle, repl)
    return text


def body_text(msg):
    ctype = msg.headers.get("content-type", "").lower()
    if (not msg.raw_content or len(msg.raw_content) > MAX_BODY or "content-encoding" in msg.headers
            or not any(t in ctype for t in TEXT_TYPES)):
        return None
    return msg.get_text(strict=False)


def request_texts(req):
    """Every place a box can put a credential, decoded the way the upstream will read it."""
    out = []
    for name, v in req.headers.items(multi=True):
        out.append(v)
        if name.lower() == "authorization" and (creds := parse_basic(v)):
            out.append(":".join(creds))
    out += [req.path, unquote(req.path)]
    if (b := body_text(req)) is not None:
        out.append(b)
    return out


def found(texts, needles):
    return any(n and n in t for t in texts for n in needles)


def swap_request(req, keys):
    """Swap placeholders of `keys` everywhere in req; return the names that were swapped."""
    texts = request_texts(req)
    keys = [k for k in keys if found(texts, [k.placeholder])]
    if not keys:
        return []
    raw = {k.placeholder: k.real for k in keys}
    for name in list(req.headers.keys()):
        new = []
        for v in req.headers.get_all(name):
            v = _sub(v, raw)
            if name.lower() == "authorization" and (creds := parse_basic(v)):
                dec = ":".join(creds)
                if (swapped := _sub(dec, raw)) != dec:  # git: x-access-token:gw_ph_GH_TOKEN
                    v = "Basic " + base64.b64encode(swapped.encode()).decode()
            new.append(v)
        req.headers.set_all(name, new)
    req.path = _sub(req.path, {k.placeholder: quote(k.real, safe="") for k in keys})
    if (b := body_text(req)) is not None:
        ctype = req.headers.get("content-type", "").lower()
        if "x-www-form-urlencoded" in ctype:
            table = {k.placeholder: quote(k.real, safe="") for k in keys}
        elif "json" in ctype:
            table = {k.placeholder: json.dumps(k.real)[1:-1] for k in keys}
        else:
            table = raw
        req.set_text(_sub(b, table))
    return [k.name for k in keys]


B64_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{8,}(?:\r?\n[A-Za-z0-9+/_-]+)*={0,2}")


def scrub_table(keys):
    """(text, fragments): real value forms → placeholder, longest first.

    text holds the raw, JSON-escaped and URL-encoded values. fragments hold the base64 run that
    encodes each value at every byte alignment, in both alphabets: a safety net for a value inside
    base64 that could not be decoded as one token (odd boundaries, line wrapping)."""
    text, frags = {}, {}
    for k in keys:
        if len(k.real) < MIN_LEAK_LEN:
            continue
        for form in (k.real, json.dumps(k.real)[1:-1], quote(k.real, safe="")):
            text.setdefault(form, k.placeholder)
        for shift in range(3):
            chunk = k.real[shift:]
            chunk = chunk[: len(chunk) // 3 * 3].encode()
            if len(chunk) >= 12:  # shorter runs would match unrelated base64
                frags.setdefault(base64.b64encode(chunk).decode(), k.placeholder)
                frags.setdefault(base64.urlsafe_b64encode(chunk).decode(), k.placeholder)
    order = lambda d: dict(sorted(d.items(), key=lambda kv: -len(kv[0])))
    return order(text), order(frags)


def _b64_decode(tok):
    """Yield (decoded, re-encoder) for each alphabet the token decodes in."""
    flat = re.sub(r"\s", "", tok)
    bare = flat.rstrip("=")
    padded = bare + "=" * (-len(bare) % 4)
    for alt, enc in ((b"+/", base64.b64encode), (b"-_", base64.urlsafe_b64encode)):
        try:
            dec = base64.b64decode(padded, altchars=alt, validate=True)
        except Exception:
            continue
        pad = flat.endswith("=") or len(flat) % 4 == 0  # padded form, as Go's StdEncoding reads it
        yield dec, (lambda b, enc=enc, pad=pad: (enc(b).decode() if pad else enc(b).decode().rstrip("=")))


def scrub_text(text, tables):
    """Scrub real values from text, including values echoed inside base64 (Basic auth echoes)."""
    raw, frags = tables
    if not raw:
        return text

    def fix(m):
        tok = m.group(0)
        for dec, encode in _b64_decode(tok):
            try:
                s = dec.decode()
            except UnicodeDecodeError:
                return tok
            out = _sub(s, raw)
            return encode(out.encode()) if out != s else tok
        return tok

    return _sub(_sub(B64_TOKEN.sub(fix, text), raw), frags)


def scrub_message(msg, keys):
    """Replace real values (raw, JSON-escaped, URL-encoded, base64) with placeholders in headers and body."""
    tables = scrub_table(sorted(keys, key=lambda k: -len(k.real)))
    for name in list(msg.headers.keys()):
        msg.headers.set_all(name, [scrub_text(v, tables) for v in msg.headers.get_all(name)])
    if (b := body_text(msg)) is not None:
        new = scrub_text(b, tables)
        if new != b:
            msg.set_text(new)


def stray_names(req, keys):
    """Placeholders still in the request: unknown names, wrong host, or not granted."""
    texts = request_texts(req)
    names = {common.marker_name(m) for t in texts for m in common.STRAY_RE.findall(t)}
    names |= {k.name for k in keys if found(texts, [k.placeholder])}  # legacy random placeholders too
    return sorted(names)


def safe_path(path, keys):
    path = path.split("?", 1)[0]
    for k in keys:
        if k.real:
            path = path.replace(k.real, k.placeholder).replace(quote(k.real, safe=""), k.placeholder)
    return path[:200]


# --- the add-on ----------------------------------------------------------------------------------
class Gateway:
    reload_every = 1.0  # seconds; bounds how long a revoked token keeps working on an open connection

    def __init__(self, shared=None, cred_dir=None):
        shared = shared or os.environ.get("BOUNCER_SHARED", common.SHARED)
        self.desk_db = os.path.join(shared, "desk.db")
        events_db = os.path.join(shared, "events.db")
        cred_dir = cred_dir or os.environ.get("CREDENTIALS_DIRECTORY")
        if not cred_dir:
            raise SystemExit("bouncer: no CREDENTIALS_DIRECTORY (start it through systemd)")
        with open(os.path.join(cred_dir, "box.key"), "rb") as f:
            self.box = SealedBox(PrivateKey(base64.b64decode(f.read().strip())))
        self.state, self.stamp, self.checked, self.allow = State(), None, 0.0, None
        self.idents = {}  # client_conn.id -> Ident, set at CONNECT
        self.events = sqlite3.connect(events_db, isolation_level=None, check_same_thread=False)
        common.init_events(self.events)
        os.chmod(events_db, 0o640)
        self.last_purge = 0.0

    # --- state ------------------------------------------------------------------------------
    def reload(self, force=False):
        now = time.monotonic()
        if not force and now - self.checked < self.reload_every:
            return
        self.checked = now
        try:
            st = os.stat(self.desk_db)
            stamp = (st.st_mtime_ns, st.st_size)
        except FileNotFoundError:
            stamp = None
        if stamp != self.stamp or self.allow is None:
            if stamp:
                self.state = State.load(self.desk_db, lambda b: self.box.decrypt(b).decode(), log.warning)
            self.stamp = stamp
            allow = self.state.allow_hosts()
            if allow != self.allow:
                ctx.options.update(allow_hosts=allow)
                self.allow = allow

    def audit(self, kind, host, method=None, path=None, status=None, keys=None, note=None, ident=None):
        try:
            self.events.execute(
                "INSERT INTO events(ts, kind, host, method, path, status, keys, note, project, box, token_id)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (time.time(), kind, host, method, safe_path(path or "", self.state.keys), status,
                 ",".join(keys) if keys else None, note,
                 ident and ident.project, ident and ident.box, ident and ident.token_id),
            )
            now = time.time()
            if now - self.last_purge > 3600:
                self.events.execute("DELETE FROM events WHERE ts < ?", (now - KEEP_DAYS * 86400,))
                self.last_purge = now
        except sqlite3.Error as e:
            log.warning(f"bouncer: log failed: {e}")

    def deny(self, flow, status, kind, text, ident=None, keys=None):
        headers = {"content-type": "text/plain"}
        if status == 407:
            headers["Proxy-Authenticate"] = 'Basic realm="gw"'
        flow.response = http.Response.make(status, f"bouncer: {text}\n".encode(), headers)
        flow.metadata["gw_done"] = True
        self.audit(kind, flow.request.host, flow.request.method, flow.request.path, status, keys, text, ident)

    def login(self, header):
        ident = self.state.authenticate(header)
        if ident is None and header:  # maybe minted since the last reload; a stat unless desk.db changed
            self.reload(force=True)
            ident = self.state.authenticate(header)
        return ident

    # --- hooks ------------------------------------------------------------------------------
    def running(self):
        self.reload(force=True)

    def client_disconnected(self, client):
        self.idents.pop(client.id, None)

    def http_connect(self, flow: http.HTTPFlow):
        self.reload()
        ident = self.login(flow.request.headers.pop("Proxy-Authorization", None))
        if not ident:
            return self.deny(flow, 407, "auth", "proxy authentication required")
        self.idents[flow.client_conn.id] = ident
        host = flow.request.host.lower()
        if not self.state.allowed(host):
            return self.deny(flow, 403, "block", f"{host} is not on the approved list", ident)
        if not self.state.key_host(host):  # allow_hosts makes this a blind tunnel
            self.audit("tunnel", host, "CONNECT", None, 200, ident=ident)

    def request(self, flow: http.HTTPFlow):
        self.reload()
        req = flow.request
        header = req.headers.pop("Proxy-Authorization", None)  # never forwarded upstream
        ident = self.idents.get(flow.client_conn.id)
        if header is not None or ident is None:  # absolute-form plain HTTP authenticates per request
            ident = self.login(header)
        st = self.state
        if not ident or not st.still_valid(ident):
            return self.deny(flow, 407, "auth", "proxy authentication required or token revoked")
        host = req.host.lower()  # the CONNECT target: where this request will really go
        if not st.allowed(host):
            return self.deny(flow, 403, "block", f"{host} is not on the approved list", ident)
        texts = request_texts(req)
        if hit := [k.name for k in st.keys if k.canary and found(texts, [k.placeholder, k.real])]:
            return self.deny(flow, 403, "canary", "canary key used", ident, hit)
        if hit := [k.name for k in st.keys if len(k.real) >= MIN_LEAK_LEN and found(texts, [k.real])]:
            return self.deny(flow, 403, "leak", "request already carries a real key", ident, hit)
        # Never put a real key on a plaintext hop (absolute-form http:// requests).
        used = swap_request(req, st.granted(ident.project, host)) if req.scheme == "https" else []
        if used:  # so the response arrives uncompressed and can be scrubbed
            req.headers.pop("accept-encoding", None)
        if stray := stray_names(req, st.keys):
            self.audit("stray", host, req.method, req.path, None, None, "unswapped placeholder: " + ",".join(stray), ident)
        flow.metadata["gw_keys"], flow.metadata["gw_ident"] = used, ident

    def response(self, flow: http.HTTPFlow):
        if flow.metadata.get("gw_done") or "gw_ident" not in flow.metadata:
            return
        scrub_message(flow.response, self.state.keys)
        used = flow.metadata["gw_keys"]
        self.audit("swap" if used else "pass", flow.request.host, flow.request.method, flow.request.path,
                 flow.response.status_code, used, ident=flow.metadata["gw_ident"])

    def error(self, flow: http.HTTPFlow):
        if flow.error and not flow.response:
            self.audit("error", flow.request.host, flow.request.method, flow.request.path, None,
                     flow.metadata.get("gw_keys"), str(flow.error)[:200], flow.metadata.get("gw_ident"))


if __name__.startswith("__mitmproxy_script__"):
    addons = [Gateway()]
