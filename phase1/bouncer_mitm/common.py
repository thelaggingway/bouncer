"""Shared paths, database helpers and placeholder/token conventions for the gateway.

desk.db and events.db keep a simple single-tenant layout (keys, hosts, settings); the
multi-tenant tables and columns are added idempotently, so an older database upgrades in place.

desk.db  (owner: the admin account, group shared with the proxy, 0640): keys, approved hosts,
         settings, projects, grants, box tokens (sha256 only). deskctl writes it; the proxy only reads
         it. Key values are sealed to the proxy's public key, so writers can store a key but never
         read one back.
events.db (owner: the proxy account, 0640): what the proxy did. Never key values, bodies or query
         strings.

The placeholder and token formats below are a contract shared with the Phase 2 Go gateway.
"""
import base64
import fnmatch
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time

SHARED = os.environ.get("BOUNCER_SHARED", "/var/lib/bouncer/shared")
BOX = os.environ.get("BOUNCER_BOX", "/var/lib/bouncer/box")
DESK_DB = os.path.join(SHARED, "desk.db")
EVENTS_DB = os.path.join(SHARED, "events.db")
PUBLIC_KEY = os.path.join(SHARED, "box.pub")

# Approved from day one in strict mode: package registries, git hosting and common AI APIs.
STARTER_HOSTS = [
    "*.archlinux.org", "*.pkgbuild.com", "mise.jdx.dev", "*.mise.jdx.dev", "mise-versions.jdx.dev",
    "nodejs.org", "*.nodejs.org", "registry.npmjs.org", "*.npmjs.org", "registry.yarnpkg.com",
    "pypi.org", "files.pythonhosted.org", "astral.sh", "*.astral.sh", "crates.io", "*.crates.io",
    "proxy.golang.org", "sum.golang.org", "dl.google.com",
    "github.com", "*.github.com", "*.githubusercontent.com", "ghcr.io", "*.ghcr.io",
    "objects.githubusercontent.com", "codeload.github.com",
    "*.anthropic.com", "claude.ai", "*.claude.ai", "*.claude.com", "claude.com",
    "*.openai.com", "chatgpt.com", "*.chatgpt.com", "*.x.ai", "x.ai", "grok.com", "*.grok.com",
    "storage.googleapis.com",
]

NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
HOST_RE = re.compile(r"^(\*\.)?[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?)+$")
PROJECT_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
# Anything that looks like one of our placeholders, whoever minted it.
STRAY_RE = re.compile(r"(?:gw_ph_|gwph_)[A-Z][A-Z0-9_]*")
TOKEN_PREFIX = "gwt1_"


def make_placeholder(name, prefix=""):
    # A prefix keeps client-side format checks happy (sk_live_…, trn-…); "gwph_" keeps it greppable.
    return f"{prefix}gwph_{name}" if prefix else f"gw_ph_{name}"


def marker_name(marker):
    return marker.split("ph_", 1)[1]


def new_token():
    return TOKEN_PREFIX + base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()


def token_sha(token):
    return hashlib.sha256(token.encode()).hexdigest()


def token_eq(sha_a, sha_b):
    return hmac.compare_digest(sha_a.encode(), sha_b.encode())


def connect(path, readonly=False):
    if readonly:
        con = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=5)
    else:
        con = sqlite3.connect(path, timeout=5)
    con.row_factory = sqlite3.Row
    return con


def columns(con, table):
    return {r[1] for r in con.execute(f"PRAGMA table_info({table})")}


def init_desk(con):
    con.executescript(
        """
        CREATE TABLE IF NOT EXISTS keys(
          name TEXT PRIMARY KEY, placeholder TEXT UNIQUE NOT NULL, sealed BLOB NOT NULL,
          hosts TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, last4 TEXT NOT NULL,
          created REAL NOT NULL, updated REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS hosts(host TEXT PRIMARY KEY, note TEXT, added REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS projects(name TEXT PRIMARY KEY, created REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS project_keys(project TEXT NOT NULL, key TEXT NOT NULL,
          PRIMARY KEY(project, key));
        CREATE TABLE IF NOT EXISTS tokens(
          id TEXT PRIMARY KEY, project TEXT NOT NULL, box TEXT NOT NULL, sha256 TEXT UNIQUE NOT NULL,
          created REAL NOT NULL, expires REAL, revoked REAL);
        """
    )
    if con.execute("SELECT count(*) FROM hosts").fetchone()[0] == 0:
        now = time.time()
        con.executemany("INSERT OR IGNORE INTO hosts VALUES(?,?,?)", [(h, "starter", now) for h in STARTER_HOSTS])
    cols = columns(con, "keys")
    if "pending" not in cols:  # 1 = still a stand-in value; the admin replaces it later
        con.execute("ALTER TABLE keys ADD COLUMN pending INTEGER NOT NULL DEFAULT 0")
    if "canary" not in cols:  # 1 = tripwire: never injected, any use is blocked and alarmed
        con.execute("ALTER TABLE keys ADD COLUMN canary INTEGER DEFAULT 0")
    con.execute("INSERT OR IGNORE INTO settings VALUES('mode','strict')")
    con.commit()


def init_events(con):
    con.executescript(
        """
        CREATE TABLE IF NOT EXISTS events(
          ts REAL NOT NULL, kind TEXT NOT NULL, host TEXT NOT NULL, method TEXT, path TEXT,
          status INTEGER, keys TEXT, note TEXT);
        CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
        CREATE INDEX IF NOT EXISTS events_kind_host ON events(kind, host);
        """
    )
    have = columns(con, "events")
    for col in ("project", "box", "token_id"):
        if col not in have:
            con.execute(f"ALTER TABLE events ADD COLUMN {col} TEXT")
    con.commit()


def host_matches(host, patterns):
    host = host.lower().rstrip(".")
    for p in patterns:
        p = p.lower().strip()
        if not p:
            continue
        if p == host or fnmatch.fnmatchcase(host, p):
            return True
        # "*.example.com" also covers "example.com"
        if p.startswith("*.") and host == p[2:]:
            return True
    return False


def host_regex(pattern):
    """Anchored regex for mitmproxy's allow_hosts, which re.search()es "host:port" strings."""
    p = pattern.lower().strip()
    if p.startswith("*."):
        # [^:]+ so the wildcard can never swallow the ":port" or an "evil.net:" suffix.
        return rf"^(?:[^:]+\.)?{re.escape(p[2:])}:\d+$"
    return rf"^{re.escape(p)}:\d+$"


def load_hosts(value):
    return [h for h in json.loads(value) if h]
