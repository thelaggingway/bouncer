"""Admin CLI for the Phase 1 gateway: keys, projects, grants, box tokens, the box key and the CA.

    python -m bouncer_mitm.deskctl init
    python -m bouncer_mitm.deskctl key set GH_TOKEN --hosts api.github.com,github.com
    python -m bouncer_mitm.deskctl token mint --project project-a --box box-7 --ttl 24h

Key values are read from a hidden prompt (or stdin when piped) and sealed to box.pub, so this tool,
can store a key but never read one back. Tokens are printed once; only their sha256
is stored.
"""
import argparse
import base64
import getpass
import json
import os
import re
import secrets
import sys
import time

from nacl.public import PrivateKey, PublicKey, SealedBox

from . import ca, common


def paths():
    # Read at call time so BOUNCER_SHARED can differ per invocation (tests, staging).
    shared = os.environ.get("BOUNCER_SHARED", common.SHARED)
    return os.path.join(shared, "desk.db"), os.path.join(shared, "box.pub")


def desk():
    db = paths()[0]
    os.makedirs(os.path.dirname(db), exist_ok=True)
    con = common.connect(db)
    common.init_desk(con)
    os.chmod(db, 0o640)
    return con


def die(msg):
    raise SystemExit(f"deskctl: {msg}")


def parse_ttl(text):
    if text in ("0", "none", "never"):
        return None
    m = re.fullmatch(r"(\d+)([smhd])", text or "")
    if not m:
        die(f"bad --ttl {text!r} (use e.g. 30m, 24h, 7d or never)")
    return int(m[1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m[2]]


def read_value(name):
    if sys.stdin.isatty():
        value = getpass.getpass(f"Value for {name} (nothing shows): ")
    else:
        value = sys.stdin.readline()
    value = value.strip()
    if not value:
        die("empty value, nothing stored")
    return value


def seal(value):
    with open(paths()[1], "rb") as f:
        return SealedBox(PublicKey(base64.b64decode(f.read().strip()))).encrypt(value.encode())


def need(con, table, col, value, what):
    if not con.execute(f"SELECT 1 FROM {table} WHERE {col}=?", (value,)).fetchone():
        die(f"no such {what}: {value}")


# --- commands -------------------------------------------------------------------------------------
def cmd_init(a):
    desk().close()
    print(f"desk.db ready at {paths()[0]}")


def cmd_key_set(a):
    if not common.NAME_RE.match(a.name):
        die("key names look like GH_TOKEN")
    hosts = sorted({h.strip().lower() for h in a.hosts.split(",") if h.strip()})
    if not hosts or any(not common.HOST_RE.match(h) for h in hosts):
        die(f"bad --hosts: {a.hosts}")
    value = read_value(a.name)
    ph, now = common.make_placeholder(a.name, a.prefix), time.time()
    con = desk()
    with con:
        con.execute(
            "INSERT INTO keys(name, placeholder, sealed, hosts, enabled, last4, created, updated, pending, canary)"
            " VALUES(?,?,?,?,1,?,?,?,0,?) ON CONFLICT(name) DO UPDATE SET placeholder=excluded.placeholder,"
            " sealed=excluded.sealed, hosts=excluded.hosts, enabled=1, last4=excluded.last4,"
            " updated=excluded.updated, pending=0, canary=excluded.canary",
            (a.name, ph, seal(value), json.dumps(hosts), value[-4:], now, now, int(a.canary)))
    print(f"{a.name} stored (…{value[-4:]}), placeholder {ph}, hosts {', '.join(hosts)}"
          + (" [canary]" if a.canary else ""))


def cmd_key_rm(a):
    con = desk()
    with con:
        con.execute("DELETE FROM project_keys WHERE key=?", (a.name,))
        n = con.execute("DELETE FROM keys WHERE name=?", (a.name,)).rowcount
    print(f"{a.name} removed" if n else f"no key {a.name}")


def cmd_project_add(a):
    if not common.PROJECT_RE.match(a.name):
        die("project names look like project-a or team-b")
    con = desk()
    with con:
        con.execute("INSERT OR IGNORE INTO projects VALUES(?,?)", (a.name, time.time()))
    print(f"project {a.name} ready")


def cmd_grant(a):
    con = desk()
    need(con, "projects", "name", a.project, "project")
    for n in a.names:
        need(con, "keys", "name", n, "key")
    with con:
        con.executemany("INSERT OR IGNORE INTO project_keys VALUES(?,?)", [(a.project, n) for n in a.names])
    print(f"{a.project} may use {', '.join(a.names)}")


def cmd_revoke_key(a):
    con = desk()
    with con:
        n = con.execute("DELETE FROM project_keys WHERE project=? AND key=?", (a.project, a.name)).rowcount
    print(f"{a.project} no longer uses {a.name}" if n else "no such grant")


def cmd_token_mint(a):
    con = desk()
    need(con, "projects", "name", a.project, "project")
    ttl, now = parse_ttl(a.ttl), time.time()
    token, tid = common.new_token(), "t_" + secrets.token_hex(6)
    with con:
        con.execute("INSERT INTO tokens VALUES(?,?,?,?,?,?,NULL)",
                    (tid, a.project, a.box, common.token_sha(token), now, now + ttl if ttl else None))
    scheme, _, hostport = a.proxy_url.partition("://")
    proxy = f"{scheme}://{a.project}:{token}@{hostport}"
    print(f"# token {tid} for {a.project}/{a.box}"
          + (f", expires {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(now + ttl))}" if ttl else ", no expiry")
          + ". Shown once.")
    print(f"export HTTPS_PROXY={proxy}\nexport https_proxy={proxy}\nexport GW_TOKEN={token}")
    rows = con.execute("SELECT k.name, k.placeholder FROM keys k JOIN project_keys g ON g.key=k.name"
                       " WHERE g.project=? AND k.enabled=1 AND NOT coalesce(k.canary,0) ORDER BY k.name", (a.project,))
    for r in rows:
        print(f"export {r['name']}={r['placeholder']}")


def cmd_token_revoke(a):
    con = desk()
    with con:
        n = con.execute("UPDATE tokens SET revoked=? WHERE id=? AND revoked IS NULL", (time.time(), a.id)).rowcount
    print(f"token {a.id} revoked" if n else f"no live token {a.id}")


def cmd_token_list(a):
    now = time.time()
    fmt = lambda t: time.strftime("%Y-%m-%d %H:%M", time.gmtime(t)) if t else "-"  # noqa: E731
    for r in desk().execute("SELECT * FROM tokens ORDER BY created"):
        state = ("revoked" if r["revoked"] else "expired" if r["expires"] and r["expires"] <= now else "live")
        print(f"{r['id']}  {r['project']:<14} {r['box']:<20} {state:<8} created {fmt(r['created'])}  expires {fmt(r['expires'])}")


def cmd_box_key_init(a):
    key_path = a.key or os.path.join(os.environ.get("CREDENTIALS_DIRECTORY", "."), "box.key")
    pub_path = paths()[1]
    if os.path.exists(key_path) and not a.force:
        die(f"{key_path} exists; a new box key orphans every sealed key (use --force, then re-enter keys)")
    sk = PrivateKey.generate()
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(base64.b64encode(bytes(sk)) + b"\n")
    os.chmod(key_path, 0o600)
    os.makedirs(os.path.dirname(pub_path), exist_ok=True)
    with open(pub_path, "wb") as f:
        f.write(base64.b64encode(bytes(sk.public_key)) + b"\n")
    print(f"box key written to {key_path} (load it as a systemd credential), public key to {pub_path}")


def cmd_ca_init(a):
    if a.from_db:
        hosts = [h for r in desk().execute("SELECT hosts FROM keys WHERE enabled=1") for h in common.load_hosts(r[0])]
    else:
        hosts = [h for h in (a.hosts or "").split(",") if h.strip()]
    if not hosts:
        die("give --hosts h1,h2 or --from-db")
    ca.write_ca(a.out, hosts, days=a.days)
    print(f"CA for {', '.join(ca.permitted(hosts))} written to {a.out} "
          "(mitmproxy-ca.pem: proxy only; mitmproxy-ca-cert.pem: install on boxes)")


def parser():
    p = argparse.ArgumentParser(prog="deskctl", description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init").set_defaults(fn=cmd_init)

    key = sub.add_parser("key").add_subparsers(dest="sub", required=True)
    s = key.add_parser("set")
    s.add_argument("name")
    s.add_argument("--hosts", required=True, help="comma-separated; *.x.com also covers x.com")
    s.add_argument("--prefix", default="", help="format prefix, e.g. sk_live_ gives sk_live_gwph_NAME")
    s.add_argument("--canary", action="store_true", help="tripwire key: never injected, any use is blocked")
    s.set_defaults(fn=cmd_key_set)
    s = key.add_parser("rm")
    s.add_argument("name")
    s.set_defaults(fn=cmd_key_rm)

    proj = sub.add_parser("project").add_subparsers(dest="sub", required=True)
    s = proj.add_parser("add")
    s.add_argument("name")
    s.set_defaults(fn=cmd_project_add)

    s = sub.add_parser("grant")
    s.add_argument("project")
    s.add_argument("names", nargs="+")
    s.set_defaults(fn=cmd_grant)
    s = sub.add_parser("revoke-key")
    s.add_argument("project")
    s.add_argument("name")
    s.set_defaults(fn=cmd_revoke_key)

    tok = sub.add_parser("token").add_subparsers(dest="sub", required=True)
    s = tok.add_parser("mint")
    s.add_argument("--project", required=True)
    s.add_argument("--box", required=True)
    s.add_argument("--ttl", default="24h")
    s.add_argument("--proxy-url", default=os.environ.get("BOUNCER_PROXY_URL", "https://proxy.example.com:8443"))
    s.set_defaults(fn=cmd_token_mint)
    s = tok.add_parser("revoke")
    s.add_argument("id")
    s.set_defaults(fn=cmd_token_revoke)
    tok.add_parser("list").set_defaults(fn=cmd_token_list)

    bk = sub.add_parser("box-key").add_subparsers(dest="sub", required=True)
    s = bk.add_parser("init")
    s.add_argument("--key", help="private key path (default $CREDENTIALS_DIRECTORY/box.key or ./box.key)")
    s.add_argument("--force", action="store_true")
    s.set_defaults(fn=cmd_box_key_init)

    c = sub.add_parser("ca").add_subparsers(dest="sub", required=True)
    s = c.add_parser("init")
    s.add_argument("--out", required=True)
    g = s.add_mutually_exclusive_group()
    g.add_argument("--hosts")
    g.add_argument("--from-db", action="store_true")
    s.add_argument("--days", type=int, default=365)
    s.set_defaults(fn=cmd_ca_init)
    return p


def main(argv=None):
    a = parser().parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
