# bouncer_mitm: the single-node gateway (mitmproxy add-on)

Phase 1 of bouncer: a [mitmproxy](https://mitmproxy.org) add-on that runs as a multi-project **explicit HTTPS proxy** on one host. It enforces the same rules as the Go gateway (`gwd`) and is a good fit for a single node, or for prototyping before you deploy the full data plane and control plane.

| File | Role |
|---|---|
| `bouncer_mitm/addon.py` | The add-on. Swap, scrub, stray scan and auth are plain functions and a `State` class, with a thin hook class (`Gateway`) on top. |
| `bouncer_mitm/common.py` | The `desk.db` / `events.db` schema (upgraded in place), host matching, and the placeholder and token conventions shared with the Go phase. |
| `bouncer_mitm/deskctl.py` | The admin CLI: `python -m bouncer_mitm.deskctl …`. |
| `bouncer_mitm/ca.py` | The name-constrained interception CA. |

## Conventions (shared with the Go gateway)

- **Placeholders:** `gw_ph_<NAME>`, or `<P>gwph_<NAME>` when a client checks the key format, for example `sk_live_gwph_BILLING_API_KEY`.
- **Stray marker:** `(?:gw_ph_|gwph_)[A-Z][A-Z0-9_]*`.
- **Box tokens:** `gwt1_` plus 32 random bytes (urlsafe base64). Only the sha256 is stored.
- **Proxy auth:** `Proxy-Authorization: Basic base64("<project>:<token>")`.

## Setup

```bash
python -m venv /opt/bouncer/.venv && /opt/bouncer/.venv/bin/pip install mitmproxy pynacl
export BOUNCER_SHARED=/var/lib/bouncer/shared
python -m bouncer_mitm.deskctl init
python -m bouncer_mitm.deskctl box-key init --key /etc/bouncer/box.key     # the proxy's sealing key
python -m bouncer_mitm.deskctl key set GH_TOKEN --hosts api.github.com,github.com,uploads.github.com
python -m bouncer_mitm.deskctl key set BILLING_API_KEY --hosts api.billing.example.com --prefix sk_live_
python -m bouncer_mitm.deskctl key set CANARY_TOKEN --hosts api.github.com --canary   # fake value; any use alarms
python -m bouncer_mitm.deskctl project add project-a
python -m bouncer_mitm.deskctl grant project-a GH_TOKEN BILLING_API_KEY
python -m bouncer_mitm.deskctl ca init --out /etc/bouncer/ca --from-db
```

Each key value is read from a hidden prompt, or from stdin when piped, and sealed to `box.pub`. `deskctl` can store a value but never read it back. Run `ca init` again whenever a key adds a host the CA doesn't cover yet; boxes then need the new `mitmproxy-ca-cert.pem`.

A systemd unit (`/etc/systemd/system/bouncer-mitm.service`):

```ini
[Service]
User=bouncer-proxy
LoadCredential=box.key:/etc/bouncer/box.key
Environment=BOUNCER_SHARED=/var/lib/bouncer/shared
ExecStart=/opt/bouncer/.venv/bin/mitmdump --mode regular@8443 \
  -s /opt/bouncer/phase1/bouncer_mitm/addon.py \
  --set confdir=/etc/bouncer/ca \
  --set connection_strategy=lazy \
  --set stream_large_bodies=5m \
  --set termlog_verbosity=warn --set flow_detail=0
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/bouncer/shared
```

- **`connection_strategy=lazy`:** a 407 or 403 is decided before any upstream dial.
- **`stream_large_bodies=5m`:** bodies over 5 MiB stream through; the add-on doesn't rewrite them anyway.
- **`allow_hosts`:** don't set it yourself. The add-on derives it from the key hosts and updates it within about 1 s of a change, so only secret hosts are decrypted. Every other CONNECT is an authenticated blind tunnel.
- **TLS to the proxy:** mitmproxy listens in plain HTTP. Put a TLS terminator in front of it, or reach it over a private network, so that boxes can use an `https://` proxy URL and the token never crosses the network in cleartext.

## Box side

```bash
python -m bouncer_mitm.deskctl token mint --project project-a --box box-7 --ttl 24h \
  --proxy-url https://proxy.example.com:8443      # or set BOUNCER_PROXY_URL
```

This prints the token once, followed by an env block for the box:

```bash
export HTTPS_PROXY=https://project-a:gwt1_…@proxy.example.com:8443
export GW_TOKEN=gwt1_…
export GH_TOKEN=gw_ph_GH_TOKEN
export BILLING_API_KEY=sk_live_gwph_BILLING_API_KEY
```

Install `mitmproxy-ca-cert.pem` (the certificate only) for the tools that use the proxy: `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO`. Set `NO_PROXY` for CDNs and other bulk hosts. In strict mode, hosts that are neither approved nor key hosts get 403.

To revoke a box, run `deskctl token revoke t_…`. Requests on connections that are already open fail with 407 within about 1 s.

## What it scrubs

The add-on replaces real values in responses with their placeholders. It catches raw, JSON-escaped and URL-encoded values, and values inside base64. That last case covers an echo endpoint (such as httpbin's `/headers`) returning `Authorization: Basic …`: it comes back still valid, but decoding to `user:gw_ph_NAME`.

## Audit

`events.db` stores ts, kind, host, method, path (no query, at most 200 chars, real values masked), status, key names, note, project, box and token_id. Rows are purged after 30 days. The kinds are `swap`, `pass`, `tunnel`, `block`, `stray`, `leak` (403), `canary` (403), `auth` (407) and `error`.

## Tests

```bash
cd phase1 && python -m pytest -q
```

`tests/test_e2e.py` starts a real `mitmdump` against a local HTTPS "api.github.com", and `tests/e2e_redirect.py` redirects only the TCP dial. The test skips if it cannot bind ports.
