# bouncer

**A self-hosted credential-injection gateway for sandboxes and AI agents.** Your boxes (VMs, containers, notebooks, agent sandboxes) never hold a real API key. Each one gets a scoped token and placeholders such as `GH_TOKEN=gw_ph_GH_TOKEN`. bouncer swaps each placeholder for the real value only on its way to that secret's own hosts, and scrubs real values out of the responses.

If a sandbox, or the provider hosting it, is breached, the attacker gets placeholders and one token. You revoke that token, box or project in about a second, and you never have to rotate a key at the upstream provider.

```
                 admin laptop
          gwctl (offline admin key: signs bundles, seals secrets)
                       │  signed bundle (secret values sealed to each node)
                       ▼
     ┌──────────── gwcp: control plane ─────────────┐
     │ ciphertext + metadata only · mints box tokens │
     │ revocations (long-poll) · audit · dashboard   │
     └──────┬────────────────────────────┬───────────┘
   bundle + revocations           audit events (metadata only)
            ▼                            ▲
  ┌────────── gwd: data plane (1..n nodes) ───────────┐
  │ :8443 explicit HTTPS proxy, selective MITM        │   real key ──▶ api.github.com
  │ :443  reverse proxy /t/<token>/p/<NAME>/…         │   real key ──▶ api.openai.com …
  │ in-memory bundle · encrypted cache · /metrics     │
  └──────────────────────▲────────────────────────────┘
                         │ one token, placeholders only
           box: GH_TOKEN=gw_ph_GH_TOKEN, HTTPS_PROXY=https://project-a:<token>@gw…
```

## Features

- **Swap anywhere.** Placeholders are replaced in any header (`Authorization`, `x-api-key`, custom ones), inside HTTP Basic (how `git` sends tokens), in the path and query, and in JSON, form and text bodies. Values are re-encoded for each format.
- **Format-preserving placeholders.** `sk_live_gwph_STRIPE_API_KEY` keeps working with clients that check a key's prefix.
- **Selective MITM.** Only port 443 of a secret host is decrypted, with a **name-constrained CA** whose permitted DNS names are exactly those hosts. Every other destination is an authenticated blind TCP tunnel.
- **Reverse mode.** `/t/<token>/p/<NAME>/…` works for clients with a base-URL setting, with no CA and no CONNECT round trip.
- **Response scrubbing.** Real values are replaced with placeholders in response headers and bodies: raw, URL-encoded, JSON-escaped, and inside base64. An echoed `Authorization: Basic …` comes back decoding to the placeholder. Scrubbing streams, so server-sent events still arrive live.
- **Alarms.**
  - `leak`: a box sent a real value, which is blocked.
  - `canary`: a decoy secret was touched, which is blocked.
  - `stray`: a placeholder went somewhere it isn't allowed. It's harmless, but logged.
  - Method allowlists per secret.
- **Split trust.** The admin key that defines secrets and grants stays offline. The control plane stores only ciphertext and can mint tokens only within limits the admin set. Nodes refuse unsigned or older bundles. An opt-in [web admin mode](#web-admin-mode-opt-in---admin-key) trades some of this separation for managing secrets, folders and tokens from a browser.
- **Instant revocation.** Revoke a token, box, project or secret. It long-polls to every node, which also cuts that box's open connections. In tests it takes about 10 ms.
- **Keeps serving during outages.** Nodes enforce the last verified state from an encrypted local cache while the control plane is down.
- **Metadata-only audit.** The control plane records host, method, status, latency and secret names. It discards request paths and free-form notes, which can carry credentials. Prometheus `/metrics` included.
- **Small and boring.** Go standard library plus `golang.org/x/crypto` and `x/term`. HTTP/2 on both legs.

## MITM mode vs reverse mode

| | Explicit proxy + selective MITM (`:8443`) | Reverse mode (`:443`, `/t/<token>/p/<NAME>/…`) |
|---|---|---|
| Works with | any client that honors `HTTPS_PROXY` (curl, `gh`, git, Python, Go, Node with `NODE_USE_ENV_PROXY=1`) | clients with a base-URL setting (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, `HF_ENDPOINT`, `git url.<base>.insteadOf`, SDK `baseURL`) |
| Box needs | the gateway CA in its trust store, for secret hosts only | nothing but the URL |
| Cold-request cost | one extra round trip for CONNECT, plus TLS to the gateway | none beyond TLS to the gateway |
| Token travels in | `Proxy-Authorization`, inside TLS when the proxy URL is `https://` | the URL path, inside TLS |
| Non-secret traffic | blind tunnel, or `NO_PROXY` to go direct | not involved |
| Pick it when | the client hardcodes `https://api.…` | you can point the client at a base URL |

Use reverse mode wherever a client lets you, and MITM for the rest. `deploy/box/gw-env` sets up both on a box.

## Quickstart (one machine, about 2 minutes)

You need Go 1.27 or later, curl and openssl. `make smoke` runs the same flow below, scripted end to end.

```bash
make build                                    # bin/gwd bin/gwcp bin/gwctl
export GW_CONFIG=$PWD/.demo/admin GW_CP_URL=http://127.0.0.1:18090 GW_ADMIN_TOKEN=demo-admin-token
mkdir -p .demo && echo -n $GW_ADMIN_TOKEN > .demo/admin-token

ADMIN_PUB=$(bin/gwctl admin keygen)           # offline root of trust
CTL_PUB=$(bin/gwcp keygen --out .demo/control.key)
NODE_PUB=$(bin/gwd keygen --out .demo/node.key)

bin/gwcp serve --admin-pub $ADMIN_PUB --control-key .demo/control.key --admin-token .demo/admin-token \
  --data .demo/cp --listen 127.0.0.1:18090 &

bin/gwctl init
bin/gwctl control add $CTL_PUB --max-ttl 48h
bin/gwctl node add gw-node-1 --pubkey $NODE_PUB --proxy-url https://localhost:18443 \
  --reverse-url http://127.0.0.1:18081 > .demo/node-token
printf 'demo-secret-value-123\n' | bin/gwctl secret set DEMO_KEY --hosts httpbin.org
bin/gwctl project add project-a && bin/gwctl grant project-a DEMO_KEY
bin/gwctl ca init --out .demo/ca

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost -keyout .demo/px.key -out .demo/px.crt
bin/gwd serve --node-id gw-node-1 --admin-pub $ADMIN_PUB --node-key .demo/node.key \
  --ca-cert .demo/ca/ca.pem --ca-key .demo/ca/ca.key --control-url $GW_CP_URL --node-token .demo/node-token \
  --cache .demo/cache.enc --tls-cert .demo/px.crt --tls-key .demo/px.key \
  --proxy-addr 127.0.0.1:18443 --reverse-addr 127.0.0.1:18081 --metrics-addr 127.0.0.1:19108 &

bin/gwctl token mint --project project-a --box demo-box --ttl 1h > .demo/box.env   # what a box receives
set -a; . .demo/box.env; set +a
curl -s --proxy "https://project-a:$GW_TOKEN@localhost:18443" --proxy-cacert .demo/px.crt \
  --cacert .demo/ca/ca.pem -H "X-Key: $DEMO_KEY" https://httpbin.org/headers
# httpbin received the real value; the response shows "X-Key": "gw_ph_DEMO_KEY"
bin/gwctl revoke box project-a/demo-box       # the next request gets 407
```

## Security model

| Key | Lives | Can |
|---|---|---|
| Admin Ed25519 (`gwctl admin keygen`) | offline, on the admin's machine (or on gwcp in opt-in [web admin mode](#web-admin-mode-opt-in---admin-key)) | sign bundles: secrets, hosts, grants, nodes, control keys |
| Node X25519 (`gwd keygen`) | each node, as a systemd credential | unseal secret values sealed to that node |
| Control Ed25519 (`gwcp keygen`) | control plane | mint box tokens for the projects and max TTL the bundle allows; sign revocations, which only remove access |
| Name-constrained CA | each node, as a systemd credential | issue certificates for the secret hosts only |

| If this is compromised | The attacker gets | Mitigation |
|---|---|---|
| A sandbox | its token, so the ACL'd hosts until revoked, plus placeholders. Never a real value: echoes are scrubbed, and a real value sent by a box is blocked | per-project grants, method allowlists, short TTLs, revocation, least-privilege upstream keys |
| The sandbox provider | every box token and env var. No real keys | revoke the provider's projects; nothing to rotate upstream |
| The control plane | audit metadata, a DoS, tokens within the control key's limits | it cannot read secrets, add hosts or grants, or roll nodes back (signed, versioned bundles; `gwctl` pins node keys and the last version it signed). In web admin mode this row no longer holds: see below |
| The CA key | certificates for secret hosts only, and it still needs a network position on a box | name constraints; one CA per deployment; trust it only inside sandboxes |
| A data-plane node | the secrets in its memory and its traffic. This is the trusted component | dedicated minimal host, hardened systemd unit (`DynamicUser`, `LoadCredential`, no swap or core dumps), `kernel.yama.ptrace_scope=2`, canary secrets |

What bouncer is not:

- **Not a firewall.** Boxes keep direct internet access unless you remove it.
- **Not a decoder for every format.** A real value hidden inside an encoding other than the ones listed above (for example gzip, or encryption done by the upstream) can't be scrubbed. Keep upstream keys least-privilege and spend-capped.

## Repository layout

```
cmd/gwd  cmd/gwcp  cmd/gwctl     the binaries
internal/gw        wire formats: bundle, revocations, tokens, sealing, placeholders, host matching
internal/engine    per-request rules (shared by proxy and reverse mode), streaming scrubber
internal/ca        name-constrained CA and leaf cache
internal/gwd       data plane: CONNECT + selective MITM (h1/h2), reverse mode, sync, cache, audit, metrics
internal/cp        control plane: store, node and admin APIs, long-poll, dashboard, opt-in web admin, Uptime Kuma push
internal/bundle    bundle edits shared by gwctl and the web admin: secrets, folders, grants, env block
internal/ctl       gwctl
internal/testkit   test fixtures (fake values only)
deploy/            hardened systemd units, sysctl, Caddyfile, box-side gw-env, latency probe, e2e smoke
phase1/            bouncer_mitm: the same rules as a single-node mitmproxy add-on (see phase1/README.md)
```

## Web console

The console uses a sidebar on desktop and a fold-down menu on narrow screens. Its Light/Dark switch starts with your system preference and remembers your choice on that browser. `gwcp` embeds the pages and assets in its binary and loads nothing from a CDN.

| Page | Use it to |
|---|---|
| Overview (`/`) | See 24-hour calls and alarms, latency by host, polling nodes, live box tokens, and the current bundle. Kill or restore access by project, box, secret, or token. |
| Events (`/events`) | Filter recent audit events by project, box, secret, host, or kind, or show only alarms. Stray hosts show where a box sent a placeholder outside its allowlist. |
| Nodes (`/nodes`) | Inspect pinned public keys, proxy and reverse URLs, polling status, bundle adoption, and secrets that still need to be sealed for a node. |

<p>
<img src="docs/screenshots/dashboard.png" alt="Light mode: gateway overview, node health, host latency, and kill switches" width="49%">
<img src="docs/screenshots/events.png" alt="Dark mode: filtered alarms with stray hosts highlighted" width="49%">
</p>

### Web admin mode (opt-in `--admin-key`)

By default the admin key stays on the admin's machine. If you run a single-owner gateway on a private network and want to manage secrets and folders from a browser, you can give `gwcp` the admin key instead:

```ini
# deploy/systemd/gwcp.service
LoadCredential=admin.key:/etc/bouncer/creds/admin.key
ExecStart=/usr/local/bin/gwcp serve --listen 127.0.0.1:8090 --data /var/lib/bouncer-cp \
    --admin-key ${CREDENTIALS_DIRECTORY}/admin.key
```

`/admin` redirects to `/admin/secrets` and enables these pages:

- **Secrets** (`/admin/secrets`): search by name, placeholder, or host, and filter by folder, state, canary, or missing sealed copies. Copy a placeholder or reverse URL, check grants and recent usage, and kill, restore, or delete a secret.
- **Add or rotate** (`/admin/secrets/new`, `/admin/secrets/rotate?name=…`): enter a write-only value. On add, choose the policy and folder grants in one signed update. Rotation replaces the value and seals it to every enrolled node while keeping the placeholder, policy, and grants.
- **Folders** (`/admin/folders`): create, delete, or clone a folder's grants, then choose which secrets it can access. Mint a token for a box and TTL, copy its one-time environment and reverse-mode setup command, and revoke or restore unexpired tokens. The console keeps the token ID and metadata, never the token itself.

<p>
<img src="docs/screenshots/secrets.png" alt="Dark secrets directory with filters and copyable reverse URLs" width="49%">
<img src="docs/screenshots/folders.png" alt="Light folder grant editor, mint form, and token list" width="49%">
<img src="docs/screenshots/add.png" alt="Light add secret form with host and method policy and folder grants" width="49%">
<img src="docs/screenshots/rotate.png" alt="Dark rotation page with an empty value and unchanged policy" width="49%">
<img src="docs/screenshots/mint.png" alt="One-time token result with redacted token and copyable environment" width="49%">
<img src="docs/screenshots/nodes.png" alt="Dark node inspector with bundle and sealing coverage" width="49%">
</p>

[Mobile secrets](docs/screenshots/mobile.png) · [Mobile navigation](docs/screenshots/mobile-menu.png)

Screenshots come from a disposable `gwcp` and `gwd` demo with synthetic data. The mint screenshot redacts the token in both places it appears. The mobile screenshots use a narrow Chromium viewport.

All console pages use the same gate: loopback plus a `Tailscale-User-Login` in `--logins`, or the `--admin-token` bearer. Browser form POSTs, including kill switches, also need a per-user CSRF token and a same-origin `Sec-Fetch-Site` or `Origin`. `gwcp` refuses to start if the key doesn't match `--admin-pub`. Without `--admin-key`, every `/admin` route returns 404; Overview, Events, Nodes, and kill switches still work.

Node enrollment stays in `gwctl` (`gwctl node add`), so node keys never come from a browser. `gwctl` keeps working alongside the web admin; both sign with the same admin key, and gwctl accepts bundles the web admin signed since its last run.

**Tradeoff.** In this mode, whoever controls the `gwcp` host or its admin login controls the root of trust: they can point a secret at a host they own and have nodes send it there, or grant any secret to any project. They still can't read stored values from disk, since those stay sealed to the nodes. Use it only where the control plane is as trusted as your laptop: a single-owner host, reachable only over your private network, with no untrusted agents and password-gated sudo. Offline-key mode remains the default and is the right choice for maximum separation.

## Production deployment

**Data-plane nodes.** Use two or more small dedicated hosts in different failure domains, placed near your sandboxes. They should run no agents and have no sudo-capable users.

1. On the node, run `gwd keygen --out /etc/bouncer/creds/node.key` and copy the printed public key to the admin machine over SSH.
2. On the admin machine, run `gwctl node add gw-node-1 --pubkey … --proxy-url https://gw-node-1.example.com:8443 --reverse-url https://gw-node-1.example.com`. It prints the node's API token; save it as `/etc/bouncer/creds/node-token` on the node.
3. On the admin machine, run `gwctl ca init --out ca`. Copy `ca.pem` to `/etc/bouncer/ca.pem` and `ca.key` to `/etc/bouncer/creds/ca.key` on each node.
4. Install `deploy/caddy/Caddyfile`, `deploy/sysctl/90-bouncer.conf` and `deploy/systemd/gwd*.{service,path}`. Fill in `/etc/bouncer/gwd.env` (`GW_NODE_ID`, `GW_ADMIN_PUB`, `GW_CONTROL_URL`). Symlink Caddy's certificate for the node's name to `/etc/bouncer/proxy.{crt,key}`.
5. Open `:8443` (proxy) and `:443` (reverse mode, `/healthz`) to your sandboxes. Keep `/metrics` on loopback.

**Control plane.** Run `gwcp keygen`, install `deploy/systemd/gwcp.service`, and publish it only on a private network, for example with `tailscale serve`. The dashboard trusts the `Tailscale-User-Login` header only from loopback, and only for the logins in `--logins`. Automation can use the `--admin-token` bearer. Authorize its key from the admin machine with `gwctl control add <CONTROL_PUB> --projects '*' --max-ttl 720h`.

**Secrets.** Run `gwctl secret set NAME --hosts …` (hidden prompt; the value is sealed to every enrolled node), then `gwctl grant <project> NAME…`. `gwctl project add project-b --clone project-a` copies one project's grants to a new one. After enrolling a new node, run `gwctl secret rotate NAME` for each secret so the new node can unseal it; gwctl lists which ones.

**Boxes.** Run `gwctl token mint --project project-a --box box-1 --ttl 24h`. Give the box the env block it prints, the CA certificate at `/etc/bouncer/gateway-ca.pem`, and `deploy/box/gw-env`. Then on the box:

- `gw-env exec CMD`: run one command through the fastest healthy node. The proxy variables apply to that process only, so bulk traffic still goes direct.
- `eval "$(gw-env print)"`: set up reverse-mode base URLs and git `insteadOf`.
- `gw-env shims DIR`: wrap CLIs such as `gh`.

**Kill switches.** Use the dashboard, or `gwctl token revoke ID`, `gwctl revoke box|project|secret VALUE`, and `gwctl restore …`.

Before choosing node locations, run `deploy/scripts/gw-latency-probe.sh` from a box. It compares TLS time and TTFB for each API, direct and through the gateway.

## Development

```bash
make test     # go vet, go test -race ./..., and the phase1 pytest suite (creates .venv on first run)
make smoke    # the real binaries on loopback against httpbin.org with a fake secret
```

## License

MIT. See [LICENSE](LICENSE).
