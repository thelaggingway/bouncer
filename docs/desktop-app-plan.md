# Bouncer Desktop App — Design & Implementation Plan

## 1. Goal

Package **Bouncer** as a downloadable, cross-platform native desktop application (**Bouncer Desktop**) so anyone can run it easily without touching a terminal or manually managing systemd units—while preserving Bouncer's full cryptographic trust model and supporting both **local-only** and **remote VPS** workflows in a single app.

Because `gwcp`, `gwd`, and `gwctl` are already pure Go (~4.5 MB RAM combined, zero external database) and the Web Admin UI is embedded HTML/CSS/JS, we can wrap the existing Go packages directly in **Wails v2** (Go + native OS WebView) into a single ~15–20 MB native binary for **Linux**, **macOS**, and **Windows**.

---

## 2. Three Operating Modes (Profile-Selectable in One App)

Users can create one or more **profiles** in Bouncer Desktop and switch between them from the app's profile switcher:

| Mode | Where Proxy (`gwd`) Runs | Where Root `admin.key` Lives | Best For |
|---|---|---|---|
| **1. Local** *(All-in-One, Zero-VPS)* | Embedded inside Bouncer Desktop (`127.0.0.1:8443` selective MITM, `127.0.0.1:8081` reverse/bootstrap) | Local **OS Keychain** | Zero-VPS quickstart: download app → add keys → protect local coding agents (`claude`, `opencode`, `codex`), Docker containers, and local VMs immediately. |
| **2. Remote Client** *(Server-Managed)* | Always-on remote VPS (`gwcp --admin-key` + `gwd`) | On the remote VPS | Users who already run a hardened server and want a native desktop app with tray quick-mint, live alarm notifications, and kill switches over Tailscale or HTTPS. |
| **3. Remote Zero-Trust** *(Local Root Key + Ciphertext-Only Server)* | Always-on remote VPS (`gwcp` **without** `--admin-key` + `gwd`) | **Local OS Keychain only** (never leaves the laptop) | Maximum security for 24/7 cloud sandboxes: the VPS never holds `admin.key` or plaintext secrets; Bouncer Desktop seals & signs bundle updates locally (`PUT /v1/admin/bundle`) and pushes ciphertext to `gwcp`. |

### How Each Mode Functions Internally

#### Mode 1 — Local (Embedded Control Plane + Data Plane)
1. On first launch in Local mode, Bouncer Desktop generates `admin.key`, `control.key`, `node.key`, and a name-constrained `ca.key` + `ca.pem`, storing private keys in the **OS Keychain** (`internal/keystore`) and non-secret state in `~/.config/bouncer/local/`.
2. Runs `cp.Server` and `gwd.Node` **in-process** (no child process management, clean shutdown on app quit):
   - Local Web UI & control API on an ephemeral loopback port (or `127.0.0.1:8090`), rendered inside the Wails WebView.
   - Local selective MITM proxy on `127.0.0.1:8443` and reverse/bootstrap listener on `127.0.0.1:8081`.
   - Local node is auto-enrolled (`local`) with `ProxyURL=https://127.0.0.1:8443` (or `http://127.0.0.1:8443` for loopback-only if TLS disabled) and `ReverseURL=http://127.0.0.1:8081`.
3. Any local shell, Docker container (`host.docker.internal`), or VM runs the 1-line `/init` bootstrap and gets `gw_ph_*` placeholders + CA bundle + proxy env vars automatically.
4. *(Phase 3 optional)* **Expose to Cloud** toggle: lets the user attach a Cloudflare Tunnel or Tailscale Funnel to the local listener with a clear UI indicator that cloud sandboxes depend on the laptop staying awake.

#### Mode 2 — Remote Client (Server-Managed)
1. User adds a Remote Client profile with:
   - Server URL (e.g. `https://bouncer-admin.tailnet.ts.net:8090` or `https://cp.example.com`)
   - Authentication: Bearer `AdminToken` (stored in OS Keychain) or ambient Tailscale identity.
2. Desktop app embeds a local authenticated reverse proxy on `127.0.0.1:<ephemeral>` that injects the stored `Authorization: Bearer <token>` header and forwards requests to the remote `gwcp`, rendering the remote UI inside the Wails WebView.
3. Background poller queries `/v1/admin/status` and `/v1/admin/events` to drive tray status and native OS notifications on `stray`, `leak`, or `canary` alarms.

#### Mode 3 — Remote Zero-Trust (Local `admin.key` + Ciphertext-Only `gwcp`)
1. Remote VPS runs `gwcp` **without `--admin-key`** (ciphertext-only mode: `gwcp` cannot add/edit/rotate secrets or change folder grants) and `gwd` (unseals secrets with its own `node.key`).
2. User adds a Remote Zero-Trust profile in Bouncer Desktop:
   - Server URL + `AdminToken` (stored in OS Keychain).
   - Imports or generates `admin.key` (Ed25519) in the **local OS Keychain** + pins enrolled node X25519 public keys in `~/.config/bouncer/profiles/<id>/pins.json` (protecting against a compromised control plane swapping a node's sealing key).
3. Desktop app runs a local **Zero-Trust Web Admin bridge** (`internal/desktop/zerotrust.go`) on `127.0.0.1:<ephemeral>` serving the **exact same** `/admin/*`, `/tokens`, `/events`, `/nodes`, and `/` UI:
   - **Reads** (`/`, `/tokens`, `/events`, `/nodes`, `/admin/secrets`, `/admin/folders`): fetches the signed bundle (`GET /v1/admin/bundle`), verifies the Ed25519 signature + node key pins locally, fetches status/tokens/events from `gwcp`, and renders the UI locally.
   - **Bundle writes** (Add/Rotate/Edit/Delete Secret, Create/Clone/Delete Folder, Save Grants): applies the edit using `internal/bundle` locally, seals secret values directly to every pinned node's X25519 public key in memory, drops plaintext immediately, bumps `bundle.Version`, signs with the local OS Keychain `admin.key`, and pushes via `PUT /v1/admin/bundle`.
   - **Runtime actions** (Mint Token, Extend TTL, Revoke/Restore): forwards to `gwcp`'s control-key endpoints (`POST /v1/admin/tokens`, `POST /v1/admin/tokens/extend`, `POST /v1/admin/revoke`, `POST /v1/admin/restore`).
4. Result: **the remote control plane never sees a plaintext secret or the root signing key**, yet the user gets the full Web Admin UI and 24/7 cloud sandbox availability.

---

## 3. Native Desktop Features (All Modes)

- **OS Keychain integration (`internal/keystore`):**
  - Stores private keys (`admin.key`, `control.key`, `node.key`, `ca.key`) and remote `AdminToken` credentials in macOS Keychain, Linux Secret Service / KWallet, or Windows Credential Manager (`zalando/go-keyring`), with an in-memory/file fallback backend for CI & headless testing.
- **Profile Switcher & Onboarding Wizard:**
  - First launch offers 3 clear cards: *Start Local (Zero-VPS)*, *Connect to Existing Server*, *Connect Zero-Trust Server (Root Key on This Device)*.
  - Switch profiles anytime from the top bar or tray without losing state or leaking listeners.
- **System Tray:**
  - Live health dot (green = healthy/polling, amber = degraded, red = alarm/offline).
  - **Quick Mint:** one-click *"Mint 1h token (copy `/init`)"* for a favorite folder/box straight to clipboard.
  - **Emergency Kill Switch:** quick access to revoke active tokens or pause the local proxy.
- **Native OS Alarm Notifications:**
  - Background poller checks `/v1/admin/events` (deduped by event timestamp/cursor) and triggers native desktop notifications whenever `Event.Alarm()` is true (`stray`, `leak`, or `canary`).

---

## 4. Proposed Repo Layout

```text
bouncer/
├── cmd/
│   ├── gwcp/                  # Existing control plane binary
│   ├── gwd/                   # Existing data plane binary
│   ├── gwctl/                 # Existing admin CLI
│   └── bouncer-desktop/       # NEW: Wails v2 desktop app entrypoint + tray + wails.json
├── internal/
│   ├── keystore/              # NEW: OS Keychain abstraction + test/file backend
│   ├── desktop/               # NEW: Profile store, Mode 1/2/3 controllers, Zero-Trust UI bridge, alarm poller
│   ├── cp/                    # Existing (expose clean template/handler helpers for Zero-Trust bridge)
│   ├── gwd/                   # Existing (expose clean in-process lifecycle helper)
│   ├── bundle/                # Existing (reused directly by Mode 3 local sealing/signing)
│   ├── ca/                    # Existing (auto-expanding name-constrained CA)
│   └── gw/                    # Existing wire formats & crypto
└── docs/
    └── desktop-app-plan.md    # This document
```

---

## 5. Phased Implementation Plan

### Phase 1 — Core Engine, Keystore & All 3 Modes (Headless-Testable Go)
1. **`internal/keystore`:** Define `Store` interface (`Get`, `Set`, `Delete`) with OS Keychain implementation (`zalando/go-keyring`) and `MemoryStore` / encrypted `FileStore` for tests and headless environments.
2. **`internal/desktop/profiles.go`:** Profile schema (`id`, `name`, `mode: local|remote|zerotrust`, `server_url`, `proxy_url`, `reverse_url`, `favorite_folder`, `favorite_box`), JSON persistence in user config dir (`0600`), and pin verification storage for Mode 3.
3. **`internal/desktop/local.go` (Mode 1):** In-process `cp.Server` + `gwd.Node` runner with automatic first-run keygen/bundle init, loopback listeners, graceful `Close()`, and clean port management.
4. **`internal/desktop/remote.go` (Mode 2):** Authenticated local loopback proxy to a remote `gwcp` server + health/alarm poller.
5. **`internal/desktop/zerotrust.go` (Mode 3):** Local Zero-Trust Web Admin server reusing `internal/cp`'s UI templates and `internal/bundle` sealing/signing so Mode 3 talks to a ciphertext-only remote `gwcp` while keeping `admin.key` strictly local.
6. **`internal/desktop/manager.go`:** Unified `Manager` managing profile switching (ensuring clean teardown of previous mode's listeners/pollers), `QuickMint()`, and alarm notification callbacks.

### Phase 2 — Wails v2 Desktop Shell, Tray & Notifications
1. Scaffold `cmd/bouncer-desktop/` with Wails v2 (Go backend + minimal shell chrome loading the active profile's local loopback URL, plus Profile Switcher & Onboarding modal).
2. Wire system tray menu (status dot, Quick Mint → clipboard, Open Window, Switch Profile, Quit) and native OS notifications on alarms.
3. Verify compilation on Linux (`go test -race ./...`, `wails build` or headless Go build tags so `go test ./...` always passes in CI without GTK/WebKit when `-tags desktop` is omitted).

### Phase 3 — Packaging, Release CI & Optional Local Tunnel
1. Add build-tag separation (`desktop` tag for Wails/WebKit GUI, pure Go default for `go test ./...`).
2. Add GitHub Actions release matrix for Linux (`.AppImage` / `.deb`), macOS (universal `.dmg`), and Windows (`.exe`).
3. Optional Mode 1 "Expose to Cloud" helper (detects `cloudflared` or `tailscale` and displays exact tunnel status + sleep warning).

---

## 6. Verification & E2E Test Matrix (Parent + Child Test Thread)

All 3 modes and cross-mode transitions must be verified end-to-end with **automated Go integration tests** (and real local server/client process combinations spun up in tests):

1. **Mode 1 (Local All-in-One):**
   - Boot `LocalEngine` with `MemoryStore` keystore → add a secret → grant to folder → mint token → fetch `/t/<token>/ca.pem` & `/t/<token>/init` → send HTTPS request through local `:8443` selective MITM proxy to a test upstream → verify placeholder swapped to real value, response scrubbed, non-secret host blind-tunneled, stray host raises alarm, Extend TTL works, Revoke kills immediately.
2. **Mode 2 (Remote Client → Server with `--admin-key`):**
   - Start real `cp.Server` (with `--admin-key`) + real `gwd.Node` as separate servers → connect `RemoteClient` profile → verify UI proxy renders, secret add/rotate/policy-edit works, token mint/extend/revoke works, and alarm poller fires notification callback on a stray/canary event.
3. **Mode 3 (Remote Zero-Trust → Ciphertext-Only `gwcp` + `gwd`):**
   - Start real `cp.Server` **without** `AdminSigningKey` (confirm `/admin/secrets` on remote `gwcp` returns 404!) + real `gwd.Node` enrolled in bundle.
   - Connect `ZeroTrustClient` holding `admin.key` locally → add a new secret via the Desktop Zero-Trust UI → confirm bundle version increments and `PUT /v1/admin/bundle` succeeds → confirm remote `gwcp` state contains **only ciphertext** (no plaintext secret, no `admin.key`) → confirm `gwd` receives the new bundle via long-poll, auto-expands CA domains, and injects the new secret on a live request!
   - Verify pin-mismatch protection: if remote `gwcp` serves a bundle with a tampered node public key, `ZeroTrustClient` refuses to seal secrets to it.
   - Verify token mint, Extend TTL, and Revoke through `ZeroTrustClient`.
4. **Profile Switching & Lifecycle:**
   - Switch `Mode 1 → Mode 2 → Mode 3 → Mode 1` repeatedly → confirm zero goroutine leaks (`-race`), zero port/socket leaks, and clean shutdown.
5. **Real Linux & Omarchy E2E Deployment Matrix (via InstaBox):**
   - Spin up disposable **Debian Linux (`agent-browser`)** and **Arch/Omarchy (`--template omarchy`)** VMs on InstaBox (using `instabox port publish` for live public HTTPS URLs where needed) to test real multi-host combinations end-to-end:
     - **Linux / Omarchy standalone (Mode 1 Local):** Install/run Bouncer Desktop on Debian and Omarchy, verify OS Keychain / Secret Service fallback, embedded `gwcp` + `gwd`, and local sandbox `/init` → MITM swap.
     - **Orb ↔ InstaBox (Mode 2 Remote Client & Mode 3 Remote Zero-Trust):** Run `gwcp` + `gwd` on one side (Amp Orb or InstaBox with published HTTPS port) and Bouncer Desktop client on the other (Debian or Omarchy InstaBox / Amp Orb), verifying live secret sealing/signing, bundle sync, CA auto-expansion, MITM injection, Extend TTL, and Revoke across real network boundaries.
     - Tear down all temporary InstaBox test VMs cleanly once verified.

---

## 7. Implementation Status

Implemented on `feat/bouncer-desktop`:

- Phase 1: `internal/keystore` and `internal/desktop` (profiles and pins, Local, Remote Client, Zero-Trust bridge, Manager with switching, Quick Mint and kill switch). `internal/cp` gained a `Bridge` interface so its web admin can sign locally and delegate publishing and token actions to a remote control plane; `gwd.Run` now waits for its goroutines and `gwd.Node.Close` cuts open tunnels, so profiles switch without leaks.
- Phase 2: `cmd/bouncer-desktop` with Wails v2 behind the `desktop` build tag. Without the tag it builds a headless runner, so `go test -race ./...` needs no GTK or WebKit.
- Phase 3: `deploy/scripts/package-desktop.sh` and `.github/workflows/release-desktop.yml` (Linux `.deb`/`.AppImage`/`.tar.gz`, macOS universal `.dmg`, Windows `.exe`); a `desktop-gui` CI job keeps the tagged code compiling.

Verification:

- `internal/desktop/desktop_e2e_test.go` covers §6 items 1 to 4 in process with real `cp.Server` and `gwd.Node` instances, under `go test -race`.
- `deploy/scripts/desktop-smoke.sh` ran Local mode against real hosts (httpbin.org, postman-echo.com) on disposable InstaBox Debian 13 and Omarchy VMs: 14/14 checks on each.
- Cross-host Zero-Trust: ciphertext-only `gwcp` and `gwd` on a Debian VM behind a public HTTPS port, the desktop engine on another machine. Remote `/admin/secrets` was 404; bundles were signed and sealed on the client; the server's disk held no plaintext and no admin key; `gwd` widened its CA and swapped the secret live; a tampered pin refused the edit; extend and revoke took effect at the node. The VMs were deleted afterwards.
- GUI: the Linux build was driven under Xvfb (onboarding, profile creation, embedded web admin), and the universal macOS `.dmg` was launched on macOS.

Differences from the plan:

- macOS has no status-bar tray icon. The tray library replaces the `NSApplication` delegate Wails depends on, so the same actions live in a **Bouncer** menu in the menu bar, and the window title shows health.
- The AppImage contains the binary only and uses the system's GTK and WebKitGTK 4.1. Packages are unsigned.
- The optional Phase 3 "Expose to Cloud" helper is not built.
