<div align="center">

<img src="assets/banner.svg?v=2" alt="CLIX — VPN / WARP Client" width="540">

<br>

**Minimalist cross-platform VPN / WARP client with a terminal ASCII interface**

Built with **Rust**, **eframe/egui**, and **sing-box 1.14.x** · Compact `328×452` widget · System tray · 0% idle CPU

[![Release](https://img.shields.io/github/v/release/silverheadly/CLIX?style=flat-square&color=50FF30&labelColor=0D0D0D)](https://github.com/silverheadly/CLIX/releases)
[![Platform](https://img.shields.io/badge/platform-Windows%20x64%20%7C%20Linux-0D0D0D?style=flat-square&labelColor=0D0D0D&color=cccccc)](#architecture)
[![Core](https://img.shields.io/badge/core-sing--box%201.14.x-0D0D0D?style=flat-square&labelColor=0D0D0D&color=50FF30)](#architecture)

<br>

[Русский](README.md) · **English**

</div>

---

## Screenshots

<div align="center">

| Home (`OFF`) | Connected (`ON`) | VPN & Subscriptions |
| :---: | :---: | :---: |
| <img src="assets/screenshots/main-idle.png" width="250" alt="CLIX Home — disconnected"> | <img src="assets/screenshots/main-connected.png" width="250" alt="CLIX Home — connected"> | <img src="assets/screenshots/vpn.png" width="250" alt="VPN tab — server list"> |
| Terminal `>` prompt background | Mirrored ASCII Wi-Fi signal | ASCII padlock · `VLESS` · honest RTT |

| Options (`OPT`) | Split Tunneling (`APPS`) |
| :---: | :---: |
| <img src="assets/screenshots/opt.png" width="250" alt="OPT tab — UI, service, and diagnostics settings"> | <img src="assets/screenshots/apps.png" width="250" alt="APPS tab — app selection"> |
| ASCII gear · theme presets · diagnostics | Overlapping ASCII windows · `EXCLUDE` / `ONLY` |

</div>

<sub>All screenshots use dummy test data (IP `198.51.100.42`, domains `example.com`).</sub>

---

## Download & Run (Windows)

1. Go to **[Releases](https://github.com/silverheadly/CLIX/releases/latest)** and download `CLIX-v0.1.0-win64-portable.zip`.
2. Extract the archive to any folder (e.g. `C:\Apps\CLIX`).
3. Run `clix.exe` **as administrator** (required to create the TUN interface and manage routes).

> Portable mode is enabled out of the box (`portable.txt` next to `clix.exe`): settings, subscriptions, and logs are stored locally inside the application folder.

---

## Features

- **VPN subscriptions & parsing** — supports `VLESS` (incl. `Reality`), `VMess`, `Trojan`, `Shadowsocks`, `Hysteria`/`Hysteria2`, `WireGuard`, `Clash YAML`, and `sing-box JSON`, with background auto-updates and provider metadata.
- **Cloudflare WARP (`usque/tunnel`)** — built-in `tunnel.exe` integration with configurable `ENDPOINT`, `SNI`, `HTTP/2`, and automatic re-registration in the `WARP` tab.
- **Accurate latency checks** — measures RTT via `SOCKS5 CONNECT` (RFC 1928/1929) through the `control-in` inbound, and when the core is stopped uses a direct Windows socket bound to the physical interface (`IP_UNICAST_IF`) to avoid fake `1 ms` replies from third-party TUN adapters.
- **Split tunneling (`APPS`)** — `EXCLUDE` mode (bypass tunnel) and `ONLY` mode (whitelist `WLIST`: route only selected apps through the tunnel), with fast process search and icons.
- **RU traffic bypass (`direct`, enabled by default)** — `ИСКЛЮЧАТЬ РФ-ТРАФИК (DIRECT)` toggle at the top of `# СЕРВИС` (`< OPT`) routes `.ru`, `.рф`, `.su`, `.xn--p1ai` (plus locally cached `geoip-ru` / `geosite-category-ru` `.srs` rulesets in `ruleset/`) directly outside VPN and WARP, resolving via `local-dns`.
- **Themes & animations** — dynamic palette derived from a single HEX accent (`PHOSPHOR`, `AMBER`, `CYAN`, `CRIMSON`, `MONO`, or custom color), procedural 3D SDF ASCII art on every screen, and a smooth animations toggle.
- **Low resource footprint** — hiding to the system tray trims the working set and stops repaints (`0% CPU` in the background).
- **Privacy by default** — sends a neutral `X-Device-Model: CLIX Desktop` header on subscription requests (no motherboard/DMI model).

---

## Architecture

```text
┌─────────────────────────────────────────────────────────────┐
│  CLIX (Rust + eframe / egui, 328×452, Win32 / Wayland+X11)  │
│  • shared UI: src/ui.rs, src/buttons.rs, src/bg3d.rs, blur  │
│  • subscriptions & configs: src/vpn.rs, src/subscription.rs │
└──────────────┬──────────────────────────┬───────────────────┘
               │                          │
      ┌────────▼────────┐        ┌────────▼────────┐
      │   sing-box      │        │  usque / tunnel │
      │   (1.14.x TUN)  │        │  (WARP client)  │
      │  172.30.0.1/30  │        │   tunnel.exe    │
      └────────┬────────┘        └────────┬────────┘
               │                          │
      ┌────────▼──────────────────────────▼────────┐
      │  control-in (127.0.0.1:<port>, SOCKS5)     │
      │  → control-direct (DoH https://1.1.1.1)    │
      │  → Win32 Job Objects / Clix* scheduler     │
      └────────────────────────────────────────────┘
```

| Component | Role |
| :--- | :--- |
| **`src/main.rs`** | Entry point, UAC elevation, `SingleInstanceGuard` (`Local\ClixApp` / `Local\ClixShow`), platform backend selection via `cfg(target_os)`. |
| **`src/backend.rs`** | Windows backend: `Clix*` tasks, RAII WinHTTP, `GetAdaptersAddresses`, `IP_UNICAST_IF`, clipboard, system tray. |
| **`src/backend_linux.rs`** | Linux backend: Wayland/Hyprland/X11, `ksni` SNI tray, `curl`, `xdg-open`, `.desktop` autostart. |
| **`src/vpn.rs`** | Subscription parser and strict `sing-box 1.14.x` config generator (`control-in → sniff → hijack-dns` order, `route_exclude_address`, `WLIST`). |
| **`src/bg3d.rs` / `src/blur.rs`** | Procedural 3D SDF ASCII renderer (`>`, Wi-Fi, padlock, cloud, gear, `APPS` windows) and OpenGL background blur. |
| **`src/buttons.rs` / `src/ui.rs`** | Shared TUI primitives (`term_item`, `terminal_input`, `term_scroll_area`, `marquee`), screens, and diagnostics. |
| **`src/device.rs`** | Built-in SHA-256 for `X-HWID` and neutral subscription headers (`X-Device-Model: CLIX Desktop`). |

### Key Safety & Networking Invariants
- **Strict config validation:** every generated JSON config is checked with `sing-box.exe check -c`.
- **Direct DoH `https://1.1.1.1`:** `local-dns` / `control-dns` never depend on a dead proxy; `www.cloudflare.com → control-dns` keeps tunnel verification responsive.
- **Routing loop protection:** `INFRA_NAMES` (`sing-box.exe`, `tunnel.exe`, `usque.exe`, `happ.exe`, `xray.exe`) always bypass via `direct`; `tun-in` uses `172.30.0.1/30`.
- **Process lifecycle:** child processes are managed and stopped cleanly, preventing orphaned `sing-box.exe` / `tunnel.exe` instances.

---

## Build from Source

Requires **Rust** (`x86_64-pc-windows-gnu` or `x86_64-pc-windows-msvc` toolchain):

```powershell
# Check and run unit tests (95 passed)
cargo check --all-targets
cargo test --no-fail-fast

# Release build (embedded icon and VERSIONINFO via build.rs)
cargo build --release

# Assemble a clean portable package in dist\CLIX-portable\
powershell -ExecutionPolicy Bypass -File scripts\pack_release.ps1
```

### Latest Build (2026-12-29)
- Added `ИСКЛЮЧАТЬ РФ-ТРАФИК (DIRECT)` toggle (`bypass_ru`, enabled by default `true`) as the first item under `# СЕРВИС` in `< OPT`: routes `.ru`, `.рф`, `.su`, `.xn--p1ai` (plus locally cached `geoip-ru` / `geosite-category-ru` `.srs` rulesets prefetched directly in the background into `ruleset/`) to `direct` and resolves them via `local-dns`, preserving the strict `control-in → sniff → hijack-dns → INFRA_NAMES → bypass_ru` rule order.
- Removed the `# СТАТУС` header in `< WARP` (status rows `LINK:`, `TUN:`, `ENDPOINT:` remain directly below the settings).
- Tests: `95 passed; 0 failed; 3 ignored` · `portable\clix.exe`: `4 033 024` bytes · MD5 `C92450AAD3EA8B39119048908FD5ADBB`.

---

<div align="center">
<sub>Fonts: IBM Plex Mono (OFL) and Braille (OFL) — see <code>assets/</code>.</sub>
</div>
