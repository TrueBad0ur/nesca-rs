# nesca-rs

<p align="center"><img src="assets/icon.png" alt="nesca-rs icon" width="120"></p>

**nesca-rs** is a Rust port of the original [NESCA 3](https://github.com/pantyusha/nesca)
network scanner — the legendary netstalking scanner — rebuilt from scratch with the
same cyberpunk desktop interface, buttons and workflow, plus modern internals.

The application icon is a crisp 512px remaster of the original NESCA `nesca.ico`
eye/aperture emblem (white C-ring and cyan pupil) with the Rust logo
(`assets/rust-logo.svg`) badge in the corner; `assets/icon.png` is used as the
window icon and `assets/icon.ico` is embedded into the Windows executable.

## Screenshot

![nesca-rs interface](assets/screenshot.png)

It is an English-only, clean-room Rust implementation: no original C++ code is reused.
The original repository has no license; this project is an independent port released
under the BSD 3-Clause License (see [LICENSE](LICENSE)).

## Features

- **Same one-window cyberpunk UI**: 500×800 frameless window, Scan / Import /
  NS-Track tabs, gradient LEDs, neon logo, graph modes, log console and
  bottom status bar. Drag the header to move the window (native Win32 drag on
  Windows). Rendered entirely on the CPU (`egui_software_backend` +
  `softbuffer`): no OpenGL, Mesa or GPU driver is required, so it works on
  servers, VMs and remote X11/Wayland sessions. The UI uses the bundled thin
  pixel-style terminal font Terminus (TTF) 4.46.0 (see
  `assets/terminal_font.LICENSE.txt`); the `:Edit` dialog uses a clipped,
  scrollable editor for long negative lists.
  The `T` square left of the window buttons is the NS-Track upload indicator
  (black = inactive, green = last upload OK; click opens the NS/Track tab).
- **Secret LED row**: the eight tiny gradient LEDs in the header are the original
  NESCA easter egg. Click them to toggle bits (hover shows the combinations):
  bits 1+3 enable tags-in-chat logging, bits 7+8 negative-hit debug logging,
  bits 2-8 HTML debug logging, and all 8 enable full debug output.
- **IPv4 and IPv6 parity** for targets, CIDR, ranges, import files, DNS masks,
  result links (`[2001:db8::1]:port`) and HTTP `Host` headers.
- **Target input** in one **Scan** tab with an `IP` / `DNS` mode switch:
  - IP mode: `1.2.3.4`, `1.2.3.4-1.2.3.200`, `192.168.0.0/24`, `2001:db8::1`,
    `2001:db8::1-2001:db8::ff`, `2001:db8::/64`, and comma-separated lists such as
    `45.33.32.156, 194.108.117.16, 10.0.0.0/24`
  - DNS mode: original masks `[09][az][0-]`, shorthands `\d`, `\w`, `\l` and TLD
  - Service preset chips (`All`, `Cameras`, `SSH`, `FTP`, `Telnet`, `HTTP`, `RTSP`)
    multi-select and fill the active mode's `PORTS` field with the matching port
    union (e.g. Cameras adds `554`, `8000`, `8443`, `34567`, `37777`); manual port
    edits clear the preset selection, and `:Default ports` restores `All`.
  - Import: `#`/`//` comments, one IP/range/CIDR or DNS hostname per line
    (hostnames use the proper HTTP `Host`/TLS SNI when probing virtual-hosted sites).
    Choosing a file only selects it; edit ports/threads/timeout and press `Start`
- **Scanner core**: concurrent TCP/HTTP/HTTPS(TLS)/RTSP/FTP/SSH/Telnet probing,
  redirects, proxy support (HTTP + CONNECT), negative-response filtering,
  wordlists embedded from the original (overridable from `<data>/pwd_lists/`,
  or imported from the UI `:Brute` button). Closing a camera/SSH/FTP/Telnet
  finding opened from Jobs or Map returns to that overlay.
  HTTPS probing accepts self-signed certificates for scanner targets by default;
  the `TLS:ON/OFF` toggle on the Scan tab enables verified TLS against system CA roots.
- **Camera discovery and viewing**: HTTP(S) camera pages are fingerprinted by
  vendor/device substrings (headers + body, with HTML meta-refresh redirects
  followed); RTSP port 554 is fingerprinted from RTSP responses; auth-protected
  camera pages are still recorded when vendor signatures are present even if no
  credentials match. Clicking a camera opens stream candidates (vendor RTSP
  paths plus HTTP MJPEG/snapshot paths such as `/videostream.cgi`,
  `/mjpg/video.mjpg`, `/axis-cgi/mjpg/video.cgi`, `/cgi-bin/faststream.jpg`).
  `Play stream` handles HTTP(S) MJPEG and snapshots natively in Rust (no ffmpeg
  required); RTSP playback still uses `ffmpeg` from `PATH`. The Cameras preset
  includes port `8082` (Axis alternate web port). Still-image candidates are
  labeled `... still`; `Open external` opens the camera web page for them rather
  than a single JPEG. HTTPS probing uses TLS on `443` and `8443`; `TLS:OFF`
  still encrypts but skips certificate verification, while `TLS:ON` verifies
  against system CA roots.
- **Brute wordlist import (`:Brute` top-right button)**: copies a chosen UTF-8
  `.txt` wordlist into `<data_dir>/pwd_lists/<slot>.txt` with private permissions,
  reloads all lists immediately and shows entry counts. Slots: login, password,
  FTP login/pass, web-form login/pass, SSH (`user:pass` per line).
- **FTP viewer**: FTP banners are recorded during discovery-only scans even
  without credentials; clicking an FTP finding opens the browser with editable
  username/password fields (`anonymous` / `guest` defaults) and a `Connect`
  button, plus directory navigation, preview and download.
- **SSH service discovery**: the default port set includes `22`, `23` and `443`;
  hosts exposing SSH are recorded with their banner even when no matching
  credentials are found. Clicking an SSH finding opens its action panel.
- **Discovery-only scans and manual brute**: IP/DNS/Import scans probe services
  and record banners without trying credentials. Click an SSH finding to open
  its action panel, press `Brute SSH` to try the loaded wordlist explicitly, and
  use `Open SSH console` after credentials are found. `Manual brute` limits
  concurrency; the first SSH list entry stays a honeypot `FAILHIT` canary.
- **Country geolocation**: offline MaxMind `GeoLite2-Country.mmdb` (place it in
  the data dir or set `NESCA_GEOIP_DB`) with HTTP API fallbacks (default
  `https://api.country.is/{ip}`, then `ip.guide`, `ip-api.com` and
  `api.iplocation.net`; custom URLs are also accepted), native OS root
  certificates on Windows/Linux, DNS/private detection and per-IP caching.
  Bulk HTTP lookups are opt-out in the NS/Track tab; responses are size-capped.
- **Service × country map**: `:Map` window with a clickable Natural Earth world
  map (embedded public-domain GeoJSON), service selector (All / Cameras /
  Basic Auth / Other / FTP / SSH / Telnet), countries sorted by frequency and a
  filtered findings list. Drag (left or middle button) to pan, mouse wheel or
  `Ctrl+/-` to zoom, `Fit` resets the view, and `Clear` resets accumulated
  findings/stats/logs/filters. Findings from consecutive IP/DNS/Import scans
  accumulate in the map (identical IP+port+category records are deduplicated).
- **UI zoom**: the window auto-fits the current display at startup; header `-`/`+`
  buttons and `Ctrl+-`/`Ctrl++`/`Ctrl+0` change the scale, and wheel or middle-drag
  pans the layout when zoomed larger than the window. `NESCA_UI_SCREEN=WxH` overrides
  display-size detection (useful in Docker/remote sessions).
- **Network web (`:Net`)**: live concentric spiderweb of the scanned internet.
  The root links only to services on the inner ring; every country connects to
  its dominant service by finding frequency, then owns its subnets (/24 IPv4,
  /48 IPv6) and hosts on outer rings (hosts sit in their country sector).
  Default view draws only short parent/child strands: secondary
  service-country chords and host-service links appear while hovering/clicking
  a node. Curved neon strands, guide rings, pan/zoom/Fit, node labels and
  click-to-inspect details; layout is deterministic and rebuilds when findings
  change (no root or cross-sector hedgehog lines).
- **Camera discovery and viewing**: vendor-aware RTSP/snapshot URL candidates
  (Hikvision, Dahua, Axis, Sony, D-Link, routers, generic ONVIF paths), HTTP
  Basic/Digest and port-554 RTSP Basic/Digest credential brute force, parallel
  RTSP `DESCRIBE` probes with SDP codec detection. HTTP(S) MJPEG streams and
  snapshots play natively in Rust (no ffmpeg needed); RTSP playback uses
  `ffmpeg` from `PATH` when available (the optional `runtime-camera` Docker
  target bundles it). Found camera lines are clickable in the log and open the
  stream window with credentials prefilled.
- **Camera error details**: hovering a candidate row, message line or the video
  error shows the full URL and probe/player error; still-image snapshot
  candidates are labeled `... still` and play in refresh mode.
- **Immediate sessions**: found SSH credentials open an authenticated SSH console
  (auto-runs `id`); found Telnet credentials open a Telnet console with automatic
  login; found FTP credentials open an FTP browser (clickable from the log, map
  and Jobs/findings table).
- **FTP viewer/downloader**: passive-mode FTP browser (EPSV/PASV, MLSD with LIST
  fallback) with directory navigation, text preview, JPEG/PNG preview and file
  download into `<output>/downloads/<host>_<port>/`; works with IPv4 and IPv6.
- **Results**: `results_<date>_<target>/` with `camera.html`, `other.html`,
  `auth.html`, `ftp.html`, `ssh.html`, `telnet.html`, `results.jsonl` and
  `summary.json`. All user/server text is HTML-escaped (fixes the original XSS).
  On Unix result directories/files and FTP downloads are created with private
  permissions (`0700`/`0600`) because findings can contain credentials.
- **Persistence**: UI inputs saved to `<data>/restore.json`; `Jobs` view splits
  ranges into 1000-IP contracts; `Dataflow` view shows raw request/response traffic.
- **Optional tracker** (disabled by default): user-configured server + 32-char
  personal key, JSON batch POST. Nothing is sent to the defunct `d3w.org` hosts.
  Use port `443`/HTTPS with verified TLS; plain HTTP is legacy-compatible but
  sends the personal key in plaintext and is warned about in the scan log.

## Differences from the original

- Original remote version/mailbox/update server and EICAR `.VISHNYA*.exe`
  generator were deliberately removed (stored XSS/telemetry/antivirus hazards).
- Hikvision's proprietary Windows `HCNetSDK.dll` is not ported; cameras are
  handled via RTSP/HTTP fingerprints, stream URL probing and native HTTP(S)
  MJPEG/snapshot playback (`ffmpeg` only for RTSP).
- The original `Ping hosts` checkbox exists but ICMP ping was already disabled
  in the upstream scanner; port probing remains the source of truth.
- `Max bruting threads` still limits concurrency, but there are no artificial
  per-attempt delays except `Thread delay` between targets.

## Build and test (no Xorg required for tests)

```bash
cargo test --locked          # unit + integration tests, headless
cargo build --release --locked
./target/release/nesca-rs --version
./target/release/nesca-rs
```

### Live public tests

Ignored-by-default tests scan public test services over the real network, check
country geolocation, Host/SNI handling and output formatting:

```bash
cargo test --test public_live -- --ignored --nocapture
```

They cover the hostname list (`scanme.nmap.org`, `badssl.com`,
`testphp.vulnweb.com`, `public-firing-range.appspot.com`, `test.rebex.net`,
`demo.owasp-juice.shop`, `portquiz.net`), the raw IP list and DNS scans of
`test.rebex.net`, `public-firing-range.appspot.com` and
`demo.owasp-juice.shop`. Use low concurrency, documented ports only and only
these explicitly intended test services; `scanme.nmap.org` asks for only a few
scans per day. Import files accept hostnames so virtual-hosted HTTPS/HTTP test
services receive the correct `Host` and SNI; scanning their raw IPs returns
edge/421/404 responses instead.

Dependencies: Rust 1.85+ (edition 2024), no system libraries for the build.
Runtime: X11 or Wayland client libraries on Linux (the UI is CPU-rendered, no
GPU/OpenGL required). Embedded camera playback additionally needs `ffmpeg` in `PATH`.

## Windows

Prebuilt Windows x64 executables are published in GitHub Releases
(`nesca-rs-<version>-windows-x86_64.exe` and a `.zip` with `LICENSE` and
`README.md`). Download, unpack and run `nesca-rs.exe`; no installer or extra
runtime DLLs are required on Windows 10/11 x64.

- The UI uses the same CPU software renderer and cyberpunk layout as Linux.
  Display size for auto-fit detection is read from `GetSystemMetrics`, with
  `NESCA_UI_SCREEN=WxH` as an override.
- Camera stream playback needs `ffmpeg.exe` placed next to `nesca-rs.exe` or in
  `PATH`; all other scanner, console, FTP and map features work without it.
- `NESCA_DATA_DIR`, `NESCA_OUTPUT_DIR` and `restore.json` behave the same as on
  Linux (default data directory is the current working directory).
- The executable is unsigned, so Windows SmartScreen may show a warning on first
  launch.

Cross-compiling for Windows from Linux uses `rust:1-slim` with
`x86_64-pc-windows-gnu`, `gcc-mingw-w64-x86-64` and `cargo build --release --locked --target x86_64-pc-windows-gnu`.

## Data directory

`NESCA_DATA_DIR` (default: current directory) holds:

```
pwd_lists/
  login.txt pass.txt ftplogin.txt ftppass.txt wflogin.txt wfpass.txt
  sshpass.txt negatives.txt
GeoLite2-Country.mmdb   # optional offline GeoIP database
restore.json            # saved UI session
```

Missing lists fall back to embedded defaults from the original NESCA 3.
`NESCA_OUTPUT_DIR` (default: data dir) receives `results_*` directories.
The `:Edit` button edits `pwd_lists/negatives.txt` and reloads it. The `:Brute`
button imports brute-force wordlists into the other `pwd_lists/*.txt` slots
(login, pass, ftplogin, ftppass, wflogin, wfpass, sshpass) with private
permissions and immediate reload.

Environment variables:

| Variable | Purpose |
|---|---|
| `NESCA_DATA_DIR` | wordlists, `restore.json` (0600), `ssh_known_hosts`, GeoIP DB (default cwd) |
| `NESCA_OUTPUT_DIR` | results directory (default data dir) |
| `NESCA_GEOIP_DB` | path to `GeoLite2-Country.mmdb` |
| `NESCA_GEO_API_URL` | geo API base URL (default `https://api.country.is/{ip}`, built-in fallbacks) |
| `NESCA_GEO_LOOKUP` | `0`/`false` disables HTTP geolocation fallback |
| `NESCA_TLS_VERIFY` | scanner TLS verify toggle is stored in `restore.json` / UI (`TLS:ON`) |

## Docker

Per your workflow the release binary is built and tested locally, then copied
into the image as `dist/nesca-rs` (no compilation inside Docker).
`scripts/build-image.sh` runs `cargo test --locked`, `cargo build --release --locked`,
copies the stripped binary to `dist/` and runs `docker build`.

The default final stage `runtime` is a `scratch` rootfs (~92 MB image, ~11 MB
stripped binary) containing only the binary, glibc/X11/Wayland client libraries,
CA roots, XKB data and zoneinfo — the CPU renderer needs no OpenGL/Mesa. There is no shell
in the minimal image (by design). The optional `runtime-camera` stage is Debian
based and adds `ffmpeg`, `xdg-utils` and `xauth` for RTSP camera playback inside
the container; `docker-compose.yml` defaults to the minimal `runtime` image and
accepts `NESCA_DOCKER_TARGET=runtime-camera` when ffmpeg is needed. The
single-arch `Dockerfile` packages the prebuilt amd64 `dist/nesca-rs` and fails
fast for non-amd64 targets; use `Dockerfile.multiarch` for arm64.

`Dockerfile.multiarch` builds the same minimal image for `linux/amd64` and
`linux/arm64` from source under Docker buildx (tests run on the build platform,
arm64 is cross-compiled with `gcc-aarch64-linux-gnu`, executed with `--version`
inside the target Debian runtime, and the scratch rootfs loader/binary is checked).
`scripts/build-multiarch.sh` writes an OCI archive by default or pushes with
`PUSH=1 IMAGE=...`. You can also run the single-arch source build with:
`docker buildx build --platform linux/arm64 -f Dockerfile.multiarch .`. The default final stage `runtime` is minimal and omits `ffmpeg`; the
optional `runtime-camera` stage adds `ffmpeg`, `xdg-utils` and `xauth` for
embedded camera playback inside the container. Release builds use
`opt-level="z"`, fat LTO, single codegen unit and `strip=true`, and the embedded
world-map GeoJSON is minified (~180 KB).

```bash
# Local tests + release binary + minimal image
./scripts/build-image.sh

# Or manually:
cargo test --locked && cargo build --release --locked
mkdir -p dist && cp target/release/nesca-rs dist/nesca-rs
docker build -t nesca-rs:local .

# Optional larger runtime with ffmpeg for RTSP camera playback
docker build --target runtime-camera -t nesca-rs:camera .

# Multi-platform build (linux/amd64 + linux/arm64), from source via buildx:
BUILDX_BUILDER=multi ./scripts/build-multiarch.sh
# -> dist/nesca-rs-multiarch.oci.tar (OCI image index with both platforms)
# Push to a registry instead:
PUSH=1 IMAGE=registry.example.com/nesca-rs:latest BUILDX_BUILDER=multi ./scripts/build-multiarch.sh

# Headless tests inside a Rust container (no Xorg needed)
docker compose run --rm test

# Smoke test
docker run --rm nesca-rs:local --version

# Run GUI on an X11 desktop
docker run --rm -it \
  -e DISPLAY=$DISPLAY \
  -e XAUTHORITY=/home/nesca/.Xauthority \
  -v /tmp/.X11-unix:/tmp/.X11-unix:ro \
  -v "$XAUTHORITY:/home/nesca/.Xauthority:ro" \
  -v "$PWD/data:/data" -v "$PWD/results:/results" \
  nesca-rs:local
```

### Compose with local volumes

`docker-compose.yml` bind-mounts local `./data` and `./results` directories
(persistent wordlists, restore state, GeoIP DB and HTML/JSON logs).

```bash
mkdir -p data results
./scripts/build-image.sh --network=host   # builds dist/nesca-rs + minimal scratch image
docker compose build                    # minimal 92MB scratch image
docker compose run --rm nesca-rs        # GUI (HTTP camera playback is native)
docker compose run --rm test            # headless cargo test in rust:1-slim

# Optional larger image with ffmpeg for RTSP playback:
NESCA_DOCKER_TARGET=runtime-camera docker compose build
NESCA_DOCKER_TARGET=runtime-camera docker compose run --rm nesca-rs
```

For headless servers use `docker compose run --rm test` (tests need no Xorg).
For a remote desktop, start Xvfb + noVNC/xpra inside your own wrapper and point
`DISPLAY` at it, or run the native binary on a desktop machine.

## Architecture

| Module | Responsibility |
|---|---|
| `ip` | IPv4/IPv6 parsing, CIDR/ranges, import files, DNS mask iterator |
| `ports` | default port set and parser |
| `wordlists` | embedded/overridden credential and negative lists |
| `fingerprint` | HTTP/RTSP/FTP/SSH parsing, camera/router signatures, HTML escaping |
| `net` | TCP, HTTP/TLS (rustls), proxy, RTSP/banner probes |
| `auth` | HTTP/RTSP Basic/Digest challenge parsing and MD5 Authorization |
| `image_decode` | bounded JPEG/PNG decoding for remote previews and camera frames |
| `brute` | global brute limiter, Basic/webform/FTP/SSH brute helpers |
| `terminal` | Telnet brute and interactive Telnet client |
| `ftp` | Passive FTP client: login, MLSD/LIST, RETR, listing parsers |
| `ssh` | russh password auth + command execution |
| `geo` | MaxMind DB / HTTP geolocation resolver with cache |
| `analytics` | service/country aggregation, Natural Earth map + point lookup |
| `netmap` | concentric orbital internet topology graph, subnet bucketing, deterministic layout |
| `camera` | vendor stream candidates, RTSP DESCRIBE probe, SDP codec detection |
| `player` | native HTTP(S) MJPEG/snapshot player, RTSP ffmpeg fallback, JPEG→RGBA |
| `scanner` | target planner, worker pool, probes, stats, logs, results |
| `results` | escaped HTML/JSONL result files and summary |
| `tracker` | optional JSON batch upload |
| `config` | `restore.json` session persistence |
| `app` | testable UI state/actions, log/map/camera/SSH/Telnet windows |
| `ui` + `theme` | egui cyberpunk frontend and visualizers |

## Tests

`cargo test --locked` covers parsers (IPv4/IPv6, DNS masks, imports, ports),
fingerprints, HTTP/TLS parsing, Basic/webform/FTP/SSH/Telnet brute against local
mock servers, geolocation, map aggregation and point-in-polygon, camera RTSP
probing, MJPEG extraction, result escaping/writing, tracker upload, session
restore and headless `AppState` transitions including IPv6 scanning and
cancellation. No external network access is required for the test suite.

## License

BSD 3-Clause License. Copyright (c) 2026, TrueBad0ur. See [LICENSE](LICENSE).

## Dependency notes

- `egui` stays on 0.34.x because `egui_software_backend 0.0.3` requires egui 0.34;
  upgrade both together when a newer backend is released.
- OSV query on the 0.2.0 lockfile (400 crates): no vulnerability advisories;
  two informational unmaintained advisories remain — `RUSTSEC-2026-0543`
  (`chrono 0.4.46`) and `RUSTSEC-2026-0192` (transitive `ttf-parser 0.25.1`,
  via winit/egui). No fixed version exists for either; replacing `chrono`
  requires adding a time dependency, and `ttf-parser` follows the `egui` upgrade.
