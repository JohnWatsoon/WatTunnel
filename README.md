<div align="center">

<img src="docs/img/banner.jpg" alt="WatTunnel: stay connected, even when only ping gets through" width="100%">

# 🪁 WatTunnel

**Fast, ultra-lightweight encrypted port forwarding (Entry ⇄ Exit) that stays connected on heavily filtered networks — even when only ping gets through.**

[![Release](https://img.shields.io/badge/release-v5.0.1-blue?style=flat-square)](https://github.com/JohnWatsoon/WatTunnel/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8?style=flat-square&logo=go)](go.mod)
![Platform](https://img.shields.io/badge/platform-linux%20amd64%20%7C%20arm64-lightgrey?style=flat-square)
[![Telegram Channel](https://img.shields.io/badge/Channel-@WatxDev-26A5E4?style=flat-square&logo=telegram)](https://t.me/WatxDev)
[![Telegram](https://img.shields.io/badge/Contact-@watxox-26A5E4?style=flat-square&logo=telegram)](https://t.me/watxox)

**English** · [فارسی](README.fa.md)

</div>

---

## Quick Start (3 steps)

You need two Linux servers (`amd64` or `arm64`, root + systemd): an **Exit server (Kharej)** where your service runs, and an **Entry server (Iran)** where users connect.

### 1. Exit server (Kharej) — one time only

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/JohnWatsoon/WatTunnel/main/install.sh)
```

Pick **1. Exit server (Kharej)**. It immediately prints a **pairing token** (`wat1:...`). Copy it — you don't need SSH to the exit server again.

### 2. Entry server (Iran)

Run the exact same command on the entry server:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/JohnWatsoon/WatTunnel/main/install.sh)
```

Pick **2. Entry server (Iran)** → press **Enter** to enable the **Web panel** (IP or your own domain with automatic Let's Encrypt SSL) → paste the exit server's token.

Both servers pair in seconds, and your one-time web panel URL, username, password, and 2FA code are shown at the bottom of the dashboard.

### 3. Create your tunnel

Open the **Web panel** (or press `n` in `wattun`) → **New tunnel** → enter the ports to forward (e.g. `443`, `8443:443`, `9990/both`) → **Create**.

WatTunnel tests what passes on your route, sets up **both servers automatically** on random free ports (and opens the exit firewall), and connects. Point your users to the **Entry server IP**.

> **Important:** WatTunnel encrypts only **Entry ⇄ Exit**. Your end-user inbound on the exit server must also be encrypted (**VLESS+Reality**, **VLESS+WS+TLS**, **VLESS Encryption**, or **Shadowsocks 2022**) so DPI cannot flag the entry IP.

<details>
<summary>GitHub blocked on the entry server? (Offline install &amp; mirror)</summary>

**Option A — Signed offline bundle (recommended):**

```bash
# On the exit server:
wattun bundle amd64
scp wattun-offline-amd64.tar.gz root@ENTRY_IP:/root/

# On the entry server (verified against the pinned RSA release key):
tar xzf /root/wattun-offline-amd64.tar.gz -C /root && bash /root/wattun-offline-amd64/install.sh
# Update later:
wattun update --from /root/wattun-offline-amd64.tar.gz
```

**Option B — Mirror or SOCKS5/HTTP proxy:**

```bash
WAT_PROXY=https://ghproxy.net/ bash <(curl -fsSL https://ghproxy.net/https://raw.githubusercontent.com/JohnWatsoon/WatTunnel/main/install.sh)
# or:
WAT_CURL_PROXY=socks5h://127.0.0.1:1080 bash install.sh
```

Save a mirror/proxy once in `wattun` → `s` → `p` so future `wattun update` runs use it automatically.

</details>

---

## Key Features

- **25+ transports & shapes:** `icmp`, `udp` (`udp-hop` / `udp-dns`), `tcp`, `tls`, `ws`, `wss`, `h2`, `h2c`, `grpc`, `gre`, `ipip`, `gre-tcp`, `ipip-tcp`, Cloudflare CDN with ECH, `ptcp`, `spray`, 13 shaped carriers (`l2tpv3`, `vxlan`, `ntp-direct`, …), and **reverse mode** for `icmp`, `udp` and every TCP-based carrier from `tcp` to `grpc`.
- **Direct + Reverse bonding without drops:** combine direct and reverse legs in a single session (`balanced`, `adaptive`, `active-backup`, `replicate`, or split `:up`/`:down`). Switching legs drops zero active connections.
- **Built-in anti-censorship:** fake-SNI desync, `tcp-mimic`, `udp-hop`, DNS-shaped UDP, uTLS fingerprints, ECH, zero fixed header bytes, nginx 404 / decoy responses, and delay-based pacing (packet loss does not tank throughput).
- **Web panel & SSH-free exit control:** manage multiple exit servers through the encrypted tunnel itself (Scepter) — live throughput & speed-test charts, 30 days of CPU, memory and network history for every server, 24 h outage watchdog, per-port stats/quotas, remote carrier tests, encrypted backups, one-click updates with auto-rollback, and 2FA.
- **Zero-restart port changes:** add, remove, or move TCP/UDP/`/both` ports live across both servers in ~3 seconds without dropping users.
- **Less CPU when you need it (experimental):** with `kernel-forward: true` Linux carries your users' TCP itself. On our bench that took about half the CPU on both servers. It lowers the load and adds no speed. This traffic is visible as IPsec, so leave it off where the carrier's disguise matters ([details](docs/TECHNICAL.md#linux-forwarding-kernel-forward-500)).
- **IPv6:** your users can connect over IPv4 and IPv6 without any setting. One switch in the panel or the manager moves the link between your two servers to IPv6, and it goes back to IPv4 by itself when IPv6 does not work ([details](docs/TECHNICAL.md#ipv6-502)).
- **Single static binary:** Go 1.26, zero external dependencies, auto-tuned for your CPU and RAM, automatic log/history pruning so disk never fills.

---

## Speed

Measured on real servers over an unfiltered 80 ms path (full methodology in [docs/TECHNICAL.md](docs/TECHNICAL.md#field-numbers)):

| Transport | Download | Upload | Ping under load |
|---|---:|---:|---:|
| **`tcp` (default, 2 vCPU pair, 16 streams)** | **224–282 MB/s** *(2.17 Gbit sustained)* | 146 MB/s | — |
| **`tls` (same pair)** | **187–209 MB/s** | 140 MB/s | — |
| **TCP / TLS / Reverse (production with live users)** | **195 MB/s** | **276 MB/s** | 40–51 ms |
| **ICMP (ping-only route)** | **up to ~33 MB/s** *(route max)* | 26 MB/s | 40–45 ms |
| **Cloudflare CDN (`wss` + ECH, 4 sessions)** | 44–48 MB/s | **up to 82 MB/s** | 109–116 ms *(base 86)* |

<details>
<summary>Speed on heavily filtered routes (where direct TCP/UDP flows are cut within 1 second)</summary>

Measured on a 1 vCPU pair (82 ms) where every direct UDP flow dies after 3 datagrams and every direct TCP flow dies after 3 KB:

| Setup | Download | Upload |
|---|---:|---:|
| Direct `udp-dns` (port 53, DNS-shaped) | **36 MB/s** | **29 MB/s** |
| Direct `tcp` + fake-SNI `rst` + `pool-rotate` | 28 MB/s | 32 MB/s |
| Reverse `tcp` + `pool-rotate` | 28 MB/s | 32 MB/s |
| Reverse `wss` / `tls` / `h2` | 22–25 MB/s | 27–30 MB/s |
| Reverse `udp` | 21 MB/s | 19 MB/s |

</details>

---

## Compared to Other Tunnels

Same servers, same filtered route (only ICMP passes), real VLESS traffic through each tunnel:

| Tool | Throughput | Latency (p50) | Entry CPU / MB | RAM |
|---|---:|---:|---:|---:|
| **WatTunnel** | **up to ~33 MB/s** | **40–45 ms** | **0.026 CPU-s** | **~40 MB** |
| GOST v3 ICMP | 1.6–5.4 MB/s | ~51 ms | 0.15–0.20 CPU-s *(6–7× more)* | 50–70 MB |
| BackPack (tuned) | ~6.1 MB/s | 102 ms | — | — |
| Hans | 1.1–3.8 MB/s | — | — | — |
| WireGuard over pingtunnel | 0.25–2.7 MB/s | — | — | — |
| pingtunnel | ~0.5 MB/s | — | CPU saturates | — |
| ptunnel-ng | ~20 KB/s | — | — | — |

| Capability | WatTunnel | GOST | pingtunnel | Hans | ptunnel-ng |
|---|:-:|:-:|:-:|:-:|:-:|
| ICMP + UDP / TCP / TLS / WS / gRPC / GRE / shapes | ✅ | Partial | ICMP only | ICMP only | ICMP only |
| Direct + Reverse bonding (zero-drop failover) | ✅ | ❌ | ❌ | ❌ | ❌ |
| Hardware AES-128-GCM + X25519 forward secrecy | ✅ | ❌ | ❌ | ❌ | ❌ |
| Fake-SNI, `udp-hop`, `udp-dns`, Cloudflare ECH | ✅ | ❌ | ❌ | ❌ | ❌ |
| Delay-based congestion control (ignores random loss) | ✅ | ❌ | ❌ | ❌ | ❌ |
| Built-in Web panel + SSH-free exit management | ✅ | ❌ | ❌ | ❌ | ❌ |
| Hot-reload ports & per-port quotas (zero restart) | ✅ | ❌ | ❌ | ❌ | ❌ |
| Auto carrier test, auto-heal & rollback updates | ✅ | ❌ | ❌ | ❌ | ❌ |

On a clean unfiltered link, WatTunnel still halves interactive latency compared to GOST (43 ms vs 83 ms) by prioritizing small interactive packets ahead of bulk transfers.

---

## Resource Usage

- **Single-daemon mode (4.7+):** runs all tunnels inside one `wattund.service` process sharing a single Go runtime and buffer pools — cutting a 52-tunnel exit server from **629 MB to 71–84 MB RAM (−87% to −89%)** and a 3-tunnel production entry server (617 active streams) from **110 MB to 53 MB RAM**, with `wattun heal` finishing in **~80–105 ms**. Enabled by default on fresh installs; existing installs can switch anytime from the web panel or `wattun daemon enable`.
- **Hardware crypto (4.6+):** automatically negotiates **AES-128-GCM** on CPUs with AES-NI / ARMv8-AES inside the existing handshake (zero extra RTT), falling back seamlessly to ChaCha20-Poly1305 with older peers.
- **Near-zero allocations:** zero-copy packet builds, pooled 64 KB receive slabs, and a 16 KB bitset replay window — cutting carrier allocations by **98–99.5%** per 64 KB and more than doubling loopback throughput.
- **Tiny memory footprint:** **10–17 MB RAM** idle (0.1–0.2% CPU, ~11.5 MB/day keepalive), **~4.2 MB** for 500 idle streams (down from ~64 MB), and **~40 MB RAM** on a busy ICMP tunnel with 250–300 live users.

---

## Day-to-Day Commands

```bash
wattun                 # interactive dashboard (tunnels, stats, logs, carrier test, settings)
wattun panel on        # enable / show the web panel (supports --domain panel.example.com)
wattun status          # one-line status for every tunnel
wattun daemon status   # single-daemon supervisor status (enable | disable | reload | restart)
wattun ports NAME      # edit forwarded ports live across both servers (zero restart)
wattun test NAME       # connection diagnostics + speed test
wattun update          # update binary & manager with automatic rollback
```

---

## Security

- **End-to-end tunnel encryption:** AES-128-GCM (hardware-accelerated) or ChaCha20-Poly1305 with a fresh X25519 key exchange per session (forward secrecy).
- **Strict exit isolation:** the exit server dials only its own `127.0.0.1` on allowed target ports and never forwards to SSH, metrics, or internal ports.
- **Stealth web panel:** random port + random secret path (everything else returns a plain nginx 404), automatic Let's Encrypt TLS, brute-force IP ban, and TOTP 2FA.
- **RSA-signed releases:** `install.sh` and `wattun update` verify every binary against a pinned RSA signature before installing.

---

## Documentation & Community

- **Full reference** (every flag, config key, carrier, bonding, CDN, Scepter & troubleshooting): [docs/TECHNICAL.md](docs/TECHNICAL.md)
- **Telegram:** [@WatxDev](https://t.me/WatxDev) (releases & news) · [@watxox](https://t.me/watxox) (developer)
- **Issues & ideas:** [GitHub Issues](https://github.com/JohnWatsoon/WatTunnel/issues) · **License:** [MIT](LICENSE)
