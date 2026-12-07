<div align="center">

<img src="docs/img/banner.jpg" alt="WatTunnel: stay connected, even when only ping gets through" width="100%">

# 🪁 WatTunnel

**Encrypted port forwarding from an entry server to an exit server that keeps working when the network is filtered, even when only ping gets through.**

[![Release](https://img.shields.io/badge/release-v4.6.0-blue?style=flat-square)](https://github.com/JohnWatsoon/WatTunnel/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8?style=flat-square&logo=go)](go.mod)
![Platform](https://img.shields.io/badge/platform-linux%20amd64%20%7C%20arm64-lightgrey?style=flat-square)
[![Telegram Channel](https://img.shields.io/badge/Channel-@WatxDev-26A5E4?style=flat-square&logo=telegram)](https://t.me/WatxDev)
[![Telegram](https://img.shields.io/badge/Contact-@watxox-26A5E4?style=flat-square&logo=telegram)](https://t.me/watxox)

**English** · [فارسی](README.fa.md)

</div>

---

## Install

You need two Linux servers (amd64 or arm64) with systemd and root. **Set up the exit server first**: it makes the token that
the entry server needs. The entry server (in Iran, say) is where users connect; the exit server (abroad) forwards
their traffic to its own services. Older versions called them Iran and Kharej.

**1. Install on both servers**

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/JohnWatsoon/WatTunnel/main/install.sh)
```

<details>
<summary>GitHub is blocked on the entry server? (Offline install &amp; update)</summary>

**Recommended — signed offline bundle (no GitHub needed on the entry server):**

1. On **the exit server** (after installing WatTunnel there), build a verified archive:

```bash
wattun bundle amd64          # writes wattun-offline-amd64.tar.gz (or arm64)
scp wattun-offline-amd64.tar.gz root@IRAN_IP:/root/
```

2. On **the entry server**, install or update from that file (checked against the pinned RSA release signature):

```bash
# Fresh install:
tar xzf /root/wattun-offline-amd64.tar.gz -C /root && bash /root/wattun-offline-amd64/install.sh

# Update an existing install later:
wattun update --from /root/wattun-offline-amd64.tar.gz
```

**Alternative — mirror or SOCKS5/HTTP proxy:**

```bash
WAT_PROXY=https://ghproxy.net/ bash <(curl -fsSL https://ghproxy.net/https://raw.githubusercontent.com/JohnWatsoon/WatTunnel/main/install.sh)
# or with a local SOCKS5/HTTP proxy:
WAT_CURL_PROXY=socks5h://127.0.0.1:1080 bash install.sh
```

In `wattun` → `s` (Settings) → `p`, you can save a mirror or proxy URL once so future `wattun update` runs use it automatically. You can also download `wattun-linux-amd64`, `install.sh`, `wattun-manager`, `SHA256SUMS` and `SHA256SUMS.sig` from [releases](https://github.com/JohnWatsoon/WatTunnel/releases) into one folder and run `bash install.sh`.
</details>

**2. The exit server.** Run `wattun`, press `n` (new tunnel), choose **Exit server**, and pick **Auto** as the connection type. You
get a token:

```
wat1:aWNtcHwyMDMuMC4xMTMuMTB8a1E3...
```

**3. The entry server.** Run `wattun`, press `n`, choose **Entry server**, and paste the token. The menu tests every connection type and
offers the fastest that works: press **Enter** to take it. Then enter your ports, for example `443, 8443:443, 53/udp`
(`8443:443` means users connect to the entry port 8443 and reach the exit port 443).

```
  ✔ Writing key and config
  ✔ Starting wattun@iran
  ✔ CONNECTED (RTT 41.3 ms)

  users ──► entry :8443 ══ tcp ══► exit ──► 127.0.0.1:443
```

Done. Users connect to the entry server's IP, and the exit server forwards only to its own `127.0.0.1`.

> **Important (avoid the entry IP filtering):** WatTunnel encrypts only **the entry server ↔ the exit server**. Your panel inbound on the exit server (the config you give end users) **must also be encrypted** — use **VLESS+Reality**, **VLESS+WS+TLS**, **VLESS Encryption (PQ)**, or **Shadowsocks 2022**. Plain `VLESS + TCP header` is unencrypted between the user and your entry server, so Iranian ISP DPI detects and blocks the entry IP.

**Auto uses data.** The manager prints the worst case before it starts: up to 1184 MB for a normal test, and far less on a filtered route (the *Extended* preset tests `ptcp`, `spray`, and the 13 shaped carriers on their own; *Anti-censor* focuses on `tcp`, `tls`, and `wss` desync variants without re-testing *Normal*). On a traffic-billed server, pick a type yourself:

| Your route | Use |
|---|---|
| Only ping passes | `icmp` |
| UDP passes | `udp` (lowest latency) |
| TCP passes | `tcp`, or `tls` to look like HTTPS |
| Only a CDN gets out, or SNI is filtered | `wss` through Cloudflare ([CDN setup](docs/TECHNICAL.md#cdn-tuning)) |
| Only the exit server can reach the entry server | any of the above with [reverse mode](docs/TECHNICAL.md#reverse-mode) |

## Day to day

`wattun` opens the dashboard. Press a tunnel's number for its page (logs, diagnose, speed test, ports, change connection
type with **c**), `u` updates, and `s` holds rollback and auto-heal. Auto-heal restarts an entry tunnel whose link has
been down for 3 minutes.

```bash
wattun status          # one line per tunnel
wattun test NAME       # connection doctor + speed test
wattun ports NAME      # edit port mappings (applied live)
wattun bundle          # build a signed offline archive on Kharej for Iran
wattun update          # update the binary and the menu (or: wattun update --from FILE.tar.gz)
```

| Status | Meaning |
|---|---|
| `up` | The link works (including when an auto tunnel connects over a background carrier) |
| `partial` | The link works but a bond leg is down; the tunnel page shows how many |
| `waiting` / `down` | No link (`waiting` on exit server, `down` on entry server) |
| `unknown` | The tunnel's stats did not answer, so the state is not known |
| `stopped` | The service is not running |

**Always-open Auto & random ports.** An auto exit tunnel appears as one unified entry and keeps all test carriers
open automatically in the background on verified-free random high ports (`10000..32767`, never taking `443`, `80`,
`8080`, or `8443` unless you ask or pass `--cdn-domain`), so the entry server can re-test (`wattun auto-test NAME`), bond, or
auto-heal failover at any time without port conflicts or manual carrier toggles. Existing 3.3.3–3.3.7 narrowed or
finalized tunnels reopen automatically on update.

## Scepter: pair once, manage from the entry server

**4.0.0: old tunnels link the exit server by themselves (update both servers).** Tunnels made before 3.5 carry no pairing
in their token. Once both servers run 4.0.0, each of them pairs as if its token said `pair=full`: the first entry server
that connects claims that exit server, and the web panel and "Update all" reach it with no token to paste. Updating the entry server
first is fine: it links within 30 seconds of the exit server's update, with no restart. `pairing: false` in a tunnel's
config keeps it out. Anyone who holds an old tunnel token could claim that exit server first, so update the entry server before or
together with the exit server. To give an exit server to a different entry server, use `wattun pair-token` there and `wattun add-kharej`
on the new entry server.

**3.6.1: pairing in one step (both servers need 3.6.1).** The installer asks for the role. On the exit server it shows
the **pairing token** right away; later, `wattun` and then `t` on the dashboard shows it again, with a Rotate
button (the old token stops working, and the entry server has to add this exit server again). On the entry server, `t` on the
dashboard (or `a` in exit servers, or **Add the exit server** in the web panel) asks for that token, tests which
carriers reach the exit server, and pairs. One entry server can add several exit servers this way. Behind it sits a
small **pairing link**: a tunnel of its own that carries only the management channel. It never shows in the
tunnel lists, only as "pairing link" on the exit servers page; heal and start/restart all keep it running.
Tunnels are then made from the entry server with New tunnel, "On the exit server and here". The commands are `wattun pair-token
[--rotate]` (Kharej), `wattun add-kharej --token wat1:...` and `wattun remove-kharej HOST` (the entry server). Removing a
the exit server keeps its tunnels running. Older pairs made with a tunnel token keep working as before. Since 4.5.5
the pairing token also works in New tunnel ("Here, from a token"): it adds the exit server first, then makes the
tunnel on both servers. A tunnel whose ports the exit server does not allow shows **Ports refused**, not Up.

**4.5.6: connect-first pairing & clean first-open banner.** Pairing (`wattun add-kharej`, installer step 2, or **Add exit server** in the web panel) no longer asks for a carrier test preset or runs a 20-carrier speed test: it tries direct ICMP first, then other direct carriers, then reverse carriers, and pairs immediately on the first carrier that connects. Right after pairing, the installer drops straight into the `wattun` dashboard and shows the one-time installation/pairing status and web panel login (`Address`, `Username`, `Password`, `2FA`) at the bottom of the home screen. Tunnels are then made whenever you want from **New tunnel** (in the console or web panel), where the full carrier test runs and `s` skips a carrier / `q` stops and ranks what was measured so far. If the exit server still belongs to another entry server (often this one before a reinstall), the console says so and how to fix it: on the exit server open **Pairing** and pick **Allow a new entry server**. Reinstalling over a kept config starts the kept tunnels and the web panel again by itself.

3.5.0 adds an optional pairing between the two servers (both ends need 3.5.0) and makes it automatic — the
setup has no manual pairing steps: install on the exit server and let the wizard create tunnel 1 (the token it prints
ONCE carries the pairing inside it, and the wizard writes the latch port for you), install on the entry server and paste
that token, and the cockpit is live. The token only starts the pairing: the first entry server that connects
receives its own fresh key, and after that the token alone cannot manage the exit server (it still runs the tunnel).
No SSH to the exit server after setup. The tunnel then carries a hidden, encrypted
management channel — a reserved stream inside the session's encryption, with a capability tier on the
credential (`tunnel` < `create` < `manage` < `full`) and every command checked, rate-limited and journaled on
the exit server. If the tunnel dies, revival is automatic: it keeps dialing on its own, and a client config that also
carries the latch port contacts the exit server's **scepter latch** — a shaped wss listener that arms while every unit
of the pair is down — first after 30 seconds, then less often up to every 10 minutes, until the channel is
back; a contact must prove the 32-byte pairing key before anything is served, and the listener closes again
on first contact. Reverse tunnels need no latch: the exit server keeps dialing the entry server by itself. The channel never
appears on any dashboard; only the doctor sees it. Rotating the pairing key works from the cockpit or the
the exit console; revoking stays an exit-console action (Pairing: revoke) — the channel must not be able to
revoke itself, that is the trust boundary. A revoked exit server stays unpaired until its owner picks "Allow a new
the entry server to pair" there, which is also the way back after losing the entry server. The exit server never forwards to its
own SSH, metrics or latch ports, whatever the pairing asks.

What the entry server can do over the channel — all of it from the Go manager's `wattun scepter` cockpit (`wattun -scepter-call CMD` is the scriptable one-shot form):

| Area | Commands |
|---|---|
| Read | live state, the tunnel list, per-tunnel stats, logs, events, history |
| Write | create, edit and delete tunnels, start/stop/restart, per-port limits, presets — each is validate → backup → apply → verify, rolled back on failure. A tunnel created from the entry server is set up on both servers at once, with no token to copy |
| Remote carrier work | open a probe listener on the exit server and speed-test it from the entry server (`test.open`/`test.close`), switch a remote tunnel's carrier with an automatic rollback (`carrier.change`), run and apply the carrier ranking (`auto.test`/`auto.rows`/`auto.apply`) |
| Operations | update the exit server's binary with a rollback watchdog (`update.run`), structured doctor output, a full config backup as a verified tarball, the audit trail |

Details and the full command table:
[TECHNICAL.md](docs/TECHNICAL.md#scepter-the-pairing-and-management-plane-350).

## Web panel (the entry server)

3.6.0 adds an optional browser dashboard on the entry server: live download and upload per tunnel, a health
gauge, a 24-hour outage watchdog, per-tunnel history and logs, and the paired exit servers seen through the
scepter channel. It also manages them: start, stop and restart, ports and limits, speed tests, new tunnels
(on the exit server and here in one go), delete, updates and rollback, backups and restore, 30 days of traffic, alerts,
and its own certificate (your own, a private CA for your phone, or ACME for a domain or the server's IP). It also
shows per-port use and quotas (with reset), rotates or forgets an exit pairing, deletes a tunnel on both servers,
moves itself to another port, encrypts backup downloads with a passphrase, previews a restore before it writes
anything, warns about quotas, new releases and speed drops, and can show dates in the Persian calendar. Carrier
tests run live in the page; when one ends you can switch to any working carrier or bond several, and a bonded
tunnel's mode and legs (mute, unmute) are in its drawer. The map finds where your servers really are (it asks an
IP-location service, so that service sees their IPs). Actions that
show a key or cannot be undone need 2FA plus your password and a fresh code.

The installer asks `Turn on the web panel ...? [Y/n]` when you pick the entry server (Enter = yes). Later, or on an
existing server:

```bash
wattun panel on        # asks domain or IP, gets the certificate, prints the address, user and password (shown once)
wattun panel 2fa       # optional: authenticator app 2FA from the console (or in the panel's Settings)
wattun panel off       # stop it; --forget also deletes its address and password
```

It listens on a random port behind a random secret path. The first `panel on` asks whether to use a domain or the
server's IP and gets a Let's Encrypt certificate for it before it prints the address. If that fails it starts with its
own certificate and asks Let's Encrypt again by itself, retrying every 6 hours and renewing it; until that works (entry
servers often cannot reach a CA) the browser warns once: compare the fingerprint the console printed. Anything outside the
secret path looks like a default nginx 404, and 5 wrong passwords ban the address for 15 minutes.
Authenticator-app 2FA with 10 one-time recovery codes is in the panel's Settings.
Settings also changes the sign-in name (with the password). The panel has a light theme (the sun/moon button at
the bottom of the sidebar; until you pick one it follows the system), and on a desktop a tunnel opens as a full page
beside the sidebar: live numbers and ports on the left, actions and settings on the right. The Overview throughput
chart and its "moved" and "peak" numbers come from the server's own history (the last hour, 6 hours or 24 hours, kept
across restarts), not from the time the page has been open.

**4.6.0** upgrades the panel visuals and live behavior: live polls patch Watchdog, the map, Tunnels tiles and Exit
server cards in place without replaying load animations; newly paired exit servers, parallel VPS geo lookups and
release checks sync live over SSE with no refresh; the Overview Throughput chart is a two-band halftone dot matrix
with a smooth scrub cursor, the Traffic Speed tests chart uses smooth monotone curves with interactive tunnel filtering
and hover tooltips, the Routes map and Login screen feature coastline-highlighted halftone cartography and a 3D dot
globe, Exit server *Update status* and *Audit* open as structured cards instead of raw JSON, refused ports have a
one-click **Allow on exit server** button that hot-reloads ports with zero restart, and all panel logs, history files
and job records are automatically capped and pruned daily so disk usage stays bounded.
Details: [TECHNICAL.md](docs/TECHNICAL.md#web-panel-360).

## What it does

WatTunnel connects an **the entry server** server (where your users connect) to a **the exit server** server (where your service runs) and
forwards any TCP or UDP port between them. One static binary, no dependencies.

- **Rides what your route lets through:** `icmp`, `udp`, `tcp`, `tls`, `ws`, `wss`, `h2`, `h2c`, `grpc`, `gre`, `ipip`,
  Cloudflare with ECH, reverse mode, or several of them bonded into one tunnel.
- **Hands-on bond control:** give a bond leg one direction only (`carrier: tcp:up+udp:down` — uplink over one
  carrier, downlink over another; each carrier once per bond; both ends need the same release), let `-mtu-adapt`
  shrink the payload while an ISP drops large packets but small ones pass (off by default, set per end, invisible
  to the other side), and `wattun mute NAME PATH` / `wattun unmute NAME PATH` to take one leg out of a bond or put
  it back without a restart. Mix a direct and a reverse leg in one bond (`carrier: tls+tls-rev`): on a paired tunnel, **Add a
  reverse leg** in the Bonding screen or the panel (or `wattun bond-add-rev NAME tls`) sets up both servers, and the carrier test board
  bonds tested direct and reverse rows together the same way. Pick
  `bond-mode: adaptive` to stay on the best leg and change it only after it has been clearly better for 5 minutes.
- **Gets past filters:** fake-SNI desync, `udp-dns`, `udp-hop` (a new UDP source port every few packets, for routes that cut each flow after ~30 packets), `tcp-mimic`, connection rotation with `pool-rotate`, and `wattun matrix NAME` to
  try the combinations and apply the best. `wattun blackout NAME` turns the whole kit on.
- **Hard to classify:** no constant byte in a packet header, idle packets at random sizes, HTTP carriers that answer like
  nginx (or pass probes on to a real site with `decoy`), and 13 shaped carriers such as `vxlan` and `ntp-direct`. Opt-in `shape-data` and `noise` cost bandwidth.
- **Tunes itself:** defaults follow the CPU and RAM, and the auto test tunes sessions and conns on your route.
- **Loss does not slow it down:** pacing follows delay, and `fec: auto` sends parity only while packets are really being lost.
- **Runs itself:** live port changes, per-port stats and quotas (optionally reset every day, week or month), auto-heal, update with rollback.

## Speed

Real servers, unfiltered path. Full tables and how each was measured:
[docs/TECHNICAL.md](docs/TECHNICAL.md#field-numbers).

| Connection type | Download | Upload | Ping under load |
|---|---|---|---|
| **`tcp`, default settings** (3.2.0, 2 vCPU pair, 80 ms, 16 streams) | **224-282 MB/s (272 MB/s = 2.17 Gbit sustained)** | 146 MB/s | - |
| **`tls`** (same pair) | 187-209 MB/s | 140 MB/s | - |
| **TCP / TLS / reverse** (2.5.1, production tunnel with users on it) | 195 MB/s | 276 MB/s | 40-51 ms |
| **ICMP** (only ping passes on the route) | up to ~33 MB/s, the route's maximum | 26 MB/s | 40-45 ms |
| **Cloudflare CDN** (`wss` + ECH, 4 sessions) | 44-48 MB/s | up to 82 MB/s | 109-116 ms (CDN base 86) |

### On filtered routes

On a route that **cuts every direct entry server → the exit server flow within a second** (UDP after 3 datagrams, TCP after 3 KB, on every
port, with every payload), plain tunnels connect for a moment and die. Through that filter (3.0.0, one vCPU per server,
82 ms, one run each, so read these as orders of magnitude):

| Setup | Download | Upload |
|---|---|---|
| Direct `udp-dns`: every datagram looks like DNS on port 53 | **36 MB/s** | **29 MB/s** |
| Direct `tcp` + fake-SNI `rst`, pool-rotate | 28 MB/s | 32 MB/s |
| Reverse `tcp` (The exit server dials the entry server), pool-rotate | 28 MB/s | 32 MB/s |
| Reverse `wss` / `tls` / `h2` | 22-25 MB/s | 27-30 MB/s |
| Reverse `udp` (The entry server never sends first) | 21 MB/s | 19 MB/s |

On another route, where Cloudflare passes only flows named `www.cloudflare.com`, `wss` with `fake-mode: rst` connected in
2 s at 9-15 MB/s down and 2-5 MB/s up
([field test](docs/TECHNICAL.md#fake-sni-field-test-21012)).

## Compared to other tunnels

Same servers, same filtered route (only ICMP passes), real VLESS traffic through each tunnel:

| Tool | Throughput | Latency p50 | the entry CPU per MB | RAM |
|---|---|---|---|---|
| **WatTunnel** | **up to ~33 MB/s** | **40-45 ms** | **0.026 CPU-s** | **~40 MB** |
| GOST v3 ICMP | 1.6-5.4 MB/s | ~51 ms | 0.15-0.20 CPU-s | 50-70 MB |
| BackPack (tuned) | ~6.1 MB/s | 102 ms | - | - |
| Hans | 1.1-3.8 MB/s | - | - | - |
| WireGuard over pingtunnel | 0.25-2.7 MB/s | - | - | - |
| pingtunnel | ~0.5 MB/s under load | - | CPU saturates | - |
| ptunnel-ng | ~20 KB/s | - | - | - |

| | WatTunnel | GOST | pingtunnel | Hans | ptunnel-ng |
|---|:-:|:-:|:-:|:-:|:-:|
| ICMP carrier | ✅ | ✅ | ✅ | ✅ | ✅ |
| UDP / TCP / TLS / WS / gRPC carriers | ✅ | ✅ | ❌ | ❌ | ❌ |
| Cloudflare/CDN with ECH | ✅ | - | ❌ | ❌ | ❌ |
| Fake-SNI desync, DNS-shaped UDP, masked headers | ✅ | ❌ | ❌ | ❌ | ❌ |
| One token tests every connection type for you | ✅ | ❌ | ❌ | ❌ | ❌ |
| Loss does not slow it down (delay-based pacing) | ✅ | ❌ | ❌ | ❌ | ❌ |
| All ports in one process | ✅ | ✅ | ❌ | ✅ (tun) | ❌ |
| Add or remove ports without a restart | ✅ | ❌ | ❌ | - | ❌ |
| Reverse mode / reverse ICMP | ✅ / ✅ | ✅ / ❌ | ❌ | ❌ | ❌ |
| Per-port traffic stats and quotas | ✅ | ❌ | ❌ | ❌ | ❌ |
| Guided menu, auto-heal, update and rollback | ✅ | ❌ | ❌ | ❌ | ❌ |

On a clean, unfiltered link every tunnel reaches line rate and GOST uses a little less CPU; WatTunnel still halves
small-request latency there (43 ms vs 83 ms) because interactive traffic goes first.

## Resource use

An idle tunnel sends about 2 small packets a second: ~11.5 MB a day on `udp` or `icmp`, 0.1-0.2 % of one CPU core and
10-17 MB of RAM. A busy ICMP tunnel with 250-300 users runs in about 40 MB. Under load the overhead is +0.25 % on `tcp`
and about +5 % on `udp` or `icmp` with `mtu: 1400`.
[Details](docs/TECHNICAL.md#resource-usage-idle-ram-cpu-and-bandwidth).

## Security

- **Encryption:** ChaCha20-Poly1305 (or hardware-accelerated AES-128-GCM negotiated automatically since 4.6.0 when both CPUs have AES-NI / ARMv8 AES, falling back to ChaCha20-Poly1305 with older peers) with an X25519 exchange on every session, so recorded traffic stays unreadable if a key
  file leaks later.
- **Only the entry server ↔ the exit server leg is protected.** Between your users and the entry server, run an end-to-end encrypted protocol such as
  VLESS+Reality, TLS or WireGuard inside the tunnel.
- **The token contains the key.** Treat it like a password and share it only over a private channel.
- **the exit server dials only its own `127.0.0.1`,** and only allowed ports. On a direct carrier, `allow-clients` also limits the key
  to the client IPs you name. Keep `metrics` on `127.0.0.1`.
- **Signed installs:** the installer checks the binary and manager against an RSA-signed `SHA256SUMS` and refuses a bad
  signature. The script itself, fetched through a mirror, is only trust-on-first-use.
- **Still visible to the network:** the server's address, and the volume and timing of packets.

What each anti-censor option hides, and what none of them hides:
[spoofing and shaping](docs/TECHNICAL.md#spoofing-and-shaping-explained). Full
[security model](docs/TECHNICAL.md#security-model).

## More

Everything else is in [docs/TECHNICAL.md](docs/TECHNICAL.md):
[reverse mode](docs/TECHNICAL.md#reverse-mode) ·
[auto mode](docs/TECHNICAL.md#auto-mode) ·
[Cloudflare / CDN](docs/TECHNICAL.md#cdn-tuning) ·
[bonding](docs/TECHNICAL.md#bonding) ·
[managing tunnels](docs/TECHNICAL.md#managing-tunnels) ·
[config file](docs/TECHNICAL.md#config-file) ·
[monitoring](docs/TECHNICAL.md#metrics) ·
[troubleshooting](docs/TECHNICAL.md#troubleshooting) ·
[release history](docs/TECHNICAL.md#release-history) ·
[building from source](docs/TECHNICAL.md#build-and-test)

- Telegram channel (news and releases): [@WatxDev](https://t.me/WatxDev), developer: [@watxox](https://t.me/watxox)
- Bugs and ideas: [issues](https://github.com/JohnWatsoon/WatTunnel/issues). A change that makes the ICMP path
  slower won't be merged.
- License: [MIT](LICENSE). Uses `golang.org/x/crypto`, `x/net` and `x/sys` (BSD-3-Clause). GOST, Backhaul and
  BackPack were studied for ideas and as benchmarks; no code was copied.
