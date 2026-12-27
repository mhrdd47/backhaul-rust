# Backhaul — Rust reimplementation

A Rust reimplementation of [Musixal/Backhaul](https://github.com/Musixal/Backhaul)
(v0.10.0), the reverse-tunneling tool for NAT/firewall traversal. It is a
**single Rust binary** (`src/main.rs` core, `src/menu.rs` interactive
menu) with **zero external crates** — it builds offline with a stock Rust toolchain. TLS
for `wss`/`wssmux` is provided by `dlopen`-ing the system OpenSSL
(`libssl.so.3`) at runtime, so the binary still runs for the other
transports on machines without OpenSSL.

Licensed under **AGPL-3.0**, same as the original (see `LICENSE`/`NOTICE`).

## Install (one line, Linux server)

```bash
curl -fsSL https://raw.githubusercontent.com/mhrdd47/backhaul-rust/main/install.sh | bash
```

The installer downloads the prebuilt binary from
[GitHub Releases](https://github.com/mhrdd47/backhaul-rust/releases)
— releases provide ready-to-run **linux-amd64** and **linux-arm64**
binaries (`backhaul-linux-amd64` / `backhaul-linux-arm64`), so
installation takes seconds with no build. Whenever no matching
release binary is available, the installer
automatically falls back to downloading the
[source tarball](https://github.com/mhrdd47/backhaul-rust/archive/refs/heads/main.tar.gz),
installing Rust via rustup if needed, and building from source.
Either way it installs the binary to `/usr/local/bin/backhaul`
(or `~/.local/bin` without root) and prints the next steps. The
installer asks whether the server is **Iran** or **Kharej** (or reads
`BACKHAUL_ROLE=iran|kharej`) and downloads **only that side's**
sample configs into the current directory — `config-server*.toml`
for Iran, `config-client*.toml` for Kharej, never the other side's
files and never overwriting existing ones. If no role can be asked
(no terminal), sample configs are skipped; the menu creates what it
needs. The chosen role is remembered in `role.txt` in the config
directory.

If the release provides a `checksums.txt` asset, the installer
verifies the downloaded binary's SHA-256 against it and aborts on
mismatch; if no checksums file is present it warns and continues.

## Interactive menu (English TUI)

Run `backhaul` with **no arguments** on a terminal. It first asks
whether this server is **Iran** (server/entry side) or **Kharej**
(client/service side) — every run, showing the previously saved
choice (press Enter to keep it) — then opens that side's menu in
English. The Iran menu only creates/manages server tunnels; the
Kharej menu only client tunnels; the other side's tunnels and files
are left untouched, and a menu option switches side. Everything can
be configured from the menu with Q&A prompts and an explanation
beside every setting; all CLI flags below keep working unchanged,
and with no TTY the program prints help instead of opening the menu.

Menu features:

- **Create tunnel** wizard: custom tunnel name, transport picker
  (all 8 transports, each explained), tunnel port with free-port
  check, random or manual token, forwarded ports entered
  comma-separated (e.g. `444,443,8080`, `8443=443,53/udp`) with
  validation,
  optional **advanced settings asking every parameter for that side**
  (see the full list below; Enter keeps the shown default/current
  value, invalid values re-prompt), automatic self-signed
  TLS cert for `wss`/`wssmux`, client import by pasting a
  `backhaul://` link or manual entry. Invalid input re-prompts.
- **Automatic systemd service** per tunnel
  (`backhaul-<name>.service`, `Restart=always`, enabled at boot);
  without systemd it falls back to a background process and says so.
  Unlimited tunnels. Configs live in `/etc/backhaul/` (root) or
  `~/.config/backhaul/` (override: `BACKHAUL_HOME`).
- **Automatic firewall opening** for server tunnels
  (ufw/firewalld/iptables/nftables), removed again on delete.
- Server creation shows the `backhaul://` link as text to copy to
  the Kharej side.
- **Manage tunnels**: list, start/stop/restart, edit
  (all parameters via Q&A), logs, show link again, delete.
- **All parameters in the wizard** (basic questions first, then
  "Advanced settings?"; a client created from a link can also
  override parameters there; the final summary lists every chosen
  parameter):
  - Iran/server: `transport`, `bind_addr`, `ports`, `token`,
    `channel_size`, `heartbeat`, `mux_con`, `mux_session`,
    `mux_version`, `mux_framesize`, `mux_recievebuffer`,
    `mux_streambuffer`, `accept_udp`, `proxy_protocol`,
    `keepalive_period`, `nodelay`, `sniffer`, `sniffer_log`,
    `web_port`, `log_level`, `skip_optz`, `mss`, `so_rcvbuf`,
    `so_sndbuf`, `tls_cert`/`tls_key` (wss/wssmux only, automatic
    self-signed option), `pprof` (accepted, not run).
  - Kharej/client: `transport`, `remote_addr`, `token`,
    `connection_pool`, `aggressive_pool`, `mux_session`,
    `mux_version`, `mux_framesize`, `mux_recievebuffer`,
    `mux_streambuffer`, `keepalive_period`, `nodelay`,
    `retry_interval`, `dial_timeout`, `sniffer`, `sniffer_log`,
    `web_port`, `log_level`, `skip_optz`, `mss`, `so_rcvbuf`,
    `so_sndbuf`, `edge_ip` (ws/wss/wsmux/wssmux only),
    `pprof` (accepted, not run).
- **Status**: active or not, listening port, established
  connections (`ss`), traffic via systemd `IPAccounting` when
  available (labelled honestly when not).
- **Random token** (Iran menu), **scheduled daily restart**
  (systemd timer, Q&A for the time), **backup/restore** of all
  tunnels to/from a `tar.gz`, **self-update** from GitHub Releases
  with checksum verification, internal **help**, and **full
  uninstall** with double confirmation.

## Quick start

```bash
# 1. Generate a strong token; paste it into BOTH configs:
backhaul -gen-token

# 2. Server (config-server.toml): set bind_addr, transport, token, ports
backhaul -c config-server.toml

# 3. Export a client link (enter your public IP/domain yourself):
backhaul -c config-server.toml -export-link -public-addr example.com:3080

# 4. Client: run directly from the link — no manual config needed:
backhaul -link "backhaul://..."
```

## Example configs

Two complete tcpmux tunnels, each with its Iran (server) and Kharej
(client) side. Replace `1.2.3.4` with your Iran server's public IP and
`your-token-here` with a strong token from `backhaul -gen-token` — the
token must be identical on both sides.

### Example 1: tcpmux on port 9000, forwarding 447

Higher concurrency (`mux_con = 16`, `connection_pool = 16` with
`aggressive_pool = true`) for busier tunnels. Traffic arriving on the
Iran server at port 447 is forwarded through the tunnel to port 447 on
the Kharej side.

Iran (server):

```toml
[server]
bind_addr = "0.0.0.0:9000"
transport = "tcpmux"
token = "your-token-here"
keepalive_period = 75
nodelay = true
heartbeat = 40
channel_size = 2048
mux_con = 16
mux_version = 1
mux_framesize = 32768
mux_recievebuffer = 4194304
mux_streambuffer = 65536
sniffer = false
web_port = 0
log_level = "info"
mss = 1360
so_rcvbuf = 4194304
so_sndbuf = 4194304
ports = [
  "447=127.0.0.1:447"
]
```

Kharej (client):

```toml
[client]
remote_addr = "1.2.3.4:9000"
transport = "tcpmux"
token = "your-token-here"
connection_pool = 16
aggressive_pool = true
keepalive_period = 75
nodelay = true
retry_interval = 3
dial_timeout = 10
mux_version = 1
mux_framesize = 32768
mux_recievebuffer = 4194304
mux_streambuffer = 65536
sniffer = false
web_port = 0
log_level = "info"
mss = 1360
so_rcvbuf = 4194304
so_sndbuf = 4194304
```

### Example 2: tcpmux on port 9333, forwarding 444

Lighter settings (`mux_con = 8`, `connection_pool = 8`,
`aggressive_pool = false`, larger `channel_size = 4096`) for a calmer
tunnel. Traffic arriving on the Iran server at port 444 is forwarded
through the tunnel to port 444 on the Kharej side.

Iran (server):

```toml
[server]
bind_addr = "0.0.0.0:9333"
transport = "tcpmux"
token = "your-token-here"
keepalive_period = 75
nodelay = true
heartbeat = 40
channel_size = 4096
mux_con = 8
mux_version = 1
mux_framesize = 32768
mux_recievebuffer = 4194304
mux_streambuffer = 65536
sniffer = false
web_port = 0
log_level = "info"
mss = 1360
so_rcvbuf = 4194304
so_sndbuf = 4194304
ports = [
  "444=127.0.0.1:444"
]
```

Kharej (client):

```toml
[client]
remote_addr = "1.2.3.4:9333"
transport = "tcpmux"
token = "your-token-here"
connection_pool = 8
aggressive_pool = false
keepalive_period = 75
nodelay = true
retry_interval = 3
dial_timeout = 10
mux_version = 1
mux_framesize = 32768
mux_recievebuffer = 4194304
mux_streambuffer = 65536
sniffer = false
web_port = 0
log_level = "info"
mss = 1360
so_rcvbuf = 4194304
so_sndbuf = 4194304
```

Run each side with `backhaul -c <config>.toml`, or create the same
tunnels from the interactive menu (`backhaul` with no arguments).

## Parameter examples by protocol

Complete Iran (server) and Kharej (client) example configs for each of
the `tcp`, `tcpmux`, `wsmux`, and `wssmux` transports, using the
default parameter values from
[B3hnamR/BackhaulManager](https://github.com/B3hnamR/BackhaulManager).
Replace `1.2.3.4` with your Iran server's public IP and
`your-token-here` with a strong token from `backhaul -gen-token` — the
token and transport must be identical on both sides. Each example
forwards port 443 on the Iran side to port 443 on the Kharej side.

### tcp (tunnel port 8443)

Iran (server):

```toml
[server]
bind_addr = "0.0.0.0:8443"
transport = "tcp"
token = "your-token-here"
keepalive_period = 75
nodelay = true
heartbeat = 40
channel_size = 4096
accept_udp = false
sniffer = false
web_port = 0
log_level = "info"
mss = 1360
so_rcvbuf = 4194304
so_sndbuf = 4194304
ports = [
  "443=127.0.0.1:443"
]
```

Kharej (client):

```toml
[client]
remote_addr = "1.2.3.4:8443"
transport = "tcp"
token = "your-token-here"
connection_pool = 8
aggressive_pool = false
keepalive_period = 75
dial_timeout = 10
retry_interval = 3
nodelay = true
sniffer = false
web_port = 0
log_level = "info"
mss = 1360
so_rcvbuf = 4194304
so_sndbuf = 4194304
```

### tcpmux (tunnel port 9443)

Iran (server):

```toml
[server]
bind_addr = "0.0.0.0:9443"
transport = "tcpmux"
token = "your-token-here"
keepalive_period = 75
nodelay = true
heartbeat = 40
channel_size = 4096
mux_con = 8
mux_version = 1
mux_framesize = 32768
mux_recievebuffer = 4194304
mux_streambuffer = 65536
sniffer = false
web_port = 0
log_level = "info"
mss = 1360
so_rcvbuf = 4194304
so_sndbuf = 4194304
ports = [
  "443=127.0.0.1:443"
]
```

Kharej (client):

```toml
[client]
remote_addr = "1.2.3.4:9443"
transport = "tcpmux"
token = "your-token-here"
connection_pool = 8
aggressive_pool = false
keepalive_period = 75
dial_timeout = 10
retry_interval = 3
nodelay = true
mux_version = 1
mux_framesize = 32768
mux_recievebuffer = 4194304
mux_streambuffer = 65536
sniffer = false
web_port = 0
log_level = "info"
mss = 1360
so_rcvbuf = 4194304
so_sndbuf = 4194304
```

### wsmux (tunnel port 9643)

Iran (server):

```toml
[server]
bind_addr = "0.0.0.0:9643"
transport = "wsmux"
token = "your-token-here"
keepalive_period = 75
nodelay = true
heartbeat = 40
channel_size = 4096
mux_con = 8
mux_version = 1
mux_framesize = 32768
mux_recievebuffer = 4194304
mux_streambuffer = 65536
sniffer = false
web_port = 0
log_level = "info"
ports = [
  "443=127.0.0.1:443"
]
```

Kharej (client):

```toml
[client]
remote_addr = "1.2.3.4:9643"
transport = "wsmux"
token = "your-token-here"
connection_pool = 8
aggressive_pool = false
keepalive_period = 75
dial_timeout = 10
retry_interval = 3
nodelay = true
mux_version = 1
mux_framesize = 32768
mux_recievebuffer = 4194304
mux_streambuffer = 65536
edge_ip = ""
sniffer = false
web_port = 0
log_level = "info"
```

### wssmux (tunnel port 9743)

Iran (server):

```toml
[server]
bind_addr = "0.0.0.0:9743"
transport = "wssmux"
token = "your-token-here"
keepalive_period = 75
nodelay = true
heartbeat = 40
channel_size = 4096
mux_con = 8
mux_version = 1
mux_framesize = 32768
mux_recievebuffer = 4194304
mux_streambuffer = 65536
tls_cert = "/path/to/cert.crt"
tls_key = "/path/to/cert.key"
sniffer = false
web_port = 0
log_level = "info"
ports = [
  "443=127.0.0.1:443"
]
```

Kharej (client):

```toml
[client]
remote_addr = "1.2.3.4:9743"
transport = "wssmux"
token = "your-token-here"
connection_pool = 8
aggressive_pool = false
keepalive_period = 75
dial_timeout = 10
retry_interval = 3
nodelay = true
mux_version = 1
mux_framesize = 32768
mux_recievebuffer = 4194304
mux_streambuffer = 65536
edge_ip = ""
sniffer = false
web_port = 0
log_level = "info"
```

## Build from source

```bash
cargo build --release
./target/release/backhaul -v
./target/release/backhaul -c config.toml
```

Config file changes are hot-reloaded (mtime watched every 2 s, process
re-executes itself), same as the original.

## Transports

Wire-compatible with the Go original, so a Rust server can serve a Go
client and vice versa (same token handshake, control-channel signal
bytes, framing, SMUX, WebSocket paths/headers):

| transport | notes |
|---|---|
| `tcp` | control channel + pooled TCP connections; `accept_udp=true` adds UDP-over-TCP with the original asymmetric framing |
| `tcpmux` | SMUX (xtaci/smux wire format, v1 and v2 `UPD`) over TCP; server opens streams, `mux_con` streams/session |
| `ws` | WebSocket `/channel` + `/tunnel/<id>`, `Authorization: Bearer <token>`, app-level ping, target sent as first text message |
| `wss` | WS over TLS (system OpenSSL, `tls_cert`/`tls_key` on server; client skips cert verification like the original) |
| `wsmux` | WS upgrade, then SMUX over the raw connection (exactly like the original's `NetConn()` behaviour) |
| `wssmux` | wsmux over TLS |
| `udp` | TCP control channel + pooled UDP tunnel sockets, datagram-for-datagram forwarding, token datagram auth |
| **`udpmux`** | **New in this Rust version** — see below |

## udpmux (addition beyond the original)

The original has no UDP multiplexing transport. `transport = "udpmux"`
multiplexes many logical flows over **one UDP socket** per session
(`connection_pool` sessions on the client):

- Packet: `"BHUM" | ver=1 | type | len u16 | stream u32 | seq u32 | ack u32 | payload`
- `HELLO`/`HELLO_ACK` carry the token (same auth model as the rest);
  `PING`/`PONG` heartbeat (`heartbeat` on server, `keepalive_period` on
  client); client re-HELLOs if the server goes silent.
- **TCP ports** are forwarded as reliable ordered streams: `SYN`
  (payload = target address), `DATA` with per-stream sequence numbers,
  cumulative `ACK`, retransmission after 200 ms, 64-packet window,
  1200-byte payloads, `FIN`/`FIN_ACK`. This is a small reliable
  transport (no congestion control beyond the fixed window), suitable
  for forwarded TCP; expect lower throughput than `tcpmux` on lossy
  links.
- **UDP ports** are forwarded natively and unreliably:
  `UDP_OPEN` (target) + `UDP_DATA` datagrams, 60 s idle teardown.
  Every mapped port gets both a TCP and a UDP listener.
- `mux_con` caps concurrent stream workers per session.

See `config-server-udpmux.toml` / `config-client-udpmux.toml`.

## Random token (Rust-version addition)

```bash
./backhaul -gen-token          # 48-char random token
./backhaul -gen-token 64       # custom length (16-256)
```

Prints a strong random token (from `/dev/urandom`, alphanumeric).
Copy/paste it into **both** the server and client config `token = "..."`.
The program never changes your config token by itself, so restarts keep
working. The token must be at least 16 characters: an empty token, the
original's weak `musix` default, a placeholder, or a shorter token is
rejected and the tunnel will not start (since v0.10.4). Config, meta,
backup, key and log files are kept private (0600, directories 0700), the
token is never written to logs, and install/self-update abort if the
release checksum cannot be verified.

## Config link (Rust-version addition)

Instead of copying settings to the client by hand, export a link from
the server config and paste it on the client:

```bash
# on the server (you enter your public IP/domain yourself):
./backhaul -c config-server.toml -export-link -public-addr example.com:3080
# -> backhaul://eyJ...   (warning printed to stderr, link to stdout)

# on the client, either run directly from the link:
./backhaul -link "backhaul://eyJ..."

# or write a normal client config file from it:
./backhaul -import-link "backhaul://eyJ..." -o config-client.toml
./backhaul -c config-client.toml
```

The versioned (`v=1`) link contains the public address, transport,
token, mux/heartbeat/keepalive parameters and the server's port list.
If `-public-addr` is omitted it is prompted for on a TTY (the server
cannot reliably know its own public address behind NAT/CDN). A bare
host without a port gets the server bind port appended.

> **Security:** the link contains the tunnel token and is only
> base64url-*encoded*, not encrypted. Treat it exactly like a password:
> anyone who has the link can connect. If the server IP/port or token
> changes, export a fresh link.

## Configuration

Same TOML schema and defaults as the original. Full commented
examples: `config-server.toml`, `config-client.toml`,
`config-server-udpmux.toml`, `config-client-udpmux.toml`.

Server (`config-server.toml`) — the tunnel port is `bind_addr`;
`ports` are the forwarded ports (port mapping lives only on the
server; the client needs no `ports`):

```toml
[server]
bind_addr = "0.0.0.0:3080"     # tunnel listen address/port
transport = "udpmux"           # tcp, tcpmux, ws, wss, wsmux, wssmux, udp, udpmux
token = "paste-generated-token-here"
ports = ["443", "8080=80"]     # forwarded ports
heartbeat = 40
keepalive_period = 75
nodelay = true
web_port = 0                  # web UI off (safer default; see Security)
log_level = "info"
```

Client (`config-client.toml`) — or skip this file entirely and use a
`backhaul://` link (see above):

```toml
[client]
remote_addr = "example.com:3080"  # server public IP/domain + tunnel port
transport = "udpmux"              # must match the server
token = "paste-generated-token-here"
connection_pool = 8
retry_interval = 3
dial_timeout = 10
keepalive_period = 75
nodelay = true
log_level = "info"
```

`transport`, `token`, and the tunnel port must match on both sides.
For `udp`/`udpmux` the tunnel port must be open as **UDP** in the
server firewall; for the TCP-family transports it must be open as
**TCP**.

Port mapping forms (server `ports` list):

```toml
ports = [
  "443",                        # same port on the client side
  "443-600",                    # range
  "443-600:5201",               # range -> one target port
  "443-600=1.1.1.1:5201",       # range -> host:port
  "4000=5000",
  "127.0.0.2:443=5201",         # bind specific local IP
  "443=1.1.1.1:5201",
  "127.0.0.2:443=1.1.1.1:5201",
  "53/udp",                     # UDP-only forwarded port
  "443/tcp",                    # TCP-only forwarded port
  "8080=80/udp",                # mapping with protocol suffix
]
```

Supported options: `bind_addr`/`remote_addr`, `transport`, `token`
(default `musix`), `accept_udp`, `connection_pool`, `aggressive_pool`
(same dynamic pool algorithm), `retry_interval`, `dial_timeout`,
`keepalive_period`, `heartbeat`, `nodelay` (default `true`, matching
the original's effective Go socket default; explicit `false` is
honoured), `channel_size`,
`mux_con`, `mux_version`, `mux_framesize`, `mux_recievebuffer`
(original spelling; `mux_receivebuffer` also accepted),
`mux_streambuffer`, `sniffer`, `web_port`, `sniffer_log`, `log_level`,
`proxy_protocol` (PROXY v2 header on tcp/tcpmux/wsmux/wssmux),
`edge_ip` (WS family), `tls_cert`/`tls_key`, `skip_optz`, `mss`,
`so_rcvbuf`, `so_sndbuf`. `pprof` is accepted but not implemented
(warning logged).

Monitoring: with `web_port > 0`, `GET /` shows status + per-port usage,
`GET /stats` returns JSON system/tunnel stats, and with
`sniffer = true`, `GET /data` returns per-port usage JSON; usage is
merged into `sniffer_log` every 15 s in the original
`[{"Port":…,"Usage":…}]` format.

> **Security — web UI:** the monitoring web UI binds `0.0.0.0` and has
> **no authentication** (inherited from the original). Anyone who can
> reach `web_port` can see tunnel status and usage. The example
> configs therefore ship with `web_port = 0` (disabled). Only enable
> it (e.g. `web_port = 2060`) if you firewall that port so only you
> can reach it. Likewise, always replace the placeholder
> `token = "your_token"` / `paste-generated-token-here` in the
> examples with your own strong token (`backhaul -gen-token`): the
> placeholder and the inherited empty-token default (`musix`) are
> publicly known.

## Running as a service

```ini
[Unit]
Description=Backhaul Reverse Tunnel Service
After=network.target

[Service]
Type=simple
ExecStart=/root/backhaul -c /root/config.toml
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
```

## Benchmarks

Measured 2026-12-26 between two clean 1 CPU / ~1 GB servers
(RTT 13.3 ms), native one-line install of v0.10.3 on both sides,
default parameters with the optimizer on, iperf3 with 8 streams for
15 s per direction. Forward is Iran → Kharej, reverse is
Kharej → Iran, receiver Mbit/s. Direct (no tunnel) baseline:
1062.0 / 1062.5.

| Transport | Forward | Reverse |
|---|---:|---:|
| tcp | 1053.7 | 1062.8 |
| tcpmux | 1060.1 | 1060.7 |
| ws | 1061.8 | 1058.5 |
| wss | 1059.1 | 1031.5 |
| wsmux | 1053.7 | 1002.5 |
| wssmux | 1054.9 | 1058.5 |
| udp | 353.7 | 477.8 |
| udpmux | 397.6 | 188.7 |

`udp` was measured with classic iperf at a 500 Mbit/s target and had
27.7% / 8.9% packet loss; `udpmux` remains much slower than the TCP
family (fixed window, no congestion control — see limitations).

The six example configs above, same conditions:

| Example | Forward | Reverse |
|---|---:|---:|
| 1: tcpmux 9000 | 1059.9 | 1057.9 |
| 2: tcpmux 9333 | 1052.9 | 1062.4 |
| 3: tcp 8443 | 1059.6 | 1062.5 |
| 4: tcpmux 9443 | 1016.0 | 1051.2 |
| 5: wsmux 9643 | 1047.9 | 1058.0 |
| 6: wssmux 9743 | 1056.8 | 1060.1 |

## Known differences / limitations

- `pprof` is accepted in config but not implemented (a warning is
  logged; the original serves it on ports 6060/6061).
- The menu's automatic firewall opening (ufw/firewalld/
  iptables/nftables) could not be live-verified in the restricted
  development VM — verify it once on your real server. Cloud
  security groups still need the tunnel/forwarded ports opened
  manually.

- `wss`/`wssmux` need system OpenSSL (`libssl.so.3`/`libssl.so`) at
  runtime; without it those transports fail with a clear error and the
  others keep working.
- WebSocket permessage-deflate compression is not negotiated (the Go
  client enables it, but the Go server doesn't, so it is unused in
  practice between Backhaul peers).
- SMUX v2 flow control is implemented (window + `UPD`); receive
  buffering blocks the session reader when `mux_recievebuffer` is full
  (backpressure, head-of-line blocking per session) rather than
  dropping bytes.
- The web UI is a minimal status/usage page, not the original's full
  dashboard; `/stats` fields are best-effort (`diskUsage`, speeds are
  `n/a`).
- Hot reload re-executes the process instead of restarting in-process.
- UDP sending from shared listener sockets uses
  connect()+send()+disconnect instead of `send_to` (identical on
  normal Linux; also works in sandboxes that block `sendto`).
- `udpmux` has no congestion control beyond its fixed window (with
  ACK coalescing and duplicate-ACK fast retransmit) and is not
  interoperable with the Go version (it doesn't exist there).
- The `backhaul://` config link is a Rust-version addition; the Go
  version cannot use it.

## License

AGPL-3.0, same as Musixal/Backhaul. See `LICENSE` and `NOTICE`.
