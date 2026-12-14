# Backhaul — Rust reimplementation

A Rust reimplementation of [Musixal/Backhaul](https://github.com/Musixal/Backhaul)
(v0.8.0), the reverse-tunneling tool for NAT/firewall traversal. It is a
**single Rust binary** (`src/main.rs` core, `src/menu.rs` interactive
menu, `src/qr.rs` QR encoder) with **zero external crates** — it builds offline with a stock Rust toolchain. TLS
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
(or `~/.local/bin` without root), downloads the example config
files into the current directory (without overwriting existing
ones), and prints the next steps.

If the release provides a `checksums.txt` asset, the installer
verifies the downloaded binary's SHA-256 against it and aborts on
mismatch; if no checksums file is present it warns and continues.

## Interactive menu (Finglish TUI, new in v0.8.0)

Run `backhaul` with **no arguments** on a terminal and a full
interactive menu opens (menu language is Finglish — Persian in Latin
script). Everything can be configured from the menu with Q&A prompts
and an explanation beside every setting; all CLI flags below keep
working unchanged, and with no TTY the program prints help instead
of opening the menu.

Menu features:

- **Create tunnel** wizard: role (server/Iran entry side vs
  client/Kharej service side), custom tunnel name, transport picker
  (all 8 transports, each explained), tunnel port with free-port
  check, random or manual token, forwarded ports with validation,
  optional advanced settings (heartbeat, mux_con/connection_pool,
  nodelay, accept_udp, web_port, log level), automatic self-signed
  TLS cert for `wss`/`wssmux`, client import by pasting a
  `backhaul://` link or manual entry. Invalid input re-prompts.
- **Automatic systemd service** per tunnel
  (`backhaul-<name>.service`, `Restart=always`, enabled at boot);
  without systemd it falls back to a background process and says so.
  Unlimited tunnels. Configs live in `/etc/backhaul/` (root) or
  `~/.config/backhaul/` (override: `BACKHAUL_HOME`).
- **Automatic firewall opening** for server tunnels
  (ufw/firewalld/iptables/nftables), removed again on delete.
- Server creation shows the `backhaul://` link **and a QR code** of
  it in the terminal (built-in QR encoder, zero crates).
- **Manage tunnels**: list, start/stop/restart, edit
  (port/transport/token/ports via Q&A), logs, show link+QR, delete.
- **Status**: active or not, listening port, established
  connections (`ss`), traffic via systemd `IPAccounting` when
  available (labelled honestly when not).
- **Protocol test**, **random token**, **scheduled daily restart**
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
working. (If `token` is left empty it falls back to the original's weak
default — always set your own.)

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

## Protocol connection test (Rust-version addition)

Find out which transport actually works best between your server and
client. Each protocol is tested **separately**, about **15 seconds per
protocol** by default (~2 minutes for all 8): connect, ping (RTT),
upload and download throughput through the real tunnel, and packet
loss for UDP-based transports. Results are printed as a table sorted
by an overall score (70% speed, 20% ping, 10% loss) with a
recommendation.

```bash
# 1. on the server (uses token/TLS settings from your server config):
./backhaul -c config-server.toml -test-server

# 2. on the client, using the exported link:
./backhaul -test -link "backhaul://eyJ..."
# optional: also write a client config using the best protocol
./backhaul -test -link "backhaul://eyJ..." -test-write-config config-client.toml
```

How it works / port layout (base port `B` = server bind port / link
port, protocol index `i` = 0..7 in the order tcp, tcpmux, ws, wss,
wsmux, wssmux, udp, udpmux):

| purpose | port |
|---|---|
| tunnel (client connects here) | `B + i` |
| forwarded test port (on server) | `B + 100 + i` |
| test endpoint (on client machine, localhost) | `B + 200 + i` |

The test server starts one real server instance per transport with a
single forwarded port pointing at the client's local test endpoint, so
test traffic traverses the genuine transport code path end to end:
test client -> server forwarded port -> tunnel -> test client process
-> local endpoint. Only clients with the correct token can use the
test tunnels. `wss`/`wssmux` are skipped (and reported as such) when
the server config has no `tls_cert`/`tls_key`. The test server
auto-closes after 300 s (`-test-server-seconds N`) or on Ctrl-C.
SMUX buffers are raised during the test (stream buffer >= 1 MiB,
receive buffer >= 16 MiB) so sustained throughput is not capped by
small defaults. Other flags: `-test-seconds N` (per protocol, default
15), `-test-base-port N`, `-test-protocol <name>` (test just one).

### Firewall: the test server opens the ports itself

By default the test server **automatically opens the needed test
ports in the host firewall** and **removes the rules again when it
exits or times out**. It detects, in order: **ufw** (if active),
**firewalld** (if running), **iptables**, then **nftables** (using a
self-contained `inet backhaul_test` table that is deleted afterwards).
Every rule command is logged. Tunnel ports are TCP for
tcp/tcpmux/ws/wss/wsmux/wssmux, TCP+UDP for `udp` (TCP control + UDP
tunnel), UDP for `udpmux`; forwarded test ports are TCP, plus UDP for
`udp`/`udpmux`. This needs root; if it is not root, no firewall tool
is found, or the tool fails, it prints a clear warning listing the
exact TCP/UDP ports to open manually and keeps running. Use
`-no-open-firewall` to disable automatic opening
(`-open-firewall` is the default). Note this only manages the host
firewall — a cloud security group / provider firewall in front of the
server still has to allow the same ports.

Results are a snapshot: ISP throttling and load vary over time, and
the "best" protocol by score may not be best for every use (e.g.
lowest ping vs highest throughput — the table shows both).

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
]
```

Supported options: `bind_addr`/`remote_addr`, `transport`, `token`
(default `musix`), `accept_udp`, `connection_pool`, `aggressive_pool`
(same dynamic pool algorithm), `retry_interval`, `dial_timeout`,
`keepalive_period`, `heartbeat`, `nodelay`, `channel_size`,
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

## Known differences / limitations

- `pprof` is accepted in config but not implemented (a warning is
  logged; the original serves it on ports 6060/6061).
- The protocol test's automatic firewall opening (ufw/firewalld/
  iptables/nftables, with rule removal on exit) is implemented and
  its detection/logging/rollback paths are exercised, but live rule
  insertion/removal could not be verified in the restricted
  development VM — verify it once on your real server. Cloud
  security groups still need the test ports opened manually.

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
- The `backhaul://` config link and the protocol test are
  Rust-version additions; the Go version cannot use them.

## License

AGPL-3.0, same as Musixal/Backhaul. See `LICENSE` and `NOTICE`.
