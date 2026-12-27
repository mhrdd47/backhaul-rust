// Backhaul (Rust reimplementation)
// Copyright (C) 2026  Rust reimplementation contributors
//
// This program is a Rust reimplementation of Musixal/Backhaul
// (https://github.com/Musixal/Backhaul), which is licensed under the
// GNU Affero General Public License v3.0. This file is likewise
// licensed under AGPL-3.0-only. See NOTICE / README.md.
//
// Single-file, std-only (no external crates). TLS for wss/wssmux is
// provided by dlopen()-ing the system OpenSSL (libssl.so.3 /
// libssl.so) at runtime, so the binary still runs for non-TLS
// transports on machines without OpenSSL.
//
// Transports: tcp, tcpmux, ws, wss, wsmux, wssmux, udp (wire
// compatible with the Go original), plus "udpmux", an additional
// reliable multiplexed transport over a single UDP socket that does
// not exist in the original (documented in README.md).

use std::collections::{HashMap, VecDeque};
use std::ffi::CString;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

mod menu;

// ---------------------------------------------------------------- signals
pub const SG_HB: u8 = 0;
pub const SG_CHAN: u8 = 1;
pub const SG_PING: u8 = 2;
pub const SG_CLOSED: u8 = 3;
pub const SG_TCP: u8 = 4;
pub const SG_UDP: u8 = 5;
pub const SG_RTT: u8 = 6;

static SHUTDOWN: AtomicBool = AtomicBool::new(false);
extern "C" fn on_signal(_sig: i32) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

// ---------------------------------------------------------------- logger
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Level {
    Panic = 0,
    Fatal = 1,
    Error = 2,
    Warn = 3,
    Info = 4,
    Debug = 5,
    Trace = 6,
}
impl Level {
    fn parse(s: &str) -> Option<Level> {
        Some(match s.to_ascii_lowercase().as_str() {
            "panic" => Level::Panic,
            "fatal" => Level::Fatal,
            "error" => Level::Error,
            "warn" | "warning" => Level::Warn,
            "info" => Level::Info,
            "debug" => Level::Debug,
            "trace" => Level::Trace,
            _ => return None,
        })
    }
    fn name(self) -> &'static str {
        match self {
            Level::Panic => "PANIC",
            Level::Fatal => "FATAL",
            Level::Error => "ERROR",
            Level::Warn => "WARN",
            Level::Info => "INFO",
            Level::Debug => "DEBUG",
            Level::Trace => "TRACE",
        }
    }
    fn color(self) -> &'static str {
        match self {
            Level::Panic | Level::Fatal => "\x1b[1;31m",
            Level::Error => "\x1b[31m",
            Level::Warn => "\x1b[33m",
            Level::Info => "\x1b[32m",
            Level::Debug => "\x1b[34m",
            Level::Trace => "\x1b[36m",
        }
    }
}

#[derive(Clone)]
pub struct Logger {
    level: Arc<AtomicUsize>,
}
impl Logger {
    fn new(level: Level) -> Logger {
        Logger { level: Arc::new(AtomicUsize::new(level as usize)) }
    }
    fn log(&self, lvl: Level, msg: String) {
        if (lvl as usize) <= self.level.load(Ordering::Relaxed) {
            // "02-Jan 15:04:05" local time approximated from UTC + TZ offset
            // via libc localtime_r would need struct tm; use UTC clock and
            // the same visual format as the Go formatter.
            let secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
            let (d, mo, h, mi, s) = civil_from_unix(secs);
            const MON: [&str; 12] = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"];
            println!("{:02}-{} {:02}:{:02}:{:02} [{}{}{}] {}", d, MON[(mo - 1) as usize], h, mi, s,
                     lvl.color(), lvl.name(), "\x1b[0m", msg);
            let _ = io::stdout().flush();
        }
    }
    fn error(&self, m: String) { self.log(Level::Error, m) }
    fn warn(&self, m: String) { self.log(Level::Warn, m) }
    fn info(&self, m: String) { self.log(Level::Info, m) }
    fn debug(&self, m: String) { self.log(Level::Debug, m) }
    fn trace(&self, m: String) { self.log(Level::Trace, m) }
}
fn civil_from_unix(secs: i64) -> (u32, u32, u32, u32, u32) {
    // Apply local timezone offset from libc via `date +%z` is overkill;
    // read TZ offset through localtime_r FFI.
    unsafe {
        #[repr(C)]
        struct Tm { tm_sec: i32, tm_min: i32, tm_hour: i32, tm_mday: i32, tm_mon: i32,
                    tm_year: i32, tm_wday: i32, tm_yday: i32, tm_isdst: i32,
                    tm_gmtoff: i64, tm_zone: *const u8 }
        extern "C" { fn localtime_r(timep: *const i64, result: *mut Tm) -> *mut Tm; }
        let mut tm = Tm { tm_sec:0, tm_min:0, tm_hour:0, tm_mday:1, tm_mon:0, tm_year:70,
                          tm_wday:0, tm_yday:0, tm_isdst:0, tm_gmtoff:0, tm_zone: std::ptr::null() };
        if !localtime_r(&secs, &mut tm).is_null() {
            return (tm.tm_mday as u32, (tm.tm_mon + 1) as u32, tm.tm_hour as u32,
                    tm.tm_min as u32, tm.tm_sec as u32);
        }
    }
    (1, 1, 0, 0, 0)
}
macro_rules! logf {
    ($l:expr, $lvl:ident, $($a:tt)*) => { $l.$lvl(format!($($a)*)) };
}

// ---------------------------------------------------------------- config
#[derive(Clone, Debug, Default)]
pub struct ServerConfig {
    pub bind_addr: String,
    pub transport: String,
    pub token: String,
    pub nodelay: bool,
    pub nodelay_set: bool, // config explicitly set nodelay (else default true)
    pub keepalive_period: i64,
    pub channel_size: i64,
    pub log_level: String,
    pub ports: Vec<String>,
    pub pprof: bool,
    pub mux_session: i64,
    pub mux_version: i64,
    pub mux_framesize: i64,
    pub mux_recievebuffer: i64,
    pub mux_streambuffer: i64,
    pub sniffer: bool,
    pub web_port: i64,
    pub sniffer_log: String,
    pub tls_cert: String,
    pub tls_key: String,
    pub heartbeat: i64,
    pub mux_con: i64,
    pub accept_udp: bool,
    pub skip_optz: bool,
    pub mss: i64,
    pub so_rcvbuf: i64,
    pub so_sndbuf: i64,
    pub proxy_protocol: bool,
}
#[derive(Clone, Debug, Default)]
pub struct ClientConfig {
    pub remote_addr: String,
    pub transport: String,
    pub token: String,
    pub connection_pool: i64,
    pub retry_interval: i64,
    pub nodelay: bool,
    pub nodelay_set: bool, // config explicitly set nodelay (else default true)
    pub keepalive_period: i64,
    pub log_level: String,
    pub pprof: bool,
    pub mux_session: i64,
    pub mux_version: i64,
    pub mux_framesize: i64,
    pub mux_recievebuffer: i64,
    pub mux_streambuffer: i64,
    pub sniffer: bool,
    pub web_port: i64,
    pub sniffer_log: String,
    pub dial_timeout: i64,
    pub aggressive_pool: bool,
    pub edge_ip: String,
    pub skip_optz: bool,
    pub mss: i64,
    pub so_rcvbuf: i64,
    pub so_sndbuf: i64,
    pub accept_udp: bool, // extension: only meaningful for udpmux (native UDP anyway)
}
#[derive(Clone, Debug, Default)]
pub struct Config {
    pub server: ServerConfig,
    pub client: ClientConfig,
}

// ---------------------------------------------------------------- token validation
// Fail closed on weak tokens (security batch v0.10.4): an empty token
// used to fall back to the publicly known "musix" default inherited
// from the original, so a forgotten token meant anyone could connect.
// The wire protocol is unchanged; a strong shared token still works
// with the original. Error messages never echo the token value.
pub(crate) const MIN_TOKEN_LEN: usize = 16;
pub(crate) fn validate_token(token: &str, context: &str) -> Result<(), String> {
    if token.is_empty() {
        return Err(format!(
            "{} token is missing or empty: set a strong token of at least {} characters \
             (generate one with -gen-token) on both sides; the tunnel will not start",
            context, MIN_TOKEN_LEN));
    }
    if token.eq_ignore_ascii_case("musix") {
        return Err(format!(
            "{} token is the publicly known default \"musix\": replace it with a strong \
             token of at least {} characters (generate one with -gen-token) on both sides; \
             the tunnel will not start",
            context, MIN_TOKEN_LEN));
    }
    if token.eq_ignore_ascii_case("paste-generated-token-here") {
        return Err(format!(
            "{} token is still the sample placeholder: replace it with a strong token of \
             at least {} characters (generate one with -gen-token) on both sides; \
             the tunnel will not start",
            context, MIN_TOKEN_LEN));
    }
    let len = token.chars().count();
    if len < MIN_TOKEN_LEN {
        return Err(format!(
            "{} token is too short ({} characters, minimum {}): use a strong token \
             (generate one with -gen-token) on both sides; the tunnel will not start",
            context, len, MIN_TOKEN_LEN));
    }
    Ok(())
}

// ---------------------------------------------------------------- private files
// Configs, .meta files (config link = token), backups, TLS keys and
// logs must not be readable by other local users: sensitive files are
// 0600, managed directories 0700, regardless of umask. Existing files
// are chmodded too (migration), before any new content is written.
pub(crate) fn restrict_file_permissions(path: &Path) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}
#[allow(dead_code)] // for menu.rs managed-directory migration
pub(crate) fn restrict_dir_permissions(path: &Path) -> io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}
// Create a managed directory (and parents) if needed, then force it
// to 0700. Only call this on directories we own/manage (e.g.
// /etc/backhaul) - never on a user-chosen parent such as $HOME.
#[allow(dead_code)] // for menu.rs managed-directory creation
pub(crate) fn ensure_private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(path)?;
    // create() is a no-op for an existing dir, which may still be
    // 0755 from before; chmod it (migration).
    restrict_dir_permissions(path)
}
// Write a sensitive file with 0600 permissions. A pre-existing file
// (e.g. an old 0644 config being overwritten) is chmodded BEFORE it
// is truncated/written, so the new secret never sits in a
// world-readable file. The parent directory is left untouched;
// call ensure_private_dir first for managed directories.
pub(crate) fn write_sensitive_file(path: &Path, contents: &[u8]) -> io::Result<()> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o600)
        .open(path)?;
    f.set_permissions(fs::Permissions::from_mode(0o600))?;
    f.set_len(0)?;
    f.write_all(contents)?;
    f.flush()
}

fn apply_defaults(cfg: &mut Config) {
    // Mirrors cmd/defaults.go of the original, except nodelay: the
    // original's config default is false but Go sockets default to
    // TCP_NODELAY=true and Musixal only ever disables it, so the
    // effective original behaviour is NODELAY on. Match that: default
    // true here, explicit nodelay=false in config still honoured.
    if !cfg.server.nodelay_set { cfg.server.nodelay = true; }
    if !cfg.client.nodelay_set { cfg.client.nodelay = true; }
    // No token default: an empty/weak token is rejected by
    // validate_token before the tunnel starts (it used to silently
    // become the publicly known "musix").
    if cfg.server.channel_size <= 0 { cfg.server.channel_size = 2048; }
    if Level::parse(&cfg.client.log_level).is_none() { cfg.client.log_level = "info".into(); }
    if Level::parse(&cfg.server.log_level).is_none() { cfg.server.log_level = "info".into(); }
    if cfg.client.retry_interval <= 0 { cfg.client.retry_interval = 3; }
    if cfg.client.connection_pool <= 0 { cfg.client.connection_pool = 8; }
    if cfg.server.mux_session <= 0 { cfg.server.mux_session = 1; }
    if cfg.client.mux_session <= 0 { cfg.client.mux_session = 1; }
    if cfg.server.keepalive_period <= 0 { cfg.server.keepalive_period = 75; }
    if cfg.client.keepalive_period <= 0 { cfg.client.keepalive_period = 75; }
    for v in [&mut cfg.server.mux_version, &mut cfg.client.mux_version] {
        if *v <= 0 || *v > 2 { *v = 1; }
    }
    for v in [&mut cfg.server.mux_framesize, &mut cfg.client.mux_framesize] {
        if *v <= 0 { *v = 32768; }
    }
    for v in [&mut cfg.server.mux_recievebuffer, &mut cfg.client.mux_recievebuffer] {
        if *v <= 0 { *v = 4194304; }
    }
    for v in [&mut cfg.server.mux_streambuffer, &mut cfg.client.mux_streambuffer] {
        if *v <= 0 { *v = 65536; }
    }
    if cfg.server.sniffer_log.is_empty() { cfg.server.sniffer_log = "backhaul.json".into(); }
    if cfg.client.sniffer_log.is_empty() { cfg.client.sniffer_log = "backhaul.json".into(); }
    if cfg.server.heartbeat < 1 { cfg.server.heartbeat = 40; }
    if cfg.client.dial_timeout < 1 { cfg.client.dial_timeout = 10; }
    if cfg.server.mux_con < 1 { cfg.server.mux_con = 8; }
}

// Minimal TOML subset parser: [section], key = "string" | int | bool |
// ["a", "b", ...] (possibly multi-line), # comments. Enough for every
// Backhaul config; unknown keys are warned about, not fatal.
fn strip_comment(line: &str) -> &str {
    let mut in_str = false;
    let mut esc = false;
    for (i, c) in line.char_indices() {
        match c {
            '\\' if in_str => esc = !esc,
            '"' if !esc => in_str = !in_str,
            '#' if !in_str => return &line[..i],
            _ => esc = false,
        }
    }
    line
}
fn parse_toml_string(s: &str) -> Option<String> {
    let s = s.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let inner = &s[1..s.len() - 1];
        let mut out = String::new();
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('r') => out.push('\r'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => { out.push('\\'); out.push(other); }
                    None => out.push('\\'),
                }
            } else { out.push(c); }
        }
        Some(out)
    } else if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        Some(s[1..s.len() - 1].to_string())
    } else { None }
}
fn parse_string_array(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = s.trim();
    if rest.starts_with('[') { rest = &rest[1..]; }
    if rest.ends_with(']') { rest = &rest[..rest.len() - 1]; }
    let mut cur = String::new();
    let mut in_str = false;
    let mut esc = false;
    for c in rest.chars() {
        if in_str {
            cur.push(c);
            if esc { esc = false; }
            else if c == '\\' { esc = true; }
            else if c == '"' { in_str = false; }
        } else if c == '"' { in_str = true; cur.push(c); }
        else if c == ',' {
            if let Some(v) = parse_toml_string(cur.trim()) { out.push(v); }
            cur.clear();
        } else { cur.push(c); }
    }
    if let Some(v) = parse_toml_string(cur.trim()) { out.push(v); }
    out
}

fn load_config(path: &str) -> Result<Config, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read {}: {}", path, e))?;
    let mut cfg = Config::default();
    let mut section = String::new();
    // join multi-line arrays
    let mut logical: Vec<String> = Vec::new();
    let mut pending = String::new();
    for raw in text.lines() {
        let line = strip_comment(raw).trim().to_string();
        if pending.is_empty() {
            if line.is_empty() { continue; }
            pending = line;
        } else {
            pending.push(' ');
            pending.push_str(&line);
        }
        let opens = pending.matches('[').count();
        let closes = pending.matches(']').count();
        // section header [server] balances immediately; array value may not
        if pending.starts_with('[') || opens <= closes {
            logical.push(std::mem::take(&mut pending));
        }
    }
    if !pending.is_empty() { logical.push(pending); }

    for line in logical {
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        let Some(eq) = line.find('=') else { continue };
        let key = line[..eq].trim().to_ascii_lowercase();
        let val = line[eq + 1..].trim().to_string();
        let sval = parse_toml_string(&val);
        let ival: Option<i64> = val.parse().ok();
        let bval: Option<bool> = match val.as_str() { "true" => Some(true), "false" => Some(false), _ => None };
        macro_rules! set_str { ($f:expr) => { if let Some(v) = &sval { $f = v.clone(); } } }
        macro_rules! set_int { ($f:expr) => { if let Some(v) = ival { $f = v; } } }
        macro_rules! set_bool { ($f:expr) => { if let Some(v) = bval { $f = v; } } }
        match (section.as_str(), key.as_str()) {
            ("server", "bind_addr") => set_str!(cfg.server.bind_addr),
            ("server", "transport") => set_str!(cfg.server.transport),
            ("server", "token") => match &sval {
                Some(v) => cfg.server.token = v.clone(),
                // Unquoted/invalid token must error, never be silently
                // ignored (it used to fall back to the "musix" default).
                // The value itself is not echoed: it may be the secret.
                None => return Err("invalid server.token: the token must be a quoted \
                                    string, e.g. token = \"<generated-token>\"".into()),
            },
            ("server", "nodelay") => { set_bool!(cfg.server.nodelay); cfg.server.nodelay_set = bval.is_some(); }
            ("server", "keepalive_period") => set_int!(cfg.server.keepalive_period),
            ("server", "channel_size") => set_int!(cfg.server.channel_size),
            ("server", "log_level") => set_str!(cfg.server.log_level),
            ("server", "ports") => cfg.server.ports = parse_string_array(&val),
            ("server", "pprof") => set_bool!(cfg.server.pprof),
            ("server", "mux_session") => set_int!(cfg.server.mux_session),
            ("server", "mux_version") => set_int!(cfg.server.mux_version),
            ("server", "mux_framesize") => set_int!(cfg.server.mux_framesize),
            ("server", "mux_recievebuffer") | ("server", "mux_receivebuffer") => set_int!(cfg.server.mux_recievebuffer),
            ("server", "mux_streambuffer") => set_int!(cfg.server.mux_streambuffer),
            ("server", "sniffer") => set_bool!(cfg.server.sniffer),
            ("server", "web_port") => set_int!(cfg.server.web_port),
            ("server", "sniffer_log") => set_str!(cfg.server.sniffer_log),
            ("server", "tls_cert") => set_str!(cfg.server.tls_cert),
            ("server", "tls_key") => set_str!(cfg.server.tls_key),
            ("server", "heartbeat") => set_int!(cfg.server.heartbeat),
            ("server", "mux_con") => set_int!(cfg.server.mux_con),
            ("server", "accept_udp") => set_bool!(cfg.server.accept_udp),
            ("server", "skip_optz") => set_bool!(cfg.server.skip_optz),
            ("server", "mss") => set_int!(cfg.server.mss),
            ("server", "so_rcvbuf") => set_int!(cfg.server.so_rcvbuf),
            ("server", "so_sndbuf") => set_int!(cfg.server.so_sndbuf),
            ("server", "proxy_protocol") => set_bool!(cfg.server.proxy_protocol),
            ("client", "remote_addr") => set_str!(cfg.client.remote_addr),
            ("client", "transport") => set_str!(cfg.client.transport),
            ("client", "token") => match &sval {
                Some(v) => cfg.client.token = v.clone(),
                None => return Err("invalid client.token: the token must be a quoted \
                                    string, e.g. token = \"<generated-token>\"".into()),
            },
            ("client", "connection_pool") => set_int!(cfg.client.connection_pool),
            ("client", "retry_interval") => set_int!(cfg.client.retry_interval),
            ("client", "nodelay") => { set_bool!(cfg.client.nodelay); cfg.client.nodelay_set = bval.is_some(); }
            ("client", "keepalive_period") => set_int!(cfg.client.keepalive_period),
            ("client", "log_level") => set_str!(cfg.client.log_level),
            ("client", "pprof") => set_bool!(cfg.client.pprof),
            ("client", "mux_session") => set_int!(cfg.client.mux_session),
            ("client", "mux_version") => set_int!(cfg.client.mux_version),
            ("client", "mux_framesize") => set_int!(cfg.client.mux_framesize),
            ("client", "mux_recievebuffer") | ("client", "mux_receivebuffer") => set_int!(cfg.client.mux_recievebuffer),
            ("client", "mux_streambuffer") => set_int!(cfg.client.mux_streambuffer),
            ("client", "sniffer") => set_bool!(cfg.client.sniffer),
            ("client", "web_port") => set_int!(cfg.client.web_port),
            ("client", "sniffer_log") => set_str!(cfg.client.sniffer_log),
            ("client", "dial_timeout") => set_int!(cfg.client.dial_timeout),
            ("client", "aggressive_pool") => set_bool!(cfg.client.aggressive_pool),
            ("client", "edge_ip") => set_str!(cfg.client.edge_ip),
            ("client", "skip_optz") => set_bool!(cfg.client.skip_optz),
            ("client", "mss") => set_int!(cfg.client.mss),
            ("client", "so_rcvbuf") => set_int!(cfg.client.so_rcvbuf),
            ("client", "so_sndbuf") => set_int!(cfg.client.so_sndbuf),
            ("client", "accept_udp") => set_bool!(cfg.client.accept_udp),
            ("client", "heartbeat") => { /* accepted for udpmux symmetry; unused */ }
            ("server", "connection_pool") | ("server", "retry_interval") |
            ("server", "dial_timeout") | ("server", "aggressive_pool") |
            ("server", "edge_ip") | ("client", "channel_size") |
            ("client", "mux_con") | ("client", "proxy_protocol") |
            ("client", "tls_cert") | ("client", "tls_key") => {
                eprintln!("warning: {}.{} is not used on this side, ignoring", section, key);
            }
            _ => eprintln!("warning: unknown config key {}.{}, ignoring", section, key),
        }
    }
    cfg.server.transport = cfg.server.transport.to_ascii_lowercase();
    cfg.client.transport = cfg.client.transport.to_ascii_lowercase();
    // Token strength is deliberately NOT checked here: load_config is
    // also how the menu opens an existing tunnel to edit it, and a
    // weak-token config must stay editable so the user can fix it.
    // validate_token is enforced on every start/export/link path
    // (main -c flow, run_server, run_client, export_link, parse_link),
    // so such a tunnel still cannot run.
    Ok(cfg)
}

// ---------------------------------------------------------------- ports
#[derive(Clone, Debug)]
pub struct PortMapping {
    pub local_addr: String, // "ip:port" or ":port"
    pub local_port: u16,
    pub remote_addr: String, // verbatim target: "port" or "host:port"
    pub proto: Option<String>, // Some("tcp")/Some("udp") from /tcp or /udp suffix
}
fn valid_port(p: i64) -> bool { (1..=65535).contains(&p) }
fn parse_range(s: &str) -> Option<(u16, u16)> {
    let mut it = s.splitn(2, '-');
    let a: i64 = it.next()?.trim().parse().ok()?;
    let b: i64 = it.next()?.trim().parse().ok()?;
    if valid_port(a) && valid_port(b) && b >= a { Some((a as u16, b as u16)) } else { None }
}
// Supported forms (README of the original, plus ip:port alone):
//   "443"  "443-600"  "443-600:5201"  "443-600=1.1.1.1:5201"
//   "4000=5000"  "127.0.0.2:443=5201"  "443=1.1.1.1:5201"
//   "127.0.0.2:443=1.1.1.1:5201"  "443-600=5201"
pub fn parse_port_mappings(ports: &[String]) -> Result<Vec<PortMapping>, String> {
    let mut out = Vec::new();
    for raw in ports {
        let raw_entry = raw.trim();
        if raw_entry.is_empty() { continue; }
        // Optional protocol suffix: "53/udp", "443/tcp", "8080=80/udp"
        let (entry_owned, proto) = match raw_entry.rsplit_once('/') {
            Some((base, suffix)) if !base.is_empty() => {
                match suffix.trim().to_ascii_lowercase().as_str() {
                    "tcp" => (base.trim().to_string(), Some("tcp".to_string())),
                    "udp" => (base.trim().to_string(), Some("udp".to_string())),
                    _ => return Err(format!("invalid port format (suffix must be /tcp or /udp): {}", raw_entry)),
                }
            }
            _ => (raw_entry.to_string(), None),
        };
        let entry: &str = &entry_owned;
        let (local, remote_opt) = match entry.split_once('=') {
            Some((l, r)) => (l.trim(), Some(r.trim().to_string())),
            None => (entry, None),
        };
        // range forms: "a-b", "a-b:target" (no '='), "a-b=target"
        let range_candidate = if remote_opt.is_none() {
            // split "443-600:5201" -> range part before last ':'
            if let Some((rng, tgt)) = local.rsplit_once(':') {
                if parse_range(rng).is_some() && tgt.parse::<i64>().is_ok() {
                    Some((rng.to_string(), Some(tgt.to_string())))
                } else { None }
            } else { None }
        } else { None };
        let (local_part, remote) = match range_candidate {
            Some((rng, tgt)) => (rng, tgt),
            None => (local.to_string(), remote_opt.clone()),
        };
        if let Some((start, end)) = parse_range(&local_part) {
            for port in start..=end {
                let remote_addr = remote.clone().unwrap_or_else(|| port.to_string());
                out.push(PortMapping { local_addr: format!(":{}", port), local_port: port, remote_addr, proto: proto.clone() });
            }
            continue;
        }
        if local_part.contains('-') && !local_part.contains(':') {
            return Err(format!("invalid port range format: {}", entry));
        }
        // single port or ip:port
        let (local_addr, local_port) = if let Ok(p) = local_part.parse::<i64>() {
            if !valid_port(p) { return Err(format!("invalid port format: {}", entry)); }
            (format!(":{}", p), p as u16)
        } else if let Some((ip, p)) = local_part.rsplit_once(':') {
            let p: i64 = p.trim().parse().map_err(|_| format!("invalid port format: {}", entry))?;
            if !valid_port(p) || ip.is_empty() { return Err(format!("invalid port format: {}", entry)); }
            (local_part.clone(), p as u16)
        } else {
            return Err(format!("invalid port format: {}", entry));
        };
        let remote_addr = remote.unwrap_or_else(|| local_port.to_string());
        out.push(PortMapping { local_addr, local_port, remote_addr, proto });
    }
    Ok(out)
}
// Client side: bare port -> 127.0.0.1:port, host:port as-is (original
// ResolveRemoteAddr). Returns (port, addr).
pub fn resolve_remote_addr(remote: &str) -> Result<(u16, String), String> {
    let remote = remote.trim();
    if let Ok(p) = remote.parse::<i64>() {
        if valid_port(p) { return Ok((p as u16, format!("127.0.0.1:{}", p))); }
        return Err(format!("invalid port format: {}", remote));
    }
    match remote.rsplit_once(':') {
        Some((host, p)) if !host.is_empty() => {
            let p: i64 = p.parse().map_err(|_| format!("invalid port format: {}", remote))?;
            if !valid_port(p) { return Err(format!("invalid port format: {}", remote)); }
            Ok((p as u16, remote.to_string()))
        }
        _ => Err(format!("invalid remote address: {}", remote)),
    }
}

// ---------------------------------------------------------------- usage / sniffer / web
#[derive(Clone)]
pub struct Usage {
    data: Arc<Mutex<HashMap<u16, u64>>>,
    status: Arc<Mutex<String>>,
    sniffer: bool,
    sniffer_log: String,
    logger: Logger,
}
impl Usage {
    fn new(sniffer: bool, sniffer_log: String, logger: Logger) -> Usage {
        Usage { data: Arc::new(Mutex::new(HashMap::new())),
                status: Arc::new(Mutex::new(String::new())), sniffer, sniffer_log, logger }
    }
    fn set_status(&self, s: &str) { *self.status.lock().unwrap() = s.to_string(); }
    fn add(&self, port: u16, bytes: u64) {
        if self.sniffer && bytes > 0 {
            *self.data.lock().unwrap().entry(port).or_insert(0) += bytes;
        }
    }
    fn merged(&self) -> Vec<(u16, u64)> {
        // existing file + current in-memory (original saveUsageData merge)
        let mut map: HashMap<u16, u64> = HashMap::new();
        if let Ok(text) = fs::read_to_string(&self.sniffer_log) {
            // parse [{"Port":123,"Usage":456}, ...] leniently
            let mut cur_port: Option<u16> = None;
            for tok in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '"' || c == ':')) {
                let t = tok.trim_matches('"');
                if let Some(v) = t.strip_prefix("Port:") { cur_port = v.parse().ok(); }
                else if t == "Port" { cur_port = None; }
                else if let Some(v) = t.strip_prefix("Usage:") {
                    if let (Some(p), Ok(u)) = (cur_port, v.parse::<u64>()) { map.insert(p, u); }
                }
            }
            // also handle "Port": 123 with space (split above keeps "Port":)
            if map.is_empty() {
                let nums: Vec<u64> = text.split(|c: char| !c.is_ascii_digit())
                    .filter(|s| !s.is_empty()).filter_map(|s| s.parse().ok()).collect();
                for pair in nums.chunks(2) {
                    if pair.len() == 2 && pair[0] <= 65535 { map.insert(pair[0] as u16, pair[1]); }
                }
            }
        }
        for (p, u) in self.data.lock().unwrap().iter() {
            *map.entry(*p).or_insert(0) += *u;
        }
        let mut v: Vec<_> = map.into_iter().collect();
        v.sort();
        v
    }
    fn save(&self) {
        if !self.sniffer { return; }
        let rows = self.merged();
        let mut s = String::from("[\n");
        for (i, (p, u)) in rows.iter().enumerate() {
            s.push_str(&format!("  {{\n    \"Port\": {},\n    \"Usage\": {}\n  }}{}\n",
                                 p, u, if i + 1 < rows.len() { "," } else { "" }));
        }
        s.push_str("]\n");
        if let Err(e) = write_sensitive_file(Path::new(&self.sniffer_log), s.as_bytes()) {
            logf!(self.logger, error, "error writing usage data to file: {}", e);
        }
    }
    fn start_web(&self, web_port: i64) {
        if web_port <= 0 { return; }
        let usage = self.clone();
        thread::spawn(move || {
            let addr = format!("0.0.0.0:{}", web_port);
            let listener = match TcpListener::bind(&addr) {
                Ok(l) => l,
                Err(e) => { logf!(usage.logger, error, "sniffer server error: {}", e); return; }
            };
            logf!(usage.logger, info, "sniffer service listening on port: :{}", web_port);
            if usage.sniffer {
                let u2 = usage.clone();
                thread::spawn(move || loop {
                    thread::sleep(Duration::from_secs(15));
                    u2.save();
                });
            }
            for stream in listener.incoming() {
                if SHUTDOWN.load(Ordering::Relaxed) { break; }
                if let Ok(mut s) = stream {
                    let u = usage.clone();
                    thread::spawn(move || handle_web(&mut s, &u));
                }
            }
        });
    }
}
fn human_bytes(mut b: f64) -> String {
    for unit in ["B", "KB", "MB", "GB", "TB"] {
        if b < 1024.0 { return format!("{:.2} {}", b, unit); }
        b /= 1024.0;
    }
    format!("{:.2} PB", b)
}
fn handle_web(stream: &mut TcpStream, usage: &Usage) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = [0u8; 4096];
    let n = stream.read(&mut buf).unwrap_or(0);
    let req = String::from_utf8_lossy(&buf[..n]).to_string();
    let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
    let (ctype, body) = if path == "/stats" {
        let total: u64 = usage.merged().iter().map(|(_, u)| *u).sum();
        let (ram, cpu) = system_stats();
        ("application/json", format!(
            "{{\"tunnelStatus\":{:?},\"cpuUsage\":{:?},\"ramUsage\":{:?},\"diskUsage\":\"n/a\",\"swapUsage\":\"n/a\",\"networkTraffic\":{:?},\"uploadSpeed\":\"n/a\",\"downloadSpeed\":\"n/a\",\"backhaulTraffic\":{:?},\"sniffer\":{:?},\"allConnections\":{:?}}}",
            usage.status.lock().unwrap().clone(), cpu, ram, human_bytes(total as f64),
            human_bytes(total as f64), if usage.sniffer { "Running" } else { "Not running" },
            usage.data.lock().unwrap().len().to_string()))
    } else if path == "/data" && usage.sniffer {
        let rows: Vec<String> = usage.merged().iter()
            .map(|(p, u)| format!("{{\"Port\":{},\"ReadableUsage\":{:?}}}", p, human_bytes(*u as f64))).collect();
        ("application/json", format!("[{}]", rows.join(",")))
    } else { // original: index is catch-all, incl. /data when sniffer off
        let mut rows = String::new();
        for (p, u) in usage.merged() {
            rows.push_str(&format!("<tr><td>{}</td><td>{}</td></tr>", p, human_bytes(u as f64)));
        }
        ("text/html; charset=utf-8", format!(
            "<!doctype html><html><head><title>Backhaul</title></head><body>\
             <h1>Backhaul</h1><p>Status: {}</p>\
             <table border=\"1\"><tr><th>Port</th><th>Usage</th></tr>{}</table>\
             <p><a href=\"/stats\">/stats</a>{}</p></body></html>",
            usage.status.lock().unwrap().clone(), rows,
            if usage.sniffer { " <a href=\"/data\">/data</a>" } else { "" }))
    };
    let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                       ctype, body.len(), body);
    let _ = stream.write_all(resp.as_bytes());
}
fn system_stats() -> (String, String) {
    let mut ram = "n/a".to_string();
    if let Ok(mem) = fs::read_to_string("/proc/meminfo") {
        let get = |k: &str| -> f64 {
            for line in mem.lines() {
                if line.starts_with(k) {
                    return line.split_whitespace().nth(1).and_then(|v| v.parse().ok()).unwrap_or(0.0);
                }
            }
            0.0
        };
        let total = get("MemTotal:");
        let avail = get("MemAvailable:");
        if total > 0.0 { ram = format!("{:.1}%", (total - avail) / total * 100.0); }
    }
    let cpu = fs::read_to_string("/proc/loadavg").ok()
        .and_then(|s| s.split_whitespace().next().map(|v| v.to_string()))
        .map(|v| format!("load {}", v)).unwrap_or_else(|| "n/a".into());
    (ram, cpu)
}

// ---------------------------------------------------------------- socket options (libc FFI)
mod sys {
    use std::os::unix::io::RawFd;
    extern "C" {
        pub fn setsockopt(fd: RawFd, level: i32, opt: i32, val: *const i32, len: u32) -> i32;
        pub fn signal(signum: i32, handler: usize) -> usize;
        pub fn setrlimit(resource: i32, rlim: *const Rlimit) -> i32;
        pub fn getrlimit(resource: i32, rlim: *mut Rlimit) -> i32;
    }
    #[repr(C)]
    pub struct Rlimit { pub cur: u64, pub max: u64 }
    pub const SOL_SOCKET: i32 = 1;
    pub const SO_REUSEADDR: i32 = 2;
    pub const SO_RCVBUF: i32 = 8;
    pub const SO_SNDBUF: i32 = 7;
    pub const SO_KEEPALIVE: i32 = 9;
    pub const IPPROTO_TCP: i32 = 6;
    pub const TCP_MAXSEG: i32 = 2;
    pub const TCP_KEEPIDLE: i32 = 4;
    pub fn set_int(fd: RawFd, level: i32, opt: i32, val: i32) {
        unsafe { setsockopt(fd, level, opt, &val, 4); }
    }
}
fn apply_sock_opts(fd: RawFd, rcvbuf: i64, sndbuf: i64, mss: i64, keepalive_secs: i64) {
    if rcvbuf > 0 { sys::set_int(fd, sys::SOL_SOCKET, sys::SO_RCVBUF, rcvbuf as i32); }
    if sndbuf > 0 { sys::set_int(fd, sys::SOL_SOCKET, sys::SO_SNDBUF, sndbuf as i32); }
    if mss > 0 { sys::set_int(fd, sys::IPPROTO_TCP, sys::TCP_MAXSEG, mss as i32); }
    if keepalive_secs > 0 {
        sys::set_int(fd, sys::SOL_SOCKET, sys::SO_KEEPALIVE, 1);
        sys::set_int(fd, sys::IPPROTO_TCP, sys::TCP_KEEPIDLE, keepalive_secs as i32);
    }
}
fn tune_tcp_stream(s: &TcpStream, nodelay: bool, keepalive: i64, rcv: i64, snd: i64, mss: i64) {
    let _ = s.set_nodelay(nodelay);
    apply_sock_opts(s.as_raw_fd(), rcv, snd, mss, keepalive);
}
fn apply_tcp_tuning(logger: &Logger) {
    // Mirrors cmd/optimization.go (best-effort; needs root for sysctl).
    logger.info("Applying TCP optimizations for Linux...".into());
    for size in [256, 128, 64, 32, 16] {
        let v = size * 1024 * 1024;
        let ok1 = std::process::Command::new("sysctl").args(["-w", &format!("net.core.rmem_max={}", v)])
            .output().map(|o| o.status.success()).unwrap_or(false);
        if ok1 { break; }
    }
    for size in [256, 128, 64, 32, 16] {
        let v = size * 1024 * 1024;
        let ok = std::process::Command::new("sysctl").args(["-w", &format!("net.core.wmem_max={}", v)])
            .output().map(|o| o.status.success()).unwrap_or(false);
        if ok { break; }
    }
    for kv in ["net.ipv4.ip_local_port_range=1024 65535", "net.ipv4.tcp_tw_reuse=1",
               "net.ipv4.tcp_fin_timeout=15", "net.core.somaxconn=65536",
               "net.ipv4.tcp_max_syn_backlog=20480", "net.ipv4.tcp_window_scaling=1",
               "net.ipv4.tcp_fastopen=3", "net.ipv4.tcp_notsent_lowat=32768",
               "net.core.rmem_default=1048576", "net.core.wmem_default=1048576"] {
        let _ = std::process::Command::new("sysctl").args(["-w", kv]).output();
    }
    unsafe {
        let mut rl = sys::Rlimit { cur: 0, max: 0 };
        if sys::getrlimit(7 /* RLIMIT_NOFILE */, &mut rl) == 0 {
            rl.cur = 1048576; rl.max = 1048576;
            let _ = sys::setrlimit(7, &rl);
        }
    }
}

// ---------------------------------------------------------------- Duplex streams
pub trait Duplex: Read + Write + Send + Sync {
    fn dup(&self) -> io::Result<Box<dyn Duplex>>;
    fn shutdown_both(&self) {}
    fn set_read_timeout(&self, _d: Option<Duration>) -> io::Result<()> { Ok(()) }
    fn peer(&self) -> Option<SocketAddr> { None }
    fn local(&self) -> Option<SocketAddr> { None }
}
impl Duplex for TcpStream {
    fn dup(&self) -> io::Result<Box<dyn Duplex>> { Ok(Box::new(self.try_clone()?)) }
    fn shutdown_both(&self) { let _ = self.shutdown(Shutdown::Both); }
    fn set_read_timeout(&self, d: Option<Duration>) -> io::Result<()> { TcpStream::set_read_timeout(self, d) }
    fn peer(&self) -> Option<SocketAddr> { self.peer_addr().ok() }
    fn local(&self) -> Option<SocketAddr> { self.local_addr().ok() }
}
fn splice(a: Box<dyn Duplex>, b: Box<dyn Duplex>, usage: &Usage, port: u16, proxy: Option<Vec<u8>>) {
    if let Some(hdr) = proxy {
        let mut bw = match b.dup() { Ok(x) => x, Err(_) => return };
        if bw.write_all(&hdr).is_err() { a.shutdown_both(); b.shutdown_both(); return; }
    }
    let a2 = match a.dup() { Ok(x) => x, Err(_) => return };
    let b2 = match b.dup() { Ok(x) => x, Err(_) => return };
    let u = usage.clone();
    let t = thread::spawn(move || copy_dir(a2, b2, &u, port));
    copy_dir(b, a, usage, port);
    let _ = t.join();
}
fn copy_dir(mut from: Box<dyn Duplex>, mut to: Box<dyn Duplex>, usage: &Usage, port: u16) {
    // 64KB splice buffer (Option C, was 16KB): fewer read/write
    // syscalls and smux lock/notify cycles per byte moved
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if to.write_all(&buf[..n]).is_err() { break; }
                let _ = to.flush();
                usage.add(port, n as u64);
            }
        }
    }
    from.shutdown_both();
    to.shutdown_both();
}
fn proxy_protocol_v2(src: SocketAddr, dst: SocketAddr) -> Option<Vec<u8>> {
    let mut buf = vec![0x0d,0x0a,0x0d,0x0a,0x00,0x0d,0x0a,0x51,0x55,0x49,0x54,0x0a, 0x21];
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            buf.push(0x11); buf.extend_from_slice(&12u16.to_be_bytes());
            buf.extend_from_slice(&s.octets()); buf.extend_from_slice(&d.octets());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            buf.push(0x21); buf.extend_from_slice(&36u16.to_be_bytes());
            buf.extend_from_slice(&s.octets()); buf.extend_from_slice(&d.octets());
        }
        _ => return None,
    }
    buf.extend_from_slice(&src.port().to_be_bytes());
    buf.extend_from_slice(&dst.port().to_be_bytes());
    Some(buf)
}

// binary framing (internal/utils/binary.go)
fn send_transport_string(w: &mut dyn Write, msg: &str, sig: u8) -> io::Result<()> {
    let mut buf = Vec::with_capacity(3 + msg.len());
    buf.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    buf.push(sig);
    buf.extend_from_slice(msg.as_bytes());
    w.write_all(&buf)?; w.flush()
}
fn recv_transport_string(r: &mut dyn Read) -> io::Result<(String, u8)> {
    let mut hdr = [0u8; 3];
    r.read_exact(&mut hdr)?;
    let len = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok((String::from_utf8_lossy(&buf).into_owned(), hdr[2]))
}
fn send_binary_string(w: &mut dyn Write, msg: &str) -> io::Result<()> {
    let mut buf = Vec::with_capacity(2 + msg.len());
    buf.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    buf.extend_from_slice(msg.as_bytes());
    w.write_all(&buf)?; w.flush()
}
fn recv_binary_string(r: &mut dyn Read) -> io::Result<String> {
    let mut hdr = [0u8; 2];
    r.read_exact(&mut hdr)?;
    let len = u16::from_be_bytes(hdr) as usize;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}
fn rand_u64() -> u64 {
    static SEED: AtomicU64 = AtomicU64::new(0);
    let mut x = SEED.load(Ordering::Relaxed);
    if x == 0 {
        x = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos() as u64
            ^ (std::process::id() as u64) << 32 ^ 0x9e3779b97f4a7c15;
    }
    // xorshift64*
    x ^= x >> 12; x ^= x << 25; x ^= x >> 27;
    SEED.store(x, Ordering::Relaxed);
    x.wrapping_mul(0x2545F4914F6CDD1D)
}
fn resolve_host_port(addr: &str) -> io::Result<Vec<SocketAddr>> {
    let a = if addr.starts_with(':') { format!("0.0.0.0{}", addr) } else { addr.to_string() };
    Ok(a.to_socket_addrs()?.collect())
}
fn dial_tcp(addr: &str, timeout: Duration) -> io::Result<TcpStream> {
    dial_tcp_opts(addr, timeout, 0, 0, 0)
}
// Like dial_tcp, but SO_RCVBUF/SO_SNDBUF/TCP_MAXSEG are set on the socket
// BEFORE connect (original's dialer Control hook), so window scaling is
// negotiated for the large buffer and receive autotuning is not locked
// to the small initial buffer by a post-connect setsockopt.
fn dial_tcp_opts(addr: &str, timeout: Duration, rcv: i64, snd: i64, mss: i64) -> io::Result<TcpStream> {
    let addrs = resolve_host_port(addr)?;
    let mut last: Option<io::Error> = None;
    for a in addrs {
        match dial_one_opts(&a, timeout, rcv, snd, mss) {
            Ok(s) => return Ok(s),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no address")))
}
fn dial_one_opts(a: &SocketAddr, timeout: Duration, rcv: i64, snd: i64, mss: i64) -> io::Result<TcpStream> {
    #[repr(C)]
    struct PollFd { fd: RawFd, events: i16, revents: i16 }
    extern "C" {
        fn socket(domain: i32, ty: i32, proto: i32) -> RawFd;
        fn connect(fd: RawFd, addr: *const u8, len: u32) -> i32;
        fn close(fd: RawFd) -> i32;
        fn fcntl(fd: RawFd, cmd: i32, arg: i32) -> i32;
        fn poll(fds: *mut PollFd, nfds: u64, timeout_ms: i32) -> i32;
        fn getsockopt(fd: RawFd, level: i32, opt: i32, val: *mut i32, len: *mut u32) -> i32;
    }
    const F_GETFL: i32 = 3;
    const F_SETFL: i32 = 4;
    const O_NONBLOCK: i32 = 0o4000;
    const EINPROGRESS: i32 = 115;
    unsafe {
        let domain = if a.is_ipv4() { 2 } else { 10 };
        let fd = socket(domain, 1, 0);
        if fd < 0 { return Err(io::Error::last_os_error()); }
        // buffers/mss before connect, like the original
        apply_sock_opts(fd, rcv, snd, mss, 0);
        let flags = fcntl(fd, F_GETFL, 0);
        if flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 {
            let e = io::Error::last_os_error();
            close(fd);
            return Err(e);
        }
        let (storage, len) = sockaddr_bytes(a);
        if connect(fd, storage.as_ptr(), len) != 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(EINPROGRESS) {
                close(fd);
                return Err(e);
            }
            let mut pfd = PollFd { fd, events: 0x4 /* POLLOUT */, revents: 0 };
            let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
            if poll(&mut pfd, 1, ms) <= 0 {
                close(fd);
                return Err(io::Error::new(io::ErrorKind::TimedOut, "connect timeout"));
            }
            let mut so_err: i32 = 0;
            let mut olen: u32 = 4;
            if getsockopt(fd, sys::SOL_SOCKET, 4 /* SO_ERROR */, &mut so_err, &mut olen) != 0 || so_err != 0 {
                close(fd);
                return Err(io::Error::from_raw_os_error(if so_err != 0 { so_err } else { io::Error::last_os_error().raw_os_error().unwrap_or(1) }));
            }
        }
        if fcntl(fd, F_SETFL, flags) < 0 {
            let e = io::Error::last_os_error();
            close(fd);
            return Err(e);
        }
        Ok(TcpStream::from_raw_fd(fd))
    }
}
fn bind_tcp(addr: &str, rcv: i64, snd: i64, mss: i64, keepalive: i64, nodelay: bool) -> io::Result<TcpListener> {
    // manual socket for SO_REUSEADDR/REUSEPORT + buffers like Go listener
    let addrs = resolve_host_port(addr)?;
    let a = *addrs.first().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no address"))?;
    unsafe {
        extern "C" {
            fn socket(domain: i32, ty: i32, proto: i32) -> RawFd;
            fn bind(fd: RawFd, addr: *const u8, len: u32) -> i32;
            fn listen(fd: RawFd, backlog: i32) -> i32;
            fn close(fd: RawFd) -> i32;
        }
        let domain = if a.is_ipv4() { 2 } else { 10 };
        let fd = socket(domain, 1, 0);
        if fd < 0 { return Err(io::Error::last_os_error()); }
        sys::set_int(fd, sys::SOL_SOCKET, sys::SO_REUSEADDR, 1);
        sys::set_int(fd, sys::SOL_SOCKET, 15 /* SO_REUSEPORT */, 1);
        apply_sock_opts(fd, rcv, snd, mss, keepalive);
        if nodelay { sys::set_int(fd, sys::IPPROTO_TCP, 1 /* TCP_NODELAY */, 1); }
        let (storage, len) = sockaddr_bytes(&a);
        if bind(fd, storage.as_ptr(), len) != 0 || listen(fd, 65536) != 0 {
            let e = io::Error::last_os_error();
            close(fd);
            return Err(e);
        }
        Ok(TcpListener::from_raw_fd(fd))
    }
}
fn sockaddr_bytes(a: &SocketAddr) -> ([u8; 28], u32) {
    let mut b = [0u8; 28];
    match a {
        SocketAddr::V4(v4) => {
            b[0..2].copy_from_slice(&2u16.to_ne_bytes());
            b[2..4].copy_from_slice(&v4.port().to_be_bytes());
            b[4..8].copy_from_slice(&v4.ip().octets());
            (b, 16)
        }
        SocketAddr::V6(v6) => {
            b[0..2].copy_from_slice(&10u16.to_ne_bytes());
            b[2..4].copy_from_slice(&v6.port().to_be_bytes());
            b[8..24].copy_from_slice(&v6.ip().octets());
            (b, 28)
        }
    }
}

// ---------------------------------------------------------------- SHA-1 + base64 (for WS handshake)
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bitlen = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 { w[i] = u32::from_be_bytes([chunk[i*4], chunk[i*4+1], chunk[i*4+2], chunk[i*4+3]]); }
        for i in 16..80 { w[i] = (w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16]).rotate_left(1); }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for i in 0..80 {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let tmp = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(w[i]);
            e = d; d = c; c = b.rotate_left(30); b = a; a = tmp;
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d); h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for i in 0..5 { out[i*4..i*4+4].copy_from_slice(&h[i].to_be_bytes()); }
    out
}
fn base64(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        out.push(T[(b[0] >> 2) as usize] as char);
        out.push(T[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 { T[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[(b[2] & 63) as usize] as char } else { '=' });
    }
    out
}

// ---------------------------------------------------------------- TLS via dlopen(libssl)
mod tls {
    use super::*;
    use std::ffi::{c_char, c_int, c_void};
    pub struct SslLib {
        pub ctx_new: unsafe extern "C" fn(*const c_void) -> *mut c_void,
        pub client_method: unsafe extern "C" fn() -> *const c_void,
        pub server_method: unsafe extern "C" fn() -> *const c_void,
        pub ctx_use_cert: unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int,
        pub ctx_use_key: unsafe extern "C" fn(*mut c_void, *const c_char, c_int) -> c_int,
        pub ctx_set_verify: unsafe extern "C" fn(*mut c_void, c_int, *const c_void),
        pub ssl_new: unsafe extern "C" fn(*mut c_void) -> *mut c_void,
        pub ssl_set_fd: unsafe extern "C" fn(*mut c_void, c_int) -> c_int,
        pub ssl_connect: unsafe extern "C" fn(*mut c_void) -> c_int,
        pub ssl_accept: unsafe extern "C" fn(*mut c_void) -> c_int,
        pub ssl_read: unsafe extern "C" fn(*mut c_void, *mut u8, c_int) -> c_int,
        pub ssl_write: unsafe extern "C" fn(*mut c_void, *const u8, c_int) -> c_int,
        pub ssl_shutdown: unsafe extern "C" fn(*mut c_void) -> c_int,
        pub ssl_free: unsafe extern "C" fn(*mut c_void),
        pub ctx_free: unsafe extern "C" fn(*mut c_void),
        pub ssl_ctrl: unsafe extern "C" fn(*mut c_void, c_int, i64, *mut c_void) -> i64,
        pub err_get: unsafe extern "C" fn() -> u64,
    }
    unsafe impl Send for SslLib {}
    unsafe impl Sync for SslLib {}
    pub fn lib() -> Option<&'static SslLib> {
        static LIB: OnceLock<Option<SslLib>> = OnceLock::new();
        LIB.get_or_init(|| unsafe {
            extern "C" {
                fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
                fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
            }
            let mut handle: *mut c_void = std::ptr::null_mut();
            for name in ["libssl.so.3", "libssl.so", "libssl.so.1.1"] {
                let c = CString::new(name).unwrap();
                handle = dlopen(c.as_ptr(), 2 /* RTLD_NOW */);
                if !handle.is_null() { break; }
            }
            if handle.is_null() { return None; }
            macro_rules! sym {
                ($n:expr, $t:ty) => {{
                    let c = CString::new($n).unwrap();
                    let p = dlsym(handle, c.as_ptr());
                    if p.is_null() { return None; }
                    std::mem::transmute::<*mut c_void, $t>(p)
                }};
            }
            Some(SslLib {
                ctx_new: sym!("SSL_CTX_new", unsafe extern "C" fn(*const c_void) -> *mut c_void),
                client_method: sym!("TLS_client_method", unsafe extern "C" fn() -> *const c_void),
                server_method: sym!("TLS_server_method", unsafe extern "C" fn() -> *const c_void),
                ctx_use_cert: sym!("SSL_CTX_use_certificate_chain_file", unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int),
                ctx_use_key: sym!("SSL_CTX_use_PrivateKey_file", unsafe extern "C" fn(*mut c_void, *const c_char, c_int) -> c_int),
                ctx_set_verify: sym!("SSL_CTX_set_verify", unsafe extern "C" fn(*mut c_void, c_int, *const c_void)),
                ssl_new: sym!("SSL_new", unsafe extern "C" fn(*mut c_void) -> *mut c_void),
                ssl_set_fd: sym!("SSL_set_fd", unsafe extern "C" fn(*mut c_void, c_int) -> c_int),
                ssl_connect: sym!("SSL_connect", unsafe extern "C" fn(*mut c_void) -> c_int),
                ssl_accept: sym!("SSL_accept", unsafe extern "C" fn(*mut c_void) -> c_int),
                ssl_read: sym!("SSL_read", unsafe extern "C" fn(*mut c_void, *mut u8, c_int) -> c_int),
                ssl_write: sym!("SSL_write", unsafe extern "C" fn(*mut c_void, *const u8, c_int) -> c_int),
                ssl_shutdown: sym!("SSL_shutdown", unsafe extern "C" fn(*mut c_void) -> c_int),
                ssl_free: sym!("SSL_free", unsafe extern "C" fn(*mut c_void)),
                ctx_free: sym!("SSL_CTX_free", unsafe extern "C" fn(*mut c_void)),
                ssl_ctrl: sym!("SSL_ctrl", unsafe extern "C" fn(*mut c_void, c_int, i64, *mut c_void) -> i64),
                err_get: sym!("ERR_get_error", unsafe extern "C" fn() -> u64),
            })
        }).as_ref()
    }
    pub struct TlsStream {
        pub inner: Arc<TlsInner>,
    }
    pub struct TlsInner {
        pub ssl: *mut c_void,
        pub ctx: *mut c_void,
        pub tcp: TcpStream,
        pub read_mu: Mutex<()>,
        pub write_mu: Mutex<()>,
        pub closed: AtomicBool,
    }
    unsafe impl Send for TlsInner {}
    unsafe impl Sync for TlsInner {}
    impl Drop for TlsInner {
        fn drop(&mut self) {
            if let Some(l) = lib() {
                unsafe {
                    if !self.ssl.is_null() { (l.ssl_free)(self.ssl); }
                    if !self.ctx.is_null() { (l.ctx_free)(self.ctx); }
                }
            }
        }
    }
    fn err(lib: &SslLib, what: &str) -> io::Error {
        let code = unsafe { (lib.err_get)() };
        io::Error::new(io::ErrorKind::InvalidData, format!("TLS {} failed (openssl error {:#x})", what, code))
    }
    pub fn client(tcp: TcpStream, sni_host: &str) -> io::Result<TlsStream> {
        let l = lib().ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported,
            "wss/wssmux needs system OpenSSL (libssl.so.3), not found"))?;
        unsafe {
            let ctx = (l.ctx_new)((l.client_method)());
            if ctx.is_null() { return Err(err(l, "ctx")); }
            (l.ctx_set_verify)(ctx, 0 /* SSL_VERIFY_NONE, like Go InsecureSkipVerify */, std::ptr::null());
            let ssl = (l.ssl_new)(ctx);
            if ssl.is_null() { (l.ctx_free)(ctx); return Err(err(l, "ssl_new")); }
            if !sni_host.is_empty() {
                if let Ok(c) = CString::new(sni_host) {
                    // SSL_set_tlsext_host_name = SSL_ctrl(ssl, 55, 0, name)
                    (l.ssl_ctrl)(ssl, 55, 0, c.as_ptr() as *mut c_void);
                }
            }
            (l.ssl_set_fd)(ssl, tcp.as_raw_fd());
            if (l.ssl_connect)(ssl) != 1 {
                let e = err(l, "connect");
                (l.ssl_free)(ssl); (l.ctx_free)(ctx);
                return Err(e);
            }
            Ok(TlsStream { inner: Arc::new(TlsInner { ssl, ctx, tcp,
                read_mu: Mutex::new(()), write_mu: Mutex::new(()), closed: AtomicBool::new(false) }) })
        }
    }
    pub fn server(tcp: TcpStream, cert: &str, key: &str) -> io::Result<TlsStream> {
        let l = lib().ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported,
            "wss/wssmux needs system OpenSSL (libssl.so.3), not found"))?;
        unsafe {
            let ctx = (l.ctx_new)((l.server_method)());
            if ctx.is_null() { return Err(err(l, "ctx")); }
            let ccert = CString::new(cert).unwrap_or_default();
            let ckey = CString::new(key).unwrap_or_default();
            if (l.ctx_use_cert)(ctx, ccert.as_ptr()) != 1 || (l.ctx_use_key)(ctx, ckey.as_ptr(), 1) != 1 {
                let e = err(l, "load cert/key");
                (l.ctx_free)(ctx);
                return Err(e);
            }
            let ssl = (l.ssl_new)(ctx);
            if ssl.is_null() { (l.ctx_free)(ctx); return Err(err(l, "ssl_new")); }
            (l.ssl_set_fd)(ssl, tcp.as_raw_fd());
            if (l.ssl_accept)(ssl) != 1 {
                let e = err(l, "accept");
                (l.ssl_free)(ssl); (l.ctx_free)(ctx);
                return Err(e);
            }
            Ok(TlsStream { inner: Arc::new(TlsInner { ssl, ctx, tcp,
                read_mu: Mutex::new(()), write_mu: Mutex::new(()), closed: AtomicBool::new(false) }) })
        }
    }
    impl Read for TlsStream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let l = lib().unwrap();
            let _g = self.inner.read_mu.lock().unwrap();
            if self.inner.closed.load(Ordering::Relaxed) { return Ok(0); }
            let n = unsafe { (l.ssl_read)(self.inner.ssl, buf.as_mut_ptr(), buf.len() as i32) };
            if n > 0 { Ok(n as usize) }
            else if n == 0 { Ok(0) }
            else {
                // distinguish clean close / timeout from error loosely
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut { Err(e) }
                else { Ok(0) }
            }
        }
    }
    impl Write for TlsStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let l = lib().unwrap();
            let _g = self.inner.write_mu.lock().unwrap();
            let n = unsafe { (l.ssl_write)(self.inner.ssl, buf.as_ptr(), buf.len() as i32) };
            if n > 0 { Ok(n as usize) } else { Err(err(l, "write")) }
        }
        fn flush(&mut self) -> io::Result<()> { Ok(()) }
    }
    impl Duplex for TlsStream {
        fn dup(&self) -> io::Result<Box<dyn Duplex>> {
            Ok(Box::new(TlsStream { inner: self.inner.clone() }))
        }
        fn shutdown_both(&self) {
            if !self.inner.closed.swap(true, Ordering::SeqCst) {
                if let Some(l) = lib() { unsafe { (l.ssl_shutdown)(self.inner.ssl); } }
                let _ = self.inner.tcp.shutdown(Shutdown::Both);
            }
        }
        fn set_read_timeout(&self, d: Option<Duration>) -> io::Result<()> {
            self.inner.tcp.set_read_timeout(d)
        }
        fn peer(&self) -> Option<SocketAddr> { self.inner.tcp.peer_addr().ok() }
        fn local(&self) -> Option<SocketAddr> { self.inner.tcp.local_addr().ok() }
    }
}

// ---------------------------------------------------------------- WebSocket (RFC6455, gorilla-compatible usage)
pub struct WsStream {
    inner: Arc<WsInner>,
}
struct WsInner {
    conn: Box<dyn Duplex>,
    is_client: bool,
    read_state: Mutex<WsReadState>,
    write_mu: Mutex<()>,
    closed: AtomicBool,
}
struct WsReadState {
    buf: StreamBuf,
    frag_opcode: u8,
    frag: Vec<u8>,
}
impl WsStream {
    fn new(conn: Box<dyn Duplex>, is_client: bool) -> WsStream {
        WsStream { inner: Arc::new(WsInner { conn, is_client,
            read_state: Mutex::new(WsReadState { buf: StreamBuf::default(), frag_opcode: 0, frag: Vec::new() }),
            write_mu: Mutex::new(()), closed: AtomicBool::new(false) }) }
    }
    fn raw_dup(&self) -> io::Result<Box<dyn Duplex>> { self.inner.conn.dup() }
    // Read one complete message (opcode, payload); ping answered, pong skipped.
    fn read_message(&self) -> io::Result<(u8, Vec<u8>)> {
        let mut st = self.inner.read_state.lock().unwrap();
        if st.buf.len > 0 {
            // stream-mode leftovers should not happen before read_message use
            let mut v = vec![0u8; st.buf.len];
            let mut recycle = Vec::new();
            st.buf.drain_into(&mut v, &mut recycle);
            return Ok((2, v));
        }
        let mut conn = self.inner.conn.dup()?;
        loop {
            let (fin, opcode, payload) = read_ws_frame(&mut conn)?;
            match opcode {
                9 => { // ping -> pong
                    let _ = self.write_frame(10, &payload);
                }
                10 => continue,
                8 => return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "websocket close")),
                0 => { // continuation
                    st.frag.extend_from_slice(&payload);
                    if fin {
                        let op = st.frag_opcode;
                        return Ok((op, std::mem::take(&mut st.frag)));
                    }
                }
                1 | 2 => {
                    if fin { return Ok((opcode, payload)); }
                    st.frag_opcode = opcode;
                    st.frag = payload;
                }
                _ => continue,
            }
        }
    }
    fn write_frame(&self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        let _g = self.inner.write_mu.lock().unwrap();
        let mut conn = self.inner.conn.dup()?;
        write_ws_frame(&mut conn, opcode, payload, self.inner.is_client)
    }
    fn write_message(&self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        self.write_frame(opcode, payload)
    }
}
fn write_ws_frame(w: &mut dyn Write, opcode: u8, payload: &[u8], mask: bool) -> io::Result<()> {
    let mut hdr = Vec::with_capacity(14);
    hdr.push(0x80 | opcode);
    let mask_bit = if mask { 0x80 } else { 0 };
    let len = payload.len();
    if len < 126 {
        hdr.push(mask_bit | len as u8);
    } else if len <= 0xffff {
        hdr.push(mask_bit | 126);
        hdr.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        hdr.push(mask_bit | 127);
        hdr.extend_from_slice(&(len as u64).to_be_bytes());
    }
    if mask {
        let key = (rand_u64() as u32).to_be_bytes();
        hdr.extend_from_slice(&key);
        w.write_all(&hdr)?;
        let masked: Vec<u8> = payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]).collect();
        w.write_all(&masked)?;
    } else {
        w.write_all(&hdr)?;
        w.write_all(payload)?;
    }
    w.flush()
}
fn read_ws_frame(r: &mut dyn Read) -> io::Result<(bool, u8, Vec<u8>)> {
    let mut h = [0u8; 2];
    r.read_exact(&mut h)?;
    let fin = h[0] & 0x80 != 0;
    let opcode = h[0] & 0x0f;
    let masked = h[1] & 0x80 != 0;
    let mut len = (h[1] & 0x7f) as u64;
    if len == 126 {
        let mut b = [0u8; 2]; r.read_exact(&mut b)?;
        len = u16::from_be_bytes(b) as u64;
    } else if len == 127 {
        let mut b = [0u8; 8]; r.read_exact(&mut b)?;
        len = u64::from_be_bytes(b);
    }
    if len > 64 * 1024 * 1024 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "websocket frame too large"));
    }
    let mut key = [0u8; 4];
    if masked { r.read_exact(&mut key)?; }
    let mut payload = vec![0u8; len as usize];
    r.read_exact(&mut payload)?;
    if masked {
        for i in 0..payload.len() { payload[i] ^= key[i % 4]; }
    }
    Ok((fin, opcode, payload))
}
impl Read for WsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // byte-stream view: payloads of binary/text messages concatenated.
        // NOTE: app-level SG_Ping messages are handled by callers via
        // read_message before switching to stream mode.
        loop {
            {
                let mut st = self.inner.read_state.lock().unwrap();
                if st.buf.len > 0 {
                    let mut recycle = Vec::new();
                    return Ok(st.buf.drain_into(buf, &mut recycle));
                }
            }
            match self.read_message() {
                Ok((_, payload)) => {
                    if payload.is_empty() { continue; }
                    let mut st = self.inner.read_state.lock().unwrap();
                    st.buf.push(payload);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut => return Err(e),
                Err(_) => return Ok(0),
            }
        }
    }
}
impl Write for WsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_frame(2, buf)?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}
impl Duplex for WsStream {
    fn dup(&self) -> io::Result<Box<dyn Duplex>> {
        Ok(Box::new(WsStream { inner: self.inner.clone() }))
    }
    fn shutdown_both(&self) {
        if !self.inner.closed.swap(true, Ordering::SeqCst) {
            let _ = self.write_frame(8, &[]);
            self.inner.conn.shutdown_both();
        }
    }
    fn set_read_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        self.inner.conn.set_read_timeout(d)
    }
    fn peer(&self) -> Option<SocketAddr> { self.inner.conn.peer() }
    fn local(&self) -> Option<SocketAddr> { self.inner.conn.local() }
}

const USER_AGENTS: &[&str] = &[
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/114.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.0 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:115.0) Gecko/20100101 Firefox/115.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36 Edg/91.0.864.64",
];
// Client WS dial: path "/channel" or "/tunnel/<random id>", Bearer token,
// X-User-Id, random UA. edge_ip overrides dial target, Host stays addr.
fn ws_dial(remote_addr: &str, edge_ip: &str, path: &str, token: &str, secure: bool,
           timeout: Duration, nodelay: bool, keepalive: i64, rcv: i64, snd: i64) -> io::Result<WsStream> {
    let user_id = (rand_u64() & 0x7fff_ffff) as u32;
    let full_path = if path == "/channel" { path.to_string() } else { format!("{}/{}", path, user_id) };
    let dial_addr = if !edge_ip.is_empty() {
        let port = remote_addr.rsplit(':').next().unwrap_or("80");
        format!("{}:{}", edge_ip, port)
    } else { remote_addr.to_string() };
    let mut last_err: Option<io::Error> = None;
    for attempt in 0..3 {
        if attempt > 0 { thread::sleep(Duration::from_secs(1 << (attempt - 1))); }
        match ws_dial_once(&dial_addr, remote_addr, &full_path, token, secure, timeout, nodelay, keepalive, rcv, snd, user_id) {
            Ok(ws) => return Ok(ws),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap())
}
fn ws_dial_once(dial_addr: &str, host_addr: &str, path: &str, token: &str, secure: bool,
                timeout: Duration, nodelay: bool, keepalive: i64, rcv: i64, snd: i64, user_id: u32) -> io::Result<WsStream> {
    // buffers before connect (original dialer Control hook); setting them
    // after connect locks a small receive window for the whole session
    let tcp = dial_tcp_opts(dial_addr, timeout, rcv, snd, 0)?;
    tune_tcp_stream(&tcp, nodelay, keepalive, 0, 0, 0);
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(45)));
    let conn: Box<dyn Duplex> = if secure {
        let host = host_addr.rsplit_once(':').map(|(h, _)| h.trim_matches(|c| c == '[' || c == ']')).unwrap_or("");
        Box::new(tls::client(tcp, host)?)
    } else { Box::new(tcp) };
    let key_bytes: [u8; 16] = rand_u64().to_be_bytes().iter().chain(rand_u64().to_be_bytes().iter())
        .take(16).cloned().collect::<Vec<_>>().try_into().unwrap();
    let key = base64(&key_bytes);
    let ua = USER_AGENTS[(rand_u64() as usize) % USER_AGENTS.len()];
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: {}\r\nSec-WebSocket-Version: 13\r\n\
         Authorization: Bearer {}\r\nX-User-Id: {}\r\nUser-Agent: {}\r\n\r\n",
        path, host_addr, key, token, user_id, ua);
    let mut w = conn.dup()?;
    w.write_all(req.as_bytes())?;
    w.flush()?;
    let mut r = conn.dup()?;
    let headers = read_http_headers(&mut r)?;
    if !headers.contains(" 101") {
        return Err(io::Error::new(io::ErrorKind::ConnectionRefused,
            format!("websocket handshake failed: {}", headers.lines().next().unwrap_or(""))));
    }
    let _ = conn.set_read_timeout(None);
    Ok(WsStream::new(conn, true))
}
fn read_http_headers(r: &mut dyn Read) -> io::Result<String> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        let n = r.read(&mut byte)?;
        if n == 0 { return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "http headers eof")); }
        buf.push(byte[0]);
        if buf.len() > 65536 { return Err(io::Error::new(io::ErrorKind::InvalidData, "http headers too large")); }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}
// Server side: returns (path, WsStream) after upgrade, or error after 401.
fn ws_accept(conn: Box<dyn Duplex>, token: &str) -> io::Result<(String, WsStream)> {
    let mut r = conn.dup()?;
    let _ = conn.set_read_timeout(Some(Duration::from_secs(45)));
    let headers = read_http_headers(&mut r)?;
    let mut path = String::new();
    let mut auth = String::new();
    let mut ws_key = String::new();
    for (i, line) in headers.lines().enumerate() {
        if i == 0 {
            path = line.split_whitespace().nth(1).unwrap_or("").to_string();
        } else if let Some((k, v)) = line.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "authorization" => auth = v.trim().to_string(),
                "sec-websocket-key" => ws_key = v.trim().to_string(),
                _ => {}
            }
        }
    }
    let mut w = conn.dup()?;
    if auth != format!("Bearer {}", token) {
        let _ = w.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Type: text/plain\r\nContent-Length: 12\r\nConnection: close\r\n\r\nunauthorized");
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "unauthorized"));
    }
    if ws_key.is_empty() {
        let _ = w.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        return Err(io::Error::new(io::ErrorKind::InvalidData, "missing sec-websocket-key"));
    }
    let accept = base64(&sha1(format!("{}258EAFA5-E914-47DA-95CA-C5AB0DC85B11", ws_key).as_bytes()));
    let resp = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n", accept);
    w.write_all(resp.as_bytes())?;
    w.flush()?;
    let _ = conn.set_read_timeout(None);
    Ok((path, WsStream::new(conn, false)))
}

// ---------------------------------------------------------------- SMUX (xtaci/smux wire compatible, v1 + v2 UPD)
// Frame: [ver u8][cmd u8][len u16 LE][stream_id u32 LE][payload]
// cmd: SYN=0 FIN=1 PSH=2 NOP=3 UPD=4 (v2, payload consumed u32 LE + window u32 LE)
// Backhaul server is smux *client* (odd stream ids from 1), Backhaul
// client is smux *server* (even ids from 0, only accepts).
pub struct SmuxConfig {
    pub version: u8,
    pub max_frame: usize,
    pub max_receive_buffer: usize,
    pub max_stream_buffer: usize,
}
// Per-stream receive buffer as a queue of whole frame payloads
// (Option C, 2026-12-26). The previous VecDeque<u8> was filled with
// `extend(payload)` and drained with `pop_front()` per byte, so every
// byte paid two byte-at-a-time loops. Here the payload Vec is moved
// into the queue untouched (zero copy on receive) and reads copy out
// in blocks with copy_from_slice; fully consumed chunk buffers are
// returned to the session pool for reuse as future payload buffers.
#[derive(Default)]
struct StreamBuf {
    chunks: VecDeque<Vec<u8>>,
    head: usize, // consumed offset into chunks.front()
    len: usize,  // total buffered bytes
}
impl StreamBuf {
    fn push(&mut self, chunk: Vec<u8>) {
        self.len += chunk.len();
        self.chunks.push_back(chunk);
    }
    // Copy up to out.len() bytes into out; exhausted chunk buffers are
    // cleared and appended to `recycle` for the caller to pool.
    fn drain_into(&mut self, out: &mut [u8], recycle: &mut Vec<Vec<u8>>) -> usize {
        let mut done = 0;
        while done < out.len() {
            let Some(front) = self.chunks.front() else { break };
            let avail = front.len() - self.head;
            if avail == 0 {
                let mut chunk = self.chunks.pop_front().unwrap();
                chunk.clear();
                recycle.push(chunk);
                self.head = 0;
                continue;
            }
            let n = avail.min(out.len() - done);
            out[done..done + n].copy_from_slice(&front[self.head..self.head + n]);
            self.head += n;
            done += n;
            if self.head == front.len() {
                let mut chunk = self.chunks.pop_front().unwrap();
                chunk.clear();
                recycle.push(chunk);
                self.head = 0;
            }
        }
        self.len -= done;
        done
    }
}
struct SmuxStreamState {
    buf: Mutex<StreamBuf>,
    cv: Condvar,
    fin: AtomicBool,
    consumed: AtomicU64,
    upd_sent: AtomicU64, // last consumed total reported to peer (v2)
    upd_recv: AtomicU64, // last consumed total peer reported to us (v2)
    credit: Mutex<i64>,
    credit_cv: Condvar,
}
impl SmuxStreamState {
    fn new(window: i64) -> Arc<SmuxStreamState> {
        Arc::new(SmuxStreamState {
            buf: Mutex::new(StreamBuf::default()), cv: Condvar::new(), fin: AtomicBool::new(false),
            consumed: AtomicU64::new(0), upd_sent: AtomicU64::new(0), upd_recv: AtomicU64::new(0),
            credit: Mutex::new(window), credit_cv: Condvar::new(),
        })
    }
}
// Bounded frame queue feeding the session writer thread.
struct WriteQueue {
    frames: Mutex<VecDeque<Vec<u8>>>,
    not_empty: Condvar,
    not_full: Condvar,
    stopped: AtomicBool,
}
impl WriteQueue {
    fn new() -> Arc<WriteQueue> {
        Arc::new(WriteQueue { frames: Mutex::new(VecDeque::new()),
                              not_empty: Condvar::new(), not_full: Condvar::new(),
                              stopped: AtomicBool::new(false) })
    }
    // Enqueue one frame; block while full (backpressure), bail out
    // when the session closes so producers never hang on a dead writer.
    fn push(&self, frame: Vec<u8>, closed: &AtomicBool) -> io::Result<()> {
        let mut q = self.frames.lock().unwrap();
        while q.len() >= 256 {
            if closed.load(Ordering::Relaxed) {
                return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "smux session closed"));
            }
            let (g, _) = self.not_full.wait_timeout(q, Duration::from_millis(100)).unwrap();
            q = g;
        }
        q.push_back(frame);
        drop(q);
        self.not_empty.notify_one();
        Ok(())
    }
    // Writer side: wait for frames, return a batch of queued frames
    // concatenated (up to 256KB) for one socket write.
    fn pop_batch(&self) -> Option<Vec<u8>> {
        let mut q = self.frames.lock().unwrap();
        while q.is_empty() {
            if self.stopped.load(Ordering::Relaxed) { return None; }
            q = self.not_empty.wait(q).unwrap();
        }
        let mut batch = q.pop_front().unwrap();
        while batch.len() < 256 * 1024 {
            match q.pop_front() {
                Some(frame) => batch.extend_from_slice(&frame),
                None => break,
            }
        }
        drop(q);
        self.not_full.notify_all();
        Some(batch)
    }
    fn wake_all(&self) {
        self.stopped.store(true, Ordering::Relaxed);
        self.not_empty.notify_all();
        self.not_full.notify_all();
    }
}
pub struct SmuxSession {
    // Dedicated writer thread per session, like xtaci/smux sendLoop:
    // stream copy threads enqueue whole frames instead of serialising
    // on a writer mutex with the socket write inside the critical
    // section (mutex convoy pacing on few-CPU hosts). The writer
    // drains queued frames and writes them back-to-back in batches.
    write_queue: Arc<WriteQueue>,
    shutdown_conn: Mutex<Box<dyn Duplex>>,
    peer_addr: Option<SocketAddr>,
    local_addr: Option<SocketAddr>,
    streams: Mutex<HashMap<u32, Arc<SmuxStreamState>>>,
    next_id: AtomicU32,
    cfg: SmuxConfig,
    closed: AtomicBool,
    accept_tx: mpsc::Sender<SmuxStream>,
    last_recv: Mutex<Instant>,
    // Reused payload buffers (capped): the session reader takes one per
    // frame, stream readers return exhausted chunks here.
    buf_pool: Mutex<Vec<Vec<u8>>>,
    // Per-stream flow control (2026-12-26): total bytes buffered across
    // all streams of this session, xtaci/smux token-bucket style. The
    // session reader never blocks on one full stream (that was
    // head-of-line blocking: a slow consumer stalled every sibling
    // stream sharing the session); it only pauses when the session-wide
    // hard cap is reached, which bounds memory. In v1 there is no wire
    // flow control, so a frame already read cannot be refused without
    // corrupting its stream -- non-blocking dispatch therefore requires
    // buffering, and only the session cap can apply backpressure (via
    // the underlying TCP window, exactly like xtaci's bucket running
    // dry). mux_streambuffer (64KB) is NOT used as a v1 per-stream cap:
    // at ~70ms RTT that would cap each stream near 7 Mbit/s.
    recv_total: AtomicUsize,
    recv_lock: Mutex<()>,
    recv_cv: Condvar,
}
pub struct SmuxStream {
    session: Arc<SmuxSession>,
    id: u32,
    state: Arc<SmuxStreamState>,
    fin_sent: AtomicBool,
}
// Buffered reader for the session frame loop (Option C): one large
// read serves many frame headers+payloads instead of two read_exact
// syscalls (or SSL_read calls) per frame. Wire format unchanged.
struct FrameReader {
    inner: Box<dyn Duplex>,
    buf: Vec<u8>,
    pos: usize,
    end: usize,
}
impl FrameReader {
    fn new(inner: Box<dyn Duplex>) -> FrameReader {
        FrameReader { inner, buf: vec![0u8; 256 * 1024], pos: 0, end: 0 }
    }
    fn read_exact(&mut self, out: &mut [u8]) -> io::Result<()> {
        let mut done = 0;
        while done < out.len() {
            if self.pos < self.end {
                let n = (self.end - self.pos).min(out.len() - done);
                out[done..done + n].copy_from_slice(&self.buf[self.pos..self.pos + n]);
                self.pos += n;
                done += n;
                continue;
            }
            if out.len() - done >= self.buf.len() / 2 {
                // large remainder with an empty buffer: read straight
                // into the destination, no extra copy
                self.inner.read_exact(&mut out[done..])?;
                break;
            }
            self.pos = 0;
            self.end = self.inner.read(&mut self.buf)?;
            if self.end == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "smux eof"));
            }
        }
        Ok(())
    }
}
impl SmuxSession {
    fn new(conn: Box<dyn Duplex>, cfg: SmuxConfig, is_client_role: bool) -> (Arc<SmuxSession>, mpsc::Receiver<SmuxStream>) {
        let (tx, rx) = mpsc::channel();
        let reader = conn.dup().expect("dup smux conn");
        let shutdown_conn = conn.dup().expect("dup smux conn");
        let peer_addr = conn.peer();
        let local_addr = conn.local();
        let write_queue = WriteQueue::new();
        let session = Arc::new(SmuxSession {
            write_queue: write_queue.clone(),
            shutdown_conn: Mutex::new(shutdown_conn),
            peer_addr,
            local_addr,
            streams: Mutex::new(HashMap::new()),
            next_id: AtomicU32::new(if is_client_role { 1 } else { 0 }),
            cfg, closed: AtomicBool::new(false), accept_tx: tx,
            last_recv: Mutex::new(Instant::now()),
            buf_pool: Mutex::new(Vec::new()),
            recv_total: AtomicUsize::new(0),
            recv_lock: Mutex::new(()),
            recv_cv: Condvar::new(),
        });
        // writer thread owns the socket write side
        {
            let weak = Arc::downgrade(&session);
            let mut conn = conn;
            thread::spawn(move || loop {
                let Some(batch) = write_queue.pop_batch() else { break };
                if conn.write_all(&batch).is_err() || conn.flush().is_err() {
                    if let Some(s) = weak.upgrade() { s.close(); }
                    break;
                }
            });
        }
        let s = session.clone();
        thread::spawn(move || s.read_loop(reader));
        // keepalive NOP every 20s, timeout 40s (original smux config)
        let s = session.clone();
        thread::spawn(move || loop {
            thread::sleep(Duration::from_secs(20));
            if s.closed.load(Ordering::Relaxed) { break; }
            if s.last_recv.lock().unwrap().elapsed() > Duration::from_secs(40) {
                s.close();
                break;
            }
            if s.write_frame(3, 0, &[]).is_err() { s.close(); break; }
        });
        (session, rx)
    }
    // mux_streambuffer is the xtaci/smux per-stream window. In v2 it is
    // the flow-control credit (initial credit + UPD window field); it
    // was previously hardcoded to 262144. In v1 there is no wire flow
    // control, so it cannot cap a stream without head-of-line blocking
    // the whole session at 64KB/stream (fatal at ~70ms RTT); v1
    // backpressure stays at mux_recievebuffer per stream, as before.
    fn window(&self) -> i64 {
        (self.cfg.max_stream_buffer as i64).max(65536)
    }
    // Session-wide receive hard cap: mux_recievebuffer is xtaci's
    // session token bucket (4MB default across all streams). We allow
    // 4x that buffered before pausing the reader, so one slow stream
    // (which alone may hold mux_recievebuffer) cannot starve siblings
    // of dispatch, while worst-case memory stays bounded per session.
    fn recv_cap(&self) -> usize {
        self.cfg.max_receive_buffer.max(1 << 20).saturating_mul(4)
    }
    fn take_buf(&self, len: usize) -> Vec<u8> {
        let mut buf = self.buf_pool.lock().unwrap().pop().unwrap_or_default();
        buf.clear();
        buf.resize(len, 0);
        buf
    }
    fn recycle_bufs(&self, bufs: Vec<Vec<u8>>) {
        if bufs.is_empty() { return; }
        let mut pool = self.buf_pool.lock().unwrap();
        for buf in bufs {
            if pool.len() >= 128 { break; }
            pool.push(buf);
        }
    }
    fn close(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            if let Ok(w) = self.shutdown_conn.lock() { w.shutdown_both(); }
            let streams: Vec<_> = self.streams.lock().unwrap().values().cloned().collect();
            for st in streams {
                st.fin.store(true, Ordering::SeqCst);
                st.cv.notify_all();
                st.credit_cv.notify_all();
            }
            self.recv_cv.notify_all();
            self.write_queue.wake_all();
        }
    }
    fn write_frame(&self, cmd: u8, sid: u32, payload: &[u8]) -> io::Result<()> {
        // header+payload as one queued frame for the session writer
        // thread (xtaci sendLoop style); no mutex held across the
        // socket write, frames from sibling streams batch together.
        if self.closed.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "smux session closed"));
        }
        let mut frame = Vec::with_capacity(8 + payload.len());
        frame.push(self.cfg.version);
        frame.push(cmd);
        frame.extend_from_slice(&(payload.len() as u16).to_le_bytes());
        frame.extend_from_slice(&sid.to_le_bytes());
        frame.extend_from_slice(payload);
        self.write_queue.push(frame, &self.closed)
    }
    fn open_stream(self: &Arc<Self>) -> io::Result<SmuxStream> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "smux session closed"));
        }
        let id = self.next_id.fetch_add(2, Ordering::SeqCst);
        let state = SmuxStreamState::new(self.window());
        self.streams.lock().unwrap().insert(id, state.clone());
        self.write_frame(0, id, &[])?;
        Ok(SmuxStream { session: self.clone(), id, state, fin_sent: AtomicBool::new(false) })
    }
    fn read_loop(self: Arc<Self>, reader: Box<dyn Duplex>) {
        let mut reader = FrameReader::new(reader);
        loop {
            // Session token bucket (xtaci style): pause reading only
            // when total buffered bytes across ALL streams hit the hard
            // cap; TCP then backpressures the sender. A single full
            // stream never pauses dispatch to its siblings.
            while self.recv_total.load(Ordering::Relaxed) >= self.recv_cap()
                && !self.closed.load(Ordering::Relaxed) {
                let guard = self.recv_lock.lock().unwrap();
                let _ = self.recv_cv.wait_timeout(guard, Duration::from_millis(100)).unwrap();
            }
            if self.closed.load(Ordering::Relaxed) { break; }
            let mut hdr = [0u8; 8];
            if reader.read_exact(&mut hdr).is_err() { break; }
            *self.last_recv.lock().unwrap() = Instant::now();
            let (ver, cmd) = (hdr[0], hdr[1]);
            let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
            let sid = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
            if ver != self.cfg.version { break; }
            // payload buffer reused from the session pool (Option C)
            let mut payload = self.take_buf(len);
            if len > 0 && reader.read_exact(&mut payload).is_err() { break; }
            match cmd {
                3 => { self.recycle_bufs(vec![payload]); } // NOP
                0 => { // SYN
                    let state = SmuxStreamState::new(self.window());
                    let existed = {
                        let mut map = self.streams.lock().unwrap();
                        if map.contains_key(&sid) { true } else { map.insert(sid, state.clone()); false }
                    };
                    if !existed {
                        let stream = SmuxStream { session: self.clone(), id: sid, state, fin_sent: AtomicBool::new(false) };
                        let _ = self.accept_tx.send(stream);
                    }
                    self.recycle_bufs(vec![payload]);
                }
                1 => { // FIN
                    if let Some(st) = self.streams.lock().unwrap().get(&sid).cloned() {
                        st.fin.store(true, Ordering::SeqCst);
                        st.cv.notify_all();
                    }
                    self.recycle_bufs(vec![payload]);
                }
                2 => { // PSH
                    if let Some(st) = self.streams.lock().unwrap().get(&sid).cloned() {
                        // Per-stream dispatch, never blocking: queue the
                        // payload on its own stream and move on to the
                        // next frame, even if this stream's consumer is
                        // slow and its queue is already over
                        // mux_recievebuffer. The old code waited here
                        // for that one consumer, stalling every sibling
                        // stream in the session (head-of-line blocking).
                        // Backpressure is session-wide only: recv_total
                        // accounting + the bucket pause at the top of
                        // the loop bound total memory.
                        self.recv_total.fetch_add(payload.len(), Ordering::Relaxed);
                        let mut buf = st.buf.lock().unwrap();
                        // move the whole payload chunk in, no copy
                        buf.push(payload);
                        drop(buf);
                        st.cv.notify_all();
                    } else {
                        self.recycle_bufs(vec![payload]);
                    }
                }
                4 => { // UPD (v2)
                    if payload.len() == 8 {
                        let consumed = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as i64;
                        if let Some(st) = self.streams.lock().unwrap().get(&sid).cloned() {
                            let mut credit = st.credit.lock().unwrap();
                            // peer reports total consumed; credit grows by
                            // the newly consumed amount. (This used to
                            // reuse upd_sent, conflating both directions
                            // and deadlocking v2 at small windows.)
                            let prev = st.upd_recv.swap(consumed as u64, Ordering::SeqCst) as i64;
                            if consumed > prev { *credit += consumed - prev; }
                            drop(credit);
                            st.credit_cv.notify_all();
                        }
                    }
                    self.recycle_bufs(vec![payload]);
                }
                _ => break,
            }
        }
        self.close();
    }
}
impl Read for SmuxStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut guard = self.state.buf.lock().unwrap();
        loop {
            if guard.len > 0 {
                // block copy out of the chunk queue (Option C); the
                // old code popped one byte at a time
                let mut recycle = Vec::new();
                let n = guard.drain_into(buf, &mut recycle);
                drop(guard);
                self.session.recycle_bufs(recycle);
                // Return tokens to the session bucket; wake the reader
                // only when this drain crossed back under the hard cap
                // (it also has a 100ms wait_timeout backstop).
                let cap = self.session.recv_cap();
                let before = self.session.recv_total.fetch_sub(n, Ordering::Relaxed);
                if before >= cap && before - n < cap {
                    self.session.recv_cv.notify_all();
                }
                let total = self.state.consumed.fetch_add(n as u64, Ordering::SeqCst) + n as u64;
                if self.session.cfg.version == 2 {
                    let last = self.state.upd_sent.load(Ordering::SeqCst);
                    if total - last >= 32768 {
                        self.state.upd_sent.store(total, Ordering::SeqCst);
                        let mut p = [0u8; 8];
                        p[0..4].copy_from_slice(&(total as u32).to_le_bytes());
                        // UPD window = mux_streambuffer (was hardcoded)
                        p[4..8].copy_from_slice(&(self.session.window() as u32).to_le_bytes());
                        let _ = self.session.write_frame(4, self.id, &p);
                    }
                }
                return Ok(n);
            }
            if self.state.fin.load(Ordering::Relaxed) || self.session.closed.load(Ordering::Relaxed) {
                return Ok(0);
            }
            guard = self.state.cv.wait(guard).unwrap();
        }
    }
}
impl Write for SmuxStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let max_frame = self.session.cfg.max_frame.clamp(1, 65535);
        let mut written = 0;
        for chunk in buf.chunks(max_frame) {
            if self.session.cfg.version == 2 {
                // wait for peer window credit
                let mut credit = self.state.credit.lock().unwrap();
                while *credit < chunk.len() as i64 && !self.session.closed.load(Ordering::Relaxed) {
                    let (g, _) = self.state.credit_cv.wait_timeout(credit, Duration::from_secs(5)).unwrap();
                    credit = g;
                }
                *credit -= chunk.len() as i64;
                drop(credit);
            }
            self.session.write_frame(2, self.id, chunk)?;
            written += chunk.len();
        }
        Ok(written)
    }
    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}
impl Duplex for SmuxStream {
    fn dup(&self) -> io::Result<Box<dyn Duplex>> {
        Ok(Box::new(SmuxStream { session: self.session.clone(), id: self.id,
                                  state: self.state.clone(), fin_sent: AtomicBool::new(self.fin_sent.load(Ordering::Relaxed)) }))
    }
    fn shutdown_both(&self) {
        if !self.fin_sent.swap(true, Ordering::SeqCst) {
            let _ = self.session.write_frame(1, self.id, &[]);
        }
        self.state.fin.store(true, Ordering::SeqCst);
        self.state.cv.notify_all();
    }
    fn peer(&self) -> Option<SocketAddr> { self.session.peer_addr }
    fn local(&self) -> Option<SocketAddr> { self.session.local_addr }
}


// Send a UDP datagram to a specific peer from a shared (listener) socket.
// Uses connect()+send()+disconnect instead of send_to(): identical on
// normal Linux, and it also works in sandboxed environments whose
// egress policy blocks sendto()/sendmsg() with an explicit address
// while allowing connected UDP. A global lock serializes the brief
// connect window so concurrent senders don't cross peers.
static UDP_SEND_LOCK: Mutex<()> = Mutex::new(());
fn udp_send_to(socket: &UdpSocket, payload: &[u8], addr: SocketAddr) -> io::Result<usize> {
    let _g = UDP_SEND_LOCK.lock().unwrap();
    match socket.connect(addr) {
        Ok(()) => {
            let r = socket.send(payload);
            unsafe {
                extern "C" { fn connect(fd: RawFd, addr: *const u8, len: u32) -> i32; }
                let unspec = [0u8; 16]; // sa_family = AF_UNSPEC -> disconnect
                connect(socket.as_raw_fd(), unspec.as_ptr(), 16);
            }
            r
        }
        Err(_) => socket.send_to(payload, addr),
    }
}

// ---------------------------------------------------------------- udpmux (NEW transport, not in original)
// Reliable multiplexed streams + native UDP datagram flows over one
// UDP socket. Packet: "BHUM" | ver=1 | type | len u16 BE | stream u32
// BE | seq u32 BE | ack u32 BE | payload. Types: HELLO=1 (token),
// HELLO_ACK=2 (token echo), SYN=3 (target addr), SYN_ACK=4, DATA=5,
// ACK=6 (cumulative), FIN=7, PING=8, PONG=9, UDP_OPEN=10 (target),
// UDP_DATA=11 (unreliable), UDP_CLOSE=12, FIN_ACK=13.
// DATA is ordered, deduplicated, cumulatively ACKed and retransmitted
// (200ms RTO, 64-packet window, 1200-byte payloads): reliable-enough
// byte streams for forwarded TCP. UDP_DATA is fire-and-forget.
mod udpmux {
    use super::*;
    use std::collections::BTreeMap;
    pub const T_HELLO: u8 = 1;
    pub const T_HELLO_ACK: u8 = 2;
    pub const T_SYN: u8 = 3;
    pub const T_SYN_ACK: u8 = 4;
    pub const T_DATA: u8 = 5;
    pub const T_ACK: u8 = 6;
    pub const T_FIN: u8 = 7;
    pub const T_PING: u8 = 8;
    pub const T_PONG: u8 = 9;
    pub const T_UDP_OPEN: u8 = 10;
    pub const T_UDP_DATA: u8 = 11;
    pub const T_UDP_CLOSE: u8 = 12;
    pub const T_FIN_ACK: u8 = 13;
    pub const MAX_PAYLOAD: usize = 1200;
    pub const WINDOW: usize = 64;

    #[derive(Clone)]
    pub struct Packet { pub ty: u8, pub sid: u32, pub seq: u32, pub ack: u32, pub payload: Vec<u8> }
    pub fn encode(p: &Packet) -> Vec<u8> {
        let mut b = Vec::with_capacity(20 + p.payload.len());
        b.extend_from_slice(b"BHUM");
        b.push(1); b.push(p.ty);
        b.extend_from_slice(&(p.payload.len() as u16).to_be_bytes());
        b.extend_from_slice(&p.sid.to_be_bytes());
        b.extend_from_slice(&p.seq.to_be_bytes());
        b.extend_from_slice(&p.ack.to_be_bytes());
        b.extend_from_slice(&p.payload);
        b
    }
    pub fn decode(b: &[u8]) -> Option<Packet> {
        if b.len() < 20 || &b[0..4] != b"BHUM" || b[4] != 1 { return None; }
        let len = u16::from_be_bytes([b[6], b[7]]) as usize;
        if b.len() < 20 + len { return None; }
        Some(Packet { ty: b[5],
            sid: u32::from_be_bytes(b[8..12].try_into().ok()?),
            seq: u32::from_be_bytes(b[12..16].try_into().ok()?),
            ack: u32::from_be_bytes(b[16..20].try_into().ok()?),
            payload: b[20..20 + len].to_vec() })
    }

    pub struct StreamState {
        pub target: String,
        pub send_seq: AtomicU32,
        pub unacked: Mutex<BTreeMap<u32, (Vec<u8>, Instant)>>,
        pub ack_cv: Condvar,
        pub recv_next: Mutex<u32>,
        pub ooo: Mutex<BTreeMap<u32, Vec<u8>>>,
        pub fin_seq: Mutex<Option<u32>>,
        pub buf: Mutex<VecDeque<u8>>,
        pub cv: Condvar,
        pub fin: AtomicBool,
        pub last_ack: AtomicU32,
        pub dup_acks: AtomicU32,
        pub syn_pending: AtomicBool, // we sent SYN, awaiting SYN_ACK
        pub fin_pending: AtomicBool, // we sent FIN, awaiting FIN_ACK
        pub fin_seq_sent: AtomicU32,
    }
    impl StreamState {
        fn new(target: String) -> Arc<StreamState> {
            Arc::new(StreamState { target, send_seq: AtomicU32::new(1),
                unacked: Mutex::new(BTreeMap::new()), ack_cv: Condvar::new(),
                recv_next: Mutex::new(1), ooo: Mutex::new(BTreeMap::new()),
                fin_seq: Mutex::new(None), buf: Mutex::new(VecDeque::new()),
                cv: Condvar::new(), fin: AtomicBool::new(false),
                last_ack: AtomicU32::new(0), dup_acks: AtomicU32::new(0),
                syn_pending: AtomicBool::new(false), fin_pending: AtomicBool::new(false),
                fin_seq_sent: AtomicU32::new(0) })
        }
    }
    pub struct Session {
        pub socket: Arc<UdpSocket>,
        pub peer: Mutex<Option<SocketAddr>>,
        pub token: String,
        pub is_server: bool,
        pub streams: Mutex<HashMap<u32, Arc<StreamState>>>,
        pub udp_flows: Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>,
        pub next_id: AtomicU32,
        pub accept_tx: mpsc::Sender<Stream>,
        pub udp_accept_tx: mpsc::Sender<(u32, String, mpsc::Receiver<Vec<u8>>)>,
        pub last_recv: Mutex<Instant>,
        pub established: AtomicBool,
        pub closed: AtomicBool,
        #[allow(dead_code)]
        pub logger: Logger,
    }
    pub struct Stream {
        pub session: Arc<Session>,
        pub id: u32,
        pub state: Arc<StreamState>,
        pub fin_sent: AtomicBool,
    }
    impl Session {
        pub fn new(socket: Arc<UdpSocket>, peer: Option<SocketAddr>, token: String,
                   is_server: bool, logger: Logger)
                   -> (Arc<Session>, mpsc::Receiver<Stream>, mpsc::Receiver<(u32, String, mpsc::Receiver<Vec<u8>>)>) {
            let (atx, arx) = mpsc::channel();
            let (utx, urx) = mpsc::channel();
            if !is_server {
                // client socket stays connected to the server: stable
                // ephemeral port, replies filtered to the server
                if let Some(peer) = peer { let _ = socket.connect(peer); }
            }
            let s = Arc::new(Session { socket, peer: Mutex::new(peer), token, is_server,
                streams: Mutex::new(HashMap::new()), udp_flows: Mutex::new(HashMap::new()),
                next_id: AtomicU32::new(1), accept_tx: atx, udp_accept_tx: utx,
                last_recv: Mutex::new(Instant::now()), established: AtomicBool::new(is_server),
                closed: AtomicBool::new(false), logger });
            // retransmission scanner
            let s2 = s.clone();
            thread::spawn(move || loop {
                thread::sleep(Duration::from_millis(100));
                if s2.closed.load(Ordering::Relaxed) { break; }
                s2.retransmit();
            });
            (s, arx, urx)
        }
        pub fn send_packet(&self, ty: u8, sid: u32, seq: u32, ack: u32, payload: &[u8]) {
            if let Some(peer) = *self.peer.lock().unwrap() {
                let p = Packet { ty, sid, seq, ack, payload: payload.to_vec() };
                if self.is_server {
                    let _ = udp_send_to(&self.socket, &encode(&p), peer);
                } else {
                    let _ = self.socket.send(&encode(&p));
                }
            }
        }
        fn retransmit(&self) {
            let streams: Vec<(u32, Arc<StreamState>)> = self.streams.lock().unwrap()
                .iter().map(|(k, v)| (*k, v.clone())).collect();
            for (sid, st) in streams {
                if st.syn_pending.load(Ordering::Relaxed) {
                    self.send_packet(T_SYN, sid, 0, 0, st.target.as_bytes());
                }
                if st.fin_pending.load(Ordering::Relaxed) {
                    self.send_packet(T_FIN, sid, st.fin_seq_sent.load(Ordering::Relaxed), 0, &[]);
                }
                let now = Instant::now();
                let mut unacked = st.unacked.lock().unwrap();
                let mut resend: Vec<(u32, Vec<u8>)> = Vec::new();
                for (seq, (data, sent)) in unacked.iter_mut() {
                    if now.duration_since(*sent) >= Duration::from_millis(200) {
                        *sent = now;
                        resend.push((*seq, data.clone()));
                    }
                }
                drop(unacked);
                for (seq, data) in resend {
                    self.send_packet(T_DATA, sid, seq, 0, &data);
                }
            }
        }
        pub fn open_stream(self: &Arc<Self>, target: &str) -> Stream {
            let id = self.next_id.fetch_add(2, Ordering::SeqCst);
            let state = StreamState::new(target.to_string());
            state.syn_pending.store(true, Ordering::SeqCst);
            self.streams.lock().unwrap().insert(id, state.clone());
            self.send_packet(T_SYN, id, 0, 0, target.as_bytes());
            Stream { session: self.clone(), id, state, fin_sent: AtomicBool::new(false) }
        }
        pub fn open_udp_flow(self: &Arc<Self>, target: &str) -> (u32, mpsc::Receiver<Vec<u8>>) {
            let id = self.next_id.fetch_add(2, Ordering::SeqCst);
            let (tx, rx) = mpsc::channel();
            self.udp_flows.lock().unwrap().insert(id, tx);
            self.send_packet(T_UDP_OPEN, id, 0, 0, target.as_bytes());
            (id, rx)
        }
        pub fn send_udp_data(&self, id: u32, payload: &[u8]) {
            for chunk in payload.chunks(MAX_PAYLOAD) {
                self.send_packet(T_UDP_DATA, id, 0, 0, chunk);
            }
        }
        pub fn handle_packet(self: &Arc<Self>, p: Packet, from: SocketAddr) {
            *self.last_recv.lock().unwrap() = Instant::now();
            match p.ty {
                T_HELLO => {
                    if self.is_server && p.payload == self.token.as_bytes() {
                        *self.peer.lock().unwrap() = Some(from);
                        self.established.store(true, Ordering::SeqCst);
                        self.send_packet(T_HELLO_ACK, 0, 0, 0, self.token.as_bytes());
                    }
                }
                T_HELLO_ACK => {
                    if p.payload == self.token.as_bytes() {
                        self.established.store(true, Ordering::SeqCst);
                    }
                }
                T_PING => self.send_packet(T_PONG, 0, 0, 0, &[]),
                T_PONG => {}
                T_SYN => {
                    let exists = self.streams.lock().unwrap().contains_key(&p.sid);
                    if !exists {
                        let target = String::from_utf8_lossy(&p.payload).into_owned();
                        let state = StreamState::new(target);
                        self.streams.lock().unwrap().insert(p.sid, state.clone());
                        let stream = Stream { session: self.clone(), id: p.sid, state,
                                              fin_sent: AtomicBool::new(false) };
                        let _ = self.accept_tx.send(stream);
                    }
                    self.send_packet(T_SYN_ACK, p.sid, 0, 0, &[]);
                }
                T_SYN_ACK => {
                    if let Some(st) = self.streams.lock().unwrap().get(&p.sid).cloned() {
                        st.syn_pending.store(false, Ordering::SeqCst);
                    }
                }
                T_DATA => {
                    if let Some(st) = self.streams.lock().unwrap().get(&p.sid).cloned() {
                        let expected = *st.recv_next.lock().unwrap();
                        {
                            let mut next = st.recv_next.lock().unwrap();
                            if p.seq == *next {
                                st.buf.lock().unwrap().extend(p.payload.iter().cloned());
                                *next += 1;
                                let mut ooo = st.ooo.lock().unwrap();
                                while let Some(data) = ooo.remove(&*next) {
                                    st.buf.lock().unwrap().extend(data);
                                    *next += 1;
                                }
                            } else if p.seq > *next {
                                st.ooo.lock().unwrap().entry(p.seq).or_insert(p.payload);
                            }
                            // FIN delivered when all prior data arrived
                            if let Some(fs) = *st.fin_seq.lock().unwrap() {
                                if *next >= fs {
                                    st.fin.store(true, Ordering::SeqCst);
                                }
                            }
                        }
                        st.cv.notify_all();
                        let ack = *st.recv_next.lock().unwrap() - 1;
                        // ACK coalescing: ack every 8th in-order packet,
                        // and immediately on a gap/duplicate so the sender
                        // can fast-retransmit. (Acking every packet from
                        // the shared server socket is expensive and was
                        // causing receive-buffer loss under load.)
                        if p.seq != expected || ack % 8 == 0 {
                            self.send_packet(T_ACK, p.sid, 0, ack, &[]);
                        }
                    }
                }
                T_ACK => {
                    if let Some(st) = self.streams.lock().unwrap().get(&p.sid).cloned() {
                        let mut resend: Option<(u32, Vec<u8>)> = None;
                        {
                            let mut unacked = st.unacked.lock().unwrap();
                            unacked.retain(|seq, _| *seq > p.ack);
                            // fast retransmit: 3 duplicate ACKs for the
                            // same cumulative point -> resend the missing
                            // packet immediately instead of waiting for RTO
                            if p.ack == st.last_ack.load(Ordering::Relaxed)
                                && unacked.contains_key(&(p.ack + 1)) {
                                if st.dup_acks.fetch_add(1, Ordering::Relaxed) + 1 >= 3 {
                                    st.dup_acks.store(0, Ordering::Relaxed);
                                    if let Some((data, sent)) = unacked.get_mut(&(p.ack + 1)) {
                                        *sent = Instant::now();
                                        resend = Some((p.ack + 1, data.clone()));
                                    }
                                }
                            } else {
                                st.last_ack.store(p.ack, Ordering::Relaxed);
                                st.dup_acks.store(0, Ordering::Relaxed);
                            }
                        }
                        st.ack_cv.notify_all();
                        if let Some((seq, data)) = resend {
                            self.send_packet(T_DATA, p.sid, seq, 0, &data);
                        }
                    }
                }
                T_FIN => {
                    if let Some(st) = self.streams.lock().unwrap().get(&p.sid).cloned() {
                        *st.fin_seq.lock().unwrap() = Some(p.seq);
                        if *st.recv_next.lock().unwrap() >= p.seq {
                            st.fin.store(true, Ordering::SeqCst);
                            st.cv.notify_all();
                        }
                    }
                    self.send_packet(T_FIN_ACK, p.sid, 0, p.seq, &[]);
                }
                T_FIN_ACK => {
                    if let Some(st) = self.streams.lock().unwrap().get(&p.sid).cloned() {
                        st.fin_pending.store(false, Ordering::SeqCst);
                    }
                }
                T_UDP_OPEN => {
                    let exists = self.udp_flows.lock().unwrap().contains_key(&p.sid);
                    if !exists {
                        let target = String::from_utf8_lossy(&p.payload).into_owned();
                        let (tx, rx) = mpsc::channel();
                        self.udp_flows.lock().unwrap().insert(p.sid, tx);
                        let _ = self.udp_accept_tx.send((p.sid, target, rx));
                    }
                }
                T_UDP_DATA => {
                    if let Some(tx) = self.udp_flows.lock().unwrap().get(&p.sid).cloned() {
                        let _ = tx.send(p.payload);
                    }
                }
                T_UDP_CLOSE => {
                    self.udp_flows.lock().unwrap().remove(&p.sid);
                }
                _ => {}
            }
        }
    }
    impl Read for Stream {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let mut guard = self.state.buf.lock().unwrap();
            loop {
                if !guard.is_empty() {
                    let n = buf.len().min(guard.len());
                    for slot in &mut buf[..n] { *slot = guard.pop_front().unwrap(); }
                    return Ok(n);
                }
                if self.state.fin.load(Ordering::Relaxed) || self.session.closed.load(Ordering::Relaxed) {
                    return Ok(0);
                }
                let (g, _) = self.state.cv.wait_timeout(guard, Duration::from_secs(1)).unwrap();
                guard = g;
            }
        }
    }
    impl Write for Stream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            for chunk in buf.chunks(MAX_PAYLOAD) {
                // window backpressure
                {
                    let mut unacked = self.state.unacked.lock().unwrap();
                    while unacked.len() >= WINDOW && !self.session.closed.load(Ordering::Relaxed) {
                        let (g, _) = self.state.ack_cv.wait_timeout(unacked, Duration::from_secs(1)).unwrap();
                        unacked = g;
                    }
                }
                let seq = self.state.send_seq.fetch_add(1, Ordering::SeqCst);
                self.state.unacked.lock().unwrap()
                    .insert(seq, (chunk.to_vec(), Instant::now()));
                self.session.send_packet(T_DATA, self.id, seq, 0, chunk);
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> { Ok(()) }
    }
    impl Duplex for Stream {
        fn dup(&self) -> io::Result<Box<dyn Duplex>> {
            Ok(Box::new(Stream { session: self.session.clone(), id: self.id,
                                  state: self.state.clone(),
                                  fin_sent: AtomicBool::new(self.fin_sent.load(Ordering::Relaxed)) }))
        }
        fn shutdown_both(&self) {
            if !self.fin_sent.swap(true, Ordering::SeqCst) {
                // wait briefly for unacked data so FIN seq is after it
                let seq = self.state.send_seq.load(Ordering::SeqCst);
                self.state.fin_seq_sent.store(seq, Ordering::SeqCst);
                self.state.fin_pending.store(true, Ordering::SeqCst);
                self.session.send_packet(T_FIN, self.id, seq, 0, &[]);
            }
            self.state.fin.store(true, Ordering::SeqCst);
            self.state.cv.notify_all();
        }
        fn peer(&self) -> Option<SocketAddr> { *self.session.peer.lock().unwrap() }
    }
}

// ---------------------------------------------------------------- shared server/client plumbing
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Transport { Tcp, TcpMux, Ws, Wss, WsMux, WssMux, Udp, UdpMux }
impl Transport {
    fn parse(s: &str) -> Option<Transport> {
        Some(match s {
            "tcp" => Transport::Tcp,
            "tcpmux" => Transport::TcpMux,
            "ws" => Transport::Ws,
            "wss" => Transport::Wss,
            "wsmux" => Transport::WsMux,
            "wssmux" => Transport::WssMux,
            "udp" => Transport::Udp,
            "udpmux" => Transport::UdpMux,
            _ => return None,
        })
    }
    fn name(self) -> &'static str {
        match self { Transport::Tcp => "tcp", Transport::TcpMux => "tcpmux", Transport::Ws => "ws",
                     Transport::Wss => "wss", Transport::WsMux => "wsmux", Transport::WssMux => "wssmux",
                     Transport::Udp => "udp", Transport::UdpMux => "udpmux" }
    }
    fn is_mux(self) -> bool { matches!(self, Transport::TcpMux | Transport::WsMux | Transport::WssMux) }
    fn is_ws(self) -> bool { matches!(self, Transport::Ws | Transport::Wss | Transport::WsMux | Transport::WssMux) }
    fn is_secure(self) -> bool { matches!(self, Transport::Wss | Transport::WssMux) }
}

enum Control {
    Raw(Box<dyn Duplex>),
    Ws(WsStream),
}
impl Control {
    fn send_byte(&self, b: u8) -> io::Result<()> {
        match self {
            Control::Raw(c) => { let mut w = c.dup()?; w.write_all(&[b])?; w.flush() }
            Control::Ws(ws) => ws.write_message(2, &[b]),
        }
    }
    fn recv_byte(&self) -> io::Result<u8> {
        match self {
            Control::Raw(c) => { let mut r = c.dup()?; let mut b = [0u8; 1]; r.read_exact(&mut b)?; Ok(b[0]) }
            Control::Ws(ws) => {
                let (_, msg) = ws.read_message()?;
                msg.first().cloned().ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "empty control message"))
            }
        }
    }
    fn close(&self) {
        match self { Control::Raw(c) => c.shutdown_both(), Control::Ws(ws) => ws.shutdown_both() }
    }
}

struct UdpFlow {
    remote_addr: String,
    local_port: u16,
    client_addr: SocketAddr,
    listener: Arc<UdpSocket>,
    rx: Mutex<Option<mpsc::Receiver<Vec<u8>>>>,
    created: Instant,
}
enum LocalConn {
    Tcp { stream: TcpStream, remote_addr: String, local_port: u16, created: Instant },
    UdpAccept { flow: Arc<UdpFlow> },
    UdpNative { flow: Arc<UdpFlow> },
}
impl LocalConn {
    fn created(&self) -> Instant {
        match self {
            LocalConn::Tcp { created, .. } => *created,
            LocalConn::UdpAccept { flow } | LocalConn::UdpNative { flow } => flow.created,
        }
    }
    #[allow(dead_code)]
    fn remote_addr(&self) -> &str {
        match self {
            LocalConn::Tcp { remote_addr, .. } => remote_addr,
            LocalConn::UdpAccept { flow } | LocalConn::UdpNative { flow } => &flow.remote_addr,
        }
    }
}

enum Tunnel {
    Raw(Box<dyn Duplex>),
    Ws(WsStream, Arc<AtomicBool>), // ping stop flag
    Udp { addr: SocketAddr, socket: Arc<UdpSocket>, rx: mpsc::Receiver<Vec<u8>>, ping_stop: Arc<AtomicBool> },
}

struct ServerCtx {
    cfg: ServerConfig,
    transport: Transport,
    logger: Logger,
    usage: Usage,
    local_tx: mpsc::SyncSender<LocalConn>,
    req_tx: mpsc::SyncSender<()>,
    alive: Arc<AtomicBool>,
    rtt_ms: AtomicI64,
    control_ip: Mutex<Option<IpAddr>>,
}
impl ServerCtx {
    fn request_new_conn(&self) {
        let _ = self.req_tx.try_send(());
    }
}

fn start_tcp_port_listener(ctx: Arc<ServerCtx>, mapping: PortMapping) {
    thread::spawn(move || {
        let listener = match bind_tcp(&mapping.local_addr, 0, 0, 0, ctx.cfg.keepalive_period, ctx.cfg.nodelay) {
            Ok(l) => l,
            Err(e) => {
                logf!(ctx.logger, error, "failed to listen on {}: {}", mapping.local_addr, e);
                return;
            }
        };
        let _ = listener.set_nonblocking(true);
        logf!(ctx.logger, info, "listener started successfully, listening on address: {}",
              listener.local_addr().map(|a| a.to_string()).unwrap_or_default());
        while ctx.alive.load(Ordering::Relaxed) && !SHUTDOWN.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, peer)) => {
                    tune_tcp_stream(&stream, ctx.cfg.nodelay, ctx.cfg.keepalive_period, 0, 0, 0);
                    logf!(ctx.logger, debug, "accepted incoming TCP connection from {}", peer);
                    let conn = LocalConn::Tcp { stream, remote_addr: mapping.remote_addr.clone(),
                                                local_port: mapping.local_port, created: Instant::now() };
                    match ctx.local_tx.try_send(conn) {
                        Ok(()) => ctx.request_new_conn(),
                        Err(_) => logf!(ctx.logger, warn, "channel is full, discarding TCP connection"),
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(_) => thread::sleep(Duration::from_millis(20)),
            }
        }
    });
}

fn start_udp_port_listener(ctx: Arc<ServerCtx>, mapping: PortMapping, native: bool) {
    thread::spawn(move || {
        let addrs = match resolve_host_port(&mapping.local_addr) { Ok(a) => a, Err(_) => return };
        let socket = match UdpSocket::bind(addrs[0]) {
            Ok(s) => Arc::new(s),
            Err(e) => {
                logf!(ctx.logger, error, "failed to listen on local UDP port {}: {}", mapping.local_addr, e);
                return;
            }
        };
        let _ = socket.set_read_timeout(Some(Duration::from_millis(500)));
        logf!(ctx.logger, info, "UDP listener started successfully, listening on address: {}",
              socket.local_addr().map(|a| a.to_string()).unwrap_or_default());
        let active: Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let mut buf = vec![0u8; 16 * 1024];
        while ctx.alive.load(Ordering::Relaxed) && !SHUTDOWN.load(Ordering::Relaxed) {
            let (n, addr) = match socket.recv_from(&mut buf) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let payload = buf[..n].to_vec();
            let existing = active.lock().unwrap().get(&addr).cloned();
            if let Some(tx) = existing {
                if tx.send(payload.clone()).is_err() {
                    active.lock().unwrap().remove(&addr);
                } else {
                    continue;
                }
            }
            let (tx, rx) = mpsc::channel::<Vec<u8>>();
            active.lock().unwrap().insert(addr, tx.clone());
            let flow = Arc::new(UdpFlow {
                remote_addr: mapping.remote_addr.clone(), local_port: mapping.local_port,
                client_addr: addr, listener: socket.clone(),
                rx: Mutex::new(Some(rx)), created: Instant::now(),
            });
            let conn = if native { LocalConn::UdpNative { flow } } else { LocalConn::UdpAccept { flow } };
            match ctx.local_tx.try_send(conn) {
                Ok(()) => {
                    let _ = tx.send(payload);
                    ctx.request_new_conn();
                    // cleanup stale entry after idle period handled by handler;
                    // also schedule removal so a later packet can re-create
                    let active2 = active.clone();
                    thread::spawn(move || {
                        thread::sleep(Duration::from_secs(65));
                        active2.lock().unwrap().remove(&addr);
                    });
                }
                Err(_) => {
                    active.lock().unwrap().remove(&addr);
                    logf!(ctx.logger, warn, "UDP channel is full, dropping packet");
                }
            }
        }
    });
}

fn start_port_listeners(ctx: &Arc<ServerCtx>) -> Result<(), String> {
    let mappings = parse_port_mappings(&ctx.cfg.ports)?;
    for m in mappings {
        match m.proto.as_deref() {
            Some("udp") => {
                let native = matches!(ctx.transport, Transport::Udp | Transport::UdpMux);
                start_udp_port_listener(ctx.clone(), m, native);
            }
            Some("tcp") => start_tcp_port_listener(ctx.clone(), m),
            _ => match ctx.transport {
                Transport::Udp => start_udp_port_listener(ctx.clone(), m, true),
                Transport::UdpMux => {
                    start_tcp_port_listener(ctx.clone(), m.clone());
                    start_udp_port_listener(ctx.clone(), m, true);
                }
                Transport::Tcp if ctx.cfg.accept_udp => {
                    start_tcp_port_listener(ctx.clone(), m.clone());
                    start_udp_port_listener(ctx.clone(), m, false);
                }
                _ => start_tcp_port_listener(ctx.clone(), m),
            },
        }
        thread::sleep(Duration::from_millis(1));
    }
    Ok(())
}

// UDP-over-TCP (accept_udp) server side: flow -> tunnel [u16 len][payload];
// tunnel -> flow [u32 timestamp][u16 len][payload].
fn udp_over_tcp_server(flow: Arc<UdpFlow>, tunnel: Box<dyn Duplex>, ctx: &ServerCtx) {
    let rx = flow.rx.lock().unwrap().take();
    let Some(rx) = rx else { return };
    let tunnel2 = match tunnel.dup() { Ok(t) => t, Err(_) => return };
    let usage = ctx.usage.clone();
    let port = flow.local_port;
    let flow2 = flow.clone();
    let t = thread::spawn(move || {
        // tunnel -> UDP client
        let mut r = tunnel2;
        loop {
            let mut hdr = [0u8; 6];
            if r.read_exact(&mut hdr).is_err() { break; }
            let len = u16::from_be_bytes([hdr[4], hdr[5]]) as usize;
            if len > 16 * 1024 { break; }
            let mut payload = vec![0u8; len];
            if r.read_exact(&mut payload).is_err() { break; }
            let _ = udp_send_to(&flow2.listener, &payload, flow2.client_addr);
            usage.add(port, len as u64);
        }
        r.shutdown_both();
    });
    // UDP client -> tunnel, 60s idle
    let mut w = tunnel;
    loop {
        match rx.recv_timeout(Duration::from_secs(60)) {
            Ok(payload) => {
                let mut pkt = Vec::with_capacity(2 + payload.len());
                pkt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                pkt.extend_from_slice(&payload);
                if w.write_all(&pkt).is_err() { break; }
                let _ = w.flush();
                ctx.usage.add(port, pkt.len() as u64);
            }
            Err(_) => break,
        }
    }
    w.shutdown_both();
    let _ = t.join();
}
// client side mirror
fn udp_over_tcp_client(tunnel: Box<dyn Duplex>, target: &str, usage: &Usage, port: u16, logger: &Logger) {
    let addrs = match resolve_host_port(target) { Ok(a) => a, Err(e) => {
        logf!(logger, error, "failed to resolve remote address: {}", e); return; } };
    let udp = match UdpSocket::bind(if addrs[0].is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }) {
        Ok(u) => u, Err(e) => { logf!(logger, error, "failed to dial remote UDP: {}", e); return; }
    };
    if udp.connect(addrs[0]).is_err() { return; }
    let udp = Arc::new(udp);
    let _ = udp.set_read_timeout(Some(Duration::from_secs(60)));
    let tunnel2 = match tunnel.dup() { Ok(t) => t, Err(_) => return };
    let udp2 = udp.clone();
    let usage2 = usage.clone();
    let t = thread::spawn(move || {
        // tunnel -> UDP target: [u16 len][payload]
        let mut r = tunnel2;
        loop {
            let mut hdr = [0u8; 2];
            if r.read_exact(&mut hdr).is_err() { break; }
            let len = u16::from_be_bytes(hdr) as usize;
            if len > 16 * 1024 { break; }
            let mut payload = vec![0u8; len];
            if r.read_exact(&mut payload).is_err() { break; }
            let _ = udp2.send(&payload);
            usage2.add(port, len as u64);
        }
        r.shutdown_both();
    });
    // UDP target -> tunnel: [u32 ts][u16 len][payload]
    let mut w = tunnel;
    let mut buf = vec![0u8; 16 * 1024 - 6];
    loop {
        match udp.recv(&mut buf) {
            Ok(n) => {
                let ts = (SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() % 600_000) as u32;
                let mut pkt = Vec::with_capacity(6 + n);
                pkt.extend_from_slice(&ts.to_be_bytes());
                pkt.extend_from_slice(&(n as u16).to_be_bytes());
                pkt.extend_from_slice(&buf[..n]);
                if w.write_all(&pkt).is_err() { break; }
                let _ = w.flush();
                usage.add(port, pkt.len() as u64);
            }
            Err(_) => break,
        }
    }
    w.shutdown_both();
    let _ = t.join();
}

// ---------------------------------------------------------------- server
fn run_server(cfg: ServerConfig) {
    let logger = Logger::new(Level::parse(&cfg.log_level).unwrap_or(Level::Info));
    if let Err(e) = validate_token(&cfg.token, "server") {
        logf!(logger, error, "{}", e);
        return;
    }
    if !cfg.skip_optz { apply_tcp_tuning(&logger); }
    let transport = match Transport::parse(&cfg.transport) {
        Some(t) => t,
        None => {
            logf!(logger, error, "invalid transport {:?} (tcp, tcpmux, ws, wss, wsmux, wssmux, udp, udpmux)", cfg.transport);
            return;
        }
    };
    let usage = Usage::new(cfg.sniffer, cfg.sniffer_log.clone(), logger.clone());
    usage.set_status(&format!("Disconnected ({})", transport.name().to_uppercase()));
    usage.start_web(cfg.web_port);
    if cfg.pprof { logger.warn("pprof is not supported in the Rust version, ignoring".into()); }
    while !SHUTDOWN.load(Ordering::Relaxed) {
        match server_once(&cfg, transport, &logger, &usage) {
            Ok(()) => {}
            Err(e) => logf!(logger, error, "server error: {}", e),
        }
        usage.set_status(&format!("Disconnected ({})", transport.name().to_uppercase()));
        if SHUTDOWN.load(Ordering::Relaxed) { break; }
        logger.info("restarting server...".into());
        thread::sleep(Duration::from_secs(2));
    }
}

fn server_once(cfg: &ServerConfig, transport: Transport, logger: &Logger, usage: &Usage) -> Result<(), String> {
    let (local_tx, local_rx) = mpsc::sync_channel::<LocalConn>(cfg.channel_size.max(1) as usize);
    let local_rx = Arc::new(Mutex::new(local_rx));
    let (req_tx, req_rx) = mpsc::sync_channel::<()>(cfg.channel_size.max(1) as usize);
    let ctx = Arc::new(ServerCtx {
        cfg: cfg.clone(), transport, logger: logger.clone(), usage: usage.clone(),
        local_tx, req_tx, alive: Arc::new(AtomicBool::new(true)),
        rtt_ms: AtomicI64::new(0), control_ip: Mutex::new(None),
    });
    let result = server_once_inner(&ctx, local_rx, req_rx);
    ctx.alive.store(false, Ordering::SeqCst);
    result
}

fn control_handler(ctx: Arc<ServerCtx>, control: Arc<Control>, req_rx: mpsc::Receiver<()>,
                   done_tx: mpsc::Sender<()>, ws_echo_hb: bool) {
    // recv thread
    let (msg_tx, msg_rx) = mpsc::channel::<io::Result<u8>>();
    {
        let control = control.clone();
        thread::spawn(move || loop {
            match control.recv_byte() {
                Ok(b) => { if msg_tx.send(Ok(b)).is_err() { break; } }
                Err(e) => { let _ = msg_tx.send(Err(e)); break; }
            }
        });
    }
    if matches!(ctx.transport, Transport::Tcp | Transport::TcpMux | Transport::Udp) {
        let _ = control.send_byte(SG_RTT);
    }
    let rtt_start = Instant::now();
    let heartbeat = Duration::from_secs(ctx.cfg.heartbeat.max(1) as u64);
    let mut last_hb = Instant::now();
    loop {
        if SHUTDOWN.load(Ordering::Relaxed) || !ctx.alive.load(Ordering::Relaxed) {
            let _ = control.send_byte(SG_CLOSED);
            break;
        }
        // drain req_new_conn
        while req_rx.try_recv().is_ok() {
            if control.send_byte(SG_CHAN).is_err() {
                logf!(ctx.logger, error, "failed to send request new connection signal");
                let _ = done_tx.send(());
                return;
            }
        }
        if last_hb.elapsed() >= heartbeat {
            last_hb = Instant::now();
            if control.send_byte(SG_HB).is_err() {
                logf!(ctx.logger, error, "failed to send heartbeat signal");
                let _ = done_tx.send(());
                return;
            }
            ctx.logger.trace("heartbeat signal sent successfully".into());
        }
        match msg_rx.recv_timeout(Duration::from_millis(100)) {
            Ok(Ok(SG_CLOSED)) => {
                ctx.logger.warn("control channel has been closed by the client".into());
                break;
            }
            Ok(Ok(SG_RTT)) => {
                let ms = rtt_start.elapsed().as_millis() as i64;
                ctx.rtt_ms.store(ms, Ordering::Relaxed);
                logf!(ctx.logger, info, "Round Trip Time (RTT): {} ms", ms);
            }
            Ok(Ok(SG_HB)) => {
                ctx.logger.trace("heartbeat signal received".into());
                let _ = ws_echo_hb;
            }
            Ok(Ok(other)) => {
                logf!(ctx.logger, debug, "unexpected control byte {}", other);
            }
            Ok(Err(e)) => {
                logf!(ctx.logger, error, "failed to read from channel connection. {}", e);
                break;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let _ = done_tx.send(());
}

fn assign_tunnel(ctx: &ServerCtx, local: LocalConn, tunnel: Tunnel) {
    match (local, tunnel) {
        (LocalConn::Tcp { stream, remote_addr, local_port, .. }, Tunnel::Raw(conn)) => {
            let mut w = match conn.dup() { Ok(w) => w, Err(_) => return };
            if send_transport_string(&mut w, &remote_addr, SG_TCP).is_err() {
                conn.shutdown_both();
                return;
            }
            let proxy = if ctx.cfg.proxy_protocol {
                match (stream.peer_addr().ok(), conn.peer()) {
                    (Some(src), Some(dst)) => proxy_protocol_v2(src, dst),
                    _ => None,
                }
            } else { None };
            splice(Box::new(stream), conn, &ctx.usage, local_port, proxy);
        }
        (LocalConn::UdpAccept { flow }, Tunnel::Raw(conn)) => {
            let mut w = match conn.dup() { Ok(w) => w, Err(_) => return };
            if send_transport_string(&mut w, &flow.remote_addr, SG_UDP).is_err() {
                conn.shutdown_both();
                return;
            }
            udp_over_tcp_server(flow, conn, ctx);
        }
        (LocalConn::Tcp { stream, remote_addr, local_port, .. }, Tunnel::Ws(ws, ping_stop)) => {
            ping_stop.store(true, Ordering::SeqCst);
            if ws.write_message(1, remote_addr.as_bytes()).is_err() {
                ws.shutdown_both();
                return;
            }
            splice(Box::new(stream), Box::new(ws), &ctx.usage, local_port, None);
        }
        (LocalConn::UdpNative { flow }, Tunnel::Udp { addr, socket, rx, ping_stop }) => {
            ping_stop.store(true, Ordering::SeqCst);
            if udp_send_to(&socket, flow.remote_addr.as_bytes(), addr).is_err() { return; }
            let flow_rx = flow.rx.lock().unwrap().take();
            let Some(flow_rx) = flow_rx else { return };
            let usage = ctx.usage.clone();
            let port = flow.local_port;
            let socket2 = socket.clone();
            let t = thread::spawn(move || {
                // local client -> tunnel
                loop {
                    match flow_rx.recv_timeout(Duration::from_secs(60)) {
                        Ok(payload) => {
                            if udp_send_to(&socket2, &payload, addr).is_err() { break; }
                            usage.add(port, payload.len() as u64);
                        }
                        Err(_) => break,
                    }
                }
            });
            // tunnel -> local client
            loop {
                match rx.recv_timeout(Duration::from_secs(60)) {
                    Ok(payload) => {
                        let _ = udp_send_to(&flow.listener, &payload, flow.client_addr);
                        ctx.usage.add(port, payload.len() as u64);
                    }
                    Err(_) => break,
                }
            }
            let _ = t.join();
        }
        _ => {
            ctx.logger.debug("mismatched local/tunnel connection types, discarding".into());
        }
    }
}

fn server_once_inner(ctx: &Arc<ServerCtx>, local_rx: Arc<Mutex<mpsc::Receiver<LocalConn>>>,
                     req_rx: mpsc::Receiver<()>) -> Result<(), String> {
    let cfg = &ctx.cfg;
    let transport = ctx.transport;
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let (tunnel_tx, tunnel_rx) = mpsc::sync_channel::<Tunnel>(cfg.channel_size.max(1) as usize);
    let tunnel_rx = Arc::new(Mutex::new(tunnel_rx));
    let (session_tx, session_rx) = mpsc::channel::<Arc<SmuxSession>>();
    let (udpmux_tx, udpmux_rx) = mpsc::channel::<Arc<udpmux::Session>>();

    // --- tunnel listener + control establishment (per transport family)
    let control: Option<Arc<Control>> = match transport {
        Transport::Tcp | Transport::TcpMux => {
            let listener = bind_tcp(&cfg.bind_addr, cfg.so_rcvbuf, cfg.so_sndbuf, cfg.mss,
                                    cfg.keepalive_period, cfg.nodelay)
                .map_err(|e| format!("failed to start listener on {}: {}", cfg.bind_addr, e))?;
            logf!(ctx.logger, info, "server started successfully, listening on address: {}",
                  listener.local_addr().map(|a| a.to_string()).unwrap_or_default());
            let _ = listener.set_nonblocking(true);
            // first connection = control candidate (client sends it first)
            let mut control: Option<Arc<Control>> = None;
            while control.is_none() {
                if SHUTDOWN.load(Ordering::Relaxed) { return Ok(()); }
                match listener.accept() {
                    Ok((stream, peer)) => {
                        tune_tcp_stream(&stream, true, cfg.keepalive_period, 0, 0, 0);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut r = match stream.try_clone() { Ok(r) => r, Err(_) => continue };
                        match recv_transport_string(&mut r) {
                            Ok((msg, sig)) if sig == SG_CHAN && msg == cfg.token => {
                                let _ = stream.set_read_timeout(None);
                                let mut w = match stream.try_clone() { Ok(w) => w, Err(_) => continue };
                                if send_transport_string(&mut w, &cfg.token, SG_CHAN).is_err() { continue; }
                                *ctx.control_ip.lock().unwrap() = Some(peer.ip());
                                ctx.logger.info("control channel successfully established.".into());
                                control = Some(Arc::new(Control::Raw(Box::new(stream))));
                            }
                            Ok((_msg, sig)) => {
                                if sig != SG_CHAN {
                                    ctx.logger.error("invalid signal received for channel, Discarding connection".into());
                                } else {
                                    // Never log the received token value
                                    // (secret + log injection).
                                    logf!(ctx.logger, warn, "invalid token received from {}", peer);
                                }
                                let _ = stream.shutdown(Shutdown::Both);
                            }
                            Err(e) => {
                                logf!(ctx.logger, debug, "failed to receive control channel signal: {}", e);
                                let _ = stream.shutdown(Shutdown::Both);
                            }
                        }
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(20)),
                    Err(_) => thread::sleep(Duration::from_millis(20)),
                }
            }
            // pool accept loop
            {
                let ctx = ctx.clone();
                let tunnel_tx = tunnel_tx.clone();
                let session_tx = session_tx.clone();
                thread::spawn(move || {
                    while ctx.alive.load(Ordering::Relaxed) && !SHUTDOWN.load(Ordering::Relaxed) {
                        match listener.accept() {
                            Ok((stream, peer)) => {
                                if let Some(ip) = *ctx.control_ip.lock().unwrap() {
                                    if ip != peer.ip() {
                                        logf!(ctx.logger, debug, "suspicious packet from {}. discarding...", peer.ip());
                                        let _ = stream.shutdown(Shutdown::Both);
                                        continue;
                                    }
                                }
                                tune_tcp_stream(&stream, ctx.cfg.nodelay, ctx.cfg.keepalive_period,
                                                ctx.cfg.so_rcvbuf, ctx.cfg.so_sndbuf, ctx.cfg.mss);
                                if transport == Transport::TcpMux {
                                    let (session, _rx) = SmuxSession::new(Box::new(stream), smux_cfg_server(&ctx.cfg), true);
                                    let _ = session_tx.send(session);
                                } else if tunnel_tx.try_send(Tunnel::Raw(Box::new(stream))).is_err() {
                                    ctx.logger.warn("tunnel listener channel is full, discarding TCP connection".into());
                                }
                            }
                            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(20)),
                            Err(_) => thread::sleep(Duration::from_millis(20)),
                        }
                    }
                });
            }
            control
        }
        Transport::Ws | Transport::Wss | Transport::WsMux | Transport::WssMux => {
            let listener = bind_tcp(&cfg.bind_addr, cfg.so_rcvbuf, cfg.so_sndbuf, cfg.mss,
                                    cfg.keepalive_period, cfg.nodelay)
                .map_err(|e| format!("failed to listen on {}: {}", cfg.bind_addr, e))?;
            logf!(ctx.logger, info, "{} server starting, listening on {}", transport.name(), cfg.bind_addr);
            ctx.logger.info(format!("waiting for {} control channel connection", transport.name()));
            let _ = listener.set_nonblocking(true);
            let (control_tx, control_rx) = mpsc::channel::<Arc<Control>>();
            {
                let ctx = ctx.clone();
                let tunnel_tx = tunnel_tx.clone();
                let session_tx = session_tx.clone();
                thread::spawn(move || {
                    let have_control = false;
                    while ctx.alive.load(Ordering::Relaxed) && !SHUTDOWN.load(Ordering::Relaxed) {
                        match listener.accept() {
                            Ok((stream, peer)) => {
                                let ctx = ctx.clone();
                                let tunnel_tx = tunnel_tx.clone();
                                let session_tx = session_tx.clone();
                                let control_tx = control_tx.clone();
                                thread::spawn(move || {
                                    tune_tcp_stream(&stream, ctx.cfg.nodelay, ctx.cfg.keepalive_period,
                                                    ctx.cfg.so_rcvbuf, ctx.cfg.so_sndbuf, ctx.cfg.mss);
                                    let conn: Box<dyn Duplex> = if transport.is_secure() {
                                        match tls::server(stream, &ctx.cfg.tls_cert, &ctx.cfg.tls_key) {
                                            Ok(t) => Box::new(t),
                                            Err(e) => {
                                                logf!(ctx.logger, error, "TLS accept failed from {}: {}", peer, e);
                                                return;
                                            }
                                        }
                                    } else { Box::new(stream) };
                                    match ws_accept(conn, &ctx.cfg.token) {
                                        Ok((path, ws)) => {
                                            if path == "/channel" {
                                                ctx.logger.info("control channel established successfully".into());
                                                let _ = control_tx.send(Arc::new(Control::Ws(ws)));
                                            } else if path.starts_with("/tunnel") {
                                                if transport.is_mux() {
                                                    // original: smux over raw NetConn, WS framing bypassed
                                                    match ws.raw_dup() {
                                                        Ok(raw) => {
                                                            let (session, _rx) = SmuxSession::new(raw, smux_cfg_server(&ctx.cfg), true);
                                                            let _ = session_tx.send(session);
                                                        }
                                                        Err(_) => ws.shutdown_both(),
                                                    }
                                                } else {
                                                    let ping_stop = Arc::new(AtomicBool::new(false));
                                                    // app-level SG_Ping keepalive while idle
                                                    {
                                                        let ws2 = WsStream { inner: ws.inner.clone() };
                                                        let stop = ping_stop.clone();
                                                        let hb = ctx.cfg.heartbeat.max(1) as u64;
                                                        thread::spawn(move || loop {
                                                            thread::sleep(Duration::from_secs(hb));
                                                            if stop.load(Ordering::Relaxed) { break; }
                                                            if ws2.write_message(2, &[SG_PING]).is_err() { break; }
                                                        });
                                                    }
                                                    if tunnel_tx.try_send(Tunnel::Ws(ws, ping_stop)).is_err() {
                                                        ctx.logger.warn("websocket tunnel channel is full, closing connection".into());
                                                    }
                                                }
                                            } else {
                                                ws.shutdown_both();
                                            }
                                        }
                                        Err(e) => logf!(ctx.logger, debug, "websocket upgrade failed from {}: {}", peer, e),
                                    }
                                });
                                let _ = have_control;
                            }
                            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(20)),
                            Err(_) => thread::sleep(Duration::from_millis(20)),
                        }
                    }
                });
            }
            // wait for control
            loop {
                if SHUTDOWN.load(Ordering::Relaxed) { return Ok(()); }
                match control_rx.recv_timeout(Duration::from_millis(200)) {
                    Ok(c) => break Some(c),
                    Err(mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(_) => return Err("control channel listener closed".into()),
                }
            }
        }
        Transport::Udp => {
            // control over TCP on bind_addr, tunnel pool over UDP same addr
            let listener = bind_tcp(&cfg.bind_addr, 0, 0, 0, cfg.keepalive_period, cfg.nodelay)
                .map_err(|e| format!("failed to start listener on {}: {}", cfg.bind_addr, e))?;
            logf!(ctx.logger, info, "server started successfully, listening on address: {}", cfg.bind_addr);
            let _ = listener.set_nonblocking(true);
            let mut control: Option<Arc<Control>> = None;
            while control.is_none() {
                if SHUTDOWN.load(Ordering::Relaxed) { return Ok(()); }
                match listener.accept() {
                    Ok((stream, peer)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut r = match stream.try_clone() { Ok(r) => r, Err(_) => continue };
                        match recv_transport_string(&mut r) {
                            Ok((msg, sig)) if sig == SG_CHAN && msg == cfg.token => {
                                let _ = stream.set_read_timeout(None);
                                let mut w = match stream.try_clone() { Ok(w) => w, Err(_) => continue };
                                if send_transport_string(&mut w, &cfg.token, SG_CHAN).is_err() { continue; }
                                *ctx.control_ip.lock().unwrap() = Some(peer.ip());
                                ctx.logger.info("control channel successfully established.".into());
                                control = Some(Arc::new(Control::Raw(Box::new(stream))));
                            }
                            Ok((_msg, _)) => {
                                // Never log the received token value.
                                logf!(ctx.logger, warn, "invalid token received from {}", peer);
                                let _ = stream.shutdown(Shutdown::Both);
                            }
                            Err(_) => { let _ = stream.shutdown(Shutdown::Both); }
                        }
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(20)),
                    Err(_) => thread::sleep(Duration::from_millis(20)),
                }
            }
            // UDP tunnel listener
            let addrs = resolve_host_port(&cfg.bind_addr).map_err(|e| e.to_string())?;
            let socket = Arc::new(UdpSocket::bind(addrs[0])
                .map_err(|e| format!("failed to listen on tunnel UDP port: {}", e))?);
            logf!(ctx.logger, info, "UDP tunnel listener started successfully, listening on address: {}",
                  socket.local_addr().map(|a| a.to_string()).unwrap_or_default());
            let _ = socket.set_read_timeout(Some(Duration::from_millis(500)));
            {
                let ctx = ctx.clone();
                let tunnel_tx = tunnel_tx.clone();
                thread::spawn(move || {
                    let active: Arc<Mutex<HashMap<SocketAddr, mpsc::Sender<Vec<u8>>>>> =
                        Arc::new(Mutex::new(HashMap::new()));
                    let mut buf = vec![0u8; 16 * 1024];
                    while ctx.alive.load(Ordering::Relaxed) && !SHUTDOWN.load(Ordering::Relaxed) {
                        let (n, addr) = match socket.recv_from(&mut buf) { Ok(v) => v, Err(_) => continue };
                        let payload = buf[..n].to_vec();
                        if let Some(tx) = active.lock().unwrap().get(&addr).cloned() {
                            if tx.send(payload.clone()).is_err() { active.lock().unwrap().remove(&addr); }
                            continue;
                        }
                        if payload != ctx.cfg.token.as_bytes() {
                            logf!(ctx.logger, error, "invalid token received from {}", addr);
                            continue;
                        }
                        let (tx, rx) = mpsc::channel::<Vec<u8>>();
                        active.lock().unwrap().insert(addr, tx);
                        let ping_stop = Arc::new(AtomicBool::new(false));
                        {
                            let socket2 = socket.clone();
                            let stop = ping_stop.clone();
                            let hb = ctx.cfg.heartbeat.max(1) as u64;
                            thread::spawn(move || loop {
                                thread::sleep(Duration::from_secs(hb));
                                if stop.load(Ordering::Relaxed) { break; }
                                if udp_send_to(&socket2, &[SG_PING], addr).is_err() { break; }
                            });
                        }
                        if tunnel_tx.try_send(Tunnel::Udp { addr, socket: socket.clone(), rx, ping_stop }).is_err() {
                            active.lock().unwrap().remove(&addr);
                            ctx.logger.warn("UDP tunnel channel is full".into());
                        }
                    }
                });
            }
            control
        }
        Transport::UdpMux => {
            let addrs = resolve_host_port(&cfg.bind_addr).map_err(|e| e.to_string())?;
            let socket = Arc::new(UdpSocket::bind(addrs[0])
                .map_err(|e| format!("failed to listen on udpmux UDP port: {}", e))?);
            sys::set_int(socket.as_raw_fd(), sys::SOL_SOCKET, sys::SO_RCVBUF, 4 * 1024 * 1024);
            sys::set_int(socket.as_raw_fd(), sys::SOL_SOCKET, sys::SO_SNDBUF, 4 * 1024 * 1024);
            logf!(ctx.logger, info, "udpmux server started successfully, listening on address: {}",
                  socket.local_addr().map(|a| a.to_string()).unwrap_or_default());
            let _ = socket.set_read_timeout(Some(Duration::from_millis(500)));
            {
                let ctx = ctx.clone();
                thread::spawn(move || {
                    let sessions: Arc<Mutex<HashMap<SocketAddr, Arc<udpmux::Session>>>> =
                        Arc::new(Mutex::new(HashMap::new()));
                    let mut buf = vec![0u8; 65536];
                    while ctx.alive.load(Ordering::Relaxed) && !SHUTDOWN.load(Ordering::Relaxed) {
                        let (n, addr) = match socket.recv_from(&mut buf) { Ok(v) => v, Err(_) => continue };
                        let Some(pkt) = udpmux::decode(&buf[..n]) else { continue };
                        let existing = sessions.lock().unwrap().get(&addr).cloned();
                        match existing {
                            Some(session) => session.handle_packet(pkt, addr),
                            None => {
                                if pkt.ty == udpmux::T_HELLO && pkt.payload == ctx.cfg.token.as_bytes() {
                                    let (session, _arx, _urx) = udpmux::Session::new(
                                        socket.clone(), Some(addr), ctx.cfg.token.clone(), true, ctx.logger.clone());
                                    sessions.lock().unwrap().insert(addr, session.clone());
                                    logf!(ctx.logger, info, "udpmux session established with {}", addr);
                                    ctx.usage.set_status("Connected (UDPMUX)");
                                    let _ = udpmux_tx.send(session.clone());
                                    session.handle_packet(pkt, addr);
                                    // heartbeat pings
                                    let s2 = session.clone();
                                    let hb = ctx.cfg.heartbeat.max(1) as u64;
                                    let alive = ctx.alive.clone();
                                    thread::spawn(move || loop {
                                        thread::sleep(Duration::from_secs(hb));
                                        if !alive.load(Ordering::Relaxed) { break; }
                                        s2.send_packet(udpmux::T_PING, 0, 0, 0, &[]);
                                    });
                                } else {
                                    logf!(ctx.logger, debug, "udpmux: dropping unauthenticated packet from {}", addr);
                                }
                            }
                        }
                    }
                });
            }
            None // no separate control channel
        }
    };

    ctx.usage.set_status(&format!("Connected ({})", transport.name().to_uppercase()));
    start_port_listeners(ctx)?;

    // handle loops
    if transport.is_mux() {
        // Fair stream distribution, like the original's Go channel
        // pull: one dispatcher owns the session list and assigns each
        // local conn to the least-loaded session (round-robin on
        // ties), capped at mux_con active streams per session. The
        // old design spawned mux_con workers per session (64 for the
        // default pool) all racing one Mutex<Receiver>; std Mutex wake
        // order is not FIFO, so a few iperf conns could concentrate
        // on 1-2 sessions and pace through one writer. Applies to
        // tcpmux too (shared smux code).
        let ctx = ctx.clone();
        thread::spawn(move || {
            let mut sessions: Vec<(Arc<SmuxSession>, Arc<AtomicUsize>)> = Vec::new();
            let mut cursor: usize = 0;
            let mux_con = ctx.cfg.mux_con.max(1) as usize;
            loop {
                if !ctx.alive.load(Ordering::Relaxed) { return; }
                // collect newly arrived sessions, prune closed ones
                loop {
                    match session_rx.try_recv() {
                        Ok(sess) => sessions.push((sess, Arc::new(AtomicUsize::new(0)))),
                        Err(_) => break,
                    }
                }
                sessions.retain(|(sess, _)| !sess.closed.load(Ordering::Relaxed));
                let local = {
                    let rx = local_rx.lock().unwrap();
                    match rx.recv_timeout(Duration::from_millis(100)) {
                        Ok(l) => l,
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(_) => return,
                    }
                };
                // wait for a session with a free slot, local conn
                // expires after 3s like the original
                let deadline = local.created() + Duration::from_millis(3000);
                let chosen = loop {
                    loop {
                        match session_rx.try_recv() {
                            Ok(sess) => sessions.push((sess, Arc::new(AtomicUsize::new(0)))),
                            Err(_) => break,
                        }
                    }
                    sessions.retain(|(sess, _)| !sess.closed.load(Ordering::Relaxed));
                    if !sessions.is_empty() {
                        let n = sessions.len();
                        let mut best: Option<usize> = None;
                        let mut best_load = usize::MAX;
                        for i in 0..n {
                            let idx = (cursor + i) % n;
                            let load = sessions[idx].1.load(Ordering::Relaxed);
                            if load < mux_con && load < best_load {
                                best = Some(idx);
                                best_load = load;
                                if load == 0 { break; }
                            }
                        }
                        if let Some(idx) = best {
                            cursor = (idx + 1) % n;
                            break Some(sessions[idx].clone());
                        }
                    }
                    if Instant::now() >= deadline { break None; }
                    if !ctx.alive.load(Ordering::Relaxed) { return; }
                    thread::sleep(Duration::from_millis(10));
                };
                let Some((session, active)) = chosen else {
                    ctx.logger.debug("timeouted local connection, discarding".into());
                    continue;
                };
                active.fetch_add(1, Ordering::Relaxed);
                let ctx = ctx.clone();
                thread::spawn(move || {
                    if let LocalConn::Tcp { stream, remote_addr, local_port, .. } = local {
                        match session.open_stream() {
                            Ok(mut mux_stream) => {
                                if send_binary_string(&mut mux_stream, &remote_addr).is_ok() {
                                    let proxy = if ctx.cfg.proxy_protocol {
                                        match (stream.peer_addr().ok(), mux_stream.peer()) {
                                            (Some(src), Some(dst)) => proxy_protocol_v2(src, dst),
                                            _ => None,
                                        }
                                    } else { None };
                                    splice(Box::new(stream), Box::new(mux_stream), &ctx.usage, local_port, proxy);
                                }
                            }
                            Err(e) => {
                                logf!(ctx.logger, debug, "failed to open mux stream: {}", e);
                                ctx.request_new_conn();
                            }
                        }
                    }
                    active.fetch_sub(1, Ordering::Relaxed);
                    if session.closed.load(Ordering::Relaxed) {
                        ctx.request_new_conn();
                    }
                });
            }
        });
    } else if transport == Transport::UdpMux {
        let udpmux_rx = Arc::new(Mutex::new(udpmux_rx));
        for _ in 0..4 {
            let ctx = ctx.clone();
            let local_rx = local_rx.clone();
            let udpmux_rx = udpmux_rx.clone();
            thread::spawn(move || loop {
                let session = {
                    let rx = udpmux_rx.lock().unwrap();
                    match rx.recv_timeout(Duration::from_millis(500)) {
                        Ok(s) => s,
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            if !ctx.alive.load(Ordering::Relaxed) { return; }
                            continue;
                        }
                        Err(_) => return,
                    }
                };
                // workers pulling local conns over this session
                for _ in 0..ctx.cfg.mux_con.max(1) {
                    let ctx = ctx.clone();
                    let local_rx = local_rx.clone();
                    let session = session.clone();
                    thread::spawn(move || loop {
                        let local = {
                            let rx = local_rx.lock().unwrap();
                            match rx.recv_timeout(Duration::from_millis(500)) {
                                Ok(l) => l,
                                Err(mpsc::RecvTimeoutError::Timeout) => {
                                    if !ctx.alive.load(Ordering::Relaxed) { return; }
                                    continue;
                                }
                                Err(_) => return,
                            }
                        };
                        match local {
                            LocalConn::Tcp { stream, remote_addr, local_port, .. } => {
                                let mux_stream = session.open_stream(&remote_addr);
                                splice(Box::new(stream), Box::new(mux_stream), &ctx.usage, local_port, None);
                            }
                            LocalConn::UdpNative { flow } => {
                                let (fid, reply_rx) = session.open_udp_flow(&flow.remote_addr);
                                let flow_rx = flow.rx.lock().unwrap().take();
                                let Some(flow_rx) = flow_rx else { continue };
                                let session2 = session.clone();
                                let usage = ctx.usage.clone();
                                let port = flow.local_port;
                                let t = thread::spawn(move || loop {
                                    match flow_rx.recv_timeout(Duration::from_secs(60)) {
                                        Ok(payload) => {
                                            session2.send_udp_data(fid, &payload);
                                            usage.add(port, payload.len() as u64);
                                        }
                                        Err(_) => break,
                                    }
                                });
                                loop {
                                    match reply_rx.recv_timeout(Duration::from_secs(60)) {
                                        Ok(payload) => {
                                            let _ = udp_send_to(&flow.listener, &payload, flow.client_addr);
                                            ctx.usage.add(port, payload.len() as u64);
                                        }
                                        Err(_) => break,
                                    }
                                }
                                session.send_packet(udpmux::T_UDP_CLOSE, fid, 0, 0, &[]);
                                let _ = t.join();
                            }
                            _ => {}
                        }
                    });
                }
            });
        }
    } else {
        // Non-mux assignment, like the Go original: one assignment loop that
        // spawns a thread per connection, so assignment never blocks on data
        // transfer (assign_tunnel splices until the connection ends). The old
        // fixed 4-worker pool capped the server at 4 simultaneous connections
        // and stalled the 5th (e.g. iperf3 4-stream = control + 4 data).
        let ctx = ctx.clone();
        let tunnel_rx = tunnel_rx.clone();
        thread::spawn(move || loop {
            let local = {
                let rx = local_rx.lock().unwrap();
                match rx.recv_timeout(Duration::from_millis(500)) {
                    Ok(l) => l,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        if !ctx.alive.load(Ordering::Relaxed) { return; }
                        continue;
                    }
                    Err(_) => return,
                }
            };
            let ctx = ctx.clone();
            let tunnel_rx = tunnel_rx.clone();
            thread::spawn(move || {
                // wait for a tunnel conn, local conn expires after 3s (original)
                let deadline = local.created() + Duration::from_millis(3000);
                let tunnel = loop {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() { break None; }
                    let rx = tunnel_rx.lock().unwrap();
                    match rx.recv_timeout(remaining.min(Duration::from_millis(200))) {
                        Ok(t) => break Some(t),
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            if !ctx.alive.load(Ordering::Relaxed) { return; }
                            continue;
                        }
                        Err(_) => return,
                    }
                };
                match tunnel {
                    Some(t) => assign_tunnel(&ctx, local, t),
                    None => ctx.logger.debug("timeouted local connection, discarding".into()),
                }
            });
        });
    }

    if let Some(control) = control {
        let ctx2 = ctx.clone();
        thread::spawn(move || control_handler(ctx2, control, req_rx, done_tx, transport.is_ws()));
        // wait until control dies / shutdown
        loop {
            match done_rx.recv_timeout(Duration::from_millis(500)) {
                Ok(()) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if SHUTDOWN.load(Ordering::Relaxed) { break; }
                }
                Err(_) => break,
            }
        }
    } else {
        // udpmux: run until shutdown
        while !SHUTDOWN.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(500));
        }
    }
    Ok(())
}
fn smux_cfg_server(cfg: &ServerConfig) -> SmuxConfig {
    SmuxConfig { version: cfg.mux_version as u8, max_frame: cfg.mux_framesize as usize,
                 max_receive_buffer: cfg.mux_recievebuffer as usize,
                 max_stream_buffer: cfg.mux_streambuffer as usize }
}
fn smux_cfg_client(cfg: &ClientConfig) -> SmuxConfig {
    SmuxConfig { version: cfg.mux_version as u8, max_frame: cfg.mux_framesize as usize,
                 max_receive_buffer: cfg.mux_recievebuffer as usize,
                 max_stream_buffer: cfg.mux_streambuffer as usize }
}

// ---------------------------------------------------------------- client
struct ClientCtx {
    cfg: ClientConfig,
    transport: Transport,
    logger: Logger,
    usage: Usage,
    pool_idle: AtomicI64,
    load_count: AtomicI64,
    shrink_tokens: Mutex<i64>,
    alive: Arc<AtomicBool>,
}

fn run_client(cfg: ClientConfig) {
    let logger = Logger::new(Level::parse(&cfg.log_level).unwrap_or(Level::Info));
    if let Err(e) = validate_token(&cfg.token, "client") {
        logf!(logger, error, "{}", e);
        return;
    }
    if !cfg.skip_optz { apply_tcp_tuning(&logger); }
    let transport = match Transport::parse(&cfg.transport) {
        Some(t) => t,
        None => {
            logf!(logger, error, "invalid transport {:?} (tcp, tcpmux, ws, wss, wsmux, wssmux, udp, udpmux)", cfg.transport);
            return;
        }
    };
    let usage = Usage::new(cfg.sniffer, cfg.sniffer_log.clone(), logger.clone());
    usage.set_status(&format!("Disconnected ({})", transport.name().to_uppercase()));
    usage.start_web(cfg.web_port);
    if cfg.pprof { logger.warn("pprof is not supported in the Rust version, ignoring".into()); }
    while !SHUTDOWN.load(Ordering::Relaxed) {
        let ctx = Arc::new(ClientCtx {
            cfg: cfg.clone(), transport, logger: logger.clone(), usage: usage.clone(),
            pool_idle: AtomicI64::new(0), load_count: AtomicI64::new(0),
            shrink_tokens: Mutex::new(0), alive: Arc::new(AtomicBool::new(true)),
        });
        if transport == Transport::UdpMux {
            client_udpmux(&ctx);
        } else {
            client_once(&ctx);
        }
        ctx.alive.store(false, Ordering::SeqCst);
        usage.set_status(&format!("Disconnected ({})", transport.name().to_uppercase()));
        if SHUTDOWN.load(Ordering::Relaxed) { break; }
        logger.info("restarting client...".into());
        thread::sleep(Duration::from_secs(cfg.retry_interval.max(1) as u64));
    }
}

fn client_dial_tunnel(ctx: &Arc<ClientCtx>) {
    // one pooled tunnel connection/session; blocks until consumed/closed
    let cfg = &ctx.cfg;
    match ctx.transport {
        Transport::Tcp | Transport::TcpMux => {
            let stream = match dial_tcp(&cfg.remote_addr, Duration::from_secs(cfg.dial_timeout.max(1) as u64)) {
                Ok(s) => s,
                Err(e) => { logf!(ctx.logger, error, "tunnel server dialer: {}", e); return; }
            };
            tune_tcp_stream(&stream, cfg.nodelay, cfg.keepalive_period, cfg.so_rcvbuf, cfg.so_sndbuf, cfg.mss);
            if ctx.transport == Transport::TcpMux {
                ctx.pool_idle.fetch_add(1, Ordering::Relaxed);
                let (session, accept_rx) = SmuxSession::new(Box::new(stream), smux_cfg_client(cfg), false);
                while ctx.alive.load(Ordering::Relaxed) && !session.closed.load(Ordering::Relaxed) {
                    match accept_rx.recv_timeout(Duration::from_millis(500)) {
                        Ok(mut mux_stream) => {
                            let ctx = ctx.clone();
                            thread::spawn(move || {
                                match recv_binary_string(&mut mux_stream) {
                                    Ok(remote) => client_dial_local(&ctx, Box::new(mux_stream), &remote),
                                    Err(e) => logf!(ctx.logger, error, "unable to get port from stream: {}", e),
                                }
                            });
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(_) => break,
                    }
                }
                session.close();
                ctx.pool_idle.fetch_sub(1, Ordering::Relaxed);
            } else {
                ctx.pool_idle.fetch_add(1, Ordering::Relaxed);
                let mut r = match stream.try_clone() { Ok(r) => r, Err(_) => return };
                let res = recv_transport_string(&mut r);
                ctx.pool_idle.fetch_sub(1, Ordering::Relaxed);
                match res {
                    Ok((remote, SG_TCP)) => client_dial_local(ctx, Box::new(stream), &remote),
                    Ok((remote, SG_UDP)) => {
                        match resolve_remote_addr(&remote) {
                            Ok((port, target)) => udp_over_tcp_client(Box::new(stream), &target, &ctx.usage, port, &ctx.logger),
                            Err(e) => logf!(ctx.logger, info, "failed to resolve remote port: {}", e),
                        }
                    }
                    Ok((_, other)) => logf!(ctx.logger, error, "undefined transport {}. close the connection.", other),
                    Err(e) => logf!(ctx.logger, debug, "failed to receive port from tunnel connection: {}", e),
                }
            }
        }
        Transport::Ws | Transport::Wss | Transport::WsMux | Transport::WssMux => {
            let secure = ctx.transport.is_secure();
            // configured buffers win; otherwise original's hardcoded sizes
            let (def_rcv, def_snd) = if ctx.transport.is_mux() { (2 * 1024 * 1024, 2 * 1024 * 1024) }
                             else { (1024 * 1024, 1024 * 1024) };
            let rcv = if cfg.so_rcvbuf > 0 { cfg.so_rcvbuf } else { def_rcv };
            let snd = if cfg.so_sndbuf > 0 { cfg.so_sndbuf } else { def_snd };
            let ws = match ws_dial(&cfg.remote_addr, &cfg.edge_ip, "/tunnel", &cfg.token, secure,
                                   Duration::from_secs(cfg.dial_timeout.max(1) as u64),
                                   cfg.nodelay, cfg.keepalive_period, rcv, snd) {
                Ok(w) => w,
                Err(e) => { logf!(ctx.logger, error, "tunnel server dialer: {}", e); return; }
            };
            if ctx.transport.is_mux() {
                ctx.pool_idle.fetch_add(1, Ordering::Relaxed);
                let raw = match ws.raw_dup() { Ok(r) => r, Err(_) => return };
                let (session, accept_rx) = SmuxSession::new(raw, smux_cfg_client(cfg), false);
                while ctx.alive.load(Ordering::Relaxed) && !session.closed.load(Ordering::Relaxed) {
                    match accept_rx.recv_timeout(Duration::from_millis(500)) {
                        Ok(mut mux_stream) => {
                            let ctx = ctx.clone();
                            thread::spawn(move || {
                                match recv_binary_string(&mut mux_stream) {
                                    Ok(remote) => client_dial_local(&ctx, Box::new(mux_stream), &remote),
                                    Err(e) => logf!(ctx.logger, error, "unable to get port from stream: {}", e),
                                }
                            });
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(_) => break,
                    }
                }
                session.close();
                ctx.pool_idle.fetch_sub(1, Ordering::Relaxed);
            } else {
                ctx.pool_idle.fetch_add(1, Ordering::Relaxed);
                loop {
                    match ws.read_message() {
                        Ok((_, msg)) => {
                            if msg == [SG_PING] { continue; }
                            ctx.pool_idle.fetch_sub(1, Ordering::Relaxed);
                            let remote = String::from_utf8_lossy(&msg).into_owned();
                            client_dial_local(ctx, Box::new(ws), &remote);
                            return;
                        }
                        Err(e) => {
                            ctx.pool_idle.fetch_sub(1, Ordering::Relaxed);
                            logf!(ctx.logger, debug, "unable to get port from websocket connection: {}", e);
                            return;
                        }
                    }
                }
            }
        }
        Transport::Udp => {
            let addrs = match resolve_host_port(&cfg.remote_addr) { Ok(a) => a, Err(e) => {
                logf!(ctx.logger, error, "failed to resolve tunnel address: {}", e); return; } };
            let socket = match UdpSocket::bind(if addrs[0].is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }) {
                Ok(s) => s, Err(e) => { logf!(ctx.logger, error, "failed to connect to server: {}", e); return; }
            };
            if socket.connect(addrs[0]).is_err() { return; }
            if socket.send(cfg.token.as_bytes()).is_err() { return; }
            ctx.pool_idle.fetch_add(1, Ordering::Relaxed);
            let mut buf = vec![0u8; 47];
            let remote = loop {
                match socket.recv(&mut buf) {
                    Ok(n) => {
                        if n == 1 && buf[0] == SG_PING { continue; }
                        break String::from_utf8_lossy(&buf[..n]).into_owned();
                    }
                    Err(e) => {
                        ctx.pool_idle.fetch_sub(1, Ordering::Relaxed);
                        logf!(ctx.logger, error, "failed to receive response from server: {}", e);
                        return;
                    }
                }
            };
            ctx.pool_idle.fetch_sub(1, Ordering::Relaxed);
            let (port, target) = match resolve_remote_addr(&remote) {
                Ok(v) => v,
                Err(e) => { logf!(ctx.logger, error, "failed to find remote address: {}", e); return; }
            };
            // dial local UDP target and copy datagrams, 60s idle
            let target_addrs = match resolve_host_port(&target) { Ok(a) => a, Err(_) => return };
            let local = match UdpSocket::bind(if target_addrs[0].is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }) {
                Ok(s) => Arc::new(s), Err(_) => return,
            };
            if local.connect(target_addrs[0]).is_err() { return; }
            let tunnel = Arc::new(socket);
            let _ = tunnel.set_read_timeout(Some(Duration::from_secs(60)));
            let _ = local.set_read_timeout(Some(Duration::from_secs(60)));
            let (t2, l2, u2) = (tunnel.clone(), local.clone(), ctx.usage.clone());
            let th = thread::spawn(move || {
                let mut b = vec![0u8; 16 * 1024];
                loop {
                    match t2.recv(&mut b) {
                        Ok(n) => { let _ = l2.send(&b[..n]); u2.add(port, n as u64); }
                        Err(_) => break,
                    }
                }
            });
            let mut b = vec![0u8; 16 * 1024];
            loop {
                match local.recv(&mut b) {
                    Ok(n) => { if tunnel.send(&b[..n]).is_err() { break; } ctx.usage.add(port, n as u64); }
                    Err(_) => break,
                }
            }
            let _ = th.join();
        }
        Transport::UdpMux => unreachable!(),
    }
}

fn client_dial_local(ctx: &Arc<ClientCtx>, tunnel: Box<dyn Duplex>, remote: &str) {
    let (port, target) = match resolve_remote_addr(remote) {
        Ok(v) => v,
        Err(e) => {
            logf!(ctx.logger, info, "failed to resolve remote port: {}", e);
            tunnel.shutdown_both();
            return;
        }
    };
    match dial_tcp(&target, Duration::from_secs(ctx.cfg.dial_timeout.max(1) as u64)) {
        Ok(local) => {
            tune_tcp_stream(&local, true, ctx.cfg.keepalive_period, 0, 0, ctx.cfg.mss);
            logf!(ctx.logger, debug, "connected to local address {} successfully", target);
            splice(tunnel, Box::new(local), &ctx.usage, port, None);
        }
        Err(e) => {
            logf!(ctx.logger, error, "local dialer: {}", e);
            tunnel.shutdown_both();
        }
    }
}

fn spawn_pool_dialer(ctx: &Arc<ClientCtx>) {
    let ctx = ctx.clone();
    thread::spawn(move || client_dial_tunnel(&ctx));
}

fn client_once(ctx: &Arc<ClientCtx>) {
    let cfg = &ctx.cfg;
    // --- control channel
    let control: Arc<Control> = if ctx.transport.is_ws() {
        ctx.logger.info("attempting to establish a new control channel connection...".into());
        match ws_dial(&cfg.remote_addr, &cfg.edge_ip, "/channel", &cfg.token, ctx.transport.is_secure(),
                      Duration::from_secs(cfg.dial_timeout.max(1) as u64), true, cfg.keepalive_period, 0, 0) {
            Ok(ws) => {
                ctx.logger.info("control channel established successfully".into());
                Arc::new(Control::Ws(ws))
            }
            Err(e) => {
                logf!(ctx.logger, error, "channel dialer: {}", e);
                thread::sleep(Duration::from_secs(cfg.retry_interval.max(1) as u64));
                return;
            }
        }
    } else {
        ctx.logger.info("attempting to establish a new control channel connection...".into());
        let stream = match dial_tcp(&cfg.remote_addr, Duration::from_secs(cfg.dial_timeout.max(1) as u64)) {
            Ok(s) => s,
            Err(e) => {
                logf!(ctx.logger, error, "channel dialer: {}", e);
                thread::sleep(Duration::from_secs(cfg.retry_interval.max(1) as u64));
                return;
            }
        };
        tune_tcp_stream(&stream, true, cfg.keepalive_period, 0, 0, 0);
        let mut w = match stream.try_clone() { Ok(w) => w, Err(_) => return };
        if send_transport_string(&mut w, &cfg.token, SG_CHAN).is_err() { return; }
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let mut r = match stream.try_clone() { Ok(r) => r, Err(_) => return };
        match recv_transport_string(&mut r) {
            Ok((msg, _)) if msg == cfg.token => {
                let _ = stream.set_read_timeout(None);
                ctx.logger.info("control channel established successfully".into());
                Arc::new(Control::Raw(Box::new(stream)))
            }
            Ok((_msg, _)) => {
                // Never log the expected or received token value.
                logf!(ctx.logger, error, "invalid token received from server (check that both sides use the same strong token). Retrying...");
                thread::sleep(Duration::from_secs(cfg.retry_interval.max(1) as u64));
                return;
            }
            Err(e) => {
                logf!(ctx.logger, error, "failed to receive control channel response: {}", e);
                thread::sleep(Duration::from_secs(cfg.retry_interval.max(1) as u64));
                return;
            }
        }
    };
    ctx.usage.set_status(&format!("Connected ({})", ctx.transport.name().to_uppercase()));

    // initial pool + dynamic pool maintainer (original poolMaintainer)
    for _ in 0..cfg.connection_pool.max(1) { spawn_pool_dialer(ctx); }
    {
        let ctx = ctx.clone();
        thread::spawn(move || {
            let (a, b, x, y): (i64, i64, i64, f64) = if ctx.cfg.aggressive_pool {
                ctx.logger.info("aggressive pool management enabled".into());
                (1, 2, 0, 0.75)
            } else { (4, 5, 3, 4.0) };
            let mut new_pool_size = ctx.cfg.connection_pool;
            let mut pool_sum: i64 = 0;
            let mut secs = 0;
            loop {
                thread::sleep(Duration::from_secs(1));
                if !ctx.alive.load(Ordering::Relaxed) || SHUTDOWN.load(Ordering::Relaxed) { return; }
                pool_sum += ctx.pool_idle.load(Ordering::Relaxed);
                secs += 1;
                if secs >= 10 {
                    secs = 0;
                    let load = (ctx.load_count.swap(0, Ordering::Relaxed) + 9) / 10;
                    let pool_avg = (pool_sum + 9) / 10;
                    pool_sum = 0;
                    if load + a > pool_avg * b {
                        logf!(ctx.logger, debug, "increasing pool size: {} -> {}", new_pool_size, new_pool_size + 1);
                        new_pool_size += 1;
                        spawn_pool_dialer(&ctx);
                    } else if (load + x) as f64 <= pool_avg as f64 * y && new_pool_size > ctx.cfg.connection_pool {
                        new_pool_size -= 1;
                        *ctx.shrink_tokens.lock().unwrap() += 1;
                    }
                }
            }
        });
    }

    // control loop
    loop {
        if SHUTDOWN.load(Ordering::Relaxed) {
            let _ = control.send_byte(SG_CLOSED);
            break;
        }
        match control.recv_byte() {
            Ok(SG_CHAN) => {
                ctx.load_count.fetch_add(1, Ordering::Relaxed);
                let mut shrink = ctx.shrink_tokens.lock().unwrap();
                if *shrink > 0 {
                    *shrink -= 1;
                } else {
                    drop(shrink);
                    spawn_pool_dialer(ctx);
                }
            }
            Ok(SG_HB) => {
                ctx.logger.debug("heartbeat signal received successfully".into());
                if ctx.transport.is_ws() {
                    if control.send_byte(SG_HB).is_err() { break; }
                }
            }
            Ok(SG_RTT) => {
                if control.send_byte(SG_RTT).is_err() { break; }
            }
            Ok(SG_CLOSED) => {
                ctx.logger.warn("control channel has been closed by the server".into());
                break;
            }
            Ok(other) => {
                logf!(ctx.logger, error, "unexpected response from channel: {}", other);
                break;
            }
            Err(e) => {
                if !SHUTDOWN.load(Ordering::Relaxed) {
                    logf!(ctx.logger, error, "failed to read from control channel. {}", e);
                }
                break;
            }
        }
    }
    control.close();
}

fn client_udpmux(ctx: &Arc<ClientCtx>) {
    let cfg = &ctx.cfg;
    let addrs = match resolve_host_port(&cfg.remote_addr) {
        Ok(a) => a,
        Err(e) => { logf!(ctx.logger, error, "failed to resolve tunnel address: {}", e); return; }
    };
    ctx.logger.info("attempting to establish udpmux session(s)...".into());
    let mut sessions = Vec::new();
    for _ in 0..cfg.connection_pool.max(1) {
        let socket = match UdpSocket::bind(if addrs[0].is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }) {
            Ok(s) => Arc::new(s),
            Err(e) => { logf!(ctx.logger, error, "udpmux socket: {}", e); continue; }
        };
        let _ = socket.set_read_timeout(Some(Duration::from_millis(500)));
        sys::set_int(socket.as_raw_fd(), sys::SOL_SOCKET, sys::SO_RCVBUF, 4 * 1024 * 1024);
        sys::set_int(socket.as_raw_fd(), sys::SOL_SOCKET, sys::SO_SNDBUF, 4 * 1024 * 1024);
        let (session, accept_rx, udp_accept_rx) = udpmux::Session::new(
            socket.clone(), Some(addrs[0]), cfg.token.clone(), false, ctx.logger.clone());
        // recv loop
        {
            let session = session.clone();
            let alive = ctx.alive.clone();
            thread::spawn(move || {
                let mut buf = vec![0u8; 65536];
                while alive.load(Ordering::Relaxed) && !SHUTDOWN.load(Ordering::Relaxed) {
                    match socket.recv_from(&mut buf) {
                        Ok((n, from)) => {
                            if let Some(pkt) = udpmux::decode(&buf[..n]) {
                                session.handle_packet(pkt, from);
                            }
                        }
                        Err(_) => continue,
                    }
                }
            });
        }
        // HELLO + ping / re-HELLO
        {
            let session = session.clone();
            let alive = ctx.alive.clone();
            let token = cfg.token.clone();
            let interval = cfg.keepalive_period.clamp(1, 40) as u64;
            thread::spawn(move || {
                let mut last_ping = Instant::now() - Duration::from_secs(interval);
                while alive.load(Ordering::Relaxed) && !SHUTDOWN.load(Ordering::Relaxed) {
                    if !session.established.load(Ordering::Relaxed) {
                        session.send_packet(udpmux::T_HELLO, 0, 0, 0, token.as_bytes());
                        thread::sleep(Duration::from_millis(500));
                        continue;
                    }
                    if session.last_recv.lock().unwrap().elapsed() > Duration::from_secs(interval * 3) {
                        session.established.store(false, Ordering::SeqCst);
                        continue;
                    }
                    if last_ping.elapsed() >= Duration::from_secs(interval) {
                        last_ping = Instant::now();
                        session.send_packet(udpmux::T_PING, 0, 0, 0, &[]);
                    }
                    thread::sleep(Duration::from_millis(200));
                }
            });
        }
        // accept TCP streams
        {
            let ctx = ctx.clone();
            thread::spawn(move || {
                while let Ok(stream) = accept_rx.recv() {
                    let target = stream.state.target.clone();
                    let ctx = ctx.clone();
                    thread::spawn(move || client_dial_local(&ctx, Box::new(stream), &target));
                }
            });
        }
        // accept UDP flows
        {
            let ctx = ctx.clone();
            let session = session.clone();
            thread::spawn(move || {
                while let Ok((fid, target, rx)) = udp_accept_rx.recv() {
                    let ctx = ctx.clone();
                    let session = session.clone();
                    thread::spawn(move || {
                        let (port, resolved) = match resolve_remote_addr(&target) {
                            Ok(v) => v, Err(_) => return,
                        };
                        let addrs = match resolve_host_port(&resolved) { Ok(a) => a, Err(_) => return };
                        let local = match UdpSocket::bind(if addrs[0].is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }) {
                            Ok(s) => Arc::new(s), Err(_) => return,
                        };
                        if local.connect(addrs[0]).is_err() { return; }
                        let _ = local.set_read_timeout(Some(Duration::from_secs(60)));
                        let local2 = local.clone();
                        let session2 = session.clone();
                        let usage = ctx.usage.clone();
                        let t = thread::spawn(move || {
                            let mut b = vec![0u8; 16 * 1024];
                            loop {
                                match local2.recv(&mut b) {
                                    Ok(n) => { session2.send_udp_data(fid, &b[..n]); usage.add(port, n as u64); }
                                    Err(_) => break,
                                }
                            }
                        });
                        loop {
                            match rx.recv_timeout(Duration::from_secs(60)) {
                                Ok(payload) => { let _ = local.send(&payload); ctx.usage.add(port, payload.len() as u64); }
                                Err(_) => break,
                            }
                        }
                        session.send_packet(udpmux::T_UDP_CLOSE, fid, 0, 0, &[]);
                        let _ = t.join();
                    });
                }
            });
        }
        sessions.push(session);
    }
    // wait until established, then run until shutdown
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if sessions.iter().any(|s| s.established.load(Ordering::Relaxed)) { break; }
        if SHUTDOWN.load(Ordering::Relaxed) { return; }
        thread::sleep(Duration::from_millis(100));
    }
    if sessions.iter().any(|s| s.established.load(Ordering::Relaxed)) {
        ctx.logger.info("udpmux session established successfully".into());
        ctx.usage.set_status("Connected (UDPMUX)");
    } else {
        ctx.logger.error("udpmux: no HELLO_ACK from server (check token / server transport)".into());
    }
    while !SHUTDOWN.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(500));
    }
    for s in sessions { s.closed.store(true, Ordering::SeqCst); }
}

// ---------------------------------------------------------------- token + config link (Rust-version additions)
fn gen_token(len: usize) -> Result<String, String> {
    if !(MIN_TOKEN_LEN..=256).contains(&len) {
        return Err(format!("token length must be between {} and 256", MIN_TOKEN_LEN));
    }
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut f = fs::File::open("/dev/urandom")
        .map_err(|e| format!("cannot open /dev/urandom for secure token generation: {}", e))?;
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 64];
    while out.len() < len {
        f.read_exact(&mut buf).map_err(|e| format!("read /dev/urandom: {}", e))?;
        for &b in &buf {
            // rejection sampling: 248 = 4*62, avoids modulo bias
            if b < 248 && out.len() < len {
                out.push(ALPHABET[(b % 62) as usize] as char);
            }
        }
    }
    Ok(out)
}

fn b64url_encode(data: &[u8]) -> String {
    base64(data).replace('+', "-").replace('/', "_").trim_end_matches('=').to_string()
}
fn b64url_decode(s: &str) -> Result<Vec<u8>, String> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'-' | b'+' => Some(62),
            b'_' | b'/' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.is_empty() { return Err("empty base64 payload".into()); }
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        if chunk.len() == 1 { return Err("invalid base64 length".into()); }
        let mut v = [0u8; 4];
        for (i, &c) in chunk.iter().enumerate() {
            if c == b'=' { v[i] = 0; }
            else { v[i] = val(c).ok_or_else(|| format!("invalid base64 character {:?}", c as char))?; }
        }
        out.push((v[0] << 2) | (v[1] >> 4));
        if chunk.len() > 2 && chunk[2] != b'=' { out.push(((v[1] & 15) << 4) | (v[2] >> 2)); }
        if chunk.len() > 3 && chunk[3] != b'=' { out.push(((v[2] & 3) << 6) | v[3]); }
    }
    Ok(out)
}

// Split "host:port" (host may be a domain, IPv4, or [IPv6]).
fn split_host_port(addr: &str) -> Result<(String, u16), String> {
    let addr = addr.trim();
    let (host, port_s) = addr.rsplit_once(':')
        .ok_or_else(|| format!("address {:?} must be host:port", addr))?;
    let host = host.trim().trim_start_matches('[').trim_end_matches(']').to_string();
    if host.is_empty() { return Err(format!("address {:?} has an empty host", addr)); }
    let port: i64 = port_s.trim().parse()
        .map_err(|_| format!("address {:?} has an invalid port", addr))?;
    if !valid_port(port) { return Err(format!("address {:?} port out of range", addr)); }
    Ok((host, port as u16))
}
fn join_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') { format!("[{}]:{}", host, port) }
    else { format!("{}:{}", host, port) }
}

#[derive(Clone, Debug, Default)]
#[allow(dead_code)] // heartbeat/channel_size/mux_con/ports are carried for info/future use
struct LinkData {
    addr: String,
    transport: String,
    token: String,
    accept_udp: bool,
    nodelay: bool,
    keepalive_period: i64,
    heartbeat: i64,
    channel_size: i64,
    mux_con: i64,
    mux_version: i64,
    mux_framesize: i64,
    mux_recievebuffer: i64,
    mux_streambuffer: i64,
    connection_pool: i64,
    ports: Vec<String>,
}

fn export_link(cfg: &ServerConfig, public_addr: &str) -> Result<String, String> {
    validate_token(&cfg.token, "server")?;
    let (host, port) = split_host_port(public_addr)?;
    if Transport::parse(&cfg.transport).is_none() {
        return Err(format!("invalid server transport {:?}", cfg.transport));
    }
    // Payload: one key=b64url(value) per line. Encoding only, NOT
    // encryption: the link contains the token and must be treated
    // like a password.
    let mut lines: Vec<String> = Vec::new();
    let mut put = |k: &str, v: &str| lines.push(format!("{}={}", k, b64url_encode(v.as_bytes())));
    put("v", "1");
    put("addr", &join_host_port(&host, port));
    put("transport", &cfg.transport);
    put("token", &cfg.token);
    put("accept_udp", if cfg.accept_udp { "true" } else { "false" });
    put("nodelay", if cfg.nodelay { "true" } else { "false" });
    put("keepalive_period", &cfg.keepalive_period.to_string());
    put("heartbeat", &cfg.heartbeat.to_string());
    put("channel_size", &cfg.channel_size.to_string());
    put("mux_con", &cfg.mux_con.to_string());
    put("mux_version", &cfg.mux_version.to_string());
    put("mux_framesize", &cfg.mux_framesize.to_string());
    put("mux_recievebuffer", &cfg.mux_recievebuffer.to_string());
    put("mux_streambuffer", &cfg.mux_streambuffer.to_string());
    put("connection_pool", "8");
    put("ports", &cfg.ports.join("\n"));
    Ok(format!("backhaul://{}", b64url_encode(lines.join("\n").as_bytes())))
}

fn parse_link(link: &str) -> Result<LinkData, String> {
    let payload = link.trim().strip_prefix("backhaul://")
        .ok_or_else(|| "invalid link: must start with backhaul://".to_string())?;
    let raw = b64url_decode(payload).map_err(|e| format!("invalid link: {}", e))?;
    let text = String::from_utf8(raw).map_err(|_| "invalid link: payload is not UTF-8".to_string())?;
    let mut map: HashMap<String, String> = HashMap::new();
    for line in text.lines() {
        if line.is_empty() { continue; }
        let (k, v) = line.split_once('=')
            .ok_or_else(|| "invalid link: malformed payload line".to_string())?;
        let decoded = b64url_decode(v).map_err(|e| format!("invalid link field {}: {}", k, e))?;
        map.insert(k.to_string(),
                   String::from_utf8(decoded).map_err(|_| format!("invalid link field {}", k))?);
    }
    match map.get("v").map(|s| s.as_str()) {
        Some("1") => {}
        Some(other) => return Err(format!("unsupported link version {:?} (this build supports version 1)", other)),
        None => return Err("invalid link: missing version".into()),
    }
    let get = |k: &str| map.get(k).cloned().unwrap_or_default();
    let geti = |k: &str, dflt: i64| get(k).parse::<i64>().unwrap_or(dflt);
    let mut d = LinkData {
        addr: get("addr"),
        transport: get("transport").to_ascii_lowercase(),
        token: get("token"),
        accept_udp: get("accept_udp") == "true",
        nodelay: get("nodelay") == "true",
        keepalive_period: geti("keepalive_period", 75),
        heartbeat: geti("heartbeat", 40),
        channel_size: geti("channel_size", 2048),
        mux_con: geti("mux_con", 8),
        mux_version: geti("mux_version", 1),
        mux_framesize: geti("mux_framesize", 32768),
        mux_recievebuffer: geti("mux_recievebuffer", 4194304),
        mux_streambuffer: geti("mux_streambuffer", 65536),
        connection_pool: geti("connection_pool", 8),
        ports: get("ports").lines().map(|s| s.to_string()).filter(|s| !s.is_empty()).collect(),
    };
    if d.addr.is_empty() { return Err("invalid link: missing server address".into()); }
    split_host_port(&d.addr).map_err(|e| format!("invalid link: {}", e))?;
    if Transport::parse(&d.transport).is_none() {
        return Err(format!("invalid link: unknown transport {:?}", d.transport));
    }
    validate_token(&d.token, "link").map_err(|e| format!("invalid link: {}", e))?;
    if d.connection_pool < 1 { d.connection_pool = 8; }
    Ok(d)
}

fn client_cfg_from_link(d: &LinkData) -> ClientConfig {
    let mut cfg = ClientConfig {
        remote_addr: d.addr.clone(),
        transport: d.transport.clone(),
        token: d.token.clone(),
        connection_pool: d.connection_pool,
        retry_interval: 3,
        nodelay: d.nodelay,
        nodelay_set: true,
        keepalive_period: d.keepalive_period,
        log_level: "info".into(),
        mux_version: d.mux_version,
        mux_framesize: d.mux_framesize,
        mux_recievebuffer: d.mux_recievebuffer,
        mux_streambuffer: d.mux_streambuffer,
        dial_timeout: 10,
        skip_optz: true,
        accept_udp: d.accept_udp,
        ..Default::default()
    };
    let mut wrap = Config { server: ServerConfig::default(), client: cfg.clone() };
    apply_defaults(&mut wrap);
    cfg = wrap.client;
    cfg
}

fn toml_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}
fn client_config_toml(d: &LinkData, transport_override: Option<&str>, addr_override: Option<&str>) -> String {
    let cfg = client_cfg_from_link(d);
    format!(
"# Backhaul client config imported from a backhaul:// link.\n\
# NOTE: this file contains the tunnel token; keep it private.\n\
[client]\n\
remote_addr = \"{}\"\n\
transport = \"{}\"\n\
token = \"{}\"\n\
connection_pool = {}\n\
aggressive_pool = false\n\
keepalive_period = {}\n\
nodelay = {}\n\
retry_interval = {}\n\
dial_timeout = {}\n\
mux_version = {}\n\
mux_framesize = {}\n\
mux_recievebuffer = {}\n\
mux_streambuffer = {}\n\
accept_udp = {}\n\
sniffer = false\n\
web_port = 0\n\
log_level = \"info\"\n\
skip_optz = true\n",
        toml_escape(addr_override.unwrap_or(&cfg.remote_addr)),
        toml_escape(transport_override.unwrap_or(&cfg.transport)),
        toml_escape(&cfg.token),
        cfg.connection_pool, cfg.keepalive_period, cfg.nodelay,
        cfg.retry_interval, cfg.dial_timeout, cfg.mux_version,
        cfg.mux_framesize, cfg.mux_recievebuffer, cfg.mux_streambuffer,
        cfg.accept_udp)
}


// ---------------------------------------------------------------- helpers (menu firewall / system)
// Shared helpers: tool lookup, root check, command runner, port-range
// consolidation (menu firewall opening uses these).
fn which_tool(name: &str) -> Option<String> {
    if let Ok(path) = std::env::var("PATH") {
        for dir in path.split(':') {
            let p = format!("{}/{}", dir, name);
            if fs::metadata(&p).map(|m| m.is_file()).unwrap_or(false) { return Some(p); }
        }
    }
    for dir in ["/usr/sbin", "/sbin", "/usr/bin", "/bin"] {
        let p = format!("{}/{}", dir, name);
        if fs::metadata(&p).map(|m| m.is_file()).unwrap_or(false) { return Some(p); }
    }
    None
}
fn is_root() -> bool {
    unsafe { extern "C" { fn geteuid() -> u32; } geteuid() == 0 }
}
fn run_cmd(cmd: &[String]) -> (bool, String) {
    match std::process::Command::new(&cmd[0]).args(&cmd[1..]).output() {
        Ok(o) => {
            let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
            s.push_str(&String::from_utf8_lossy(&o.stderr));
            (o.status.success(), s.trim().to_string())
        }
        Err(e) => (false, e.to_string()),
    }
}
fn consolidate_ranges(mut ports: Vec<u16>) -> Vec<(u16, u16)> {
    ports.sort_unstable();
    ports.dedup();
    let mut out: Vec<(u16, u16)> = Vec::new();
    for p in ports {
        match out.last_mut() {
            Some((_, end)) if *end + 1 == p => *end = p,
            _ => out.push((p, p)),
        }
    }
    out
}

fn temp_dir_unique(tag: &str) -> Result<std::path::PathBuf, String> {
    let dir = std::env::temp_dir().join(format!("backhaul-{}-{}-{}", tag, std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos()));
    // Exclusive create with 0700: never reuse a pre-existing
    // (possibly attacker-planted, world-readable) directory.
    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    builder.create(&dir).map_err(|e| format!("create temp dir: {}", e))?;
    Ok(dir)
}

// ---------------------------------------------------------------- main
const VERSION: &str = "v0.10.4";

fn print_help(prog: &str) {
    println!("Backhaul {} (Rust reimplementation of Musixal/Backhaul, plus udpmux)

Usage:
  {p}                                  open the interactive menu (asks Iran or Kharej first)
  {p} -c /path/to/config.toml          run server or client from config
  {p} -gen-token [length]              print a random token (default 48 chars)
  {p} -c server.toml -export-link -public-addr <ip-or-domain:port>
                                        print a backhaul:// config link
  {p} -link \"backhaul://...\"          run client directly from a link
  {p} -import-link \"backhaul://...\" -o config-client.toml
                                        write client config from a link

Options:
  -c <path>              config file (TOML)
  -gen-token [len]       generate random token to copy into configs
  -export-link           with -c server config: print config link and exit
  -public-addr <a:p>     public IP/domain:port of the server (for -export-link;
                         you enter this yourself; prompted if omitted on a TTY)
  -link <link>           run client from link
  -import-link <link>    write client config from link (needs -o, -force to overwrite)
  -o <path>              output config path for -import-link
  -force                 overwrite output file if it exists
  -v                     print version
  -h                     print this help

SECURITY: a backhaul:// link contains the tunnel token. It is encoded,
not encrypted - treat it like a password and never share it publicly.",
        VERSION, p = prog);
}

fn is_tty_stdin() -> bool {
    unsafe { extern "C" { fn isatty(fd: i32) -> i32; } isatty(0) == 1 }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let prog = args.first().cloned().unwrap_or_else(|| "backhaul".into());
    // No arguments: interactive English menu on a TTY (or when
    // forced for tests); otherwise print help so scripts don't hang.
    if args.len() == 1 {
        let forced = std::env::var("BACKHAUL_MENU_FORCE").map(|v| v == "1").unwrap_or(false);
        if forced || is_tty_stdin() {
            menu::run_menu();
            return;
        }
        print_help(&prog);
        return;
    }
    let mut config_path = String::new();
    let mut gen_token_len: Option<usize> = None;
    let mut export_link_flag = false;
    let mut public_addr = String::new();
    let mut link = String::new();
    let mut import_link = String::new();
    let mut output_path = String::new();
    let mut force = false;

    // normalize -flag=value / --flag value forms
    let mut flat: Vec<String> = Vec::new();
    for a in &args[1..] {
        if let Some(eq) = a.find('=') {
            if a.starts_with('-') && eq > 1 {
                flat.push(a[..eq].to_string());
                flat.push(a[eq + 1..].to_string());
                continue;
            }
        }
        flat.push(a.clone());
    }
    let mut i = 0;
    let next_val = |flat: &Vec<String>, i: &mut usize, flag: &str| -> String {
        *i += 1;
        if *i >= flat.len() {
            eprintln!("error: {} needs a value", flag);
            std::process::exit(2);
        }
        flat[*i].clone()
    };
    while i < flat.len() {
        match flat[i].as_str() {
            "-c" | "--config" => config_path = next_val(&flat, &mut i, "-c"),
            "-v" | "--version" | "version" => {
                println!("{} (Rust reimplementation)", VERSION);
                return;
            }
            "-h" | "--help" | "help" => { print_help(&prog); return; }
            "-gen-token" | "--gen-token" | "gen-token" => {
                // optional numeric length as next argument
                if i + 1 < flat.len() {
                    if let Ok(n) = flat[i + 1].parse::<usize>() {
                        gen_token_len = Some(n);
                        i += 1;
                    } else {
                        gen_token_len = Some(48);
                    }
                } else {
                    gen_token_len = Some(48);
                }
            }
            "-token-length" | "--token-length" => {
                let v = next_val(&flat, &mut i, "-token-length");
                gen_token_len = Some(v.parse().unwrap_or_else(|_| {
                    eprintln!("error: invalid token length {:?}", v);
                    std::process::exit(2);
                }));
            }
            "-export-link" | "--export-link" => export_link_flag = true,
            "-public-addr" | "--public-addr" => public_addr = next_val(&flat, &mut i, "-public-addr"),
            "-link" | "--link" => link = next_val(&flat, &mut i, "-link"),
            "-import-link" | "--import-link" => import_link = next_val(&flat, &mut i, "-import-link"),
            "-o" | "--output" => output_path = next_val(&flat, &mut i, "-o"),
            "-force" | "--force" => force = true,
            other => {
                eprintln!("unknown argument: {}", other);
                eprintln!("Run {} -h for usage", prog);
                std::process::exit(2);
            }
        }
        i += 1;
    }

    unsafe {
        sys::signal(2 /* SIGINT */, on_signal as *const () as usize);
        sys::signal(15 /* SIGTERM */, on_signal as *const () as usize);
        sys::signal(13 /* SIGPIPE */, 1 /* SIG_IGN */);
    }

    // ---- gen-token
    if let Some(len) = gen_token_len {
        match gen_token(len) {
            Ok(t) => { println!("{}", t); return; }
            Err(e) => { eprintln!("error: {}", e); std::process::exit(1); }
        }
    }

    // ---- import-link
    if !import_link.is_empty() {
        if output_path.is_empty() {
            eprintln!("error: -import-link needs -o <config-client.toml>");
            std::process::exit(2);
        }
        let data = match parse_link(&import_link) {
            Ok(d) => d,
            Err(e) => { eprintln!("error: {}", e); std::process::exit(1); }
        };
        if std::path::Path::new(&output_path).exists() && !force {
            eprintln!("error: {} already exists (use -force to overwrite)", output_path);
            std::process::exit(1);
        }
        let text = client_config_toml(&data, None, None);
        // The imported config contains the token: 0600, and chmod a
        // pre-existing file before writing (see write_sensitive_file).
        match write_sensitive_file(Path::new(&output_path), text.as_bytes()) {
            Ok(()) => {
                println!("Wrote client config to {} (server {}, transport {})",
                         output_path, data.addr, data.transport);
                println!("Run it with: {} -c {}", prog, output_path);
                return;
            }
            Err(e) => { eprintln!("error: write {}: {}", output_path, e); std::process::exit(1); }
        }
    }

    // ---- run client directly from link
    if !link.is_empty() {
        let data = match parse_link(&link) {
            Ok(d) => d,
            Err(e) => { eprintln!("error: {}", e); std::process::exit(1); }
        };
        println!("Starting client from link: server {} transport {}", data.addr, data.transport);
        run_client(client_cfg_from_link(&data));
        println!("shutting down...");
        return;
    }

    if config_path.is_empty() {
        eprintln!("Usage: {} -c /path/to/config.toml   ({} -h for all options)", prog, prog);
        std::process::exit(2);
    }
    let mut cfg = match load_config(&config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("failed to load configuration: {}", e);
            std::process::exit(1);
        }
    };
    apply_defaults(&mut cfg);
    // The config contains the token: tighten a pre-existing
    // world-readable config to 0600 (best effort; e.g. a read-only
    // filesystem or a config owned by another user must not stop
    // the tunnel by itself).
    let _ = restrict_file_permissions(Path::new(&config_path));

    // ---- export-link
    if export_link_flag {
        if cfg.server.bind_addr.is_empty() || cfg.server.transport.is_empty() {
            eprintln!("error: -export-link needs a server config with bind_addr and transport");
            std::process::exit(1);
        }
        let bind_port = split_host_port(&cfg.server.bind_addr).map(|(_, p)| p).unwrap_or(3080);
        if public_addr.is_empty() {
            let bind_host = split_host_port(&cfg.server.bind_addr).map(|(h, _)| h).unwrap_or_default();
            if !bind_host.is_empty() && bind_host != "0.0.0.0" && bind_host != "::" {
                public_addr = cfg.server.bind_addr.clone();
            } else if is_tty_stdin() {
                eprint!("Enter the server public IP or domain (with port, e.g. example.com:{}): ", bind_port);
                let _ = io::stderr().flush();
                let mut line = String::new();
                if io::stdin().read_line(&mut line).is_ok() {
                    public_addr = line.trim().to_string();
                }
            }
            if public_addr.is_empty() {
                eprintln!("error: -export-link needs -public-addr <your-ip-or-domain:port>");
                eprintln!("       (the server cannot know its public address by itself)");
                std::process::exit(2);
            }
        }
        // allow bare host without port -> append bind port
        if split_host_port(&public_addr).is_err() && !public_addr.contains(':') {
            public_addr = join_host_port(&public_addr, bind_port);
        }
        match export_link(&cfg.server, &public_addr) {
            Ok(l) => {
                eprintln!("WARNING: this link contains the tunnel token. Treat it like a password;");
                eprintln!("         anyone with the link can connect. It is encoded, not encrypted.");
                println!("{}", l);
                return;
            }
            Err(e) => { eprintln!("error: {}", e); std::process::exit(1); }
        }
    }

    // Fail closed on a weak token for the side that will run
    // (run_server/run_client check again as defense in depth).
    let token_check = if !cfg.server.bind_addr.is_empty() {
        validate_token(&cfg.server.token, "server")
    } else if !cfg.client.remote_addr.is_empty() {
        validate_token(&cfg.client.token, "client")
    } else {
        Ok(())
    };
    if let Err(e) = token_check {
        eprintln!("error: {}", e);
        std::process::exit(1);
    }

    // ---- normal run with hot reload
    {
        let path = config_path.clone();
        thread::spawn(move || {
            let mut last = fs::metadata(&path).and_then(|m| m.modified()).ok();
            loop {
                thread::sleep(Duration::from_secs(2));
                if SHUTDOWN.load(Ordering::Relaxed) { return; }
                let cur = fs::metadata(&path).and_then(|m| m.modified()).ok();
                if cur.is_some() && last.is_some() && cur != last {
                    println!("Config file changed, reloading application");
                    let exe = std::env::current_exe().unwrap_or_else(|_| args0());
                    use std::os::unix::process::CommandExt;
                    let err = std::process::Command::new(&exe)
                        .args(["-c", &path])
                        .exec();
                    eprintln!("hot reload exec failed: {}", err);
                    last = cur;
                }
            }
        });
    }
    if !cfg.server.bind_addr.is_empty() {
        if cfg.server.transport.is_empty() {
            eprintln!("server transport is mandatory (tcp, tcpmux, ws, wss, wsmux, wssmux, udp, udpmux)");
            std::process::exit(1);
        }
        run_server(cfg.server);
    } else if !cfg.client.remote_addr.is_empty() {
        if cfg.client.transport.is_empty() {
            eprintln!("client transport is mandatory (tcp, tcpmux, ws, wss, wsmux, wssmux, udp, udpmux)");
            std::process::exit(1);
        }
        run_client(cfg.client);
    } else {
        eprintln!("neither server nor client configuration is properly set.");
        std::process::exit(1);
    }
    println!("shutting down...");
}
fn args0() -> std::path::PathBuf {
    std::env::args().next().map(std::path::PathBuf::from).unwrap_or_else(|| "backhaul".into())
}
