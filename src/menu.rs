// Interactive English TUI menu (v0.10.0: role-first Iran/Kharej, all parameters).
// Zero external crates. Opened by running `backhaul` with no
// arguments on a TTY (or BACKHAUL_MENU_FORCE=1, used by tests).
// All existing CLI flags keep working unchanged.
//
// Managed tunnels live in /etc/backhaul (root) or
// ~/.config/backhaul (non-root), override with BACKHAUL_HOME.
// Each tunnel: tunnels/<name>.toml + tunnels/<name>.meta,
// a systemd unit backhaul-<name>.service (Restart=always), and a
// nohup-style fallback process when systemd is unavailable.

use crate::*;
use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

const TRANSPORT_INFO: [(&str, &str); 8] = [
    ("tcp", "simple and stable, good for most uses (also supports accept_udp)"),
    ("tcpmux", "multiple connections over one TCP connection, high speed, for heavy traffic"),
    ("ws", "WebSocket, looks like web traffic and passes through firewalls"),
    ("wss", "WebSocket with TLS (encrypted), more secure, requires a certificate"),
    ("wsmux", "WebSocket + mux, high speed and looks like web traffic"),
    ("wssmux", "wsmux with TLS, secure and fast, requires a certificate"),
    ("udp", "for gaming and VoIP, direct datagrams, low ping"),
    ("udpmux", "mux over UDP (specific to this version), for restricted networks"),
];

// ------------------------------------------------------------ paths
fn managed_dir() -> PathBuf {
    if let Ok(d) = std::env::var("BACKHAUL_HOME") {
        if !d.is_empty() { return PathBuf::from(d); }
    }
    if is_root() {
        PathBuf::from("/etc/backhaul")
    } else {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        PathBuf::from(home).join(".config/backhaul")
    }
}
fn tunnels_dir() -> PathBuf { managed_dir().join("tunnels") }
fn logs_dir() -> PathBuf { managed_dir().join("logs") }
fn certs_dir() -> PathBuf { managed_dir().join("certs") }
fn unit_dir() -> PathBuf {
    if let Ok(d) = std::env::var("BACKHAUL_SYSTEMD_DIR") {
        if !d.is_empty() { return PathBuf::from(d); }
    }
    if is_root() {
        PathBuf::from("/etc/systemd/system")
    } else {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        PathBuf::from(home).join(".config/systemd/user")
    }
}
fn ensure_dirs() -> Result<(), String> {
    for d in [managed_dir(), tunnels_dir(), logs_dir(), certs_dir()] {
        fs::create_dir_all(&d).map_err(|e| format!("creating {}: {}", d.display(), e))?;
        // Managed dirs hold tokens/keys: owner-only (0700), also
        // fixing dirs created by older versions with a looser umask.
        set_mode(&d, 0o700);
    }
    Ok(())
}

// ------------------------------------------------------------ security helpers
// Local helpers (v0.10.4 security batch): token strength and file
// permissions. Kept in menu.rs so the menu does not depend on
// main.rs internals; main.rs enforces the same token minimum when
// a config/link is loaded.
const MIN_TOKEN_LEN: usize = 16;
/// Why a token is unacceptable, or None when it is strong enough.
/// Rejects empty, the publicly known default "musix", sample
/// placeholders, anything shorter than MIN_TOKEN_LEN, and tokens
/// with whitespace/quotes (which would break the TOML config).
fn token_weak_reason(token: &str) -> Option<String> {
    let lower = token.to_ascii_lowercase();
    if token.is_empty() || lower == "musix" {
        return Some("the token is empty or the publicly known default \"musix\"".into());
    }
    if ["paste-generated-token-here", "your-token-here", "change-me",
        "changeme", "example-token", "placeholder"]
        .contains(&lower.as_str())
    {
        return Some("the token is still the sample placeholder".into());
    }
    if token.chars().count() < MIN_TOKEN_LEN {
        return Some(format!("the token is shorter than {} characters", MIN_TOKEN_LEN));
    }
    if token.contains(char::is_whitespace) || token.contains('"') {
        return Some("the token contains spaces or a quote".into());
    }
    None
}
fn token_ok(token: &str) -> bool { token_weak_reason(token).is_none() }

/// Best-effort chmod (Unix). Never chmods "/" or $HOME itself, in
/// case BACKHAUL_HOME was pointed somewhere unexpected.
fn set_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if path == Path::new("/") { return; }
        if let Ok(home) = std::env::var("HOME") {
            if !home.is_empty() && path == Path::new(&home) { return; }
        }
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}
/// Write a file that contains (or will contain) a secret: created
/// 0600, and an existing file is chmodded 0600 too (OpenOptions
/// mode only applies to newly created files).
fn write_private(path: &Path, contents: &str) -> io::Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    set_mode(path, 0o600);
    f.write_all(contents.as_bytes())
}
/// Write a non-secret file systemd must read (unit/timer): 0644.
fn write_public(path: &Path, contents: &str) -> io::Result<()> {
    fs::write(path, contents)?;
    set_mode(path, 0o644);
    Ok(())
}
/// Migration: tighten permissions on files/dirs created by older
/// versions (config/meta/log/pid/key/sample/role -> 0600, managed
/// dirs -> 0700). Unit files are not touched (0644). Called on
/// menu start and whenever tunnels are listed.
fn harden_existing_permissions() {
    for d in [managed_dir(), tunnels_dir(), logs_dir(), certs_dir()] {
        if d.is_dir() { set_mode(&d, 0o700); }
    }
    // role.txt + sample configs in the managed dir root
    if let Ok(entries) = fs::read_dir(managed_dir()) {
        for e in entries.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if p.is_file() && (name == "role.txt" || name.ends_with(".toml")) {
                set_mode(&p, 0o600);
            }
        }
    }
    // tunnels/<name>.toml + .meta (both carry the token/link)
    if let Ok(entries) = fs::read_dir(tunnels_dir()) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_file() { set_mode(&p, 0o600); }
        }
    }
    // certs: private keys 0600 (certificates themselves are public)
    if let Ok(entries) = fs::read_dir(certs_dir()) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_file() && p.extension().map(|x| x == "key").unwrap_or(false) {
                set_mode(&p, 0o600);
            }
        }
    }
    // logs + pid files
    if let Ok(entries) = fs::read_dir(logs_dir()) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_file() { set_mode(&p, 0o600); }
        }
    }
}
/// Weak-token warning for an existing tunnel, read from its config.
/// None when the token is fine or the config cannot be read (the
/// start path reports unreadable configs separately).
fn tunnel_weak_token_reason(t: &Tunnel) -> Option<String> {
    let cfg = load_config(&t.config_path().display().to_string()).ok()?;
    let token = if t.role == "server" { &cfg.server.token } else { &cfg.client.token };
    token_weak_reason(token)
}
// ------------------------------------------------------------ role (Iran/Kharej)
/// Saved role from previous run: "iran" (server) or "kharej" (client).
fn saved_role() -> Option<String> {
    let text = fs::read_to_string(managed_dir().join("role.txt")).ok()?;
    match text.trim() {
        "iran" => Some("iran".into()),
        "kharej" => Some("kharej".into()),
        _ => None,
    }
}
fn save_role(role: &str) {
    let _ = ensure_dirs();
    let _ = write_private(&managed_dir().join("role.txt"), &format!("{}\n", role));
}
fn role_label(role: &str) -> &'static str {
    if role == "iran" { "Iran" } else { "Kharej" }
}
fn role_tunnel_role(role: &str) -> &'static str {
    if role == "iran" { "server" } else { "client" }
}
/// Ask Iran/Kharej at every menu start, showing the previous choice;
/// Enter keeps it. Returns "iran"/"kharej", None on EOF/0 (exit).
fn ask_role(ui: &Ui) -> Option<String> {
    ui.banner();
    let prev = saved_role();
    ui.title("Is this server Iran or Kharej?");
    ui.note("Iran = the entry point (server); users connect to this IP");
    ui.note("Kharej = the service side (client); it connects to the Iran server");
    if let Some(prev) = &prev {
        println!("Previous choice: {}", role_label(prev));
    }
    println!("  1) Iran - server (entry point)");
    println!("  2) Kharej - client (service side)");
    println!("  0) Exit");
    loop {
        let prompt = match &prev {
            Some(prev) => format!("Enter a number (Enter = keep {}): ", role_label(prev)),
            None => "Enter a number: ".to_string(),
        };
        let ans = ui.read_line(&prompt)?;
        let a = ans.trim().to_ascii_lowercase();
        let role = match a.as_str() {
            "" => match &prev {
                Some(prev) => prev.clone(),
                None => { ui.err("Choose an option: 1 for Iran, 2 for Kharej"); continue; }
            },
            "1" | "iran" | "server" => "iran".to_string(),
            "2" | "kharej" | "client" => "kharej".to_string(),
            "0" => return None,
            _ => { ui.err("Invalid number: 1 for Iran, 2 for Kharej, 0 to exit"); continue; }
        };
        save_role(&role);
        ui.ok(&format!("This server's side: {}", role_label(&role)));
        return Some(role);
    }
}
fn load_tunnels_role(role: &str) -> Vec<Tunnel> {
    let want = role_tunnel_role(role);
    load_tunnels().into_iter().filter(|t| t.role == want).collect()
}
/// Create only this side's sample config files (never the other
/// side's), if they do not exist yet. Existing files are kept as-is.
fn ensure_role_sample_files(role: &str) {
    let _ = ensure_dirs();
    let samples: [(&str, &str); 2] = if role == "iran" {
        [("config-server.toml",
          "# Backhaul server sample config (Iran side)\n# Replace the token with your own: backhaul -gen-token\n[server]\nbind_addr = \"0.0.0.0:3080\"\ntransport = \"tcp\"\ntoken = \"paste-generated-token-here\"\nports = [\"443\", \"8080=80\"]\nweb_port = 0\nlog_level = \"info\"\n"),
         ("config-server-udpmux.toml",
          "# Backhaul server sample config (Iran side, udpmux)\n[server]\nbind_addr = \"0.0.0.0:3080\"\ntransport = \"udpmux\"\ntoken = \"paste-generated-token-here\"\nports = [\"443\", \"53/udp\"]\nweb_port = 0\nlog_level = \"info\"\n")]
    } else {
        [("config-client.toml",
          "# Backhaul client sample config (Kharej side)\n# Or skip this file and paste the server link in the menu.\n[client]\nremote_addr = \"example.com:3080\"\ntransport = \"tcp\"\ntoken = \"paste-generated-token-here\"\nconnection_pool = 8\nweb_port = 0\nlog_level = \"info\"\n"),
         ("config-client-udpmux.toml",
          "# Backhaul client sample config (Kharej side, udpmux)\n[client]\nremote_addr = \"example.com:3080\"\ntransport = \"udpmux\"\ntoken = \"paste-generated-token-here\"\nconnection_pool = 8\nweb_port = 0\nlog_level = \"info\"\n")]
    };
    for (name, text) in samples {
        let path = managed_dir().join(name);
        if !path.exists() {
            let _ = write_private(&path, text);
        } else {
            // May already contain a real token the user pasted in.
            set_mode(&path, 0o600);
        }
    }
}
fn exe_path() -> PathBuf {
    std::env::current_exe().unwrap_or_else(|_| args0())
}
fn systemd_available() -> bool {
    if std::env::var("BACKHAUL_NO_SYSTEMD").map(|v| v == "1").unwrap_or(false) {
        return false;
    }
    which_tool("systemctl").is_some() && Path::new("/run/systemd/system").exists()
}
fn systemctl_args() -> Vec<String> {
    let mut a = vec![which_tool("systemctl").unwrap_or_else(|| "systemctl".into())];
    if !is_root() && std::env::var("BACKHAUL_SYSTEMD_DIR").is_err() {
        a.push("--user".into());
    }
    a
}
fn run_quiet(cmd: &[String]) -> (bool, String) { run_cmd(cmd) }

// ------------------------------------------------------------ UI
fn stdout_is_tty() -> bool {
    unsafe { extern "C" { fn isatty(fd: i32) -> i32; } isatty(1) == 1 }
}
struct Ui { color: bool }
impl Ui {
    fn new() -> Ui {
        let no_color = std::env::var("NO_COLOR").is_ok();
        Ui { color: !no_color && stdout_is_tty() }
    }
    fn c(&self, code: &str, s: &str) -> String {
        if self.color { format!("\x1b[{}m{}\x1b[0m", code, s) } else { s.to_string() }
    }
    fn banner(&self) {
        let line = "=".repeat(54);
        println!("{}", self.c("1;36", &line));
        println!("{}", self.c("1;36", "   ____             _    _                 _ "));
        println!("{}", self.c("1;36", "  | __ )  __ _  ___| | _| |__   __ _ _   _| |"));
        println!("{}", self.c("1;36", "  |  _ \\ / _` |/ __| |/ / '_ \\ / _` | | | | |"));
        println!("{}", self.c("1;36", "  | |_) | (_| | (__|   <| | | | (_| | |_| | |"));
        println!("{}", self.c("1;36", "  |____/ \\__,_|\\___|_|\\_\\_| |_|\\__,_|\\__,_|_|"));
        println!("   Backhaul Rust {} - tunnel management menu", VERSION);
        println!("{}", self.c("1;36", &line));
    }
    fn title(&self, s: &str) {
        println!("\n{}", self.c("1;33", &format!("--- {} ---", s)));
    }
    fn err(&self, s: &str) {
        println!("{}", self.c("1;31", &format!("Error: {}", s)));
    }
    fn ok(&self, s: &str) {
        println!("{}", self.c("1;32", s));
    }
    fn note(&self, s: &str) {
        println!("{}", self.c("2", s));
    }
    /// Read one line; None on EOF (menu exits/cancels cleanly).
    fn read_line(&self, prompt: &str) -> Option<String> {
        print!("{}", prompt);
        let _ = io::stdout().flush();
        let stdin = io::stdin();
        let mut line = String::new();
        match stdin.lock().read_line(&mut line) {
            Ok(0) => None,
            Ok(_) => Some(line.trim().to_string()),
            Err(_) => None,
        }
    }
    /// Ask a question with an explanation beside it.
    /// Empty answer returns `default` when given.
    fn ask(&self, question: &str, explanation: &str, default: Option<&str>) -> Option<String> {
        if !explanation.is_empty() {
            println!("  {}", self.c("2", &format!("({})", explanation)));
        }
        let prompt = match default {
            Some(d) if !d.is_empty() => format!("{} [{}]: ", question, d),
            _ => format!("{}: ", question),
        };
        loop {
            let ans = self.read_line(&prompt)?;
            if ans.is_empty() {
                if let Some(d) = default { return Some(d.to_string()); }
                self.err("This field cannot be empty; please enter it again");
                continue;
            }
            return Some(ans);
        }
    }
    fn ask_yes_no(&self, question: &str, explanation: &str, default_yes: bool) -> Option<bool> {
        if !explanation.is_empty() {
            println!("  {}", self.c("2", &format!("({})", explanation)));
        }
        let hint = if default_yes { "yes/no [yes]" } else { "yes/no [no]" };
        loop {
            let ans = self.read_line(&format!("{} ({}): ", question, hint))?;
            let a = ans.to_ascii_lowercase();
            if a.is_empty() { return Some(default_yes); }
            if ["are", "a", "y", "yes", "bale"].contains(&a.as_str()) { return Some(true); }
            if ["kheyr", "kh", "n", "no", "na"].contains(&a.as_str()) { return Some(false); }
            self.err("Please enter only 'yes' or 'no'");
        }
    }
    /// Numbered choice with explanation per option. Returns index,
    /// or None for 0/EOF (back/cancel) when `allow_back`.
    fn choose(&self, question: &str, options: &[(&str, &str)], allow_back: bool) -> Option<usize> {
        println!("{}", question);
        for (i, (label, expl)) in options.iter().enumerate() {
            if expl.is_empty() {
                println!("  {}) {}", i + 1, label);
            } else {
                println!("  {}) {} - {}", i + 1, label, self.c("2", expl));
            }
        }
        if allow_back {
            println!("  0) Back");
        }
        loop {
            let ans = self.read_line("Enter a number: ")?;
            match ans.parse::<usize>() {
                Ok(0) if allow_back => return None,
                Ok(n) if n >= 1 && n <= options.len() => return Some(n - 1),
                _ => self.err(&format!("Enter a number between {} and {}",
                                        if allow_back { 0 } else { 1 }, options.len())),
            }
        }
    }
    fn pause(&self) {
        let _ = self.read_line("\nPress Enter to continue...");
    }
}

// ------------------------------------------------------------ tunnel records
#[derive(Clone, Debug, Default)]
struct Tunnel {
    name: String,
    role: String,       // "server" | "client"
    transport: String,
    port: u16,
    host: String,       // server: public host; client: remote host
    link: String,       // server only
    mode: String,       // "systemd" | "fallback"
    fw_cleanup: String, // serialized cleanup commands
    scheduled: String,  // "HH:MM" or empty
}
impl Tunnel {
    fn config_path(&self) -> PathBuf { tunnels_dir().join(format!("{}.toml", self.name)) }
    fn meta_path(&self) -> PathBuf { tunnels_dir().join(format!("{}.meta", self.name)) }
    fn unit_name(&self) -> String { format!("backhaul-{}.service", self.name) }
    fn timer_name(&self) -> String { format!("backhaul-{}-restart.timer", self.name) }
    fn restart_unit_name(&self) -> String { format!("backhaul-{}-restart.service", self.name) }
    fn log_path(&self) -> PathBuf { logs_dir().join(format!("{}.log", self.name)) }
    fn pid_path(&self) -> PathBuf { logs_dir().join(format!("{}.pid", self.name)) }
    fn save_meta(&self) -> Result<(), String> {
        ensure_dirs()?;
        let fields = [
            ("name", self.name.clone()), ("role", self.role.clone()),
            ("transport", self.transport.clone()), ("port", self.port.to_string()),
            ("host", self.host.clone()), ("link", self.link.clone()),
            ("mode", self.mode.clone()), ("fw_cleanup", self.fw_cleanup.clone()),
            ("scheduled", self.scheduled.clone()),
        ];
        let mut text = String::new();
        for (k, v) in fields {
            text.push_str(&format!("{}={}\n", k, b64url_encode(v.as_bytes())));
        }
        write_private(&self.meta_path(), &text).map_err(|e| format!("save meta: {}", e))
    }
}
fn load_tunnels() -> Vec<Tunnel> {
    harden_existing_permissions();
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir(tunnels_dir()) else { return out };
    for e in entries.flatten() {
        let path = e.path();
        if path.extension().map(|x| x == "meta").unwrap_or(false) {
            if let Ok(text) = fs::read_to_string(&path) {
                let mut map: HashMap<String, String> = HashMap::new();
                for line in text.lines() {
                    if let Some((k, v)) = line.split_once('=') {
                        if let Ok(raw) = b64url_decode(v) {
                            map.insert(k.to_string(), String::from_utf8_lossy(&raw).into_owned());
                        }
                    }
                }
                let get = |k: &str| map.get(k).cloned().unwrap_or_default();
                if !get("name").is_empty() {
                    out.push(Tunnel {
                        name: get("name"), role: get("role"), transport: get("transport"),
                        port: get("port").parse().unwrap_or(0), host: get("host"),
                        link: get("link"), mode: get("mode"),
                        fw_cleanup: get("fw_cleanup"), scheduled: get("scheduled"),
                    });
                }
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}
fn valid_tunnel_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 40
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        && !name.starts_with('-')
}
fn valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 { return false; }
    if host.parse::<IpAddr>().is_ok() { return true; }
    host.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
        && !host.starts_with('.') && !host.ends_with('.') && host.contains(|c: char| c.is_ascii_alphabetic())
}
fn port_free_tcp(port: u16) -> bool {
    TcpListener::bind(("0.0.0.0", port)).is_ok()
}
fn port_free_udp(port: u16) -> bool {
    UdpSocket::bind(("0.0.0.0", port)).is_ok()
}
fn tunnel_port_free(transport: &str, port: u16) -> bool {
    match transport {
        "udpmux" => port_free_udp(port),
        "udp" => port_free_tcp(port) && port_free_udp(port),
        _ => port_free_tcp(port),
    }
}

// ------------------------------------------------------------ firewall (persistent)
fn serialize_cmds(cmds: &[Vec<String>]) -> String {
    cmds.iter()
        .map(|c| c.iter().map(|a| b64url_encode(a.as_bytes())).collect::<Vec<_>>().join("."))
        .collect::<Vec<_>>().join(",")
}
fn deserialize_cmds(s: &str) -> Vec<Vec<String>> {
    if s.is_empty() { return Vec::new(); }
    s.split(',').filter_map(|c| {
        let args: Vec<String> = c.split('.').filter_map(|a| {
            b64url_decode(a).ok().map(|raw| String::from_utf8_lossy(&raw).into_owned())
        }).collect();
        if args.is_empty() { None } else { Some(args) }
    }).collect()
}
/// Open ports persistently (not auto-closed). Returns serialized
/// cleanup commands to store in meta; empty when nothing was opened.
fn fw_open_persistent(ui: &Ui, name: &str, tcp: &[u16], udp: &[u16]) -> String {
    if std::env::var("BACKHAUL_NO_FIREWALL").map(|v| v == "1").unwrap_or(false) {
        ui.note("Firewall: BACKHAUL_NO_FIREWALL=1, ports were not opened (open them manually)");
        return String::new();
    }
    let tcp_r = consolidate_ranges(tcp.to_vec());
    let udp_r = consolidate_ranges(udp.to_vec());
    let fmt = |rs: &[(u16, u16)]| rs.iter()
        .map(|&(a, b)| if a == b { a.to_string() } else { format!("{}-{}", a, b) })
        .collect::<Vec<_>>().join(", ");
    if !is_root() {
        ui.note(&format!("Firewall: you are not root; open these ports manually: TCP [{}] UDP [{}]",
                         fmt(&tcp_r), fmt(&udp_r)));
        return String::new();
    }
    let mut candidates: Vec<(&str, String)> = Vec::new();
    if let Some(bin) = which_tool("ufw") {
        let (_, out) = run_quiet(&[bin.clone(), "status".into()]);
        if out.contains("Status: active") { candidates.push(("ufw", bin)); }
    }
    if let Some(bin) = which_tool("firewall-cmd") {
        let (ok, out) = run_quiet(&[bin.clone(), "--state".into()]);
        if ok && out.contains("running") { candidates.push(("firewalld", bin)); }
    }
    if let Some(bin) = which_tool("iptables") { candidates.push(("iptables", bin)); }
    if let Some(bin) = which_tool("nft") { candidates.push(("nftables", bin)); }
    if candidates.is_empty() {
        ui.note(&format!("Firewall: no tool found; open these ports manually: TCP [{}] UDP [{}]",
                         fmt(&tcp_r), fmt(&udp_r)));
        ui.note("If this is a cloud server, also open the security group manually");
        return String::new();
    }
    let rng = |a: u16, b: u16, sep: &str| if a == b { a.to_string() } else { format!("{}{}{}", a, sep, b) };
    for (tool, bin) in candidates {
        let mut adds: Vec<Vec<String>> = Vec::new();
        let mut cleanup: Vec<Vec<String>> = Vec::new();
        match tool {
            "ufw" => {
                for (proto, ranges) in [("tcp", &tcp_r), ("udp", &udp_r)] {
                    for &(a, b) in ranges {
                        let spec = format!("{}/{}", rng(a, b, ":"), proto);
                        adds.push(vec![bin.clone(), "allow".into(), spec.clone(),
                                       "comment".into(), format!("backhaul-{}", name)]);
                        cleanup.push(vec![bin.clone(), "delete".into(), "allow".into(), spec]);
                    }
                }
            }
            "firewalld" => {
                for (proto, ranges) in [("tcp", &tcp_r), ("udp", &udp_r)] {
                    for &(a, b) in ranges {
                        adds.push(vec![bin.clone(), "--permanent".into(),
                                       format!("--add-port={}/{}", rng(a, b, "-"), proto)]);
                        cleanup.push(vec![bin.clone(), "--permanent".into(),
                                          format!("--remove-port={}/{}", rng(a, b, "-"), proto)]);
                    }
                }
                adds.push(vec![bin.clone(), "--reload".into()]);
                cleanup.push(vec![bin.clone(), "--reload".into()]);
            }
            "iptables" => {
                for (proto, ranges) in [("tcp", &tcp_r), ("udp", &udp_r)] {
                    for &(a, b) in ranges {
                        let rule: Vec<String> = vec!["INPUT".into(), "-p".into(), proto.into(),
                            "--dport".into(), rng(a, b, ":"), "-m".into(), "comment".into(),
                            "--comment".into(), format!("backhaul-{}", name),
                            "-j".into(), "ACCEPT".into()];
                        let mut add = vec![bin.clone(), "-I".into()];
                        add.extend(rule.iter().cloned());
                        let mut del = vec![bin.clone(), "-D".into()];
                        del.extend(rule);
                        adds.push(add);
                        cleanup.push(del);
                    }
                }
            }
            _ => { // nftables, table per tunnel
                let table = format!("backhaul_{}", name.replace('-', "_"));
                adds.push(vec![bin.clone(), "add".into(), "table".into(), "inet".into(), table.clone()]);
                adds.push(vec![bin.clone(), "add".into(), "chain".into(), "inet".into(), table.clone(),
                               "input".into(), "{".into(), "type".into(), "filter".into(),
                               "hook".into(), "input".into(), "priority".into(), "-10".into(),
                               ";".into(), "policy".into(), "accept".into(), ";".into(), "}".into()]);
                for (proto, ranges) in [("tcp", &tcp_r), ("udp", &udp_r)] {
                    if ranges.is_empty() { continue; }
                    let set = ranges.iter().map(|&(a, b)| rng(a, b, "-"))
                        .collect::<Vec<_>>().join(", ");
                    adds.push(vec![bin.clone(), "add".into(), "rule".into(), "inet".into(),
                                   table.clone(), "input".into(), proto.into(), "dport".into(),
                                   "{".into(), set, "}".into(), "accept".into()]);
                }
                cleanup.push(vec![bin.clone(), "delete".into(), "table".into(), "inet".into(), table]);
            }
        }
        let mut failed = false;
        for cmd in &adds {
            println!("  [firewall] $ {}", cmd.join(" "));
            let (ok, out) = run_quiet(cmd);
            if !ok {
                ui.err(&format!("Firewall with {} failed: {}", tool,
                                out.lines().next().unwrap_or("unknown error")));
                failed = true;
                break;
            }
        }
        if !failed {
            ui.ok(&format!("Firewall: ports opened with {} (TCP [{}] UDP [{}])",
                           tool, fmt(&tcp_r), fmt(&udp_r)));
            return serialize_cmds(&cleanup);
        }
        // roll back partial rules before trying the next tool
        for cmd in cleanup.iter().rev() { let _ = run_quiet(cmd); }
    }
    ui.note(&format!("Firewall: could not open ports; open them manually: TCP [{}] UDP [{}]",
                     fmt(&tcp_r), fmt(&udp_r)));
    String::new()
}
fn fw_close(ui: &Ui, serialized: &str) {
    for cmd in deserialize_cmds(serialized).iter().rev() {
        println!("  [firewall] $ {}", cmd.join(" "));
        let _ = run_quiet(cmd);
    }
    if !serialized.is_empty() {
        ui.ok("Firewall: this tunnel's rules have been removed");
    }
}
fn firewall_ports_for(transport: &str, tunnel_port: u16, forwarded: &[String]) -> (Vec<u16>, Vec<u16>) {
    let mut tcp = Vec::new();
    let mut udp = Vec::new();
    match transport {
        "udpmux" => udp.push(tunnel_port),
        "udp" => { tcp.push(tunnel_port); udp.push(tunnel_port); }
        _ => tcp.push(tunnel_port),
    }
    if let Ok(mappings) = parse_port_mappings(forwarded) {
        for m in mappings {
            match m.proto.as_deref() {
                Some("udp") => udp.push(m.local_port),
                Some("tcp") => tcp.push(m.local_port),
                _ => match transport {
                    "udp" => udp.push(m.local_port),
                    "udpmux" => { tcp.push(m.local_port); udp.push(m.local_port); }
                    _ => tcp.push(m.local_port),
                },
            }
        }
    }
    (tcp, udp)
}

// ------------------------------------------------------------ service control
fn write_unit(t: &Tunnel) -> Result<PathBuf, String> {
    let dir = unit_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("creating {}: {}", dir.display(), e))?;
    let wanted = if is_root() { "multi-user.target" } else { "default.target" };
    let text = format!(
"[Unit]\nDescription=Backhaul tunnel {} ({} {})\nAfter=network-online.target\nWants=network-online.target\n\n\
[Service]\nType=simple\nExecStart={} -c {}\nRestart=always\nRestartSec=3\nLimitNOFILE=1048576\nIPAccounting=yes\n\n\
[Install]\nWantedBy={}\n",
        t.name, t.role, t.transport,
        exe_path().display(), t.config_path().display(), wanted);
    let path = dir.join(t.unit_name());
    write_public(&path, &text).map_err(|e| format!("writing unit: {}", e))?;
    Ok(path)
}
fn pid_alive(pid: i32) -> bool {
    pid > 0 && Path::new(&format!("/proc/{}", pid)).exists()
}
fn tunnel_pid(t: &Tunnel) -> Option<i32> {
    fs::read_to_string(t.pid_path()).ok()?.trim().parse().ok()
}
fn tunnel_active(t: &Tunnel) -> bool {
    if systemd_available() {
        let mut cmd = systemctl_args();
        cmd.push("is-active".into());
        cmd.push(t.unit_name());
        let (ok, out) = run_quiet(&cmd);
        if ok && out.trim() == "active" { return true; }
    }
    tunnel_pid(t).map(pid_alive).unwrap_or(false)
}
/// Start tunnel: systemd when available, else background process.
/// Returns mode actually used ("systemd" / "fallback").
fn start_tunnel(ui: &Ui, t: &Tunnel) -> Result<String, String> {
    ensure_dirs()?;
    harden_existing_permissions();
    // Fail closed: never start a tunnel whose saved token is weak
    // (empty/"musix"/placeholder/shorter than 16). Edit the tunnel
    // and set a strong token (same on both sides) first.
    match load_config(&t.config_path().display().to_string()) {
        Ok(cfg) => {
            let token = if t.role == "server" { &cfg.server.token } else { &cfg.client.token };
            if let Some(reason) = token_weak_reason(token) {
                return Err(format!(
                    "Refusing to start tunnel '{}': {}. Edit the tunnel and set a token of at least {} characters (the same token on both sides), then start it again",
                    t.name, reason, MIN_TOKEN_LEN));
            }
        }
        Err(e) => {
            return Err(format!(
                "Refusing to start tunnel '{}': its config could not be loaded ({})",
                t.name, e));
        }
    }
    let unit_path = write_unit(t)?;
    if systemd_available() {
        let mut reload = systemctl_args();
        reload.push("daemon-reload".into());
        let _ = run_quiet(&reload);
        let mut cmd = systemctl_args();
        cmd.push("enable".into());
        cmd.push("--now".into());
        cmd.push(t.unit_name());
        let (ok, out) = run_quiet(&cmd);
        if ok {
            ui.ok(&format!("systemd service created and started: {} (it will also start automatically after a server restart)",
                           t.unit_name()));
            return Ok("systemd".into());
        }
        ui.err(&format!("systemd failed ({}); running it in the background instead",
                        out.lines().next().unwrap_or("error")));
    } else {
        ui.note(&format!("systemd is not available; the unit file was created ({}) but the tunnel will run in the background (like nohup)",
                         unit_path.display()));
    }
    if let Some(pid) = tunnel_pid(t) {
        if pid_alive(pid) {
            ui.note(&format!("The tunnel is already running (pid {})", pid));
            return Ok("fallback".into());
        }
    }
    let mut log_opts = fs::OpenOptions::new();
    log_opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        log_opts.mode(0o600);
    }
    let log = log_opts.open(t.log_path())
        .map_err(|e| format!("opening log: {}", e))?;
    set_mode(&t.log_path(), 0o600); // fix a pre-existing log too
    let log2 = log.try_clone().map_err(|e| e.to_string())?;
    let child = std::process::Command::new(exe_path())
        .arg("-c").arg(t.config_path())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(log))
        .stderr(std::process::Stdio::from(log2))
        .spawn()
        .map_err(|e| format!("running tunnel: {}", e))?;
    let pid = child.id();
    let _ = write_private(&t.pid_path(), &pid.to_string());
    ui.ok(&format!("Tunnel started in the background (pid {}, log: {})", pid, t.log_path().display()));
    Ok("fallback".into())
}
fn stop_tunnel(ui: &Ui, t: &Tunnel, disable: bool) {
    if systemd_available() {
        let mut cmd = systemctl_args();
        cmd.push(if disable { "disable".into() } else { "stop".into() });
        if disable { cmd.push("--now".into()); }
        cmd.push(t.unit_name());
        let _ = run_quiet(&cmd);
    }
    if let Some(pid) = tunnel_pid(t) {
        if pid_alive(pid) {
            let _ = run_quiet(&["kill".into(), pid.to_string()]);
            thread::sleep(Duration::from_millis(300));
            if pid_alive(pid) {
                let _ = run_quiet(&["kill".into(), "-9".into(), pid.to_string()]);
            }
        }
        let _ = fs::remove_file(t.pid_path());
    }
    ui.ok(&format!("Tunnel '{}' stopped", t.name));
}
fn restart_tunnel(ui: &Ui, t: &mut Tunnel) {
    // Same fail-closed token gate as start, checked before stopping
    // anything so a running tunnel is not killed by a refused restart.
    if let Some(reason) = tunnel_weak_token_reason(t) {
        ui.err(&format!(
            "Refusing to restart tunnel '{}': {}. Edit the tunnel and set a token of at least {} characters (the same token on both sides) first",
            t.name, reason, MIN_TOKEN_LEN));
        return;
    }
    if systemd_available() && t.mode == "systemd" {
        let _ = write_unit(t);
        let mut reload = systemctl_args();
        reload.push("daemon-reload".into());
        let _ = run_quiet(&reload);
        let mut cmd = systemctl_args();
        cmd.push("restart".into());
        cmd.push(t.unit_name());
        let (ok, out) = run_quiet(&cmd);
        if ok {
            ui.ok(&format!("Tunnel '{}' restarted", t.name));
            return;
        }
        ui.err(&format!("Restart with systemd failed: {}", out.lines().next().unwrap_or("")));
    }
    stop_tunnel(ui, t, false);
    match start_tunnel(ui, t) {
        Ok(mode) => { t.mode = mode; let _ = t.save_meta(); }
        Err(e) => ui.err(&e),
    }
}
fn show_logs(ui: &Ui, t: &Tunnel) {
    ui.title(&format!("Logs for tunnel {}", t.name));
    if systemd_available() && t.mode == "systemd" {
        if let Some(j) = which_tool("journalctl") {
            let mut cmd = vec![j, "-u".into(), t.unit_name(), "-n".into(), "50".into(),
                               "--no-pager".into()];
            if !is_root() { cmd.push("--user".into()); }
            let (_, out) = run_quiet(&cmd);
            println!("{}", out);
            return;
        }
    }
    match fs::read_to_string(t.log_path()) {
        Ok(text) => {
            let lines: Vec<&str> = text.lines().collect();
            for l in lines.iter().skip(lines.len().saturating_sub(50)) {
                println!("{}", l);
            }
            if lines.is_empty() { ui.note("The log is empty"); }
        }
        Err(_) => ui.note("No log found"),
    }
}

// ------------------------------------------------------------ draft + config text
#[derive(Clone, Debug)]
struct Draft {
    name: String,
    role: String,
    transport: String,
    port: u16,
    host: String,
    token: String,
    ports: Vec<String>,
    heartbeat: i64,
    keepalive: i64,
    mux_con: i64,
    connection_pool: i64,
    nodelay: bool,
    accept_udp: bool,
    web_port: i64,
    log_level: String,
    tls_cert: String,
    tls_key: String,
    // v0.10.0: every remaining config parameter
    bind_addr: String,
    channel_size: i64,
    mux_session: i64,
    mux_version: i64,
    mux_framesize: i64,
    mux_recievebuffer: i64,
    mux_streambuffer: i64,
    proxy_protocol: bool,
    sniffer: bool,
    sniffer_log: String,
    skip_optz: bool,
    mss: i64,
    so_rcvbuf: i64,
    so_sndbuf: i64,
    pprof: bool,
    aggressive_pool: bool,
    retry_interval: i64,
    dial_timeout: i64,
    edge_ip: String,
}
impl Default for Draft {
    fn default() -> Draft {
        Draft {
            name: String::new(), role: "server".into(), transport: "tcp".into(),
            port: 3080, host: String::new(), token: String::new(), ports: Vec::new(),
            heartbeat: 40, keepalive: 75, mux_con: 8, connection_pool: 8,
            nodelay: true, accept_udp: false, web_port: 0,
            log_level: "info".into(), tls_cert: String::new(), tls_key: String::new(),
            bind_addr: "0.0.0.0:3080".into(), channel_size: 2048,
            mux_session: 1, mux_version: 1, mux_framesize: 32768,
            mux_recievebuffer: 4194304, mux_streambuffer: 65536,
            proxy_protocol: false, sniffer: false,
            sniffer_log: "backhaul.json".into(), skip_optz: false,
            mss: 0, so_rcvbuf: 0, so_sndbuf: 0, pprof: false,
            aggressive_pool: false, retry_interval: 3, dial_timeout: 10,
            edge_ip: String::new(),
        }
    }
}
fn draft_config_toml(d: &Draft) -> String {
    if d.role == "server" {
        let ports = d.ports.iter().map(|p| format!("\"{}\"", toml_escape(p)))
            .collect::<Vec<_>>().join(", ");
        format!(
"# Backhaul server config - tunnel '{}' (created with the menu)\n# NOTE: this file contains a token; keep it private.\n[server]\n\
bind_addr = \"{}\"\ntransport = \"{}\"\ntoken = \"{}\"\nports = [{}]\n\
channel_size = {}\nheartbeat = {}\nmux_con = {}\nmux_session = {}\n\
mux_version = {}\nmux_framesize = {}\nmux_recievebuffer = {}\n\
mux_streambuffer = {}\naccept_udp = {}\nproxy_protocol = {}\n\
keepalive_period = {}\nnodelay = {}\nsniffer = {}\nsniffer_log = \"{}\"\n\
web_port = {}\nlog_level = \"{}\"\nskip_optz = {}\nmss = {}\n\
so_rcvbuf = {}\nso_sndbuf = {}\ntls_cert = \"{}\"\ntls_key = \"{}\"\n\
pprof = {}\n",
            d.name, toml_escape(&d.bind_addr), d.transport, toml_escape(&d.token), ports,
            d.channel_size, d.heartbeat, d.mux_con, d.mux_session,
            d.mux_version, d.mux_framesize, d.mux_recievebuffer,
            d.mux_streambuffer, d.accept_udp, d.proxy_protocol,
            d.keepalive, d.nodelay, d.sniffer, toml_escape(&d.sniffer_log),
            d.web_port, d.log_level, d.skip_optz, d.mss,
            d.so_rcvbuf, d.so_sndbuf,
            toml_escape(&d.tls_cert), toml_escape(&d.tls_key), d.pprof)
    } else {
        format!(
"# Backhaul client config - tunnel '{}' (created with the menu)\n# NOTE: this file contains a token; keep it private.\n[client]\n\
remote_addr = \"{}\"\ntransport = \"{}\"\ntoken = \"{}\"\n\
connection_pool = {}\naggressive_pool = {}\nmux_session = {}\n\
mux_version = {}\nmux_framesize = {}\nmux_recievebuffer = {}\n\
mux_streambuffer = {}\nkeepalive_period = {}\nnodelay = {}\n\
retry_interval = {}\ndial_timeout = {}\nedge_ip = \"{}\"\n\
accept_udp = {}\nsniffer = {}\nsniffer_log = \"{}\"\nweb_port = {}\n\
log_level = \"{}\"\nskip_optz = {}\nmss = {}\nso_rcvbuf = {}\n\
so_sndbuf = {}\npprof = {}\n",
            d.name, toml_escape(&join_host_port(&d.host, d.port)), d.transport,
            toml_escape(&d.token), d.connection_pool, d.aggressive_pool,
            d.mux_session, d.mux_version, d.mux_framesize,
            d.mux_recievebuffer, d.mux_streambuffer, d.keepalive, d.nodelay,
            d.retry_interval, d.dial_timeout, toml_escape(&d.edge_ip),
            d.accept_udp, d.sniffer, toml_escape(&d.sniffer_log), d.web_port,
            d.log_level, d.skip_optz, d.mss, d.so_rcvbuf, d.so_sndbuf, d.pprof)
    }
}
fn draft_server_config(d: &Draft) -> ServerConfig {
    let mut cfg = Config::default();
    cfg.server = ServerConfig {
        bind_addr: d.bind_addr.clone(),
        transport: d.transport.clone(),
        token: d.token.clone(),
        nodelay: d.nodelay,
        nodelay_set: true,
        keepalive_period: d.keepalive,
        channel_size: d.channel_size,
        log_level: d.log_level.clone(),
        ports: d.ports.clone(),
        pprof: d.pprof,
        mux_session: d.mux_session,
        mux_version: d.mux_version,
        mux_framesize: d.mux_framesize,
        mux_recievebuffer: d.mux_recievebuffer,
        mux_streambuffer: d.mux_streambuffer,
        sniffer: d.sniffer,
        web_port: d.web_port,
        sniffer_log: d.sniffer_log.clone(),
        tls_cert: d.tls_cert.clone(),
        tls_key: d.tls_key.clone(),
        heartbeat: d.heartbeat,
        mux_con: d.mux_con,
        accept_udp: d.accept_udp,
        skip_optz: d.skip_optz,
        mss: d.mss,
        so_rcvbuf: d.so_rcvbuf,
        so_sndbuf: d.so_sndbuf,
        proxy_protocol: d.proxy_protocol,
    };
    apply_defaults(&mut cfg);
    cfg.server
}
fn show_link(ui: &Ui, link: &str) {
    println!("\nConfig link (give this to the client server):");
    println!("{}", ui.c("1;32", link));
    ui.note("Warning: this link contains the token, like a password; do not make it public");
}
// ------------------------------------------------------------ wizard helpers
fn ask_name(ui: &Ui, existing: &[Tunnel]) -> Option<String> {
    loop {
        let name = ui.ask("What should the tunnel name be? (example: tunnel-germany)",
                          "Any name you like for this tunnel; only letters, numbers, - and _",
                          None)?;
        if !valid_tunnel_name(&name) {
            ui.err("Invalid name: only English letters, numbers, - and _ (maximum 40 characters)");
            continue;
        }
        if existing.iter().any(|t| t.name == name) {
            ui.err("This name is already in use; choose another name");
            continue;
        }
        return Some(name);
    }
}
fn ask_transport(ui: &Ui, current: Option<&str>) -> Option<String> {
    let mut options: Vec<(&str, &str)> = TRANSPORT_INFO.to_vec();
    if let Some(cur) = current {
        options.insert(0, ("Keep the current one", cur));
    }
    let idx = ui.choose("Which transport (tunnel protocol)? (both sides must match)",
                        &options, true)?;
    if current.is_some() {
        if idx == 0 { return current.map(|s| s.to_string()); }
        return Some(TRANSPORT_INFO[idx - 1].0.to_string());
    }
    Some(TRANSPORT_INFO[idx].0.to_string())
}
fn ask_port(ui: &Ui, question: &str, explanation: &str, default: u16,
            check_free: Option<&str>) -> Option<u16> {
    loop {
        let ans = ui.ask(question, explanation, Some(&default.to_string()))?;
        match ans.parse::<i64>() {
            Ok(p) if valid_port(p) => {
                let port = p as u16;
                if let Some(transport) = check_free {
                    if !tunnel_port_free(transport, port) {
                        ui.err(&format!("Port {} is already in use (another program is using it); enter a different port", port));
                        continue;
                    }
                }
                return Some(port);
            }
            _ => ui.err("Port must be a number between 1 and 65535"),
        }
    }
}
fn ask_token(ui: &Ui, current: Option<&str>) -> Option<String> {
    // A weak existing token (empty/"musix"/placeholder/<16) cannot
    // be kept: saving/starting with it is refused, so force setting
    // a new strong token here instead of failing later.
    let keepable = current.map(|c| token_ok(c)).unwrap_or(false);
    if let Some(cur) = current {
        if let Some(reason) = token_weak_reason(cur) {
            ui.err(&format!(
                "Warning: the current token is too weak ({}). It cannot be kept; set a new token of at least {} characters (and use the same token on the other side)",
                reason, MIN_TOKEN_LEN));
        }
    }
    let mut options: Vec<(&str, &str)> = vec![
        ("Generate a random token", "recommended, more secure"),
        ("I'll enter a token myself", "must match the other side's token exactly"),
    ];
    if keepable {
        options.insert(0, ("Keep the current token", "it won't change"));
    }
    let idx = ui.choose("How should the token (tunnel password) be set?", &options, true)?;
    let base = if keepable { 1 } else { 0 };
    if keepable && idx == 0 {
        return current.map(|s| s.to_string());
    }
    if idx == base {
        match gen_token(48) {
            Ok(t) => {
                println!("Generated token: {}", ui.c("1;32", &t));
                ui.note("Write this token down somewhere; the other side will need it");
                return Some(t);
            }
            Err(e) => { ui.err(&e); return None; }
        }
    }
    loop {
        let t = ui.ask("Enter the token",
                       &format!("at least {} characters, no spaces", MIN_TOKEN_LEN), None)?;
        if let Some(reason) = token_weak_reason(&t) {
            ui.err(&format!("Token rejected: {}. Use at least {} characters, no spaces or \"",
                            reason, MIN_TOKEN_LEN));
            continue;
        }
        return Some(t);
    }
}
fn ask_ports(ui: &Ui, transport: &str, current: Option<&[String]>) -> Option<Vec<String>> {
    let default = current.map(|p| p.join(",")).unwrap_or_else(|| "443".into());
    loop {
        let ans = ui.ask("Which ports should be opened/forwarded? (separate several with commas, example: 443, 8080, 8443=443, 53/udp)",
                         "all ports are opened together, not limited to one port; 8443=443 means port 8443 here forwards to 443 on the client; /udp or /tcp sets the protocol; ranges also work: 443-600",
                         Some(&default))?;
        let ports: Vec<String> = ans.split(',').map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()).collect();
        if ports.is_empty() {
            ui.err("At least one port is required");
            continue;
        }
        match parse_port_mappings(&ports) {
            Ok(mappings) => {
                // check forwarded ports are free (skip huge ranges' tail)
                // duplicate local port+protocol entries are a mistake
                let mut seen: Vec<(u16, String)> = Vec::new();
                let mut dup: Option<u16> = None;
                for m in &mappings {
                    let proto = m.proto.clone().unwrap_or_else(|| transport.to_string());
                    if seen.contains(&(m.local_port, proto.clone())) { dup = Some(m.local_port); break; }
                    seen.push((m.local_port, proto));
                }
                if let Some(p) = dup {
                    ui.err(&format!("Port {} was entered twice; once is enough", p));
                    continue;
                }
                let mut busy: Option<u16> = None;
                for m in mappings.iter().take(512) {
                    let free = match m.proto.as_deref() {
                        Some("udp") => port_free_udp(m.local_port),
                        Some("tcp") => port_free_tcp(m.local_port),
                        _ => match transport {
                            "udp" => port_free_udp(m.local_port),
                            "udpmux" => port_free_tcp(m.local_port) && port_free_udp(m.local_port),
                            _ => port_free_tcp(m.local_port),
                        },
                    };
                    if !free { busy = Some(m.local_port); break; }
                }
                if let Some(p) = busy {
                    ui.err(&format!("Forward port {} is already in use; choose a different port", p));
                    continue;
                }
                return Some(ports);
            }
            Err(e) => ui.err(&format!("Invalid port format ({}), example: 443, 8080, 8443=443, 53/udp", e)),
        }
    }
}
fn ask_host(ui: &Ui, question: &str, explanation: &str, current: Option<&str>) -> Option<String> {
    loop {
        let host = ui.ask(question, explanation, current)?;
        if valid_host(&host) { return Some(host); }
        ui.err("Invalid IP or domain (example: 1.2.3.4 or example.com)");
    }
}
fn ask_int_range(ui: &Ui, question: &str, explanation: &str, default: i64,
                 min: i64, max: i64) -> Option<i64> {
    loop {
        let ans = ui.ask(question, explanation, Some(&default.to_string()))?;
        match ans.parse::<i64>() {
            Ok(v) if v >= min && v <= max => return Some(v),
            _ => ui.err(&format!("Enter a number between {} and {}", min, max)),
        }
    }
}
fn ask_bool_param(ui: &Ui, name: &str, explanation: &str, current: bool) -> Option<bool> {
    ui.ask_yes_no(&format!("{}?", name), explanation, current)
}
fn ask_string_param(ui: &Ui, name: &str, explanation: &str, current: &str) -> Option<String> {
    loop {
        let v = ui.ask(name, explanation, Some(current))?;
        if !v.contains('"') && !v.contains(char::is_whitespace) {
            return Some(v);
        }
        ui.err("Invalid value: no spaces or \" allowed");
    }
}
/// Ask EVERY remaining parameter for this side, one by one, with an
/// English explanation and the current/default value (Enter keeps
/// it). Basic questions (name/transport/token/ports) are not
/// repeated, except for a client created from a link, where
/// transport/token can be overridden here.
fn ask_advanced(ui: &Ui, d: &mut Draft, from_link: bool) -> Option<()> {
    let want = ui.ask_yes_no("Advanced settings?",
        "ask every parameter for this side one by one; Enter keeps the shown default/current value. Choose no to use defaults", false)?;
    if !want { return Some(()); }
    ui.title("Advanced settings (Enter = keep shown value)");
    if from_link {
        // Parameters that came from the link; overriding is possible
        // but they must still match the Iran server.
        if let Some(t) = ask_transport(ui, Some(&d.transport.clone())) {
            d.transport = t;
        }
        if let Some(reason) = token_weak_reason(&d.token) {
            ui.err(&format!(
                "Warning: the link token is too weak ({}); it cannot be kept. Enter a token of at least {} characters (the server must use the same token)",
                reason, MIN_TOKEN_LEN));
        } else {
            ui.note("token: Enter keeps the link token; only change it if the server token changed too");
        }
        loop {
            let v = ui.ask("token", "tunnel password, must match the server exactly",
                           Some(&masked_token(&d.token)))?;
            if v == masked_token(&d.token) {
                if token_ok(&d.token) { break; }
                ui.err(&format!(
                    "The link token is too weak and cannot be kept; enter a token of at least {} characters",
                    MIN_TOKEN_LEN));
                continue;
            }
            if token_ok(&v) {
                d.token = v;
                break;
            }
            ui.err(&format!(
                "Token rejected: {}. Use at least {} characters, no spaces or \"",
                token_weak_reason(&v).unwrap_or_default(), MIN_TOKEN_LEN));
        }
    }
    if d.role == "server" {
        if let Ok((host, _)) = split_host_port(&d.bind_addr) {
            d.bind_addr = join_host_port(&host, d.port);
        } else {
            d.bind_addr = format!("0.0.0.0:{}", d.port);
        }
        // bind_addr (full listen address; port part updates tunnel port)
        loop {
            let v = ui.ask("bind_addr",
                "address and port this server listens on (0.0.0.0 = all interfaces)",
                Some(&d.bind_addr.clone()))?;
            match split_host_port(&v) {
                Ok((host, port)) if valid_host(&host) || host == "0.0.0.0" || host == "::" => {
                    if port != d.port && !tunnel_port_free(&d.transport, port) {
                        ui.err(&format!("Port {} is already in use; enter a different bind_addr", port));
                        continue;
                    }
                    d.bind_addr = v;
                    d.port = port;
                    break;
                }
                _ => ui.err("Invalid bind_addr, example: 0.0.0.0:3080"),
            }
        }
        d.channel_size = ask_int_range(ui, "channel_size",
            "tunnel/local queue size; excess connections are discarded", d.channel_size, 1, 1048576)?;
        d.heartbeat = ask_int_range(ui, "heartbeat (seconds)",
            "how often a control-channel keepalive ping is sent", d.heartbeat, 1, 3600)?;
        d.mux_con = ask_int_range(ui, "mux_con",
            "maximum simultaneous streams per mux session", d.mux_con, 1, 1024)?;
    } else {
        // remote_addr (full Iran server address)
        loop {
            let cur = join_host_port(&d.host, d.port);
            let v = ui.ask("remote_addr",
                "Iran server address and tunnel port", Some(&cur))?;
            match split_host_port(&v) {
                Ok((host, port)) if valid_host(&host) => {
                    d.host = host;
                    d.port = port;
                    break;
                }
                _ => ui.err("Invalid remote_addr, example: 1.2.3.4:3080 or example.com:3080"),
            }
        }
        d.connection_pool = ask_int_range(ui, "connection_pool",
            "how many ready connections to keep to the server (more can mean higher speed)", d.connection_pool, 1, 256)?;
        d.aggressive_pool = ask_bool_param(ui, "aggressive_pool",
            "actively maintain/refill the connection pool", d.aggressive_pool)?;
    }
    d.mux_session = ask_int_range(ui, "mux_session",
        "number of mux sessions", d.mux_session, 1, 1024)?;
    d.mux_version = ask_int_range(ui, "mux_version",
        "SMUX protocol version, 1 or 2 (must match the other side)", d.mux_version, 1, 2)?;
    d.mux_framesize = ask_int_range(ui, "mux_framesize",
        "SMUX maximum frame size in bytes", d.mux_framesize, 1024, 16777216)?;
    d.mux_recievebuffer = ask_int_range(ui, "mux_recievebuffer",
        "SMUX receive buffer in bytes (original spelling)", d.mux_recievebuffer, 65536, 1073741824)?;
    d.mux_streambuffer = ask_int_range(ui, "mux_streambuffer",
        "SMUX per-stream buffer in bytes", d.mux_streambuffer, 1024, 1073741824)?;
    if d.role == "server" {
        d.accept_udp = ask_bool_param(ui, "accept_udp",
            "also pass UDP traffic through the tunnel (mainly for tcp transport)", d.accept_udp)?;
        d.proxy_protocol = ask_bool_param(ui, "proxy_protocol",
            "send PROXY protocol v2 header with the real user IP (tcp/tcpmux/wsmux/wssmux)", d.proxy_protocol)?;
    } else if d.transport == "tcp" || d.transport == "udpmux" {
        d.accept_udp = ask_bool_param(ui, "accept_udp",
            "also pass UDP traffic through the tunnel", d.accept_udp)?;
    }
    d.keepalive = ask_int_range(ui, "keepalive_period (seconds)",
        "TCP keepalive interval; keeps idle connections alive", d.keepalive, 1, 3600)?;
    d.nodelay = ask_bool_param(ui, "nodelay",
        "TCP_NODELAY: remove small packet delays; better for gaming and chat", d.nodelay)?;
    if d.role == "client" {
        d.retry_interval = ask_int_range(ui, "retry_interval (seconds)",
            "wait between reconnect attempts", d.retry_interval, 1, 3600)?;
        d.dial_timeout = ask_int_range(ui, "dial_timeout (seconds)",
            "how long to wait when connecting to the server", d.dial_timeout, 1, 600)?;
        if ["ws", "wss", "wsmux", "wssmux"].contains(&d.transport.as_str()) {
            loop {
                let cur = if d.edge_ip.is_empty() { "none".to_string() } else { d.edge_ip.clone() };
                let v = ui.ask("edge_ip",
                    "CDN edge IP for ws/wss/wsmux/wssmux (none = not used)", Some(&cur))?;
                if v.eq_ignore_ascii_case("none") || v.is_empty() {
                    d.edge_ip = String::new();
                    break;
                }
                if v.parse::<IpAddr>().is_ok() {
                    d.edge_ip = v;
                    break;
                }
                ui.err("Invalid edge_ip: enter an IP address or none");
            }
        }
    }
    d.sniffer = ask_bool_param(ui, "sniffer",
        "record connection/traffic statistics to the sniffer log", d.sniffer)?;
    d.sniffer_log = ask_string_param(ui, "sniffer_log",
        "file where sniffer statistics are written", &d.sniffer_log.clone())?;
    d.web_port = ask_int_range(ui, "web_port (0 = off)",
        "web status page port; it has no password, only enable it behind a firewall", d.web_port, 0, 65535)?;
    if d.web_port > 0 {
        ui.note("Warning: the web UI has no password and listens on 0.0.0.0; make sure to firewall it");
    }
    let levels = [("panic", "only panics"), ("fatal", "fatal errors"),
                  ("error", "errors only"), ("warn", "warnings and errors"),
                  ("info", "normal (recommended)"), ("debug", "more detail for troubleshooting"),
                  ("trace", "maximum detail")];
    ui.note(&format!("log_level: current is {}", d.log_level));
    if let Some(idx) = ui.choose("log_level - how much detail in logs? (0 = keep current)", &levels, true) {
        d.log_level = levels[idx].0.to_string();
    }
    d.skip_optz = ask_bool_param(ui, "skip_optz",
        "skip automatic sysctl TCP tuning at startup", d.skip_optz)?;
    d.mss = ask_int_range(ui, "mss (0 = system default)",
        "TCP maximum segment size in bytes", d.mss, 0, 65535)?;
    d.so_rcvbuf = ask_int_range(ui, "so_rcvbuf (0 = system default)",
        "socket receive buffer in bytes", d.so_rcvbuf, 0, 1073741824)?;
    d.so_sndbuf = ask_int_range(ui, "so_sndbuf (0 = system default)",
        "socket send buffer in bytes", d.so_sndbuf, 0, 1073741824)?;
    if d.role == "server" && (d.transport == "wss" || d.transport == "wssmux") {
        // tls_cert / tls_key, with automatic self-signed option
        if setup_tls_cert(ui, d).is_none() { return None; }
    }
    d.pprof = ask_bool_param(ui, "pprof",
        "profiling for debugging; accepted in config but not run in this version", d.pprof)?;
    Some(())
}
fn setup_tls_cert(ui: &Ui, d: &mut Draft) -> Option<()> {
    if d.role != "server" || !(d.transport == "wss" || d.transport == "wssmux") {
        return Some(());
    }
    if !d.tls_cert.is_empty() && !d.tls_key.is_empty()
        && Path::new(&d.tls_cert).exists() && Path::new(&d.tls_key).exists() {
        ui.note(&format!("tls_cert / tls_key: keeping existing certificate {}", d.tls_cert));
        if Path::new(&d.tls_key).starts_with(managed_dir()) {
            set_mode(Path::new(&d.tls_key), 0o600);
        }
        return Some(());
    }
    ui.title("TLS certificate");
    ui.note("The selected transport requires TLS, so a certificate is required");
    let options = [
        ("Generate a self-signed certificate automatically", "fast and hassle-free, enough for a tunnel"),
        ("I have an existing certificate", "I'll provide the cert and key file paths"),
    ];
    let idx = ui.choose("How should the certificate be provided?", &options, true)?;
    if idx == 1 {
        loop {
            let cert = ui.ask("Path to the cert file", "example: /etc/ssl/cert.crt", None)?;
            let key = ui.ask("Path to the key file", "example: /etc/ssl/cert.key", None)?;
            if Path::new(&cert).exists() && Path::new(&key).exists() {
                d.tls_cert = cert;
                d.tls_key = key;
                return Some(());
            }
            ui.err("These files were not found; check the paths");
        }
    }
    let _ = ensure_dirs();
    let cert = certs_dir().join(format!("{}.crt", d.name));
    let key = certs_dir().join(format!("{}.key", d.name));
    let Some(openssl) = which_tool("openssl") else {
        ui.err("openssl was not found, so I can't create a certificate; provide an existing certificate or install openssl");
        return None;
    };
    let cmd: Vec<String> = vec![
        openssl, "req".into(), "-x509".into(), "-newkey".into(), "ec".into(),
        "-pkeyopt".into(), "ec_paramgen_curve:P-256".into(),
        "-keyout".into(), key.display().to_string(),
        "-out".into(), cert.display().to_string(),
        "-days".into(), "3650".into(), "-nodes".into(),
        "-subj".into(), "/CN=backhaul".into(),
    ];
    let (ok, out) = run_quiet(&cmd);
    if ok && cert.exists() && key.exists() {
        set_mode(&key, 0o600);
        set_mode(&cert, 0o644);
        d.tls_cert = cert.display().to_string();
        d.tls_key = key.display().to_string();
        ui.ok(&format!("Self-signed certificate created: {}", cert.display()));
        Some(())
    } else {
        ui.err(&format!("Creating the certificate failed: {}", out.lines().last().unwrap_or("error")));
        None
    }
}

/// Save draft, create service, open firewall, start. Returns tunnel.
fn finalize_tunnel(ui: &Ui, d_in: &Draft, start_now: bool, open_fw: bool) -> Option<Tunnel> {
    let mut owned = d_in.clone();
    if owned.role == "server" {
        if let Ok((host, _)) = split_host_port(&owned.bind_addr) {
            owned.bind_addr = join_host_port(&host, owned.port);
        } else {
            owned.bind_addr = format!("0.0.0.0:{}", owned.port);
        }
    }
    let d = &owned;
    if let Some(reason) = token_weak_reason(&d.token) {
        ui.err(&format!(
            "Refusing to save the tunnel: {}. Set a token of at least {} characters (the same token on both sides)",
            reason, MIN_TOKEN_LEN));
        return None;
    }
    if let Err(e) = ensure_dirs() { ui.err(&e); return None; }
    let mut t = Tunnel {
        name: d.name.clone(), role: d.role.clone(), transport: d.transport.clone(),
        port: d.port, host: d.host.clone(), link: String::new(),
        mode: "fallback".into(), fw_cleanup: String::new(), scheduled: String::new(),
    };
    if let Err(e) = write_private(&t.config_path(), &draft_config_toml(d)) {
        ui.err(&format!("Writing the config failed: {}", e));
        return None;
    }
    ui.ok(&format!("Config saved: {}", t.config_path().display()));
    if d.role == "server" {
        match export_link(&draft_server_config(d), &join_host_port(&d.host, d.port)) {
            Ok(link) => t.link = link,
            Err(e) => ui.err(&format!("Creating the link failed: {}", e)),
        }
        if open_fw {
            let (tcp, udp) = firewall_ports_for(&d.transport, d.port, &d.ports);
            t.fw_cleanup = fw_open_persistent(ui, &d.name, &tcp, &udp);
        }
    }
    if start_now {
        match start_tunnel(ui, &t) {
            Ok(mode) => t.mode = mode,
            Err(e) => ui.err(&e),
        }
    } else if let Err(e) = write_unit(&t) {
        ui.err(&e);
    } else {
        ui.note("The service was created but not started; start it from the management section");
    }
    if let Err(e) = t.save_meta() { ui.err(&e); }
    Some(t)
}

fn create_tunnel_wizard(ui: &Ui, role: &str) {
    ui.title(if role == "iran" { "Create a server tunnel (Iran)" } else { "Create a client tunnel (Kharej)" });
    let existing = load_tunnels();
    let mut d = Draft::default();
    d.role = role_tunnel_role(role).to_string();
    // name
    let Some(name) = ask_name(ui, &existing) else { return };
    d.name = name;

    if d.role == "client" {
        let methods = [
            ("I have a backhaul:// link", "everything is read from the link automatically; easier"),
            ("I'll enter it manually", "I'll provide the IP, port, transport and token myself"),
        ];
        let Some(m) = ui.choose("How should the client settings be entered?", &methods, true) else { return };
        if m == 0 {
            loop {
                let Some(link) = ui.ask("Paste the link",
                                        "the link given by the Iran server, starting with backhaul://",
                                        None) else { return };
                match parse_link(&link) {
                    Ok(data) if !token_ok(&data.token) => {
                        ui.err(&format!(
                            "This link's token is too weak ({}); links with a token shorter than {} characters are refused. On the Iran side, edit the tunnel, set a strong token, and paste the new link",
                            token_weak_reason(&data.token).unwrap_or_default(), MIN_TOKEN_LEN));
                    }
                    Ok(data) => {
                        let (host, port) = split_host_port(&data.addr).unwrap();
                        d.host = host;
                        d.port = port;
                        d.transport = data.transport.clone();
                        d.token = data.token.clone();
                        d.nodelay = data.nodelay;
                        d.keepalive = data.keepalive_period;
                        d.accept_udp = data.accept_udp;
                        d.connection_pool = data.connection_pool;
                        d.mux_version = data.mux_version;
                        d.mux_framesize = data.mux_framesize;
                        d.mux_recievebuffer = data.mux_recievebuffer;
                        d.mux_streambuffer = data.mux_streambuffer;
                        ui.ok(&format!("Link read: server {}:{} transport {}",
                                       d.host, d.port, d.transport));
                        break;
                    }
                    Err(e) => ui.err(&format!("Invalid link ({}); paste it again", e)),
                }
            }
            if ask_advanced(ui, &mut d, true).is_none() { return; }
            finish_create(ui, &d);
            return;
        }
    }
    // manual path (server, or client manual)
    let Some(transport) = ask_transport(ui, None) else { return };
    d.transport = transport;
    if d.role == "server" {
        let Some(port) = ask_port(ui, "What should the tunnel port be?",
            "the port the client connects to; it must be free and opened in the firewall",
            3080, Some(&d.transport.clone())) else { return };
        d.port = port;
        let Some(token) = ask_token(ui, None) else { return };
        d.token = token;
        let Some(ports) = ask_ports(ui, &d.transport.clone(), None) else { return };
        d.ports = ports;
        let Some(host) = ask_host(ui, "What is this server's public IP or domain?",
            "the address the client uses to reach this server from outside; enter it yourself",
            None) else { return };
        d.host = host;
    } else {
        let Some(host) = ask_host(ui, "What is the Iran server's IP or domain?",
            "public address of the server acting as the server", None) else { return };
        d.host = host;
        let Some(port) = ask_port(ui, "What is the server's tunnel port?",
            "the same port chosen on the server", 3080, None) else { return };
        d.port = port;
        let Some(token) = ask_token(ui, None) else { return };
        d.token = token;
        ui.note("Remember: the transport and token must match the server exactly");
    }
    if ask_advanced(ui, &mut d, false).is_none() { return; }
    if setup_tls_cert(ui, &mut d).is_none() { return; }
    finish_create(ui, &d);
}
/// Read the last lines of a tunnel log (fallback log file).
fn tunnel_log_tail(t: &Tunnel) -> String {
    match fs::read_to_string(t.log_path()) {
        Ok(text) => {
            let lines: Vec<&str> = text.lines().collect();
            lines.iter().skip(lines.len().saturating_sub(40))
                .cloned().collect::<Vec<_>>().join("\n")
        }
        Err(_) => String::new(),
    }
}
/// Explain in simple English why a tunnel may not be connecting,
/// instead of showing a technical error. Returns (status label,
/// explanation lines). Best-effort checks: process/service state,
/// log hints (wrong token), and for clients whether the server
/// address/port can be reached at all.
fn connection_diagnosis(t: &Tunnel) -> (String, Vec<String>) {
    let log = tunnel_log_tail(t).to_ascii_lowercase();
    if log.contains("invalid token") || log.contains("invalid security token")
        || log.contains("no hello_ack") {
        return ("failed - wrong token".into(), vec![
            "The tunnel could not connect: the token looks wrong.".into(),
            "The token must be exactly the same on both sides. On the Iran side, show the link again and paste that same link on the Kharej side.".into(),
        ]);
    }
    if !tunnel_active(t) {
        if log.contains("address already in use") || log.contains("failed to listen") {
            return ("failed - port already in use".into(), vec![
                "The tunnel is not running.".into(),
                format!("Reason: port {} is probably already used by another program. Pick a different tunnel port.", t.port),
            ]);
        }
        return ("failed - not running".into(), vec![
            "The tunnel is not running.".into(),
            "Reason: the service failed to start. Open Manage tunnels -> Logs to see the last messages.".into(),
        ]);
    }
    if t.role == "client" {
        let addr = join_host_port(&t.host, t.port);
        if t.transport == "udp" || t.transport == "udpmux" {
            return match resolve_host_port(&addr) {
                Ok(v) if !v.is_empty() => ("running".into(), vec![
                    format!("The server address {} was found. If traffic still does not pass, UDP port {} is probably closed or blocked by a firewall/security group on the Iran server, or the token/transport does not match.", addr, t.port),
                ]),
                _ => ("failed - server address not found".into(), vec![
                    format!("The tunnel could not connect: the server address {} could not be found.", addr),
                    "Check the Iran server's IP/domain for typos, and that this server has internet/DNS access.".into(),
                ]),
            };
        }
        return match dial_tcp(&addr, Duration::from_secs(3)) {
            Ok(_) => ("connected".into(), vec![
                format!("The Iran server at {} can be reached. If traffic still does not pass, the token or transport probably does not match the server, or the forwarded ports are closed.", addr),
            ]),
            Err(e) => {
                let reason = match e.kind() {
                    io::ErrorKind::ConnectionRefused =>
                        format!("Reason: the server answered but port {} is closed. The server tunnel may not be running there, or the port number is wrong.", t.port),
                    io::ErrorKind::TimedOut =>
                        format!("Reason: no answer from the server. Port {} is probably blocked by a firewall or cloud security group on the Iran server, or the server is off/unreachable.", t.port),
                    _ =>
                        format!("Reason: the server is unreachable, or port {} is closed/blocked by a firewall or security group. Check the IP/domain, that the Iran tunnel is running, and that the port is open.", t.port),
                };
                ("failed - cannot reach server".into(), vec![
                    format!("The tunnel could not connect to the Iran server at {}.", addr),
                    reason,
                ])
            }
        };
    }
    // server: is the tunnel port actually listening?
    if tunnel_port_free(&t.transport, t.port) {
        ("failed - port not listening".into(), vec![
            format!("The tunnel port {} is not listening yet.", t.port),
            "The service may still be starting, or it failed. Wait a few seconds and check Tunnel status; if it stays stopped, open Manage tunnels -> Logs.".into(),
        ])
    } else {
        ("running (listening)".into(), vec![
            format!("This side is listening on port {}. If the Kharej side cannot connect, open port {} in this server's firewall and cloud security group, and make sure the client uses the same link/token.", t.port, t.port),
        ])
    }
}
fn masked_token(token: &str) -> String {
    let chars: Vec<char> = token.chars().collect();
    if chars.len() <= 8 {
        return "********".into();
    }
    let first: String = chars.iter().take(4).collect();
    let last: String = chars.iter().skip(chars.len() - 4).collect();
    format!("{}...{}", first, last)
}
/// Complete summary shown right after a tunnel is created.
fn show_created_summary(ui: &Ui, d: &Draft, t: &Tunnel, started: bool, open_fw: bool) {
    if started {
        thread::sleep(Duration::from_millis(600));
    }
    let (status, explanation) = if started {
        connection_diagnosis(t)
    } else {
        ("created, not started yet".to_string(), Vec::new())
    };
    ui.title("Created tunnel summary");
    println!("  Name: {}", t.name);
    println!("  Side: {}", if t.role == "server" { "Iran (server)" } else { "Kharej (client)" });
    println!("  Transport: {}", t.transport);
    println!("  Tunnel port: {}", t.port);
    if t.role == "server" {
        println!("  Forwarded ports: {}", if d.ports.is_empty() { "-".to_string() } else { d.ports.join(", ") });
        println!("  Public address: {}", join_host_port(&t.host, t.port));
    } else {
        println!("  Forwarded ports: set on the Iran side");
        println!("  Server address: {}", join_host_port(&t.host, t.port));
    }
    println!("  Token: {}", masked_token(&d.token));
    println!("  Config file: {}", t.config_path().display());
    println!("  Systemd service: {}", t.unit_name());
    if t.role == "server" {
        let (tcp, udp) = firewall_ports_for(&d.transport, d.port, &d.ports);
        let fmt = |v: &[u16]| {
            let mut v = v.to_vec();
            v.sort_unstable();
            v.dedup();
            v.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ")
        };
        if open_fw && !t.fw_cleanup.is_empty() {
            println!("  Firewall: opened automatically (TCP: {}; UDP: {})",
                     if tcp.is_empty() { "-".into() } else { fmt(&tcp) },
                     if udp.is_empty() { "-".into() } else { fmt(&udp) });
        } else if open_fw {
            println!("  Firewall: could not be opened automatically - open these ports manually (TCP: {}; UDP: {})",
                     if tcp.is_empty() { "-".into() } else { fmt(&tcp) },
                     if udp.is_empty() { "-".into() } else { fmt(&udp) });
        } else {
            println!("  Firewall: not opened (you chose not to) - open these ports manually (TCP: {}; UDP: {})",
                     if tcp.is_empty() { "-".into() } else { fmt(&tcp) },
                     if udp.is_empty() { "-".into() } else { fmt(&udp) });
        }
    } else {
        println!("  Firewall: not needed on the client side");
    }
    print_all_parameters(d);
    println!("  Status: {}", status);
    for line in &explanation {
        ui.note(line);
    }
    if t.role == "server" && !t.link.is_empty() {
        println!("  Link: {}", ui.c("1;32", &t.link));
        ui.note("Warning: this link contains the token, like a password. Do not share it publicly.");
    }
}

/// Print every chosen parameter for this side (summary).
fn print_all_parameters(d: &Draft) {
    println!("  All parameters:");
    println!("    transport = {}", d.transport);
    if d.role == "server" {
        println!("    bind_addr = {}", d.bind_addr);
        println!("    ports = {}", d.ports.join(", "));
    } else {
        println!("    remote_addr = {}", join_host_port(&d.host, d.port));
    }
    println!("    token = {}", masked_token(&d.token));
    if d.role == "server" {
        println!("    channel_size = {}", d.channel_size);
        println!("    heartbeat = {}", d.heartbeat);
        println!("    mux_con = {}", d.mux_con);
    } else {
        println!("    connection_pool = {}", d.connection_pool);
        println!("    aggressive_pool = {}", d.aggressive_pool);
    }
    println!("    mux_session = {}", d.mux_session);
    println!("    mux_version = {}", d.mux_version);
    println!("    mux_framesize = {}", d.mux_framesize);
    println!("    mux_recievebuffer = {}", d.mux_recievebuffer);
    println!("    mux_streambuffer = {}", d.mux_streambuffer);
    println!("    accept_udp = {}", d.accept_udp);
    if d.role == "server" {
        println!("    proxy_protocol = {}", d.proxy_protocol);
    }
    println!("    keepalive_period = {}", d.keepalive);
    println!("    nodelay = {}", d.nodelay);
    if d.role == "client" {
        println!("    retry_interval = {}", d.retry_interval);
        println!("    dial_timeout = {}", d.dial_timeout);
        println!("    edge_ip = {}", if d.edge_ip.is_empty() { "(none)".to_string() } else { d.edge_ip.clone() });
    }
    println!("    sniffer = {}", d.sniffer);
    println!("    sniffer_log = {}", d.sniffer_log);
    println!("    web_port = {}", d.web_port);
    println!("    log_level = {}", d.log_level);
    println!("    skip_optz = {}", d.skip_optz);
    println!("    mss = {}", d.mss);
    println!("    so_rcvbuf = {}", d.so_rcvbuf);
    println!("    so_sndbuf = {}", d.so_sndbuf);
    if d.role == "server" {
        println!("    tls_cert = {}", if d.tls_cert.is_empty() { "(none)".to_string() } else { d.tls_cert.clone() });
        println!("    tls_key = {}", if d.tls_key.is_empty() { "(none)".to_string() } else { d.tls_key.clone() });
    }
    println!("    pprof = {}", d.pprof);
}
fn finish_create(ui: &Ui, d: &Draft) {
    ui.title("Tunnel summary");
    println!("  Name: {}", d.name);
    println!("  Role: {}", if d.role == "server" { "server (Iran)" } else { "client (Kharej)" });
    println!("  transport: {}", d.transport);
    println!("  Address: {}", join_host_port(&d.host, d.port));
    if d.role == "server" {
        println!("  Forwarded ports: {}", d.ports.join(", "));
    }
    print_all_parameters(d);
    let Some(start_now) = ui.ask_yes_no("Start the tunnel now?",
        "a systemd service is created and will also start automatically after a server restart", true)
        else { return };
    let open_fw = if d.role == "server" {
        match ui.ask_yes_no("Open the ports in the firewall automatically?",
            "whichever of ufw/firewalld/iptables/nftables is available will be used", true) {
            Some(v) => v,
            None => return,
        }
    } else { false };
    let Some(t) = finalize_tunnel(ui, d, start_now, open_fw) else { return };
    ui.ok(&format!("Tunnel '{}' created", t.name));
    show_created_summary(ui, d, &t, start_now, open_fw);
    if t.role == "server" && !t.link.is_empty() {
        ui.note("Take the link above to the Kharej server, open the menu there and create a client");
    }
}

// ------------------------------------------------------------ manage
fn pick_tunnel(ui: &Ui, title: &str, role: &str) -> Option<Tunnel> {
    let tunnels = load_tunnels_role(role);
    if tunnels.is_empty() {
        ui.note("No tunnel has been created for this side yet; create one with option 1");
        return None;
    }
    println!("{}", title);
    for (i, t) in tunnels.iter().enumerate() {
        let status = if tunnel_active(t) { "active" } else { "stopped" };
        println!("  {}) {} - {} - {} - port {} - {}",
                 i + 1, t.name,
                 if t.role == "server" { "server/Iran" } else { "client/Kharej" },
                 t.transport, t.port, status);
        if let Some(reason) = tunnel_weak_token_reason(t) {
            println!("     WARNING: weak token ({}); starting is refused until you edit this tunnel and set a token of at least {} characters",
                     reason, MIN_TOKEN_LEN);
        }
    }
    println!("  0) Back");
    loop {
        let ans = ui.read_line("Tunnel number: ")?;
        match ans.parse::<usize>() {
            Ok(0) => return None,
            Ok(n) if n >= 1 && n <= tunnels.len() => return Some(tunnels[n - 1].clone()),
            _ => ui.err("Invalid number"),
        }
    }
}
fn draft_from_tunnel(t: &Tunnel) -> Option<Draft> {
    let cfg = load_config(&t.config_path().display().to_string()).ok()?;
    let mut d = Draft {
        name: t.name.clone(), role: t.role.clone(), transport: t.transport.clone(),
        port: t.port, host: t.host.clone(), ..Default::default()
    };
    if t.role == "server" {
        d.token = cfg.server.token;
        d.ports = cfg.server.ports;
        d.heartbeat = if cfg.server.heartbeat > 0 { cfg.server.heartbeat } else { 40 };
        d.keepalive = if cfg.server.keepalive_period > 0 { cfg.server.keepalive_period } else { 75 };
        d.mux_con = if cfg.server.mux_con > 0 { cfg.server.mux_con } else { 8 };
        d.nodelay = cfg.server.nodelay;
        d.accept_udp = cfg.server.accept_udp;
        d.web_port = cfg.server.web_port;
        d.tls_cert = cfg.server.tls_cert;
        d.tls_key = cfg.server.tls_key;
        if !cfg.server.log_level.is_empty() { d.log_level = cfg.server.log_level; }
        if !cfg.server.bind_addr.is_empty() { d.bind_addr = cfg.server.bind_addr; }
        if cfg.server.channel_size > 0 { d.channel_size = cfg.server.channel_size; }
        if cfg.server.mux_session > 0 { d.mux_session = cfg.server.mux_session; }
        if cfg.server.mux_version > 0 { d.mux_version = cfg.server.mux_version; }
        if cfg.server.mux_framesize > 0 { d.mux_framesize = cfg.server.mux_framesize; }
        if cfg.server.mux_recievebuffer > 0 { d.mux_recievebuffer = cfg.server.mux_recievebuffer; }
        if cfg.server.mux_streambuffer > 0 { d.mux_streambuffer = cfg.server.mux_streambuffer; }
        d.proxy_protocol = cfg.server.proxy_protocol;
        d.sniffer = cfg.server.sniffer;
        if !cfg.server.sniffer_log.is_empty() { d.sniffer_log = cfg.server.sniffer_log; }
        d.skip_optz = cfg.server.skip_optz;
        d.mss = cfg.server.mss;
        d.so_rcvbuf = cfg.server.so_rcvbuf;
        d.so_sndbuf = cfg.server.so_sndbuf;
        d.pprof = cfg.server.pprof;
    } else {
        d.token = cfg.client.token;
        d.connection_pool = if cfg.client.connection_pool > 0 { cfg.client.connection_pool } else { 8 };
        d.keepalive = if cfg.client.keepalive_period > 0 { cfg.client.keepalive_period } else { 75 };
        d.nodelay = cfg.client.nodelay;
        d.accept_udp = cfg.client.accept_udp;
        d.web_port = cfg.client.web_port;
        if !cfg.client.log_level.is_empty() { d.log_level = cfg.client.log_level; }
        d.aggressive_pool = cfg.client.aggressive_pool;
        if cfg.client.mux_session > 0 { d.mux_session = cfg.client.mux_session; }
        if cfg.client.mux_version > 0 { d.mux_version = cfg.client.mux_version; }
        if cfg.client.mux_framesize > 0 { d.mux_framesize = cfg.client.mux_framesize; }
        if cfg.client.mux_recievebuffer > 0 { d.mux_recievebuffer = cfg.client.mux_recievebuffer; }
        if cfg.client.mux_streambuffer > 0 { d.mux_streambuffer = cfg.client.mux_streambuffer; }
        if cfg.client.retry_interval > 0 { d.retry_interval = cfg.client.retry_interval; }
        if cfg.client.dial_timeout > 0 { d.dial_timeout = cfg.client.dial_timeout; }
        d.edge_ip = cfg.client.edge_ip;
        d.sniffer = cfg.client.sniffer;
        if !cfg.client.sniffer_log.is_empty() { d.sniffer_log = cfg.client.sniffer_log; }
        d.skip_optz = cfg.client.skip_optz;
        d.mss = cfg.client.mss;
        d.so_rcvbuf = cfg.client.so_rcvbuf;
        d.so_sndbuf = cfg.client.so_sndbuf;
        d.pprof = cfg.client.pprof;
    }
    Some(d)
}
fn edit_tunnel(ui: &Ui, t: &mut Tunnel) {
    ui.title(&format!("Edit tunnel {}", t.name));
    let Some(mut d) = draft_from_tunnel(t) else {
        ui.err("Could not read the tunnel config");
        return;
    };
    let was_active = tunnel_active(t);
    if was_active {
        ui.note("Stopping the tunnel first so it can be edited");
        stop_tunnel(ui, t, false);
        thread::sleep(Duration::from_millis(300));
    }
    let Some(transport) = ask_transport(ui, Some(&d.transport.clone())) else { return };
    d.transport = transport;
    if d.role == "server" {
        let Some(port) = ask_port(ui, "What should the tunnel port be?",
            "the port the client connects to", d.port, Some(&d.transport.clone())) else { return };
        d.port = port;
    } else {
        let Some(host) = ask_host(ui, "What is the server's IP or domain?", "",
                                  Some(&d.host.clone())) else { return };
        d.host = host;
        let Some(port) = ask_port(ui, "What is the server's tunnel port?", "", d.port, None)
            else { return };
        d.port = port;
    }
    let Some(token) = ask_token(ui, Some(&d.token.clone())) else { return };
    d.token = token;
    if d.role == "server" {
        let Some(ports) = ask_ports(ui, &d.transport.clone(), Some(&d.ports.clone()))
            else { return };
        d.ports = ports;
        let Some(host) = ask_host(ui, "What is this server's public IP or domain?", "",
                                  Some(&d.host.clone())) else { return };
        d.host = host;
    }
    if ask_advanced(ui, &mut d, false).is_none() { return; }
    if setup_tls_cert(ui, &mut d).is_none() { return; }
    if let Some(reason) = token_weak_reason(&d.token) {
        ui.err(&format!(
            "Refusing to save: {}. Set a token of at least {} characters (the same token on both sides)",
            reason, MIN_TOKEN_LEN));
        return;
    }
    // close old firewall rules, write new config, reopen, restart
    fw_close(ui, &t.fw_cleanup);
    t.transport = d.transport.clone();
    t.port = d.port;
    t.host = d.host.clone();
    t.fw_cleanup = String::new();
    if d.role == "server" {
        if let Ok((host, _)) = split_host_port(&d.bind_addr) {
            d.bind_addr = join_host_port(&host, d.port);
        }
    }
    if let Err(e) = write_private(&t.config_path(), &draft_config_toml(&d)) {
        ui.err(&format!("Writing the config failed: {}", e));
        return;
    }
    if d.role == "server" {
        if let Ok(link) = export_link(&draft_server_config(&d), &join_host_port(&d.host, d.port)) {
            t.link = link;
        }
        let (tcp, udp) = firewall_ports_for(&d.transport, d.port, &d.ports);
        t.fw_cleanup = fw_open_persistent(ui, &d.name, &tcp, &udp);
    }
    let _ = t.save_meta();
    ui.ok("New settings saved");
    print_all_parameters(&d);
    if was_active {
        match start_tunnel(ui, t) {
            Ok(mode) => { t.mode = mode; let _ = t.save_meta(); }
            Err(e) => ui.err(&e),
        }
    }
    if t.role == "server" && !t.link.is_empty() {
        ui.note("New link (if the token/port changed, the old link no longer works):");
        show_link(ui, &t.link);
    }
}
fn delete_tunnel(ui: &Ui, t: &Tunnel) {
    let Some(yes) = ui.ask_yes_no(&format!("Delete tunnel '{}'?", t.name),
        "the service will be stopped and removed, the config deleted, and the firewall closed", false)
        else { return };
    if !yes { ui.note("Deletion cancelled"); return; }
    stop_tunnel(ui, t, true);
    fw_close(ui, &t.fw_cleanup);
    remove_scheduled_restart(ui, t, true);
    let _ = fs::remove_file(unit_dir().join(t.unit_name()));
    if systemd_available() {
        let mut cmd = systemctl_args();
        cmd.push("daemon-reload".into());
        let _ = run_quiet(&cmd);
    }
    let _ = fs::remove_file(t.config_path());
    let _ = fs::remove_file(t.meta_path());
    let _ = fs::remove_file(t.pid_path());
    ui.ok(&format!("Tunnel '{}' deleted", t.name));
}
fn manage_tunnels(ui: &Ui, role: &str) {
    loop {
        ui.title("Manage tunnels");
        let Some(mut t) = pick_tunnel(ui, "Which tunnel?", role) else { return };
        loop {
            ui.title(&format!("Tunnel {} ({} - {} - port {})", t.name,
                              if t.role == "server" { "server/Iran" } else { "client/Kharej" },
                              t.transport, t.port));
            println!("  Status: {}", if tunnel_active(&t) { "active" } else { "stopped" });
            let mut options: Vec<(&str, &str)> = vec![
                ("Start", "start the tunnel"),
                ("Stop", "stop the tunnel"),
                ("Restart", "restart the tunnel"),
                ("Edit", "change port, transport, token and forwarded ports"),
                ("Logs", "show the latest logs"),
            ];
            if t.role == "server" {
                options.push(("Show link", "config link for the client"));
            }
            options.push(("Delete", "delete the tunnel completely"));
            let Some(idx) = ui.choose("What would you like to do?", &options, true) else { break };
            let label = options[idx].0;
            match label {
                "Start" => match start_tunnel(ui, &t) {
                    Ok(mode) => { t.mode = mode; let _ = t.save_meta(); }
                    Err(e) => ui.err(&e),
                },
                "Stop" => stop_tunnel(ui, &t, false),
                "Restart" => restart_tunnel(ui, &mut t),
                "Edit" => edit_tunnel(ui, &mut t),
                "Logs" => show_logs(ui, &t),
                "Show link" => {
                    if t.link.is_empty() {
                        ui.err("No link is saved for this tunnel");
                    } else {
                        show_link(ui, &t.link);
                    }
                }
                "Delete" => { delete_tunnel(ui, &t); break; }
                _ => {}
            }
            // refresh record after actions
            if let Some(fresh) = load_tunnels().into_iter().find(|x| x.name == t.name) {
                t = fresh;
            } else { break; }
        }
    }
}

// ------------------------------------------------------------ status + scheduled restart
fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 { v /= 1024.0; i += 1; }
    format!("{:.1} {}", v, UNITS[i])
}
fn tunnel_traffic(t: &Tunnel) -> Option<(u64, u64)> {
    if !systemd_available() { return None; }
    let mut cmd = systemctl_args();
    cmd.push("show".into());
    cmd.push("-p".into());
    cmd.push("IPIngressBytes".into());
    cmd.push("-p".into());
    cmd.push("IPEgressBytes".into());
    cmd.push(t.unit_name());
    let (ok, out) = run_quiet(&cmd);
    if !ok { return None; }
    let mut ingress = None;
    let mut egress = None;
    for line in out.lines() {
        if let Some(v) = line.strip_prefix("IPIngressBytes=") { ingress = v.trim().parse().ok(); }
        if let Some(v) = line.strip_prefix("IPEgressBytes=") { egress = v.trim().parse().ok(); }
    }
    match (ingress, egress) {
        (Some(i), Some(e)) => Some((i, e)),
        _ => None,
    }
}
/// Port part of an `ss` address field ("1.2.3.4:3080", "[::1]:3080",
/// "*:3080"). Exact match only: ":3080" must not match ":30801".
fn ss_addr_port(addr: &str) -> Option<u16> {
    addr.rsplit(':').next()?.trim().parse().ok()
}
/// Count established sockets that belong to this tunnel only, by
/// parsing the Local/Peer address fields of `ss` output:
/// - server: local port is the tunnel port or a forwarded port
/// - client: peer port is the remote tunnel port
/// (Previously a substring search for ":<port>" matched unrelated
/// sockets - e.g. ephemeral ports containing the digits - so every
/// tunnel showed the same inflated number.)
fn established_connections(t: &Tunnel) -> Option<usize> {
    let ss = which_tool("ss")?;
    let (ok, out) = run_quiet(&[ss, "-tn".into(), "state".into(), "established".into()]);
    if !ok { return None; }
    let mut local_ports: Vec<u16> = Vec::new();
    if t.role == "server" {
        local_ports.push(t.port);
        if let Ok(cfg) = load_config(&t.config_path().display().to_string()) {
            if let Ok(mappings) = parse_port_mappings(&cfg.server.ports) {
                for m in mappings {
                    if !local_ports.contains(&m.local_port) {
                        local_ports.push(m.local_port);
                    }
                }
            }
        }
    }
    let mut count = 0usize;
    for line in out.lines() {
        // With `state established` ss drops the State column:
        //   Recv-Q Send-Q Local Peer [Process]
        // Without it: State Recv-Q Send-Q Local Peer [Process]
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 || fields[0] == "State" || fields[0] == "Recv-Q" { continue; }
        let (local, peer) = if fields[0].chars().all(|c| c.is_ascii_digit()) {
            (fields[2], fields[3])
        } else if fields.len() >= 5 {
            (fields[3], fields[4])
        } else { continue; };
        let local_port = ss_addr_port(local);
        let peer_port = ss_addr_port(peer);
        let mine = if t.role == "server" {
            local_port.map(|p| local_ports.contains(&p)).unwrap_or(false)
        } else {
            peer_port == Some(t.port)
        };
        if mine { count += 1; }
    }
    Some(count)
}
fn show_status(ui: &Ui, role: &str) {
    ui.title("Tunnel status");
    let tunnels = load_tunnels_role(role);
    if tunnels.is_empty() {
        ui.note("No tunnel has been created yet");
        return;
    }
    for t in &tunnels {
        let active = tunnel_active(t);
        println!("\n  {} - {} - {} - port {}",
                 ui.c("1;36", &t.name),
                 if t.role == "server" { "server/Iran" } else { "client/Kharej" },
                 t.transport, t.port);
        println!("    Status: {}", if active { ui.c("1;32", "active") } else { ui.c("1;31", "stopped") });
        println!("    Run mode: {}", if t.mode == "systemd" { "systemd (Restart=always)" } else { "background (nohup)" });
        if t.role == "server" {
            let listening = !tunnel_port_free(&t.transport, t.port);
            println!("    Tunnel port listening: {}", if listening { "yes" } else { "no" });
        }
        match established_connections(t) {
            Some(n) => println!("    Active connections (ss): {}", n),
            None => println!("    Connections: unknown (ss not found)"),
        }
        match tunnel_traffic(t) {
            Some((i, e)) => println!("    Traffic (systemd IPAccounting): in {} / out {}",
                                      human_bytes(i), human_bytes(e)),
            None => println!("    Traffic: unknown (only available with systemd and IPAccounting)"),
        }
        if !t.scheduled.is_empty() {
            println!("    Scheduled restart: every day at {}", t.scheduled);
        }
    }
    ui.note("\nHealth check: systemd services with Restart=always restart automatically if the tunnel drops");
}
fn remove_scheduled_restart(ui: &Ui, t: &Tunnel, quiet: bool) {
    if systemd_available() {
        let mut cmd = systemctl_args();
        cmd.push("disable".into());
        cmd.push("--now".into());
        cmd.push(t.timer_name());
        let _ = run_quiet(&cmd);
    }
    let _ = fs::remove_file(unit_dir().join(t.timer_name()));
    let _ = fs::remove_file(unit_dir().join(t.restart_unit_name()));
    if systemd_available() {
        let mut cmd = systemctl_args();
        cmd.push("daemon-reload".into());
        let _ = run_quiet(&cmd);
    }
    if !quiet {
        ui.ok(&format!("Scheduled restart for '{}' removed", t.name));
    }
}
fn scheduled_restart_menu(ui: &Ui, role: &str) {
    ui.title("Scheduled restart");
    ui.note("for example, restart the tunnel every night at 04:00 to keep it fresh");
    let Some(mut t) = pick_tunnel(ui, "For which tunnel?", role) else { return };
    if !t.scheduled.is_empty() {
        println!("Currently active: every day at {}", t.scheduled);
        let options = [("Change time", ""), ("Turn off", "")];
        let Some(idx) = ui.choose("What would you like to do?", &options, true) else { return };
        if idx == 1 {
            remove_scheduled_restart(ui, &t, false);
            t.scheduled = String::new();
            let _ = t.save_meta();
            return;
        }
    }
    if !systemd_available() {
        ui.err("Scheduled restart requires systemd, which is not available right now");
        return;
    }
    let time = loop {
        let Some(ans) = ui.ask("What time should the restart be? (example: 04:00)",
                               "HH:MM format, 24-hour", Some("04:00")) else { return };
        let parts: Vec<&str> = ans.split(':').collect();
        if parts.len() == 2 {
            if let (Ok(h), Ok(m)) = (parts[0].parse::<u32>(), parts[1].parse::<u32>()) {
                if h < 24 && m < 60 {
                    break format!("{:02}:{:02}", h, m);
                }
            }
        }
        ui.err("Invalid time, example: 04:00");
    };
    let dir = unit_dir();
    let _ = fs::create_dir_all(&dir);
    let restart_unit = format!(
"[Unit]\nDescription=Restart Backhaul tunnel {}\n\n[Service]\nType=oneshot\nExecStart={} restart {}\n",
        t.name,
        which_tool("systemctl").unwrap_or_else(|| "systemctl".into()),
        t.unit_name());
    let timer = format!(
"[Unit]\nDescription=Daily restart of Backhaul tunnel {}\n\n[Timer]\nOnCalendar=*-*-* {}:00\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n",
        t.name, time);
    if write_public(&dir.join(t.restart_unit_name()), &restart_unit).is_err()
        || write_public(&dir.join(t.timer_name()), &timer).is_err() {
        ui.err("Writing the timer failed");
        return;
    }
    let mut reload = systemctl_args();
    reload.push("daemon-reload".into());
    let _ = run_quiet(&reload);
    let mut cmd = systemctl_args();
    cmd.push("enable".into());
    cmd.push("--now".into());
    cmd.push(t.timer_name());
    let (ok, out) = run_quiet(&cmd);
    if ok {
        t.scheduled = time.clone();
        let _ = t.save_meta();
        ui.ok(&format!("Scheduled restart enabled: every day at {}", time));
    } else {
        ui.err(&format!("Enabling the timer failed: {}", out.lines().next().unwrap_or("")));
    }
}

// ------------------------------------------------------------ backup / restore
fn timestamp() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
    let (d, mo, h, mi, s) = civil_from_unix(secs);
    format!("{:02}{:02}-{:02}{:02}{:02}", mo, d, h, mi, s)
}
fn backup_menu(ui: &Ui, role: &str) {
    ui.title("Backup and restore");
    let options = [
        ("Create backup", "creates a tar.gz file of all tunnels and certificates"),
        ("Restore", "restores tunnels from a backup file"),
    ];
    let Some(idx) = ui.choose("What would you like to do?", &options, true) else { return };
    let Some(tar) = which_tool("tar") else {
        ui.err("tar was not found; cannot create a backup");
        return;
    };
    if idx == 0 {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        let default = format!("{}/backhaul-backup-{}.tar.gz", home, timestamp());
        let Some(path) = ui.ask("Where should the backup be saved?",
                                "this file contains the tunnel tokens; keep it private",
                                Some(&default)) else { return };
        if let Err(e) = ensure_dirs() { ui.err(&e); return; }
        harden_existing_permissions();
        // The backup contains tokens and TLS keys: create it 0600
        // first (tar truncates the existing file, keeping its mode)
        // and chmod again afterwards in case tar replaced it.
        if let Err(e) = write_private(Path::new(&path), "") {
            ui.err(&format!("Backup failed: cannot create {} ({})", path, e));
            return;
        }
        let cmd: Vec<String> = vec![tar, "-czf".into(), path.clone(),
            "-C".into(), managed_dir().display().to_string(),
            "tunnels".into(), "certs".into(), "role.txt".into()];
        let (ok, out) = run_quiet(&cmd);
        if ok {
            set_mode(Path::new(&path), 0o600);
            ui.ok(&format!("Backup created: {} (permissions 0600; it contains tokens, keep it private)", path));
        } else {
            let _ = fs::remove_file(&path);
            ui.err(&format!("Backup failed: {}", out.lines().next().unwrap_or("")));
        }
    } else {
        let Some(path) = ui.ask("What is the path to the backup file?", "example: /root/backhaul-backup.tar.gz", None)
            else { return };
        if !Path::new(&path).exists() {
            ui.err("This file was not found");
            return;
        }
        let Some(yes) = ui.ask_yes_no("Proceed with the restore?",
            "tunnels with the same name will be replaced by the backup", false) else { return };
        if !yes { ui.note("Restore cancelled"); return; }
        if let Err(e) = ensure_dirs() { ui.err(&e); return; }
        let cmd: Vec<String> = vec![tar, "-xzf".into(), path.clone(),
            "-C".into(), managed_dir().display().to_string()];
        let (ok, out) = run_quiet(&cmd);
        if !ok {
            ui.err(&format!("Restore failed: {}", out.lines().next().unwrap_or("")));
            return;
        }
        harden_existing_permissions();
        let tunnels = load_tunnels_role(role);
        ui.ok(&format!("Restore complete; {} tunnel(s) on this side were restored", tunnels.len()));
        let Some(start) = ui.ask_yes_no("Start all tunnels?",
            "the systemd services will be recreated", true) else { return };
        if start {
            for mut t in tunnels {
                match start_tunnel(ui, &t) {
                    Ok(mode) => { t.mode = mode; let _ = t.save_meta(); }
                    Err(e) => ui.err(&format!("{}: {}", t.name, e)),
                }
            }
        }
    }
}

// ------------------------------------------------------------ update
fn version_newer(latest: &str, current: &str) -> bool {
    let parse = |v: &str| v.trim_start_matches('v').split('.')
        .map(|p| p.parse::<u32>().unwrap_or(0)).collect::<Vec<_>>();
    parse(latest) > parse(current)
}
fn update_menu(ui: &Ui, role: &str) {
    ui.title("Update the script");
    ui.note(&format!("Current version: {}", VERSION));
    let Some(curl) = which_tool("curl").or_else(|| which_tool("wget")) else {
        ui.err("curl or wget was not found; cannot update");
        return;
    };
    let fetch = |url: &str, out: Option<&str>| -> (bool, String) {
        if curl.ends_with("curl") {
            let mut cmd = vec![curl.clone(), "-fsSL".into(), url.to_string()];
            if let Some(o) = out { cmd.push("-o".into()); cmd.push(o.to_string()); }
            run_quiet(&cmd)
        } else {
            let cmd = vec![curl.clone(), "-q".into(), "-O".into(),
                               out.unwrap_or("-").to_string(), url.to_string()];
            run_quiet(&cmd)
        }
    };
    ui.note("Checking GitHub for the latest version...");
    let (ok, json) = fetch("https://api.github.com/repos/mhrdd47/backhaul-rust/releases/latest", None);
    if !ok {
        ui.err("Could not connect to GitHub; check your internet connection");
        return;
    }
    let latest = json.split("\"tag_name\"").nth(1)
        .and_then(|s| s.split('"').nth(1)).unwrap_or("").to_string();
    if latest.is_empty() {
        ui.err("Could not read the latest version");
        return;
    }
    println!("Latest version: {}", latest);
    if !version_newer(&latest, VERSION) {
        ui.ok("Your script is up to date; no update available");
        return;
    }
    let Some(yes) = ui.ask_yes_no(&format!("Update to {}?", latest),
        "the new binary will be downloaded, its checksum verified, and tunnels restarted", true)
        else { return };
    if !yes { return; }
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => { ui.err(&format!("Architecture {} is not supported", other)); return; }
    };
    let asset = format!("backhaul-linux-{}", arch);
    let dir = match temp_dir_unique("update") { Ok(d) => d, Err(e) => { ui.err(&e); return; } };
    let bin_path = dir.join(&asset);
    let base = format!("https://github.com/mhrdd47/backhaul-rust/releases/download/{}", latest);
    let (ok, _) = fetch(&format!("{}/{}", base, asset), Some(&bin_path.display().to_string()));
    if !ok {
        ui.err("Downloading the binary failed");
        return;
    }
    // Checksum verification is fail-closed: a missing/empty
    // checksums.txt, a missing entry for this asset, no SHA-256
    // tool, or a mismatch all abort the update. "Checksum
    // verified" is printed only after a real match.
    let sums_path = dir.join("checksums.txt");
    let (sok, _) = fetch(&format!("{}/checksums.txt", base), Some(&sums_path.display().to_string()));
    if !sok {
        ui.err("Update cancelled: checksums.txt could not be downloaded, so the new binary cannot be verified");
        return;
    }
    let sums = match fs::read_to_string(&sums_path) {
        Ok(s) if !s.trim().is_empty() => s,
        _ => {
            ui.err("Update cancelled: checksums.txt is missing or empty, so the new binary cannot be verified");
            return;
        }
    };
    let expected = sums.lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let hash = f.next()?;
            let name = f.next()?;
            if name == asset || name == format!("*{}", asset) {
                Some(hash.to_ascii_lowercase())
            } else { None }
        })
        .next()
        .unwrap_or_default();
    if expected.len() != 64 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        ui.err(&format!(
            "Update cancelled: checksums.txt has no valid SHA-256 entry for {}", asset));
        return;
    }
    let sha_cmd: Vec<String> = if let Some(sha) = which_tool("sha256sum") {
        vec![sha, bin_path.display().to_string()]
    } else if let Some(sha) = which_tool("shasum") {
        vec![sha, "-a".into(), "256".into(), bin_path.display().to_string()]
    } else {
        ui.err("Update cancelled: no sha256sum/shasum tool found, so the new binary cannot be verified");
        return;
    };
    let (sha_ok, out) = run_quiet(&sha_cmd);
    let actual = out.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
    if !sha_ok || actual.len() != 64 {
        ui.err("Update cancelled: computing the SHA-256 of the downloaded binary failed");
        return;
    }
    if actual != expected {
        ui.err("Checksum mismatch; update cancelled (was the file tampered with?)");
        return;
    }
    ui.ok("Checksum verified");
    // Stage the new binary next to the current one, back the
    // current binary up, and test the new binary (-v and -h, and
    // it must report the expected version) BEFORE replacing
    // anything. Any failure leaves the current binary in place;
    // a failure after the swap rolls back from the backup.
    let exe = exe_path();
    let new_path = PathBuf::from(format!("{}.new", exe.display()));
    let bak_path = PathBuf::from(format!("{}.bak", exe.display()));
    if fs::copy(&bin_path, &new_path).is_err() {
        ui.err(&format!("Writing to {} failed (are you root?)", new_path.display()));
        return;
    }
    set_mode(&new_path, 0o755);
    let test_binary = |path: &Path| -> bool {
        let (vok, vout) = run_quiet(&[path.display().to_string(), "-v".into()]);
        let (hok, _) = run_quiet(&[path.display().to_string(), "-h".into()]);
        vok && hok && vout.contains(latest.trim_start_matches('v'))
    };
    if !test_binary(&new_path) {
        let _ = fs::remove_file(&new_path);
        ui.err("Update cancelled: the downloaded binary failed its -v/-h test or reports the wrong version; the current binary was not touched");
        return;
    }
    if fs::copy(&exe, &bak_path).is_err() {
        let _ = fs::remove_file(&new_path);
        ui.err(&format!(
            "Update cancelled: could not back up the current binary to {} (are you root?)",
            bak_path.display()));
        return;
    }
    set_mode(&bak_path, 0o755);
    let rollback = |ui: &Ui| {
        let tmp = PathBuf::from(format!("{}.rollback", exe.display()));
        if fs::copy(&bak_path, &tmp).is_ok() {
            set_mode(&tmp, 0o755);
            if fs::rename(&tmp, &exe).is_ok() {
                ui.note(&format!("Rolled back to the previous binary (backup kept at {})",
                                 bak_path.display()));
                return;
            }
        }
        ui.err(&format!(
            "Rollback failed; restore the previous binary manually from {}",
            bak_path.display()));
    };
    if fs::rename(&new_path, &exe).is_err() {
        let _ = fs::remove_file(&new_path);
        ui.err("Replacing the binary failed");
        if !exe.exists() { rollback(ui); }
        return;
    }
    if !test_binary(&exe) {
        ui.err("The new binary failed its -v/-h test after installation; rolling back");
        rollback(ui);
        return;
    }
    ui.ok(&format!("Update complete: {} (previous binary kept at {})",
                   latest, bak_path.display()));
    for mut t in load_tunnels_role(role) {
        if tunnel_active(&t) {
            restart_tunnel(ui, &mut t);
        }
    }
    ui.note("To see the new version, close the menu and open it again");
}

// ------------------------------------------------------------ uninstall + help
fn uninstall_menu(ui: &Ui, role: &str) {
    ui.title("Full uninstall");
    ui.note(&format!("All tunnels on the {} side, their services, configs and firewall rules will be deleted (tunnels on the other side are untouched)", role_label(role)));
    let Some(yes) = ui.ask_yes_no("Are you sure you want to delete everything?", "", false) else { return };
    if !yes { ui.note("Cancelled"); return; }
    let Some(confirm) = ui.ask("Type DELETE to confirm", "", None) else { return };
    if confirm != "DELETE" {
        ui.note("Confirmation did not match; nothing was deleted");
        return;
    }
    for t in load_tunnels_role(role) {
        stop_tunnel(ui, &t, true);
        fw_close(ui, &t.fw_cleanup);
        remove_scheduled_restart(ui, &t, true);
        let _ = fs::remove_file(unit_dir().join(t.unit_name()));
        let _ = fs::remove_file(t.config_path());
        let _ = fs::remove_file(t.meta_path());
        let _ = fs::remove_file(t.pid_path());
        let _ = fs::remove_file(certs_dir().join(format!("{}.crt", t.name)));
        let _ = fs::remove_file(certs_dir().join(format!("{}.key", t.name)));
    }
    if systemd_available() {
        let mut cmd = systemctl_args();
        cmd.push("daemon-reload".into());
        let _ = run_quiet(&cmd);
    }
    // If no tunnels of either role remain, remove the whole managed
    // dir; otherwise keep the other role's files untouched.
    if load_tunnels().is_empty() {
        let _ = fs::remove_dir_all(managed_dir());
    }
    ui.ok(&format!("All tunnels and configs on the {} side have been deleted", role_label(role)));
    let Some(del_bin) = ui.ask_yes_no("Delete the backhaul binary itself too?",
        &format!("path: {}", exe_path().display()), false) else { return };
    if del_bin {
        match fs::remove_file(exe_path()) {
            Ok(()) => ui.ok("The binary has been deleted too. Goodbye!"),
            Err(e) => ui.err(&format!("Deleting the binary failed: {}", e)),
        }
    }
}
fn help_menu(ui: &Ui) {
    ui.title("Help");
    println!("Backhaul is a reverse tunnel: the user connects to the Iran server,
and traffic travels through the tunnel to the Kharej server where the
real service runs.

Steps:
  1. On Iran: create a server tunnel from the menu and copy the link.
  2. On Kharej: create a client tunnel from the menu and paste the link.
  3. Done. The service is created automatically and also starts
     automatically after a server restart.

Transports:");
    for (name, expl) in TRANSPORT_INFO {
        println!("  {:8} {}", name, expl);
    }
    println!("
Command-line commands (without the menu):
  backhaul                          menu (asks Iran or Kharej first)
  backhaul -c config.toml           run from a config file
  backhaul -gen-token               random token
  backhaul -c server.toml -export-link -public-addr IP:3080
  backhaul -link \"backhaul://...\"   client directly from a link
  backhaul -v                       version

Security notes:
  - The link contains the token, like a password; do not make it public.
  - The web UI (web_port) has no password; only enable it behind a firewall.
  - Open the tunnel port in the firewall and the cloud security group.");
}

// ------------------------------------------------------------ main menu
pub fn run_menu() {
    let ui = Ui::new();
    if let Err(e) = ensure_dirs() {
        ui.err(&format!("Creating the settings folder failed: {}", e));
        ui.note("If you are not root, settings are saved in ~/.config/backhaul");
    }
    harden_existing_permissions();
    // Role first, every run (previous choice shown, Enter keeps it).
    'role_loop: loop {
        let Some(role) = ask_role(&ui) else { break };
        ensure_role_sample_files(&role);
        let iran = role == "iran";
        loop {
            ui.banner();
            let tunnels = load_tunnels_role(&role);
            let active = tunnels.iter().filter(|t| tunnel_active(t)).count();
            println!("Side: {}   Tunnels: {} ({} active)   Settings folder: {}",
                     role_label(&role), tunnels.len(), active, managed_dir().display());
            // (label, explanation) - Iran: server side, Kharej: client side
            let mut options: Vec<(&str, &str)> = vec![
                if iran {
                    ("Create a new server tunnel", "guided questions with an explanation for each setting; gives you a link at the end")
                } else {
                    ("Create a new client tunnel", "paste the Iran server's link or enter settings manually")
                },
                ("Manage tunnels", "start/stop/restart/edit/logs/delete"),
                ("Tunnel status", "active or stopped, connections, traffic"),
            ];
            if iran {
                options.push(("Generate a random token", "a strong password for the tunnel"));
            }
            options.push(("Scheduled restart", "for example, every night at 04:00"));
            options.push(("Backup and restore", "back up your tunnels"));
            options.push(("Update the script", "check for and install the latest version from GitHub"));
            options.push(("Help", "a full explanation of how to use the script"));
            options.push(("Change side (Iran/Kharej)", "go back to the side question"));
            options.push(("Full uninstall", "delete this side's tunnels"));
            println!();
            for (i, (label, expl)) in options.iter().enumerate() {
                println!("  {}) {} - {}", i + 1, label, ui.c("2", expl));
            }
            println!("  0) Exit");
            let Some(ans) = ui.read_line("\nEnter a number: ") else { break 'role_loop };
            let Ok(n) = ans.parse::<usize>() else {
                ui.err(&format!("Invalid number; enter a number between 0 and {}", options.len()));
                continue;
            };
            if n == 0 { println!("Goodbye, Mehrdad!"); break 'role_loop; }
            if n > options.len() {
                ui.err(&format!("Invalid number; enter a number between 0 and {}", options.len()));
                continue;
            }
            let label = options[n - 1].0;
            match label {
                "Create a new server tunnel" | "Create a new client tunnel" =>
                    create_tunnel_wizard(&ui, &role),
                "Manage tunnels" => manage_tunnels(&ui, &role),
                "Tunnel status" => show_status(&ui, &role),
                "Generate a random token" => {
                    ui.title("Generate a random token");
                    if let Some(len) = ask_int_range(&ui, "How many characters should the token be?",
                        "default 48 characters, between 16 and 256", 48, 16, 256) {
                        match gen_token(len as usize) {
                            Ok(t) => {
                                println!("token: {}", ui.c("1;32", &t));
                                ui.note("paste this into both sides' configs");
                            }
                            Err(e) => ui.err(&e),
                        }
                    }
                }
                "Scheduled restart" => scheduled_restart_menu(&ui, &role),
                "Backup and restore" => backup_menu(&ui, &role),
                "Update the script" => update_menu(&ui, &role),
                "Help" => help_menu(&ui),
                "Change side (Iran/Kharej)" => continue 'role_loop,
                "Full uninstall" => uninstall_menu(&ui, &role),
                _ => {}
            }
            ui.pause();
        }
    }
}
