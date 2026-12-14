// Interactive Finglish TUI menu (Rust-version addition, v0.8.0).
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
    ("tcp", "sade va paydar, baraye bishtar-e karha khube (accept_udp ham dare)"),
    ("tcpmux", "chand connection rooye ye TCP, sorat-e bala, baraye traffic-e ziad"),
    ("ws", "WebSocket, mesle traffic-e web rad mishe, az firewall-ha rad mishe"),
    ("wss", "WebSocket ba TLS (ramz-gozari shode), amn-tar, cert lazem dare"),
    ("wsmux", "WebSocket + mux, sorat-e bala va shekl-e web"),
    ("wssmux", "wsmux ba TLS, amn va sari, cert lazem dare"),
    ("udp", "baraye bazi va VoIP, datagram-e mostaghim, ping-e kam"),
    ("udpmux", "mux rooye UDP (makhsoos-e in version), baraye shabake-haye mahdood"),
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
        fs::create_dir_all(&d).map_err(|e| format!("sakht-e {}: {}", d.display(), e))?;
    }
    Ok(())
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
        println!("   Backhaul Rust {} - menu-e modiriyat-e tunnel", VERSION);
        println!("{}", self.c("1;36", &line));
    }
    fn title(&self, s: &str) {
        println!("\n{}", self.c("1;33", &format!("--- {} ---", s)));
    }
    fn err(&self, s: &str) {
        println!("{}", self.c("1;31", &format!("khata: {}", s)));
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
    /// Ask a question with a Finglish explanation beside it.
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
                self.err("in bakhsh khali nemitune bashe, dobare vared kon");
                continue;
            }
            return Some(ans);
        }
    }
    fn ask_yes_no(&self, question: &str, explanation: &str, default_yes: bool) -> Option<bool> {
        if !explanation.is_empty() {
            println!("  {}", self.c("2", &format!("({})", explanation)));
        }
        let hint = if default_yes { "are/kheyr [are]" } else { "are/kheyr [kheyr]" };
        loop {
            let ans = self.read_line(&format!("{} ({}): ", question, hint))?;
            let a = ans.to_ascii_lowercase();
            if a.is_empty() { return Some(default_yes); }
            if ["are", "a", "y", "yes", "bale"].contains(&a.as_str()) { return Some(true); }
            if ["kheyr", "kh", "n", "no", "na"].contains(&a.as_str()) { return Some(false); }
            self.err("faghat 'are' ya 'kheyr' benevis");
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
            println!("  0) bazgasht");
        }
        loop {
            let ans = self.read_line("shomare ro vared kon: ")?;
            match ans.parse::<usize>() {
                Ok(0) if allow_back => return None,
                Ok(n) if n >= 1 && n <= options.len() => return Some(n - 1),
                _ => self.err(&format!("ye shomare beyn-e {} ta {} vared kon",
                                        if allow_back { 0 } else { 1 }, options.len())),
            }
        }
    }
    fn pause(&self) {
        let _ = self.read_line("\nbaraye edame Enter bezan...");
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
        fs::write(self.meta_path(), text).map_err(|e| format!("save meta: {}", e))
    }
}
fn load_tunnels() -> Vec<Tunnel> {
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
        ui.note("firewall: BACKHAUL_NO_FIREWALL=1, port-ha baz nashodan (dasti baz kon)");
        return String::new();
    }
    let tcp_r = consolidate_ranges(tcp.to_vec());
    let udp_r = consolidate_ranges(udp.to_vec());
    let fmt = |rs: &[(u16, u16)]| rs.iter()
        .map(|&(a, b)| if a == b { a.to_string() } else { format!("{}-{}", a, b) })
        .collect::<Vec<_>>().join(", ");
    if !is_root() {
        ui.note(&format!("firewall: root nisti, in port-ha ro dasti baz kon: TCP [{}] UDP [{}]",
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
        ui.note(&format!("firewall: abzar-i peyda nashod, in port-ha ro dasti baz kon: TCP [{}] UDP [{}]",
                         fmt(&tcp_r), fmt(&udp_r)));
        ui.note("age server-e abri dari, security group ro ham dasti baz kon");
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
                ui.err(&format!("firewall ba {} kar nakard: {}", tool,
                                out.lines().next().unwrap_or("khata-ye nashenakhte")));
                failed = true;
                break;
            }
        }
        if !failed {
            ui.ok(&format!("firewall: port-ha ba {} baz shodan (TCP [{}] UDP [{}])",
                           tool, fmt(&tcp_r), fmt(&udp_r)));
            return serialize_cmds(&cleanup);
        }
        // roll back partial rules before trying the next tool
        for cmd in cleanup.iter().rev() { let _ = run_quiet(cmd); }
    }
    ui.note(&format!("firewall: baz nashod, in port-ha ro dasti baz kon: TCP [{}] UDP [{}]",
                     fmt(&tcp_r), fmt(&udp_r)));
    String::new()
}
fn fw_close(ui: &Ui, serialized: &str) {
    for cmd in deserialize_cmds(serialized).iter().rev() {
        println!("  [firewall] $ {}", cmd.join(" "));
        let _ = run_quiet(cmd);
    }
    if !serialized.is_empty() {
        ui.ok("firewall: rule-haye in tunnel baste shodan");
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
            match transport {
                "udp" => udp.push(m.local_port),
                "udpmux" => { tcp.push(m.local_port); udp.push(m.local_port); }
                _ => tcp.push(m.local_port),
            }
        }
    }
    (tcp, udp)
}

// ------------------------------------------------------------ service control
fn write_unit(t: &Tunnel) -> Result<PathBuf, String> {
    let dir = unit_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("sakht-e {}: {}", dir.display(), e))?;
    let wanted = if is_root() { "multi-user.target" } else { "default.target" };
    let text = format!(
"[Unit]\nDescription=Backhaul tunnel {} ({} {})\nAfter=network-online.target\nWants=network-online.target\n\n\
[Service]\nType=simple\nExecStart={} -c {}\nRestart=always\nRestartSec=3\nLimitNOFILE=1048576\nIPAccounting=yes\n\n\
[Install]\nWantedBy={}\n",
        t.name, t.role, t.transport,
        exe_path().display(), t.config_path().display(), wanted);
    let path = dir.join(t.unit_name());
    fs::write(&path, text).map_err(|e| format!("neveshtan-e unit: {}", e))?;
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
            ui.ok(&format!("service-e systemd sakhte va ejra shod: {} (bad az restart-e server ham khodkar miyad bala)",
                           t.unit_name()));
            return Ok("systemd".into());
        }
        ui.err(&format!("systemd kar nakard ({}), ba ravesh-e pas-zamine ejra mikonam",
                        out.lines().next().unwrap_or("khata")));
    } else {
        ui.note(&format!("systemd dar dastres nist; unit file sakhte shod ({}) vali tunnel ba ravesh-e pas-zamine (mesle nohup) ejra mishe",
                         unit_path.display()));
    }
    if let Some(pid) = tunnel_pid(t) {
        if pid_alive(pid) {
            ui.note(&format!("tunnel az ghabl dare kar mikone (pid {})", pid));
            return Ok("fallback".into());
        }
    }
    let log = fs::OpenOptions::new().create(true).append(true).open(t.log_path())
        .map_err(|e| format!("baz kardan-e log: {}", e))?;
    let log2 = log.try_clone().map_err(|e| e.to_string())?;
    let child = std::process::Command::new(exe_path())
        .arg("-c").arg(t.config_path())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(log))
        .stderr(std::process::Stdio::from(log2))
        .spawn()
        .map_err(|e| format!("ejra-ye tunnel: {}", e))?;
    let pid = child.id();
    let _ = fs::write(t.pid_path(), pid.to_string());
    ui.ok(&format!("tunnel dar pas-zamine ejra shod (pid {}, log: {})", pid, t.log_path().display()));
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
    ui.ok(&format!("tunnel-e '{}' motevaghef shod", t.name));
}
fn restart_tunnel(ui: &Ui, t: &mut Tunnel) {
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
            ui.ok(&format!("tunnel-e '{}' restart shod", t.name));
            return;
        }
        ui.err(&format!("restart ba systemd nashod: {}", out.lines().next().unwrap_or("")));
    }
    stop_tunnel(ui, t, false);
    match start_tunnel(ui, t) {
        Ok(mode) => { t.mode = mode; let _ = t.save_meta(); }
        Err(e) => ui.err(&e),
    }
}
fn show_logs(ui: &Ui, t: &Tunnel) {
    ui.title(&format!("log-e tunnel-e {}", t.name));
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
            if lines.is_empty() { ui.note("log khaliye"); }
        }
        Err(_) => ui.note("log-i peyda nashod"),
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
}
impl Default for Draft {
    fn default() -> Draft {
        Draft {
            name: String::new(), role: "server".into(), transport: "tcp".into(),
            port: 3080, host: String::new(), token: String::new(), ports: Vec::new(),
            heartbeat: 40, keepalive: 75, mux_con: 8, connection_pool: 8,
            nodelay: true, accept_udp: false, web_port: 0,
            log_level: "info".into(), tls_cert: String::new(), tls_key: String::new(),
        }
    }
}
fn draft_config_toml(d: &Draft) -> String {
    if d.role == "server" {
        let ports = d.ports.iter().map(|p| format!("\"{}\"", toml_escape(p)))
            .collect::<Vec<_>>().join(", ");
        format!(
"# Backhaul server config - tunnel '{}' (sakhte shode ba menu)\n# NOTE: in file token dare, mahramane negah-esh dar.\n[server]\n\
bind_addr = \"0.0.0.0:{}\"\ntransport = \"{}\"\ntoken = \"{}\"\nports = [{}]\n\
heartbeat = {}\nkeepalive_period = {}\nnodelay = {}\naccept_udp = {}\n\
channel_size = 2048\nmux_con = {}\nmux_version = 1\nmux_framesize = 32768\n\
mux_recievebuffer = 4194304\nmux_streambuffer = 65536\n\
tls_cert = \"{}\"\ntls_key = \"{}\"\nsniffer = false\nweb_port = {}\n\
log_level = \"{}\"\nskip_optz = true\n",
            d.name, d.port, d.transport, toml_escape(&d.token), ports,
            d.heartbeat, d.keepalive, d.nodelay, d.accept_udp, d.mux_con,
            toml_escape(&d.tls_cert), toml_escape(&d.tls_key), d.web_port, d.log_level)
    } else {
        format!(
"# Backhaul client config - tunnel '{}' (sakhte shode ba menu)\n# NOTE: in file token dare, mahramane negah-esh dar.\n[client]\n\
remote_addr = \"{}\"\ntransport = \"{}\"\ntoken = \"{}\"\n\
connection_pool = {}\naggressive_pool = false\nkeepalive_period = {}\n\
nodelay = {}\nretry_interval = 3\ndial_timeout = 10\n\
mux_version = 1\nmux_framesize = 32768\nmux_recievebuffer = 4194304\n\
mux_streambuffer = 65536\naccept_udp = {}\nsniffer = false\nweb_port = {}\n\
log_level = \"{}\"\nskip_optz = true\n",
            d.name, toml_escape(&join_host_port(&d.host, d.port)), d.transport,
            toml_escape(&d.token), d.connection_pool, d.keepalive, d.nodelay,
            d.accept_udp, d.web_port, d.log_level)
    }
}
fn draft_server_config(d: &Draft) -> ServerConfig {
    let mut cfg = Config::default();
    cfg.server = ServerConfig {
        bind_addr: format!("0.0.0.0:{}", d.port),
        transport: d.transport.clone(),
        token: d.token.clone(),
        nodelay: d.nodelay,
        keepalive_period: d.keepalive,
        heartbeat: d.heartbeat,
        mux_con: d.mux_con,
        accept_udp: d.accept_udp,
        ports: d.ports.clone(),
        tls_cert: d.tls_cert.clone(),
        tls_key: d.tls_key.clone(),
        web_port: d.web_port,
        log_level: d.log_level.clone(),
        ..Default::default()
    };
    apply_defaults(&mut cfg);
    cfg.server
}
fn show_link_and_qr(ui: &Ui, link: &str) {
    println!("\nlink-e config (in ro bede be server-e client):");
    println!("{}", ui.c("1;32", link));
    ui.note("hoshdar: in link token ro toosh dare, mesle password-e, public-esh nakon");
    match crate::qr::render(link.as_bytes(), ui.color) {
        Some(qr) => {
            println!("\nQR code-e link (ba gooshi scan kon):");
            print!("{}", qr);
        }
        None => ui.note("link baraye QR kheili boland-e, faghat khod-e link ro copy kon"),
    }
}

// ------------------------------------------------------------ wizard helpers
fn ask_name(ui: &Ui, existing: &[Tunnel]) -> Option<String> {
    loop {
        let name = ui.ask("esm-e tunnel chi bashe? (mesal: tunnel-almany)",
                          "ye esm-e delkhah baraye in tunnel, faghat harf, adad, - va _",
                          None)?;
        if !valid_tunnel_name(&name) {
            ui.err("esm motabar nist: faghat harf-e englisi, adad, - va _ (haddaksar 40 harf)");
            continue;
        }
        if existing.iter().any(|t| t.name == name) {
            ui.err("in esm ghablan estefade shode, ye esm-e dige entekhab kon");
            continue;
        }
        return Some(name);
    }
}
fn ask_transport(ui: &Ui, current: Option<&str>) -> Option<String> {
    let mut options: Vec<(&str, &str)> = TRANSPORT_INFO.to_vec();
    if let Some(cur) = current {
        options.insert(0, ("hamoon ghabli bemune", cur));
    }
    let idx = ui.choose("transport (protocol-e tunnel) kodom bashe? (bayad do taraf yeki bashe)",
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
                        ui.err(&format!("port-e {} alan eshghal-e (ye barname-ye dige dare estefade mikone), ye port-e dige bede", port));
                        continue;
                    }
                }
                return Some(port);
            }
            _ => ui.err("port bayad ye adad beyn-e 1 ta 65535 bashe"),
        }
    }
}
fn ask_token(ui: &Ui, current: Option<&str>) -> Option<String> {
    let mut options: Vec<(&str, &str)> = vec![
        ("token-e random besaz", "pishnahad mishe, amn-tar-e"),
        ("khodam token vared mikonam", "bayad daghighan mesle token-e taraf-e moghabel bashe"),
    ];
    if current.is_some() {
        options.insert(0, ("hamoon token-e ghabli bemune", "taghir nemikone"));
    }
    let idx = ui.choose("token (ramz-e tunnel) chetor bashe?", &options, true)?;
    let base = if current.is_some() { 1 } else { 0 };
    if current.is_some() && idx == 0 {
        return current.map(|s| s.to_string());
    }
    if idx == base {
        match gen_token(48) {
            Ok(t) => {
                println!("token-e sakhte shode: {}", ui.c("1;32", &t));
                ui.note("in token ro yeja yaddasht kon, baraye taraf-e moghabel lazem-e");
                return Some(t);
            }
            Err(e) => { ui.err(&e); return None; }
        }
    }
    loop {
        let t = ui.ask("token ro vared kon", "haddaghal 8 harf, bedoon-e fasele", None)?;
        if t.len() < 8 || t.contains(char::is_whitespace) || t.contains('"') {
            ui.err("token zaeef-e ya motabar nist: haddaghal 8 harf, bedoon-e fasele va \"");
            continue;
        }
        return Some(t);
    }
}
fn ask_ports(ui: &Ui, transport: &str, current: Option<&[String]>) -> Option<Vec<String>> {
    let default = current.map(|p| p.join(",")).unwrap_or_else(|| "443".into());
    loop {
        let ans = ui.ask("che port-hayi forward beshan? (ba , joda kon, mesal: 443,8080=80)",
                         "port-haye vorudi-ye in server ke be client miran; 8080=80 yani 8080-e inja be 80-e client; range ham mishe: 443-600",
                         Some(&default))?;
        let ports: Vec<String> = ans.split(',').map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()).collect();
        if ports.is_empty() {
            ui.err("haddaghal ye port lazem-e");
            continue;
        }
        match parse_port_mappings(&ports) {
            Ok(mappings) => {
                // check forwarded ports are free (skip huge ranges' tail)
                let mut busy: Option<u16> = None;
                for m in mappings.iter().take(512) {
                    let free = match transport {
                        "udp" => port_free_udp(m.local_port),
                        "udpmux" => port_free_tcp(m.local_port) && port_free_udp(m.local_port),
                        _ => port_free_tcp(m.local_port),
                    };
                    if !free { busy = Some(m.local_port); break; }
                }
                if let Some(p) = busy {
                    ui.err(&format!("port-e forward-e {} alan eshghal-e, ye port-e dige entekhab kon", p));
                    continue;
                }
                return Some(ports);
            }
            Err(e) => ui.err(&format!("format-e port dorost nist ({}), mesal: 443 ya 8080=80 ya 443-600", e)),
        }
    }
}
fn ask_host(ui: &Ui, question: &str, explanation: &str, current: Option<&str>) -> Option<String> {
    loop {
        let host = ui.ask(question, explanation, current)?;
        if valid_host(&host) { return Some(host); }
        ui.err("IP ya domain motabar nist (mesal: 1.2.3.4 ya example.com)");
    }
}
fn ask_int_range(ui: &Ui, question: &str, explanation: &str, default: i64,
                 min: i64, max: i64) -> Option<i64> {
    loop {
        let ans = ui.ask(question, explanation, Some(&default.to_string()))?;
        match ans.parse::<i64>() {
            Ok(v) if v >= min && v <= max => return Some(v),
            _ => ui.err(&format!("ye adad beyn-e {} ta {} vared kon", min, max)),
        }
    }
}
fn ask_advanced(ui: &Ui, d: &mut Draft) -> Option<()> {
    let want = ui.ask_yes_no("tanzimat-e pishrafte mikhay taghir bedi?",
                             "age kheyr bezani, pishfarz-haye khub estefade mishan", false)?;
    if !want { return Some(()); }
    if d.role == "server" {
        d.heartbeat = ask_int_range(ui, "heartbeat (sanie)",
            "har chand sanie ye ping-e negahdarande ferestade beshe", d.heartbeat, 1, 3600)?;
        d.mux_con = ask_int_range(ui, "mux_con",
            "haddaksar chand connection-e hamzaman rooye har session", d.mux_con, 1, 1024)?;
    } else {
        d.connection_pool = ask_int_range(ui, "connection_pool",
            "chand connection-e amade be server negah dare (bishtar = sorat-e bishtar)", d.connection_pool, 1, 256)?;
    }
    d.keepalive = ask_int_range(ui, "keepalive_period (sanie)",
        "baraye zende negah dashtan-e connection-e khali", d.keepalive, 1, 3600)?;
    d.nodelay = ui.ask_yes_no("nodelay faal bashe?",
        "takhir-e kuchik ro hazf mikone, baraye bazi va chat behtar-e", d.nodelay)?;
    if d.transport == "tcp" {
        d.accept_udp = ui.ask_yes_no("accept_udp faal bashe?",
            "traffic-e UDP ro ham az dakhel-e tunnel-e TCP rad mikone", d.accept_udp)?;
    }
    d.web_port = ask_int_range(ui, "web_port (0 = khamoosh)",
        "safhe-ye vaziyat-e web; ramz nadare, faghat age firewall dari roshan-esh kon", d.web_port, 0, 65535)?;
    if d.web_port > 0 {
        ui.note("hoshdar: web UI ramz nadare va rooye 0.0.0.0 baz mishe, hatman firewall-esh kon");
    }
    let levels = [("info", "mamooli"), ("warn", "faghat hoshdar va khata"),
                  ("debug", "joziat-e bishtar baraye eyb-yabi"), ("error", "faghat khata")];
    if let Some(idx) = ui.choose("log_level chi bashe?", &levels, true) {
        d.log_level = levels[idx].0.to_string();
    }
    Some(())
}
fn setup_tls_cert(ui: &Ui, d: &mut Draft) -> Option<()> {
    if d.role != "server" || !(d.transport == "wss" || d.transport == "wssmux") {
        return Some(());
    }
    ui.title("cert-e TLS");
    ui.note("transport-e entekhabi TLS lazem dare, cert bayad bashe");
    let options = [
        ("cert-e self-signed khodkar besaz", "sari va bedoon-e dardesar, baraye tunnel kafiye"),
        ("cert-e amade daram", "masir-e file-e cert va key ro midam"),
    ];
    let idx = ui.choose("cert chetor bashe?", &options, true)?;
    if idx == 1 {
        loop {
            let cert = ui.ask("masir-e file-e cert", "mesal: /etc/ssl/cert.crt", None)?;
            let key = ui.ask("masir-e file-e key", "mesal: /etc/ssl/cert.key", None)?;
            if Path::new(&cert).exists() && Path::new(&key).exists() {
                d.tls_cert = cert;
                d.tls_key = key;
                return Some(());
            }
            ui.err("in file-ha peyda nashodan, masir ro check kon");
        }
    }
    let _ = ensure_dirs();
    let cert = certs_dir().join(format!("{}.crt", d.name));
    let key = certs_dir().join(format!("{}.key", d.name));
    let Some(openssl) = which_tool("openssl") else {
        ui.err("openssl peyda nashod, nemitunam cert besazam; cert-e amade bede ya openssl nasb kon");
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
        d.tls_cert = cert.display().to_string();
        d.tls_key = key.display().to_string();
        ui.ok(&format!("cert-e self-signed sakhte shod: {}", cert.display()));
        Some(())
    } else {
        ui.err(&format!("sakht-e cert nashod: {}", out.lines().last().unwrap_or("khata")));
        None
    }
}

/// Save draft, create service, open firewall, start. Returns tunnel.
fn finalize_tunnel(ui: &Ui, d: &Draft, start_now: bool, open_fw: bool) -> Option<Tunnel> {
    if let Err(e) = ensure_dirs() { ui.err(&e); return None; }
    let mut t = Tunnel {
        name: d.name.clone(), role: d.role.clone(), transport: d.transport.clone(),
        port: d.port, host: d.host.clone(), link: String::new(),
        mode: "fallback".into(), fw_cleanup: String::new(), scheduled: String::new(),
    };
    if let Err(e) = fs::write(t.config_path(), draft_config_toml(d)) {
        ui.err(&format!("neveshtan-e config nashod: {}", e));
        return None;
    }
    ui.ok(&format!("config save shod: {}", t.config_path().display()));
    if d.role == "server" {
        match export_link(&draft_server_config(d), &join_host_port(&d.host, d.port)) {
            Ok(link) => t.link = link,
            Err(e) => ui.err(&format!("sakht-e link nashod: {}", e)),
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
        ui.note("service sakhte shod vali ejra nashod; az bakhsh-e modiriyat start-esh kon");
    }
    if let Err(e) = t.save_meta() { ui.err(&e); }
    Some(t)
}

fn create_tunnel_wizard(ui: &Ui) {
    ui.title("sakht-e tunnel-e jadid");
    let existing = load_tunnels();
    let mut d = Draft::default();
    // 1) role
    let roles = [
        ("server (Iran - dar-e vorudi)", "karbar be IP-e in server vasl mishe, traffic az inja varede tunnel mishe"),
        ("client (Kharej - samte service)", "service-e asli inja-st, be server vasl mishe va traffic ro migire"),
    ];
    let Some(role_idx) = ui.choose("in server che naghshi dare?", &roles, true) else { return };
    d.role = if role_idx == 0 { "server".into() } else { "client".into() };
    // 2) name
    let Some(name) = ask_name(ui, &existing) else { return };
    d.name = name;

    if d.role == "client" {
        let methods = [
            ("link-e backhaul:// daram", "hame chiz khodkar az link khande mishe, raahat-tar-e"),
            ("dasti vared mikonam", "IP, port, transport va token ro khodam midam"),
        ];
        let Some(m) = ui.choose("tanzimat-e client chetor vared beshe?", &methods, true) else { return };
        if m == 0 {
            loop {
                let Some(link) = ui.ask("link ro paste kon",
                                        "hamoon link-i ke server-e Iran dad, ba backhaul:// shoroo mishe",
                                        None) else { return };
                match parse_link(&link) {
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
                        ui.ok(&format!("link khande shod: server {}:{} transport {}",
                                       d.host, d.port, d.transport));
                        break;
                    }
                    Err(e) => ui.err(&format!("link motabar nist ({}), dobare paste kon", e)),
                }
            }
            if ask_advanced(ui, &mut d).is_none() { return; }
            finish_create(ui, &d);
            return;
        }
    }
    // manual path (server, or client manual)
    let Some(transport) = ask_transport(ui, None) else { return };
    d.transport = transport;
    if d.role == "server" {
        let Some(port) = ask_port(ui, "port-e tunnel chi bashe?",
            "port-i ke client be in vasl mishe; bayad azad bashe va too firewall baz beshe",
            3080, Some(&d.transport.clone())) else { return };
        d.port = port;
        let Some(token) = ask_token(ui, None) else { return };
        d.token = token;
        let Some(ports) = ask_ports(ui, &d.transport.clone(), None) else { return };
        d.ports = ports;
        let Some(host) = ask_host(ui, "IP ya domain-e public-e in server chi-e?",
            "hamoon adres-i ke client az biroon be in server mirese; khodet vared-esh kon",
            None) else { return };
        d.host = host;
    } else {
        let Some(host) = ask_host(ui, "IP ya domain-e server-e Iran chi-e?",
            "adres-e public-e server-i ke naghsh-e server dare", None) else { return };
        d.host = host;
        let Some(port) = ask_port(ui, "port-e tunnel-e server chande?",
            "hamoon port-i ke rooye server entekhab shode", 3080, None) else { return };
        d.port = port;
        let Some(token) = ask_token(ui, None) else { return };
        d.token = token;
        ui.note("yadet bashe transport va token bayad daghighan mesle server bashan");
    }
    if setup_tls_cert(ui, &mut d).is_none() { return; }
    if ask_advanced(ui, &mut d).is_none() { return; }
    finish_create(ui, &d);
}
fn finish_create(ui: &Ui, d: &Draft) {
    ui.title("kholase-ye tunnel");
    println!("  esm: {}", d.name);
    println!("  naghsh: {}", if d.role == "server" { "server (Iran)" } else { "client (Kharej)" });
    println!("  transport: {}", d.transport);
    println!("  adres: {}", join_host_port(&d.host, d.port));
    if d.role == "server" {
        println!("  port-haye forward: {}", d.ports.join(", "));
    }
    let Some(start_now) = ui.ask_yes_no("alan tunnel ejra beshe?",
        "service-e systemd sakhte mishe va bad az restart-e server ham khodkar miyad bala", true)
        else { return };
    let open_fw = if d.role == "server" {
        match ui.ask_yes_no("port-ha too firewall khodkar baz beshan?",
            "ufw/firewalld/iptables/nftables har kodom bashe estefade mishe", true) {
            Some(v) => v,
            None => return,
        }
    } else { false };
    let Some(t) = finalize_tunnel(ui, d, start_now, open_fw) else { return };
    ui.ok(&format!("tunnel-e '{}' sakhte shod", t.name));
    if t.role == "server" && !t.link.is_empty() {
        show_link_and_qr(ui, &t.link);
        ui.note("in link ro bebar rooye server-e Kharej, menu ro baz kon va client besaz");
    }
}

// ------------------------------------------------------------ manage
fn pick_tunnel(ui: &Ui, title: &str) -> Option<Tunnel> {
    let tunnels = load_tunnels();
    if tunnels.is_empty() {
        ui.note("hanooz tunnel-i sakhte nashode; az gozine-ye 1 ye tunnel besaz");
        return None;
    }
    println!("{}", title);
    for (i, t) in tunnels.iter().enumerate() {
        let status = if tunnel_active(t) { "faal" } else { "khamoosh" };
        println!("  {}) {} - {} - {} - port {} - {}",
                 i + 1, t.name,
                 if t.role == "server" { "server/Iran" } else { "client/Kharej" },
                 t.transport, t.port, status);
    }
    println!("  0) bazgasht");
    loop {
        let ans = ui.read_line("shomare-ye tunnel: ")?;
        match ans.parse::<usize>() {
            Ok(0) => return None,
            Ok(n) if n >= 1 && n <= tunnels.len() => return Some(tunnels[n - 1].clone()),
            _ => ui.err("shomare motabar nist"),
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
    } else {
        d.token = cfg.client.token;
        d.connection_pool = if cfg.client.connection_pool > 0 { cfg.client.connection_pool } else { 8 };
        d.keepalive = if cfg.client.keepalive_period > 0 { cfg.client.keepalive_period } else { 75 };
        d.nodelay = cfg.client.nodelay;
        d.accept_udp = cfg.client.accept_udp;
        d.web_port = cfg.client.web_port;
        if !cfg.client.log_level.is_empty() { d.log_level = cfg.client.log_level; }
    }
    Some(d)
}
fn edit_tunnel(ui: &Ui, t: &mut Tunnel) {
    ui.title(&format!("virayesh-e tunnel-e {}", t.name));
    let Some(mut d) = draft_from_tunnel(t) else {
        ui.err("config-e tunnel khande nashod");
        return;
    };
    let was_active = tunnel_active(t);
    if was_active {
        ui.note("baraye virayesh aval tunnel ro motevaghef mikonam");
        stop_tunnel(ui, t, false);
        thread::sleep(Duration::from_millis(300));
    }
    let Some(transport) = ask_transport(ui, Some(&d.transport.clone())) else { return };
    d.transport = transport;
    if d.role == "server" {
        let Some(port) = ask_port(ui, "port-e tunnel chi bashe?",
            "port-i ke client be in vasl mishe", d.port, Some(&d.transport.clone())) else { return };
        d.port = port;
    } else {
        let Some(host) = ask_host(ui, "IP ya domain-e server chi-e?", "",
                                  Some(&d.host.clone())) else { return };
        d.host = host;
        let Some(port) = ask_port(ui, "port-e tunnel-e server chande?", "", d.port, None)
            else { return };
        d.port = port;
    }
    let Some(token) = ask_token(ui, Some(&d.token.clone())) else { return };
    d.token = token;
    if d.role == "server" {
        let Some(ports) = ask_ports(ui, &d.transport.clone(), Some(&d.ports.clone()))
            else { return };
        d.ports = ports;
        let Some(host) = ask_host(ui, "IP ya domain-e public-e in server chi-e?", "",
                                  Some(&d.host.clone())) else { return };
        d.host = host;
    }
    if setup_tls_cert(ui, &mut d).is_none() { return; }
    if ask_advanced(ui, &mut d).is_none() { return; }
    // close old firewall rules, write new config, reopen, restart
    fw_close(ui, &t.fw_cleanup);
    t.transport = d.transport.clone();
    t.port = d.port;
    t.host = d.host.clone();
    t.fw_cleanup = String::new();
    if let Err(e) = fs::write(t.config_path(), draft_config_toml(&d)) {
        ui.err(&format!("neveshtan-e config nashod: {}", e));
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
    ui.ok("tanzimat-e jadid save shod");
    if was_active {
        match start_tunnel(ui, t) {
            Ok(mode) => { t.mode = mode; let _ = t.save_meta(); }
            Err(e) => ui.err(&e),
        }
    }
    if t.role == "server" && !t.link.is_empty() {
        ui.note("link-e jadid (age token/port avaz shode, link-e ghabli dige kar nemikone):");
        show_link_and_qr(ui, &t.link);
    }
}
fn delete_tunnel(ui: &Ui, t: &Tunnel) {
    let Some(yes) = ui.ask_yes_no(&format!("tunnel-e '{}' hazf beshe?", t.name),
        "service motevaghef va hazf mishe, config pak mishe, firewall baste mishe", false)
        else { return };
    if !yes { ui.note("hazf laghv shod"); return; }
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
    ui.ok(&format!("tunnel-e '{}' hazf shod", t.name));
}
fn manage_tunnels(ui: &Ui) {
    loop {
        ui.title("modiriyat-e tunnel-ha");
        let Some(mut t) = pick_tunnel(ui, "kodom tunnel?") else { return };
        loop {
            ui.title(&format!("tunnel-e {} ({} - {} - port {})", t.name,
                              if t.role == "server" { "server/Iran" } else { "client/Kharej" },
                              t.transport, t.port));
            println!("  vaziyat: {}", if tunnel_active(&t) { "faal" } else { "khamoosh" });
            let mut options: Vec<(&str, &str)> = vec![
                ("start", "tunnel ro ejra kon"),
                ("stop", "tunnel ro motevaghef kon"),
                ("restart", "tunnel ro dobare ejra kon"),
                ("virayesh", "port, transport, token va port-haye forward ro avaz kon"),
                ("log", "akharin log-ha ro neshon bede"),
            ];
            if t.role == "server" {
                options.push(("neshon dadan-e link + QR", "link-e config baraye client"));
            }
            options.push(("hazf", "tunnel ro kamel hazf kon"));
            let Some(idx) = ui.choose("chi kar konam?", &options, true) else { break };
            let label = options[idx].0;
            match label {
                "start" => match start_tunnel(ui, &t) {
                    Ok(mode) => { t.mode = mode; let _ = t.save_meta(); }
                    Err(e) => ui.err(&e),
                },
                "stop" => stop_tunnel(ui, &t, false),
                "restart" => restart_tunnel(ui, &mut t),
                "virayesh" => edit_tunnel(ui, &mut t),
                "log" => show_logs(ui, &t),
                "neshon dadan-e link + QR" => {
                    if t.link.is_empty() {
                        ui.err("link-i baraye in tunnel sabt nashode");
                    } else {
                        show_link_and_qr(ui, &t.link);
                    }
                }
                "hazf" => { delete_tunnel(ui, &t); break; }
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
fn show_status(ui: &Ui) {
    ui.title("vaziyat-e tunnel-ha");
    let tunnels = load_tunnels();
    if tunnels.is_empty() {
        ui.note("hanooz tunnel-i sakhte nashode");
        return;
    }
    for t in &tunnels {
        let active = tunnel_active(t);
        println!("\n  {} - {} - {} - port {}",
                 ui.c("1;36", &t.name),
                 if t.role == "server" { "server/Iran" } else { "client/Kharej" },
                 t.transport, t.port);
        println!("    vaziyat: {}", if active { ui.c("1;32", "faal") } else { ui.c("1;31", "khamoosh") });
        println!("    ravesh-e ejra: {}", if t.mode == "systemd" { "systemd (Restart=always)" } else { "pas-zamine (nohup)" });
        if t.role == "server" {
            let listening = !tunnel_port_free(&t.transport, t.port);
            println!("    port-e tunnel gush mide: {}", if listening { "are" } else { "kheyr" });
        }
        match established_connections(t) {
            Some(n) => println!("    connection-haye faal (ss): {}", n),
            None => println!("    connection-ha: na-moshakhas (ss peyda nashod)"),
        }
        match tunnel_traffic(t) {
            Some((i, e)) => println!("    traffic (systemd IPAccounting): vorudi {} / khoruji {}",
                                      human_bytes(i), human_bytes(e)),
            None => println!("    traffic: na-moshakhas (faghat ba systemd va IPAccounting moshakhas mishe)"),
        }
        if !t.scheduled.is_empty() {
            println!("    restart-e zamanbandi shode: har roz saat {}", t.scheduled);
        }
    }
    ui.note("\nhealth check: service-haye systemd ba Restart=always khodkar dobare ejra mishan age tunnel biofte");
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
        ui.ok(&format!("restart-e zamanbandi shode-ye '{}' hazf shod", t.name));
    }
}
fn scheduled_restart_menu(ui: &Ui) {
    ui.title("restart-e zamanbandi shode");
    ui.note("masalan har shab saat 04:00 tunnel restart beshe ta taze bemune");
    let Some(mut t) = pick_tunnel(ui, "baraye kodom tunnel?") else { return };
    if !t.scheduled.is_empty() {
        println!("alan faal-e: har roz saat {}", t.scheduled);
        let options = [("taghir-e saat", ""), ("khamoosh kardan", "")];
        let Some(idx) = ui.choose("chi kar konam?", &options, true) else { return };
        if idx == 1 {
            remove_scheduled_restart(ui, &t, false);
            t.scheduled = String::new();
            let _ = t.save_meta();
            return;
        }
    }
    if !systemd_available() {
        ui.err("restart-e zamanbandi shode systemd lazem dare va alan dar dastres nist");
        return;
    }
    let time = loop {
        let Some(ans) = ui.ask("saat-e restart chi bashe? (mesal: 04:00)",
                               "format HH:MM, 24 saati", Some("04:00")) else { return };
        let parts: Vec<&str> = ans.split(':').collect();
        if parts.len() == 2 {
            if let (Ok(h), Ok(m)) = (parts[0].parse::<u32>(), parts[1].parse::<u32>()) {
                if h < 24 && m < 60 {
                    break format!("{:02}:{:02}", h, m);
                }
            }
        }
        ui.err("saat motabar nist, mesal: 04:00");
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
    if fs::write(dir.join(t.restart_unit_name()), restart_unit).is_err()
        || fs::write(dir.join(t.timer_name()), timer).is_err() {
        ui.err("neveshtan-e timer nashod");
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
        ui.ok(&format!("restart-e zamanbandi shode faal shod: har roz saat {}", time));
    } else {
        ui.err(&format!("faal kardan-e timer nashod: {}", out.lines().next().unwrap_or("")));
    }
}

// ------------------------------------------------------------ protocol test
fn protocol_test_menu(ui: &Ui) {
    ui.title("test-e protocol-ha");
    ui.note("har protocol joda test mishe, hodoodan 15 sanie har kodom, ping va sorat-esh moshakhas mishe");
    let options = [
        ("in server-e test-e (Iran)", "rooye server-e Iran ejra kon, port-ha khodkar baz mishan"),
        ("client-e test-am (Kharej)", "link ro paste kon, hame-ye protocol-ha test mishan"),
    ];
    let Some(idx) = ui.choose("in server che naghshi dare?", &options, true) else { return };
    if idx == 0 {
        let Some(t) = pick_tunnel(ui, "az kodom tunnel-e server estefade konam?") else { return };
        if t.role != "server" {
            ui.err("in tunnel client-e, baraye test server ye tunnel-e server lazem-e");
            return;
        }
        let Ok(mut cfg) = load_config(&t.config_path().display().to_string()) else {
            ui.err("config khande nashod");
            return;
        };
        apply_defaults(&mut cfg);
        let Some(secs) = ask_int_range(ui, "test server chand sanie baz bemune?",
            "bad az in modat khodkar baste mishe", 300, 10, 3600) else { return };
        ui.note("test server shoroo shod; rooye client gozine-ye test ro bezan");
        let _ = run_test_server(cfg.server, t.port, secs as u64, true);
    } else {
        let Some(link) = ui.ask("link-e backhaul:// ro paste kon", "", None) else { return };
        let data = match parse_link(&link) {
            Ok(d) => d,
            Err(e) => { ui.err(&format!("link motabar nist: {}", e)); return; }
        };
        let Some(secs) = ask_int_range(ui, "har protocol chand sanie test beshe?",
            "pishfarz 15 sanie", 15, 1, 120) else { return };
        let base = split_host_port(&data.addr).map(|(_, p)| p).unwrap_or(3080);
        let _ = run_protocol_test(&data, base, secs as f64, None, None);
    }
}

// ------------------------------------------------------------ backup / restore
fn timestamp() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
    let (d, mo, h, mi, s) = civil_from_unix(secs);
    format!("{:02}{:02}-{:02}{:02}{:02}", mo, d, h, mi, s)
}
fn backup_menu(ui: &Ui) {
    ui.title("backup va restore");
    let options = [
        ("backup begir", "az hame-ye tunnel-ha va cert-ha ye file-e tar.gz misaze"),
        ("restore kon", "az ye file-e backup tunnel-ha ro barmigardoone"),
    ];
    let Some(idx) = ui.choose("chi kar konam?", &options, true) else { return };
    let Some(tar) = which_tool("tar") else {
        ui.err("tar peyda nashod, backup nemishe gereft");
        return;
    };
    if idx == 0 {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        let default = format!("{}/backhaul-backup-{}.tar.gz", home, timestamp());
        let Some(path) = ui.ask("backup koja save beshe?",
                                "in file token-haye tunnel-ha ro dare, mahramane negah-esh dar",
                                Some(&default)) else { return };
        if let Err(e) = ensure_dirs() { ui.err(&e); return; }
        let cmd: Vec<String> = vec![tar, "-czf".into(), path.clone(),
            "-C".into(), managed_dir().display().to_string(),
            "tunnels".into(), "certs".into()];
        let (ok, out) = run_quiet(&cmd);
        if ok {
            ui.ok(&format!("backup sakhte shod: {}", path));
        } else {
            ui.err(&format!("backup nashod: {}", out.lines().next().unwrap_or("")));
        }
    } else {
        let Some(path) = ui.ask("masir-e file-e backup chi-e?", "mesal: /root/backhaul-backup.tar.gz", None)
            else { return };
        if !Path::new(&path).exists() {
            ui.err("in file peyda nashod");
            return;
        }
        let Some(yes) = ui.ask_yes_no("restore anjam beshe?",
            "tunnel-haye ham-esm ba backup jaygozin mishan", false) else { return };
        if !yes { ui.note("restore laghv shod"); return; }
        if let Err(e) = ensure_dirs() { ui.err(&e); return; }
        let cmd: Vec<String> = vec![tar, "-xzf".into(), path.clone(),
            "-C".into(), managed_dir().display().to_string()];
        let (ok, out) = run_quiet(&cmd);
        if !ok {
            ui.err(&format!("restore nashod: {}", out.lines().next().unwrap_or("")));
            return;
        }
        let tunnels = load_tunnels();
        ui.ok(&format!("restore tamoom shod, {} tunnel bargardoonde shod", tunnels.len()));
        let Some(start) = ui.ask_yes_no("hame-ye tunnel-ha ejra beshan?",
            "service-haye systemd dobare sakhte mishan", true) else { return };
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
fn update_menu(ui: &Ui) {
    ui.title("update-e script");
    ui.note(&format!("version-e alan: {}", VERSION));
    let Some(curl) = which_tool("curl").or_else(|| which_tool("wget")) else {
        ui.err("curl ya wget peyda nashod, update nemishe");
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
    ui.note("daram version-e jadid ro az GitHub check mikonam...");
    let (ok, json) = fetch("https://api.github.com/repos/mhrdd47/backhaul-rust/releases/latest", None);
    if !ok {
        ui.err("be GitHub vasl nashodam, internet ro check kon");
        return;
    }
    let latest = json.split("\"tag_name\"").nth(1)
        .and_then(|s| s.split('"').nth(1)).unwrap_or("").to_string();
    if latest.is_empty() {
        ui.err("version-e jadid khande nashod");
        return;
    }
    println!("akharin version: {}", latest);
    if !version_newer(&latest, VERSION) {
        ui.ok("script-e to be-rooz-e, update-i nist");
        return;
    }
    let Some(yes) = ui.ask_yes_no(&format!("be {} update konam?", latest),
        "binary-e jadid download mishe, checksum-esh check mishe, tunnel-ha restart mishan", true)
        else { return };
    if !yes { return; }
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => { ui.err(&format!("architecture-e {} poshtibani nemishe", other)); return; }
    };
    let asset = format!("backhaul-linux-{}", arch);
    let dir = match temp_dir_unique("update") { Ok(d) => d, Err(e) => { ui.err(&e); return; } };
    let bin_path = dir.join(&asset);
    let base = format!("https://github.com/mhrdd47/backhaul-rust/releases/download/{}", latest);
    let (ok, _) = fetch(&format!("{}/{}", base, asset), Some(&bin_path.display().to_string()));
    if !ok {
        ui.err("download-e binary nashod");
        return;
    }
    // checksum verify
    let sums_path = dir.join("checksums.txt");
    let (sok, _) = fetch(&format!("{}/checksums.txt", base), Some(&sums_path.display().to_string()));
    if sok {
        if let (Ok(sums), Some(sha)) = (fs::read_to_string(&sums_path), which_tool("sha256sum")) {
            let expected = sums.lines()
                .find(|l| l.contains(&asset))
                .and_then(|l| l.split_whitespace().next())
                .unwrap_or("").to_string();
            let (_, out) = run_quiet(&[sha, bin_path.display().to_string()]);
            let actual = out.split_whitespace().next().unwrap_or("").to_string();
            if !expected.is_empty() && expected != actual {
                ui.err("checksum dorost nist, update laghv shod (file dast-kari shode?)");
                return;
            }
            ui.ok("checksum taeed shod");
        }
    } else {
        ui.note("checksums.txt too release nabood, bedoon-e checksum edame midam");
    }
    let exe = exe_path();
    let new_path = exe.with_extension("new");
    if fs::copy(&bin_path, &new_path).is_err() {
        ui.err(&format!("neveshtan rooye {} nashod (root hasti?)", new_path.display()));
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&new_path, fs::Permissions::from_mode(0o755));
    }
    if fs::rename(&new_path, &exe).is_err() {
        ui.err("jaygozin kardan-e binary nashod");
        return;
    }
    ui.ok(&format!("update tamoom shod: {}", latest));
    for mut t in load_tunnels() {
        if tunnel_active(&t) {
            restart_tunnel(ui, &mut t);
        }
    }
    ui.note("baraye didan-e version-e jadid, menu ro bebandid va dobare baz konid");
}

// ------------------------------------------------------------ uninstall + help
fn uninstall_menu(ui: &Ui) {
    ui.title("hazf-e kamel");
    ui.note("hame-ye tunnel-ha, service-ha, config-ha va rule-haye firewall hazf mishan");
    let Some(yes) = ui.ask_yes_no("motmaeni mikhay hame chi hazf beshe?", "", false) else { return };
    if !yes { ui.note("laghv shod"); return; }
    let Some(confirm) = ui.ask("baraye taeed benevis: HAZF", "", None) else { return };
    if confirm != "HAZF" {
        ui.note("taeed dorost nabood, chizi hazf nashod");
        return;
    }
    for t in load_tunnels() {
        stop_tunnel(ui, &t, true);
        fw_close(ui, &t.fw_cleanup);
        remove_scheduled_restart(ui, &t, true);
        let _ = fs::remove_file(unit_dir().join(t.unit_name()));
    }
    if systemd_available() {
        let mut cmd = systemctl_args();
        cmd.push("daemon-reload".into());
        let _ = run_quiet(&cmd);
    }
    let _ = fs::remove_dir_all(managed_dir());
    ui.ok("hame-ye tunnel-ha va config-ha hazf shodan");
    let Some(del_bin) = ui.ask_yes_no("khode binary-e backhaul ham hazf beshe?",
        &format!("masir: {}", exe_path().display()), false) else { return };
    if del_bin {
        match fs::remove_file(exe_path()) {
            Ok(()) => ui.ok("binary ham hazf shod, khodahafez!"),
            Err(e) => ui.err(&format!("hazf-e binary nashod: {}", e)),
        }
    }
}
fn help_menu(ui: &Ui) {
    ui.title("rahnama");
    println!("Backhaul ye tunnel-e baraks-e: karbar be server-e Iran vasl mishe,
traffic az tunnel mire be server-e Kharej ke service-e asli oonja-st.

Ghadam-ha:
  1. Rooye Iran: az menu tunnel-e server besaz, link ro begir.
  2. Rooye Kharej: az menu tunnel-e client besaz, link ro paste kon.
  3. Tamoom-e. Service khodkar sakhte mishe va bad az restart-e
     server ham khodkar miyad bala.

Transport-ha:");
    for (name, expl) in TRANSPORT_INFO {
        println!("  {:8} {}", name, expl);
    }
    println!("
Dastoor-haye khate farman (bedoon-e menu):
  backhaul                          menu (hamin safhe)
  backhaul -c config.toml           ejra az config
  backhaul -gen-token               token-e random
  backhaul -c server.toml -export-link -public-addr IP:3080
  backhaul -link \"backhaul://...\"   client mostaghim az link
  backhaul -test -link \"...\"        test-e protocol-ha
  backhaul -v                       version

Nokte-haye amniati:
  - Link token ro toosh dare, mesle password-e, public-esh nakon.
  - Web UI (web_port) ramz nadare, faghat ba firewall roshan-esh kon.
  - Port-e tunnel ro too firewall va security group-e abri baz kon.");
}

// ------------------------------------------------------------ main menu
pub fn run_menu() {
    let ui = Ui::new();
    if let Err(e) = ensure_dirs() {
        ui.err(&format!("sakht-e folder-e tanzimat nashod: {}", e));
        ui.note("age root nisti, tanzimat too ~/.config/backhaul save mishan");
    }
    loop {
        ui.banner();
        let tunnels = load_tunnels();
        let active = tunnels.iter().filter(|t| tunnel_active(t)).count();
        println!("tunnel-ha: {} ({} faal)   folder-e tanzimat: {}",
                 tunnels.len(), active, managed_dir().display());
        let options = [
            ("sakht-e tunnel-e jadid", "ba soal-javab, tozih kenar-e har tanzim"),
            ("modiriyat-e tunnel-ha", "start/stop/restart/virayesh/log/hazf"),
            ("vaziyat-e tunnel-ha", "faal ya khamoosh, connection, traffic"),
            ("test-e protocol-ha", "ping va sorat-e har protocol"),
            ("sakht-e token-e random", "ramz-e ghavi baraye tunnel"),
            ("restart-e zamanbandi shode", "masalan har shab saat 04:00"),
            ("backup va restore", "az hame-ye tunnel-ha backup begir"),
            ("update-e script", "check va nasb-e version-e jadid az GitHub"),
            ("rahnama", "tozih-e kamel-e kar ba script"),
            ("hazf-e kamel", "pak kardan-e hame chi"),
        ];
        println!();
        for (i, (label, expl)) in options.iter().enumerate() {
            println!("  {}) {} - {}", i + 1, label, ui.c("2", expl));
        }
        println!("  0) khoruj");
        let Some(ans) = ui.read_line("\nshomare ro vared kon: ") else { break };
        match ans.parse::<usize>() {
            Ok(0) => { println!("khodahafez Mehrdad!"); break; }
            Ok(1) => create_tunnel_wizard(&ui),
            Ok(2) => manage_tunnels(&ui),
            Ok(3) => show_status(&ui),
            Ok(4) => protocol_test_menu(&ui),
            Ok(5) => {
                ui.title("sakht-e token-e random");
                if let Some(len) = ask_int_range(&ui, "tool-e token chand harf bashe?",
                    "pishfarz 48 harf, beyn-e 16 ta 256", 48, 16, 256) {
                    match gen_token(len as usize) {
                        Ok(t) => {
                            println!("token: {}", ui.c("1;32", &t));
                            ui.note("in ro too config-e har do taraf paste kon");
                        }
                        Err(e) => ui.err(&e),
                    }
                }
            }
            Ok(6) => scheduled_restart_menu(&ui),
            Ok(7) => backup_menu(&ui),
            Ok(8) => update_menu(&ui),
            Ok(9) => help_menu(&ui),
            Ok(10) => uninstall_menu(&ui),
            _ => { ui.err("shomare motabar nist, ye adad beyn-e 0 ta 10 vared kon"); continue; }
        }
        ui.pause();
    }
}
