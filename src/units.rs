//! systemd units, the kill switch files and desktop notifications.

use crate::util::{config_file, die, home, MARK, SING_BOX, TUN};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};

pub const UNIT: &str = "hop.service";
pub const UPDATE_TIMER: &str = "hop-update.timer";
pub const WATCH_TIMER: &str = "hop-watch.timer";
pub const RELOAD_PATH: &str = "hop-reload.path";
/// A system unit, installed with `hop killswitch install`.
pub const KILLSWITCH_UNIT: &str = "hop-killswitch.service";
const WAYBAR_SIGNAL: u32 = 9;

fn hop() -> String {
    let exe = std::env::current_exe().and_then(fs::canonicalize);
    exe.unwrap_or_else(|e| die(format!("cannot find my own path: {e}"))).to_string_lossy().into_owned()
}

fn unit_dir() -> PathBuf {
    home().join(".config").join("systemd").join("user")
}

fn units() -> Vec<(&'static str, String)> {
    let hop = hop();
    let config = config_file();
    let config = config.display();
    vec![
        // render/select take no lock: they are run by `systemctl restart` from inside
        // a hop command that already holds it
        (UNIT, format!(
"[Unit]
Description=hop (sing-box tunnel)
After=network-online.target

[Service]
ExecStartPre={hop} render
ExecStart={SING_BOX} run -c {config}
ExecStartPost={hop} select
Restart=on-failure
RestartSec=2

[Install]
WantedBy=default.target
")),
        // NetworkManager rewrites resolv.conf when the network changes; the config is then
        // rebuilt for the new router (its address is needed for DNS and route exclusions)
        (RELOAD_PATH, String::from(
"[Unit]
Description=hop: watch for network (resolv.conf) changes

[Path]
PathChanged=/etc/resolv.conf

[Install]
WantedBy=default.target
")),
        ("hop-reload.service", format!(
"[Unit]
Description=hop: rebuild config after network change

[Service]
Type=oneshot
ExecStart={hop} reload
")),
        ("hop-update.service", format!(
"[Unit]
Description=hop: update subscription

[Service]
Type=oneshot
ExecStart={hop} update --quiet
")),
        (UPDATE_TIMER, String::from(
"[Unit]
Description=hop: update subscription hourly

[Timer]
OnCalendar=hourly
RandomizedDelaySec=5min
Persistent=true

[Install]
WantedBy=timers.target
")),
        ("hop-watch.service", format!(
"[Unit]
Description=hop: switch to another server if the current one is dead

[Service]
Type=oneshot
ExecStart={hop} watch
")),
        (WATCH_TIMER, String::from(
"[Unit]
Description=hop: check the current server every minute

[Timer]
OnBootSec=2min
OnUnitActiveSec=1min

[Install]
WantedBy=timers.target
")),
    ]
}

fn systemctl_status(args: &[&str], system: bool) -> bool {
    let mut cmd = Command::new("systemctl");
    if !system {
        cmd.arg("--user");
    }
    cmd.args(args).status().is_ok_and(|s| s.success())
}

/// Run systemctl; with `check`, a failure is fatal.
pub fn systemctl(args: &[&str], check: bool, system: bool) {
    if !systemctl_status(args, system) && check {
        die(format!("systemctl {} failed", args.join(" ")));
    }
}

pub fn unit_active(unit: &str, system: bool) -> bool {
    systemctl_status(&["is-active", "-q", unit], system)
}

pub fn unit_enabled(unit: &str) -> bool {
    systemctl_status(&["is-enabled", "-q", unit], false)
}

pub fn is_active() -> bool {
    unit_active(UNIT, false)
}

pub fn install_units() {
    let dir = unit_dir();
    if let Err(e) = fs::create_dir_all(&dir) {
        die(format!("could not create {}: {e}", dir.display()));
    }
    let mut changed = false;
    for (name, text) in units() {
        let file = dir.join(name);
        if fs::read_to_string(&file).ok().as_deref() != Some(text.as_str()) {
            if let Err(e) = fs::write(&file, &text) {
                die(format!("could not write {}: {e}", file.display()));
            }
            changed = true;
        }
    }
    if changed {
        systemctl(&["daemon-reload"], true, false);
    }
    for unit in [RELOAD_PATH, WATCH_TIMER] {
        if !unit_active(unit, false) {
            systemctl(&["enable", "--now", "-q", unit], true, false);
        }
    }
}

/// The last lines of the service log.
pub fn journal_tail() -> String {
    let out = Command::new("journalctl").args(["--user", "-u", UNIT, "-n", "5", "--no-pager", "-o", "cat"]).output();
    out.map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default()
}

pub fn notify(title: &str, body: &str) {
    let _ = Command::new("notify-send")
        .args(["-a", "hop", "-t", "4000", title, body])
        .stderr(Stdio::null())
        .status();
}

/// Waybar dies from a signal it does not expect, so it is sent only when the hop
/// module with this signal is present in its config.
pub fn refresh_bar() {
    let conf = home().join(".config").join("waybar").join("modules.jsonc");
    let Ok(text) = fs::read_to_string(conf) else { return };
    if text.contains("hop waybar") && text.contains(&format!("\"signal\": {WAYBAR_SIGNAL}")) {
        let _ = Command::new("pkill")
            .args([&format!("-RTMIN+{WAYBAR_SIGNAL}"), "-x", "waybar"])
            .stderr(Stdio::null())
            .status();
    }
}

/// Kill switch: a system nftables table rejects everything that goes neither into the
/// tunnel nor to the local network; sing-box's own connections carry MARK and pass.
/// A polkit rule lets the user switch it without a password.
/// Returns (file name, install path, contents).
pub fn killswitch_files() -> Vec<(&'static str, String, String)> {
    let user = std::env::var("USER").unwrap_or_default();
    vec![
        ("killswitch.nft", "/etc/hop/killswitch.nft".to_string(), format!(
"table inet hop_killswitch
delete table inet hop_killswitch
table inet hop_killswitch {{
    chain output {{
        type filter hook output priority filter; policy accept;
        oifname {{ \"lo\", \"{TUN}\" }} accept
        meta mark {MARK:#x} accept
        ip daddr {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 }} accept
        ip6 daddr {{ fe80::/10, fc00::/7, ff00::/8 }} accept
        counter reject with icmpx admin-prohibited
    }}
}}
")),
        (KILLSWITCH_UNIT, format!("/etc/systemd/system/{KILLSWITCH_UNIT}"), String::from(
"[Unit]
Description=hop kill switch (block traffic outside the tunnel)

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/nft -f /etc/hop/killswitch.nft
ExecStop=/usr/bin/nft delete table inet hop_killswitch
")),
        ("50-hop-killswitch.rules", "/etc/polkit-1/rules.d/50-hop-killswitch.rules".to_string(), format!(
"// hop: {user} may start/stop the kill switch without a password
polkit.addRule(function(action, subject) {{
    if (action.id == \"org.freedesktop.systemd1.manage-units\" &&
        action.lookup(\"unit\") == \"{KILLSWITCH_UNIT}\" &&
        subject.user == \"{user}\") {{
        return polkit.Result.YES;
    }}
}});
")),
    ]
}

pub fn killswitch_installed() -> bool {
    PathBuf::from(format!("/etc/systemd/system/{KILLSWITCH_UNIT}")).exists()
}
