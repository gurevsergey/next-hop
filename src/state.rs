//! Persistent state, settings and the list of locations.

use crate::util::{die, hex, servers_file, state_file, write_json};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct Rule {
    pub action: String,
    pub kind: String,
    pub value: String,
    /// Location of a `tun` rule; the main one when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loc: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Default)]
#[serde(default)]
pub struct State {
    /// Subscription link.
    pub url: Option<String>,
    /// Main location (its name in the subscription); remembered after `hop off`.
    pub location: Option<String>,
    /// true: everything else goes through `location`; false: directly.
    pub tunnel: bool,
    pub killswitch: bool,
    pub rules: Vec<Rule>,
    pub settings: Map<String, Value>,
    /// Last measurements: name -> ms, null when the server did not answer.
    pub ping: BTreeMap<String, Option<u64>>,
    /// Optional local CA overrides, keyed by subscription profile name.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub tls_trust: BTreeMap<String, ProfileTrust>,
    /// Clash API secret.
    pub secret: Option<String>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct ProfileTrust {
    pub server: String,
    pub port: u16,
    pub server_name: String,
    pub ca_file: std::path::PathBuf,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Server {
    pub name: String,
    pub outbound: Value,
}

/// key, help
pub const SETTINGS: &[(&str, &str)] = &[
    ("local_dns", "domains resolved by your router, not via the tunnel"),
    ("remote_dns", "DoH server for everything else, or \"local\" to use your router"),
    ("ipv6", "return IPv6 addresses (only if your ISP and the exit server have IPv6)"),
    ("failover", "switch to another server of the same country if the current one dies"),
    ("log", "sing-box log level: debug, info, warn, error"),
];

pub fn default_setting(key: &str) -> Value {
    match key {
        "local_dns" => json!([]),
        "remote_dns" => json!("1.1.1.1"),
        "ipv6" => json!(false),
        "failover" => json!(true),
        "log" => json!("warn"),
        _ => Value::Null,
    }
}

impl State {
    pub fn setting(&self, key: &str) -> Value {
        self.settings.get(key).cloned().unwrap_or_else(|| default_setting(key))
    }

    pub fn setting_str(&self, key: &str) -> String {
        self.setting(key).as_str().unwrap_or_default().to_string()
    }

    pub fn setting_bool(&self, key: &str) -> bool {
        self.setting(key).as_bool().unwrap_or(false)
    }

    pub fn setting_list(&self, key: &str) -> Vec<String> {
        match self.setting(key) {
            Value::Array(items) => items.iter().filter_map(|v| v.as_str().map(String::from)).collect(),
            _ => Vec::new(),
        }
    }

    pub fn secret(&self) -> &str {
        self.secret.as_deref().unwrap_or("")
    }

    pub fn tun_rules(&self) -> Vec<&Rule> {
        self.rules.iter().filter(|r| r.action == "tun").collect()
    }

    pub fn load() -> State {
        let path = state_file();
        if !path.exists() {
            return State::default();
        }
        let text = fs::read_to_string(&path)
            .unwrap_or_else(|e| die(format!("could not read {}: {e}", path.display())));
        serde_json::from_str(&text).unwrap_or_else(|e| die(format!("{} is broken: {e}", path.display())))
    }

    pub fn save(&mut self) {
        if self.secret.as_deref().unwrap_or("").is_empty() {
            self.secret = Some(new_secret());
        }
        write_json(&state_file(), self);
    }
}

fn new_secret() -> String {
    let mut buf = [0u8; 16];
    let read = fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut buf));
    if let Err(e) = read {
        die(format!("could not read /dev/urandom: {e}"));
    }
    hex(&buf)
}

pub fn read_servers() -> Option<Vec<Server>> {
    let path = servers_file();
    let text = fs::read_to_string(&path).ok()?;
    Some(serde_json::from_str(&text).unwrap_or_else(|e| die(format!("{} is broken: {e}", path.display()))))
}

pub fn load_servers() -> Vec<Server> {
    read_servers().unwrap_or_else(|| die("no locations yet — run: hop sub <url> && hop update"))
}
