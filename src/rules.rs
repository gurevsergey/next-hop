//! Routing rules: kinds, presets and remote rule-sets.

use crate::names::en_opt;
use crate::net::Net;
use crate::state::{Rule, State};
use serde_json::{json, Map, Value};

pub const KINDS: &[&str] = &["app", "site", "ip", "set"];
pub const ACTIONS: &[&str] = &["direct", "tun", "block"];

/// name, rules as (action, rule-set), help
pub const PRESETS: &[(&str, &[(&str, &str)], &str)] = &[
    ("ads", &[("block", "geosite-category-ads-all")], "block ads and trackers"),
    ("ru", &[("direct", "geosite-category-ru"), ("direct", "geoip-ru")], "Russian sites and IPs directly"),
    ("ru-gov", &[("direct", "geosite-category-gov-ru")], "Russian government sites (gosuslugi etc.) directly"),
    ("ru-banks", &[("direct", "geosite-category-bank-ru")], "Russian banks directly"),
];

/// "geosite-yandex" or an .srs URL -> (tag, url). Rule-sets come from the SagerNet projects.
pub fn rule_set_source(value: &str) -> Result<(String, String), String> {
    if value.starts_with("http://") || value.starts_with("https://") {
        let path = value.split(['?', '#']).next().unwrap_or(value);
        let file = path.rsplit('/').next().unwrap_or("");
        let stem = file.rsplit_once('.').map_or(file, |(stem, _)| stem);
        return Ok((stem.to_string(), value.to_string()));
    }
    let repo = match value.split_once('-') {
        Some(("geosite", _)) => "sing-geosite",
        Some(("geoip", _)) => "sing-geoip",
        _ => return Err(format!("unknown rule-set '{value}': use geosite-<name>, geoip-<cc> or an .srs URL")),
    };
    Ok((value.to_string(), format!("https://raw.githubusercontent.com/SagerNet/{repo}/rule-set/{value}.srs")))
}

pub fn guess_kind(value: &str) -> &'static str {
    if Net::parse(value).is_some() {
        "ip"
    } else if ["geosite-", "geoip-", "http://", "https://"].iter().any(|p| value.starts_with(p)) {
        "set"
    } else if value.contains('.') && !value.starts_with('/') {
        "site"
    } else {
        "app"
    }
}

/// "https://User@Example.com:8443/path" -> "example.com".
fn hostname(value: &str) -> String {
    let rest = value.split_once("://").map_or(value, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    let host = match host_port.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => match host_port.rsplit_once(':') {
            Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) => host,
            _ => host_port,
        },
    };
    host.to_lowercase()
}

pub fn normalize(kind: &str, value: &str) -> Result<String, String> {
    match kind {
        "ip" => Net::parse(value).map(|n| n.to_string()).ok_or_else(|| format!("'{value}' is not an IP network")),
        "site" => {
            let host = hostname(value);
            Ok(if host.is_empty() { value.to_string() } else { host })
        }
        "set" => rule_set_source(value).map(|_| value.to_string()),
        _ => Ok(value.to_string()),
    }
}

/// The sing-box matcher of a rule.
pub fn rule_match(rule: &Rule) -> Map<String, Value> {
    let (key, value) = match rule.kind.as_str() {
        "app" if rule.value.contains('/') => ("process_path", rule.value.clone()),
        "app" => ("process_name", rule.value.clone()),
        "site" => ("domain_suffix", rule.value.clone()),
        "ip" => ("ip_cidr", rule.value.clone()),
        _ => ("rule_set", rule_set_source(&rule.value).map(|(tag, _)| tag).unwrap_or_default()),
    };
    let mut m = Map::new();
    m.insert(key.to_string(), json!([value]));
    m
}

/// A DNS query cannot be matched by IP, so such rules do not apply to DNS.
pub fn matches_dns(rule: &Rule) -> bool {
    rule.kind != "ip" && !rule.value.starts_with("geoip-")
}

pub fn describe(state: &State, rule: &Rule) -> String {
    let target = if rule.action == "tun" {
        format!("tun → {}", en_opt(rule.loc.as_deref().or(state.location.as_deref())))
    } else {
        rule.action.clone()
    };
    format!("{:4} {:24} {}", rule.kind, rule.value, target)
}

pub fn add(state: &mut State, rule: Rule) {
    state.rules.retain(|r| (r.kind.as_str(), r.value.as_str()) != (rule.kind.as_str(), rule.value.as_str()));
    state.rules.push(rule);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds() {
        assert_eq!(guess_kind("192.0.2.0/24"), "ip");
        assert_eq!(guess_kind("geosite-youtube"), "set");
        assert_eq!(guess_kind("example.com"), "site");
        assert_eq!(guess_kind("firefox"), "app");
        assert_eq!(guess_kind("/usr/bin/app.bin"), "app");
    }

    #[test]
    fn normalization() {
        assert_eq!(normalize("ip", "192.0.2.9/24").unwrap(), "192.0.2.0/24");
        assert_eq!(normalize("site", "https://Example.com:8443/a?b").unwrap(), "example.com");
        assert_eq!(normalize("site", "example.com").unwrap(), "example.com");
        assert!(normalize("set", "nonsense").is_err());
    }

    #[test]
    fn rule_sets() {
        let (tag, url) = rule_set_source("geoip-ru").unwrap();
        assert_eq!(tag, "geoip-ru");
        assert!(url.ends_with("/sing-geoip/rule-set/geoip-ru.srs"));
        assert_eq!(rule_set_source("https://example.com/sets/custom.srs").unwrap().0, "custom");
    }
}
