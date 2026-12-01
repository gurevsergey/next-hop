//! The sing-box config.

use crate::net::Net;
use crate::rules::{matches_dns, rule_match, rule_set_source};
use crate::state::{Server, State};
use crate::util::{cache_db, config_file, hex, to_json, warn, write_private, MARK, TUN};
use serde_json::{json, Map, Value};
use sha1::{Digest, Sha1};
use std::collections::HashSet;
use std::fs;
use std::net::IpAddr;

/// Clash API of sing-box: locations are switched through it without a restart.
pub const API: &str = "127.0.0.1:9097";

/// Local networks bypass the tunnel by routes and never enter it.
const LOCAL_NETS: &[&str] = &[
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
    "224.0.0.0/4", "255.255.255.255/32", "fc00::/7", "fe80::/10", "ff00::/8",
];

/// Outbound tag of a location; independent of its position in the subscription.
pub fn tag_of(name: &str) -> String {
    format!("loc-{}", &hex(&Sha1::digest(name.as_bytes()))[..8])
}

fn without_scope(ip: &str) -> &str {
    ip.split('%').next().unwrap_or(ip)
}

/// Nameservers from /etc/resolv.conf, loopback ones (systemd-resolved etc.) excluded.
pub fn system_resolvers() -> Vec<String> {
    let text = fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    text.lines()
        .filter(|l| l.starts_with("nameserver"))
        .filter_map(|l| l.split_whitespace().nth(1))
        .filter(|ip| without_scope(ip).parse::<IpAddr>().is_ok_and(|a| !a.is_loopback()))
        .map(String::from)
        .collect()
}

/// false when IPv6 is disabled in the kernel: sing-box cannot put a v6 address on the tunnel then.
fn kernel_ipv6() -> bool {
    fs::read_to_string("/proc/sys/net/ipv6/conf/all/disable_ipv6").is_ok_and(|v| v.trim() == "0")
}

/// LOCAL_NETS without the `keep` addresses: queries to them must enter the tunnel to be intercepted.
pub fn exclude_nets(keep: &[String]) -> Vec<String> {
    let mut nets: Vec<Net> = LOCAL_NETS.iter().filter_map(|n| Net::parse(n)).collect();
    for host in keep.iter().filter_map(|ip| Net::parse(without_scope(ip))) {
        nets = nets.iter().flat_map(|n| if n.contains(&host) { n.exclude(&host) } else { vec![*n] }).collect();
    }
    nets.sort();
    nets.iter().map(Net::to_string).collect()
}

fn with(mut matcher: Map<String, Value>, key: &str, value: Value) -> Map<String, Value> {
    matcher.insert(key.to_string(), value);
    matcher
}

fn location_outbound(state: &State, server: &Server) -> Value {
    let mut outbound = Value::Object(server.outbound.as_object().cloned().unwrap_or_default());
    crate::subscription::enforce_tls(&mut outbound);
    if let Some(trust) = state.tls_trust.get(&server.name) {
        let host = outbound["server"].as_str();
        let sni = outbound.pointer("/tls/server_name").and_then(Value::as_str)
            .filter(|s| !s.is_empty()).or(host);
        if trust.ca_file.is_absolute()
            && host == Some(trust.server.as_str())
            && outbound["server_port"].as_u64() == Some(u64::from(trust.port))
            && sni == Some(trust.server_name.as_str())
            && outbound.pointer("/tls/enabled") == Some(&Value::Bool(true))
        {
            // The local override is authoritative for this peer.
            if let Some(tls) = outbound["tls"].as_object_mut() {
                tls.remove("certificate");
                tls.insert("certificate_path".into(), json!(trust.ca_file));
            }
        }
    }
    outbound["tag"] = json!(tag_of(&server.name));
    outbound
}

/// The config does not depend on the chosen location or on the tunnel being on:
/// both are the `location` and `main` selectors, switched over the Clash API.
pub fn build_config(state: &State, servers: &[Server]) -> Value {
    let names: HashSet<&str> = servers.iter().map(|s| s.name.as_str()).collect();
    let resolvers = system_resolvers();
    let router = resolvers.first();
    let plain_dns = if router.is_some() { "router" } else { "local" };
    let remote_dns = state.setting_str("remote_dns");
    // "local": the router resolves everything (faster, but the ISP sees the queries)
    let local_only = remote_dns == "local";

    let locations: Vec<Value> = servers
        .iter()
        .map(|s| location_outbound(state, s))
        .collect();
    let tags: Vec<&Value> = locations.iter().map(|o| &o["tag"]).collect();
    let mut outbounds = vec![
        // main: whatever no rule caught goes to `location` or directly
        json!({"type": "selector", "tag": "main", "outbounds": ["location", "direct"], "default": "direct",
               "interrupt_exist_connections": true}),
        json!({"type": "selector", "tag": "location", "outbounds": tags, "interrupt_exist_connections": true}),
    ];
    outbounds.extend(locations.iter().cloned());
    outbounds.push(json!({"type": "direct", "tag": "direct"}));

    let mut dns_servers: Vec<Value> = Vec::new();
    if !local_only {
        dns_servers.push(json!({"type": "https", "tag": "dns-main", "server": remote_dns, "detour": "main"}));
        dns_servers.push(json!({"type": "https", "tag": "dns-location", "server": remote_dns, "detour": "location"}));
    }
    if let Some(router) = router {
        // no detour: goes directly, outside the tunnel
        dns_servers.push(json!({"type": "udp", "tag": "router", "server": router}));
    }
    dns_servers.push(json!({"type": "local", "tag": "local"}));

    let mut dns_rules: Vec<Value> = Vec::new();
    let mut route_rules: Vec<Value> = Vec::new();
    let mut rule_sets: Map<String, Value> = Map::new();

    let local_dns = state.setting_list("local_dns");
    if router.is_some() && !local_dns.is_empty() {
        dns_rules.push(json!({"domain_suffix": local_dns, "server": "router"}));
    }
    // the subscription is fetched directly: its server is unreachable from some exits
    let sub_host = state
        .url
        .as_deref()
        .and_then(|u| url::Url::parse(u).ok())
        .and_then(|u| u.host_str().map(str::to_lowercase));
    if let Some(host) = sub_host {
        route_rules.push(json!({"domain": [host], "outbound": "direct"}));
        dns_rules.push(json!({"domain": [host], "server": plain_dns}));
    }

    for rule in &state.rules {
        let matcher = rule_match(rule);
        if rule.action == "block" {
            route_rules.push(Value::Object(with(matcher.clone(), "action", json!("reject"))));
            if matches_dns(rule) {
                let dns = with(with(matcher, "action", json!("predefined")), "rcode", json!("NXDOMAIN"));
                dns_rules.push(Value::Object(dns));
            }
        } else {
            if rule.action != "direct" && rule.loc.as_deref().is_some_and(|loc| !names.contains(loc)) {
                warn(format!("skipping rule {}: location is gone from the subscription", rule.value));
                continue;
            }
            let (out, dns) = if rule.action == "direct" {
                ("direct".to_string(), plain_dns.to_string())
            } else if local_only {
                (rule.loc.as_deref().map_or("location".to_string(), tag_of), plain_dns.to_string())
            } else if let Some(loc) = &rule.loc {
                let out = tag_of(loc);
                let dns = format!("dns-{out}");
                if !dns_servers.iter().any(|d| d["tag"] == dns.as_str()) {
                    dns_servers.push(json!({"type": "https", "tag": dns, "server": remote_dns, "detour": out}));
                }
                (out, dns)
            } else {
                ("location".to_string(), "dns-location".to_string())
            };
            route_rules.push(Value::Object(with(matcher.clone(), "outbound", json!(out))));
            // DNS takes the same path as the traffic
            if matches_dns(rule) {
                dns_rules.push(Value::Object(with(matcher, "server", json!(dns))));
            }
        }
        if rule.kind == "set" {
            if let Ok((tag, url)) = rule_set_source(&rule.value) {
                // downloaded through the tunnel: GitHub may be unreachable directly
                rule_sets.insert(
                    tag.clone(),
                    json!({"type": "remote", "tag": tag, "format": "binary", "url": url,
                           "update_interval": "1d", "http_client": {"detour": "location"}}),
                );
            }
        }
    }

    let mut dns = Map::new();
    dns.insert("servers".into(), json!(dns_servers));
    dns.insert("rules".into(), json!(dns_rules));
    dns.insert("final".into(), json!(if local_only { plain_dns } else { "dns-main" }));
    if !state.setting_bool("ipv6") {
        // without IPv6 answers, applications do not try a v6 route that leads nowhere
        dns.insert("strategy".into(), json!("ipv4_only"));
    }

    let mut tun_address = vec!["198.18.0.1/30"];
    if kernel_ipv6() {
        tun_address.push("fdfe:dcba:9876::1/126");
    }

    let mut rules = vec![
        json!({"action": "sniff"}),
        json!({"protocol": "dns", "action": "hijack-dns"}),
        json!({"ip_is_private": true, "outbound": "direct"}),
        // QUIC does not get through the tunnel and hangs until timeout; rejected at once,
        // browsers fall back to TCP immediately
        json!({"protocol": "quic", "action": "reject"}),
    ];
    rules.extend(route_rules);

    json!({
        "log": {"level": state.setting_str("log")},
        "dns": dns,
        "inbounds": [{
            "type": "tun", "tag": "tun-in", "interface_name": TUN,
            "address": tun_address,
            // gvisor: sing-box handles TCP itself, otherwise a host firewall (ufw) drops the packets in INPUT
            "mtu": 9000, "auto_route": true, "strict_route": true, "stack": "gvisor",
            "route_exclude_address": exclude_nets(&resolvers),
        }],
        "outbounds": outbounds,
        "route": {
            "rules": rules,
            "rule_set": rule_sets.values().collect::<Vec<_>>(),
            "final": "main",
            "auto_detect_interface": true,
            "default_domain_resolver": plain_dns,
            "default_mark": MARK,
        },
        "experimental": {
            // sing-box keeps the downloaded rule-sets here
            "cache_file": {"enabled": true, "path": cache_db().to_string_lossy()},
            "clash_api": {"external_controller": API, "secret": state.secret()},
        },
    })
}

/// Write the config; true if it changed.
pub fn render(state: &mut State, servers: &[Server]) -> bool {
    if state.secret().is_empty() {
        state.save(); // creates the Clash API secret
    }
    let text = to_json(&build_config(state, servers));
    let path = config_file();
    if fs::read_to_string(&path).is_ok_and(|old| old == text) {
        return false;
    }
    write_private(&path, &text);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_cache_is_secured_and_local_ca_is_bound_to_matching_peer() {
        let mut server = Server {
            name: "office".into(),
            outbound: json!({"type":"trojan","server":"vpn.example.org","server_port":443,
                "tls":{"enabled":true,"insecure":true}}),
        };
        let mut state = State::default();
        assert_eq!(location_outbound(&state, &server)["tls"]["insecure"], false);
        state.tls_trust.insert("office".into(), crate::state::ProfileTrust {
            server:"vpn.example.org".into(), port:443, server_name:"vpn.example.org".into(),
            ca_file:"/local/office-ca.pem".into(),
        });
        let tls = location_outbound(&state, &server)["tls"].clone();
        assert_eq!(tls["insecure"], false);
        assert_eq!(tls["certificate_path"], "/local/office-ca.pem");
        server.outbound["server_port"] = json!(444);
        assert!(location_outbound(&state,&server)["tls"].get("certificate_path").is_none());
        server.outbound["server_port"] = json!(443);
        server.outbound["tls"]["server_name"] = json!("other.invalid");
        assert!(location_outbound(&state,&server)["tls"].get("certificate_path").is_none());
    }

    #[test]
    fn tags() {
        // sha1("abc") = a9993e36...
        assert_eq!(tag_of("abc"), "loc-a9993e36");
    }

    #[test]
    fn resolver_is_carved_out() {
        let nets = exclude_nets(&["192.168.1.1".to_string()]);
        assert!(!nets.contains(&"192.168.0.0/16".to_string()));
        assert!(nets.contains(&"192.168.1.0/32".to_string()));
        assert!(nets.contains(&"192.168.0.0/24".to_string()));
        assert!(nets.contains(&"10.0.0.0/8".to_string()));
        assert_eq!(exclude_nets(&[]).len(), LOCAL_NETS.len());
    }
}
