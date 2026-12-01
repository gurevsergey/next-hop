//! Subscription parsing: share links and sing-box JSON -> sing-box outbounds.

use crate::names::en;
use crate::util::{b64decode, percent_decode, warn};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use url::Url;

type Query = HashMap<String, String>;

fn get<'a>(q: &'a Query, key: &str) -> &'a str {
    q.get(key).map_or("", String::as_str)
}

fn truthy(q: &Query, key: &str) -> bool {
    matches!(get(q, key), "1" | "true")
}

fn tls_block(q: &Query, default_sni: &str) -> Option<Value> {
    let security = get(q, "security");
    if security != "tls" && security != "reality" {
        return None;
    }
    let sni = [get(q, "sni"), get(q, "peer"), default_sni].into_iter().find(|s| !s.is_empty()).unwrap_or("");
    let mut tls = Map::new();
    tls.insert("enabled".into(), json!(true));
    tls.insert("server_name".into(), json!(sni));
    if truthy(q, "allowInsecure") || truthy(q, "insecure") {
        tls.insert("insecure".into(), json!(true));
    }
    if !get(q, "alpn").is_empty() {
        tls.insert("alpn".into(), json!(get(q, "alpn").split(',').collect::<Vec<_>>()));
    }
    let fingerprint = get(q, "fp");
    if !fingerprint.is_empty() || security == "reality" {
        let fingerprint = if fingerprint.is_empty() { "chrome" } else { fingerprint };
        tls.insert("utls".into(), json!({"enabled": true, "fingerprint": fingerprint}));
    }
    if security == "reality" {
        tls.insert(
            "reality".into(),
            json!({"enabled": true, "public_key": get(q, "pbk"), "short_id": get(q, "sid")}),
        );
    }
    Some(Value::Object(tls))
}

fn transport_block(q: &Query) -> Result<Option<Value>, String> {
    let kind = q.get("type").map_or("tcp", String::as_str);
    let host = get(q, "host");
    let path = q.get("path").map_or("/", String::as_str);
    let mut tr = Map::new();
    match kind {
        "tcp" | "raw" | "" => return Ok(None),
        "ws" => {
            tr.insert("type".into(), json!("ws"));
            tr.insert("path".into(), json!(path));
            if !host.is_empty() {
                tr.insert("headers".into(), json!({"Host": host}));
            }
        }
        "grpc" => {
            tr.insert("type".into(), json!("grpc"));
            tr.insert("service_name".into(), json!(get(q, "serviceName")));
        }
        "httpupgrade" => {
            tr.insert("type".into(), json!("httpupgrade"));
            tr.insert("path".into(), json!(path));
            if !host.is_empty() {
                tr.insert("host".into(), json!(host));
            }
        }
        "http" | "h2" => {
            tr.insert("type".into(), json!("http"));
            tr.insert("path".into(), json!(path));
            if !host.is_empty() {
                tr.insert("host".into(), json!(host.split(',').collect::<Vec<_>>()));
            }
        }
        other => return Err(format!("transport {other} is not supported by sing-box")),
    }
    Ok(Some(Value::Object(tr)))
}

/// A JSON string or number as text; anything else is empty.
fn text(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn int(v: Option<&Value>) -> Option<i64> {
    match v {
        Some(Value::Number(n)) => n.as_i64(),
        Some(Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    }
}

fn host_of(u: &Url) -> Option<String> {
    u.host_str().map(|h| h.trim_start_matches('[').trim_end_matches(']').to_lowercase())
}

fn finish(mut ob: Map<String, Value>, q: &Query, host: &str) -> Result<Value, String> {
    if let Some(tls) = tls_block(q, host) {
        ob.insert("tls".into(), tls);
    }
    if let Some(transport) = transport_block(q)? {
        ob.insert("transport".into(), transport);
    }
    Ok(Value::Object(ob))
}

fn parse_vmess(line: &str) -> Result<(String, Value), String> {
    let body = b64decode(&line["vmess://".len()..]);
    let j: Value = serde_json::from_slice(&body).map_err(|e| format!("bad vmess link: {e}"))?;
    let server = text(j.get("add"));
    let port = int(j.get("port")).ok_or("no port")?;
    let name = [text(j.get("ps")), server.clone()].into_iter().find(|s| !s.is_empty()).unwrap_or_default();

    let mut q = Query::new();
    q.insert("type".into(), j.get("net").map_or("tcp".to_string(), |v| text(Some(v))));
    q.insert("host".into(), text(j.get("host")));
    q.insert("path".into(), j.get("path").map_or("/".to_string(), |v| text(Some(v))));
    q.insert("serviceName".into(), text(j.get("path")));
    q.insert("security".into(), if text(j.get("tls")) == "tls" { "tls".into() } else { String::new() });
    for key in ["sni", "alpn", "fp"] {
        q.insert(key.into(), text(j.get(key)));
    }

    let security = text(j.get("scy"));
    let mut ob = Map::new();
    ob.insert("type".into(), json!("vmess"));
    ob.insert("server".into(), json!(server));
    ob.insert("server_port".into(), json!(port));
    ob.insert("uuid".into(), json!(text(j.get("id"))));
    ob.insert("security".into(), json!(if security.is_empty() { "auto" } else { &security }));
    ob.insert("alter_id".into(), json!(int(j.get("aid")).unwrap_or(0)));
    Ok((name, finish(ob, &q, &server)?))
}

/// ss://BASE64(method:password@host:port)#name
fn parse_ss_legacy(line: &str, name: String) -> Result<(String, Value), String> {
    let body = line["ss://".len()..].split('#').next().unwrap_or("").split('?').next().unwrap_or("");
    let decoded = String::from_utf8_lossy(&b64decode(body)).into_owned();
    let (info, host_port) = decoded.rsplit_once('@').ok_or("bad shadowsocks link")?;
    let (server, port) = host_port.rsplit_once(':').ok_or("no port")?;
    let (method, password) = info.split_once(':').ok_or("no method")?;
    let port: u16 = port.parse().map_err(|_| "bad port")?;
    Ok((
        name,
        json!({"type": "shadowsocks", "server": server, "server_port": port,
               "method": method, "password": password}),
    ))
}

pub fn parse_link(line: &str) -> Result<(String, Value), String> {
    let scheme = line.split_once("://").map_or("", |(s, _)| s).to_lowercase();
    let fragment = line.split_once('#').map_or(String::new(), |(_, f)| percent_decode(f));
    let before_fragment = line.split('#').next().unwrap_or("");

    if scheme == "vmess" {
        return parse_vmess(line);
    }
    if scheme == "ss" && !before_fragment.contains('@') {
        let name = if fragment.is_empty() { "?".to_string() } else { fragment };
        return parse_ss_legacy(line, name);
    }
    if !matches!(scheme.as_str(), "vless" | "trojan" | "hysteria2" | "hy2" | "ss") {
        return Err(format!("protocol {scheme} is not supported"));
    }

    let u = Url::parse(line).map_err(|e| format!("bad link: {e}"))?;
    let host = host_of(&u);
    let name = [fragment, host.clone().unwrap_or_default()]
        .into_iter()
        .find(|s| !s.is_empty())
        .unwrap_or_else(|| "?".to_string());
    let user = percent_decode(u.username());
    let mut q = Query::new();
    for (key, value) in u.query_pairs() {
        // the first non-empty value wins
        if !value.is_empty() && !q.contains_key(key.as_ref()) {
            q.insert(key.into_owned(), value.into_owned());
        }
    }
    let server = host.clone().unwrap_or_default();

    let mut ob = Map::new();
    match scheme.as_str() {
        "vless" | "trojan" => {
            ob.insert("type".into(), json!(scheme));
            ob.insert("server".into(), json!(host));
            ob.insert("server_port".into(), json!(u.port()));
            if scheme == "vless" {
                ob.insert("uuid".into(), json!(user));
                if !get(&q, "flow").is_empty() {
                    ob.insert("flow".into(), json!(get(&q, "flow")));
                }
                ob.insert("packet_encoding".into(), json!("xudp"));
            } else {
                ob.insert("password".into(), json!(user));
                q.entry("security".into()).or_insert_with(|| "tls".into());
            }
            Ok((name, finish(ob, &q, &server)?))
        }
        "hysteria2" | "hy2" => {
            let sni = if get(&q, "sni").is_empty() { server.as_str() } else { get(&q, "sni") };
            let mut tls = Map::new();
            tls.insert("enabled".into(), json!(true));
            tls.insert("server_name".into(), json!(sni));
            if truthy(&q, "insecure") {
                tls.insert("insecure".into(), json!(true));
            }
            ob.insert("type".into(), json!("hysteria2"));
            ob.insert("server".into(), json!(host));
            ob.insert("server_port".into(), json!(u.port().unwrap_or(443)));
            ob.insert("password".into(), json!(user));
            ob.insert("tls".into(), Value::Object(tls));
            if !get(&q, "obfs").is_empty() {
                ob.insert("obfs".into(), json!({"type": get(&q, "obfs"), "password": get(&q, "obfs-password")}));
            }
            Ok((name, Value::Object(ob)))
        }
        _ => {
            // ss://BASE64(method:password)@host:port#name, or the same unencoded
            let info = if user.contains(':') { user } else { String::from_utf8_lossy(&b64decode(&user)).into_owned() };
            let (method, password) = info.split_once(':').ok_or("no method")?;
            let port = u.port().ok_or("no port")?;
            Ok((
                name,
                json!({"type": "shadowsocks", "server": host, "server_port": port,
                       "method": method, "password": password}),
            ))
        }
    }
}

/// Keep certificate verification enabled for subscription profiles, including cached imports.
pub fn enforce_tls(outbound: &mut Value) -> bool {
    let Some(tls) = outbound.get_mut("tls").and_then(Value::as_object_mut) else {
        return false;
    };
    match tls.get("insecure") {
        None | Some(Value::Bool(false)) => false,
        Some(_) => {
            tls.insert("insecure".into(), Value::Bool(false));
            true
        }
    }
}

pub fn parse_subscription(body: &[u8]) -> Vec<(String, Value)> {
    let mut servers = decode_subscription(body);
    let mut ignored = 0;
    for (_, outbound) in &mut servers {
        if enforce_tls(outbound) {
            ignored += 1;
        }
    }
    if ignored > 0 {
        warn(format!("ignored insecure TLS settings in {ignored} subscription profile(s); certificate verification stays enabled"));
    }
    servers
}

fn decode_subscription(body: &[u8]) -> Vec<(String, Value)> {
    let mut text = String::from_utf8_lossy(body).trim().to_string();
    if text.starts_with('{') {
        // already in sing-box format
        let config: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        let skip = ["direct", "block", "dns", "selector", "urltest"];
        return config["outbounds"]
            .as_array()
            .map(|list| {
                list.iter()
                    .filter(|o| !o["type"].as_str().is_some_and(|t| skip.contains(&t)))
                    .map(|o| (o["tag"].as_str().unwrap_or("?").to_string(), o.clone()))
                    .collect()
            })
            .unwrap_or_default();
    }
    if !text.contains("://") {
        text = String::from_utf8_lossy(&b64decode(&text)).into_owned();
    }
    let mut servers = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| l.contains("://")) {
        match parse_link(line) {
            Ok(server) => servers.push(server),
            Err(e) => {
                let name = en(&percent_decode(line.rsplit('#').next().unwrap_or("")));
                let name: String = name.chars().take(40).collect();
                warn(format!("skipped '{name}': {e}"));
            }
        }
    }
    servers
}

/// What a connection cannot work without. SNI, short_id and ws path/Host are
/// regenerated by the provider on every fetch while the old ones keep working,
/// so they are no reason to reconnect.
pub fn essentials(ob: &Value) -> Vec<Value> {
    let mut fields: Vec<Value> = ["/type", "/server", "/server_port", "/uuid", "/password", "/flow",
        "/method", "/tls/enabled", "/tls/reality/public_key", "/transport/type"]
        .iter()
        .map(|p| ob.pointer(p).cloned().unwrap_or(Value::Null))
        .collect();
    // An absent flag and explicit false both verify certificates. Older caches may contain true.
    fields.push(json!(ob.pointer("/tls/insecure").is_some_and(|flag| flag != false)));
    fields
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_verify_tls_and_detect_changes_from_legacy_cache() {
        let insecure = json!({"tag":"test","type":"trojan","server":"example.org","server_port":443,
            "tls":{"enabled":true,"insecure":true}});
        let raw = json!({"outbounds":[insecure.clone()]}).to_string();
        let link = "trojan://fixture@example.org:443?allowInsecure=1#test";
        let hy2 = "hy2://fixture@example.org:443?insecure=true#test";
        for input in [raw.as_str(), link, hy2] {
            let first = parse_subscription(input.as_bytes());
            assert_eq!(first.len(), 1);
            let (_, outbound) = &first[0];
            assert_eq!(outbound.pointer("/tls/insecure"), Some(&json!(false)));
            assert_eq!(first, parse_subscription(input.as_bytes()));
        }
        let secure = &parse_subscription(raw.as_bytes())[0].1;
        assert_ne!(essentials(&insecure), essentials(secure));
        let mut implicit = secure.clone();
        implicit["tls"].as_object_mut().unwrap().remove("insecure");
        assert_eq!(essentials(&implicit), essentials(secure));
    }

    #[test]
    fn vless_reality() {
        let (name, ob) = parse_link(
            "vless://11111111-2222-3333-4444-555555555555@192.0.2.10:443?security=reality&pbk=KEY&sid=ab\
             &fp=chrome&sni=example.com&flow=xtls-rprx-vision#%F0%9F%87%A9%F0%9F%87%AA%20Berlin",
        )
        .unwrap();
        assert_eq!(name, "🇩🇪 Berlin");
        assert_eq!(ob["server"], "192.0.2.10");
        assert_eq!(ob["server_port"], 443);
        assert_eq!(ob["flow"], "xtls-rprx-vision");
        assert_eq!(ob["tls"]["reality"]["public_key"], "KEY");
        assert_eq!(ob["tls"]["utls"]["fingerprint"], "chrome");
        assert!(ob.get("transport").is_none());
    }

    #[test]
    fn trojan_ws_defaults_to_tls() {
        let (_, ob) = parse_link("trojan://pass@192.0.2.11:443?sni=example.org&type=ws&path=%2Fws#x").unwrap();
        assert_eq!(ob["password"], "pass");
        assert_eq!(ob["tls"]["server_name"], "example.org");
        assert_eq!(ob["transport"], json!({"type": "ws", "path": "/ws"}));
    }

    #[test]
    fn shadowsocks_both_forms() {
        // base64("aes-256-gcm:pw") and base64("aes-256-gcm:pw@192.0.2.12:8388")
        let (_, a) = parse_link("ss://YWVzLTI1Ni1nY206cHc=@192.0.2.12:8388#a").unwrap();
        let (name, b) = parse_link("ss://YWVzLTI1Ni1nY206cHdAMTkyLjAuMi4xMjo4Mzg4#b").unwrap();
        assert_eq!(a, b);
        assert_eq!(name, "b");
        assert_eq!(a["method"], "aes-256-gcm");
        assert_eq!(a["server_port"], 8388);
    }

    #[test]
    fn unknown_protocol() {
        assert!(parse_link("wireguard://example").is_err());
    }
}
