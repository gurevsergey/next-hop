//! HTTP: the Clash API of the running sing-box and plain downloads.

use crate::config::{tag_of, API};
use serde_json::Value;
use std::io::Read;
use std::time::{Duration, Instant};

const DELAY_URL: &str = "https://www.gstatic.com/generate_204";

pub fn call(secret: &str, method: &str, path: &str, body: Option<&Value>, timeout: Duration) -> Result<Value, String> {
    let agent = ureq::AgentBuilder::new().timeout(timeout).build();
    let request = agent
        .request(method, &format!("http://{API}{path}"))
        .set("Authorization", &format!("Bearer {secret}"))
        .set("Content-Type", "application/json");
    let response = match body {
        Some(body) => request.send_string(&body.to_string()),
        None => request.call(),
    }
    .map_err(|e| e.to_string())?;
    let text = response.into_string().map_err(|e| e.to_string())?;
    if text.trim().is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str(&text).map_err(|e| e.to_string())
}

pub fn wait(secret: &str, seconds: u64) -> bool {
    let deadline = Instant::now() + Duration::from_secs(seconds);
    while Instant::now() < deadline {
        if call(secret, "GET", "/version", None, Duration::from_secs(1)).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    false
}

/// Latency through a location in ms, or None.
pub fn delay(secret: &str, name: &str, timeout_ms: u64) -> Option<u64> {
    let query: String = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("url", DELAY_URL)
        .append_pair("timeout", &timeout_ms.to_string())
        .finish();
    let path = format!("/proxies/{}/delay?{query}", tag_of(name));
    let timeout = Duration::from_millis(timeout_ms + 2000);
    call(secret, "GET", &path, None, timeout).ok()?["delay"].as_u64()
}

pub fn http_get(url: &str, user_agent: &str, seconds: u64) -> Result<Vec<u8>, String> {
    let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(seconds)).build();
    let response = agent.get(url).set("User-Agent", user_agent).call().map_err(|e| e.to_string())?;
    let mut body = Vec::new();
    response.into_reader().take(32 << 20).read_to_end(&mut body).map_err(|e| e.to_string())?;
    Ok(body)
}
