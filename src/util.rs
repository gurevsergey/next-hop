//! Paths, error reporting, private file writes and small encoders.

use serde::Serialize;
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub const SING_BOX: &str = "/usr/bin/sing-box";
/// Name of the tunnel interface.
pub const TUN: &str = "next-hop";
/// Mark on sing-box's own outgoing packets; the kill switch lets them through.
pub const MARK: u32 = 0x2024;

pub fn die(msg: impl AsRef<str>) -> ! {
    eprintln!("hop: {}", msg.as_ref());
    std::process::exit(1)
}

pub fn warn(msg: impl AsRef<str>) {
    eprintln!("hop: {}", msg.as_ref());
}

pub fn home() -> PathBuf {
    match std::env::var_os("HOME") {
        Some(h) => PathBuf::from(h),
        None => die("HOME is not set"),
    }
}

pub fn dir() -> PathBuf {
    home().join(".config").join("hop")
}

pub fn state_file() -> PathBuf {
    dir().join("state.json")
}

pub fn servers_file() -> PathBuf {
    dir().join("servers.json")
}

pub fn config_file() -> PathBuf {
    dir().join("config.json")
}

pub fn cache_db() -> PathBuf {
    dir().join("cache.db")
}

pub fn lock_file() -> PathBuf {
    dir().join(".lock")
}

pub fn killswitch_dir() -> PathBuf {
    dir().join("killswitch")
}

pub fn sets_cache() -> PathBuf {
    dir().join("sets.json")
}

/// Pretty JSON with a one-space indent and a trailing newline.
pub fn to_json<T: Serialize>(value: &T) -> String {
    let mut buf = Vec::new();
    let fmt = serde_json::ser::PrettyFormatter::with_indent(b" ");
    let mut ser = serde_json::Serializer::with_formatter(&mut buf, fmt);
    value.serialize(&mut ser).expect("JSON serialization");
    let mut text = String::from_utf8(buf).expect("JSON is UTF-8");
    text.push('\n');
    text
}

/// Atomic and owner-only: these files hold subscription keys.
pub fn write_private(path: &Path, text: &str) {
    let write = || -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
        let tmp = path.with_file_name(format!(".{name}.tmp"));
        let _ = fs::remove_file(&tmp);
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        fs::rename(&tmp, path)
    };
    if let Err(e) = write() {
        die(format!("could not write {}: {e}", path.display()));
    }
}

pub fn write_json<T: Serialize>(path: &Path, value: &T) {
    write_private(path, &to_json(value));
}

/// Lenient base64: standard or URL-safe alphabet, padding optional, junk ignored.
pub fn b64decode(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u8);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => continue,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn percent_decode(s: &str) -> String {
    percent_encoding::percent_decode_str(s).decode_utf8_lossy().into_owned()
}
