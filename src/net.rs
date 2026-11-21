//! Minimal IP network arithmetic: parsing, containment and exclusion.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Net {
    v6: bool,
    addr: u128,
    prefix: u8,
}

fn mask(bits: u8, prefix: u8) -> u128 {
    if prefix == 0 {
        return 0;
    }
    let full = if bits == 32 { u128::from(u32::MAX) } else { u128::MAX };
    full & !((1u128 << (bits - prefix)) - 1)
}

impl Net {
    /// "10.0.0.5/8" -> 10.0.0.0/8; a bare address becomes a host network.
    pub fn parse(s: &str) -> Option<Net> {
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let (v6, bits, addr) = match addr.parse::<IpAddr>().ok()? {
            IpAddr::V4(a) => (false, 32u8, u128::from(u32::from(a))),
            IpAddr::V6(a) => (true, 128u8, u128::from(a)),
        };
        let prefix = match prefix {
            Some(p) => p.parse::<u8>().ok().filter(|&n| n <= bits)?,
            None => bits,
        };
        Some(Net { v6, addr: addr & mask(bits, prefix), prefix })
    }

    fn bits(&self) -> u8 {
        if self.v6 {
            128
        } else {
            32
        }
    }

    pub fn contains(&self, other: &Net) -> bool {
        self.v6 == other.v6
            && other.prefix >= self.prefix
            && other.addr & mask(self.bits(), self.prefix) == self.addr
    }

    /// The networks that cover `self` except `other`. `other` must be inside `self`.
    pub fn exclude(&self, other: &Net) -> Vec<Net> {
        let mut out = Vec::new();
        let mut cur = *self;
        while cur.prefix < other.prefix {
            let prefix = cur.prefix + 1;
            let low = Net { prefix, ..cur };
            let high = Net { addr: cur.addr | (1u128 << (self.bits() - prefix)), prefix, ..cur };
            if low.contains(other) {
                out.push(high);
                cur = low;
            } else {
                out.push(low);
                cur = high;
            }
        }
        out
    }
}

impl fmt::Display for Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.v6 {
            write!(f, "{}/{}", Ipv6Addr::from(self.addr), self.prefix)
        } else {
            write!(f, "{}/{}", Ipv4Addr::from(self.addr as u32), self.prefix)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_masks_host_bits() {
        assert_eq!(Net::parse("192.0.2.77/24").unwrap().to_string(), "192.0.2.0/24");
        assert_eq!(Net::parse("192.0.2.1").unwrap().to_string(), "192.0.2.1/32");
        assert_eq!(Net::parse("2001:db8::1/32").unwrap().to_string(), "2001:db8::/32");
        assert!(Net::parse("192.0.2.0/33").is_none());
        assert!(Net::parse("example.com").is_none());
    }

    #[test]
    fn exclude_host() {
        let net = Net::parse("192.168.0.0/30").unwrap();
        let mut rest: Vec<String> =
            net.exclude(&Net::parse("192.168.0.1").unwrap()).iter().map(Net::to_string).collect();
        rest.sort();
        assert_eq!(rest, ["192.168.0.0/32", "192.168.0.2/31"]);
        assert!(net.exclude(&net).is_empty());
    }
}
