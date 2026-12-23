// SPDX-License-Identifier: BSD-3-Clause

//! The addresses of the containers' internal network. The entry has a fixed
//! one there, so that the services behind it can be told to believe what it
//! says of where a request came from, and what no one else says.

use std::fmt;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

/// A block of IPv4 addresses, `172.17.0.0/16`: one the machine already uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Block {
    first: u32,
    prefix: u8,
}

impl Block {
    pub fn parse(s: &str) -> Option<Block> {
        let (address, prefix) = s.trim().split_once('/')?;
        let prefix: u8 = prefix.parse().ok().filter(|p| *p <= 32)?;
        let address: Ipv4Addr = address.parse().ok()?;
        Some(Block {
            first: u32::from(address) & mask(prefix),
            prefix,
        })
    }

    fn overlaps(self, other: Block) -> bool {
        let m = mask(self.prefix.min(other.prefix));
        self.first & m == other.first & m
    }
}

fn mask(prefix: u8) -> u32 {
    u32::MAX
        .checked_shl(32 - u32::from(prefix))
        .unwrap_or_default()
}

/// The internal network: 256 addresses, `172.31.250.0/24`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Subnet([u8; 3]);

impl Subnet {
    /// Where it is unless the machine uses that already: at the far end of
    /// what Docker gives out by itself, which it reaches last.
    pub const DEFAULT: Subnet = Subnet([172, 31, 250]);

    /// The first of a list that overlaps nothing the machine uses.
    pub fn pick(taken: &[Block]) -> Option<Subnet> {
        let far = (200..=250).rev().map(|c| Subnet([172, 31, c]));
        let else_where = (0..=255).rev().map(|c| Subnet([10, 231, c]));
        far.chain(else_where)
            .find(|s| !taken.iter().any(|t| t.overlaps(s.block())))
    }

    fn block(self) -> Block {
        Block {
            first: u32::from(self.address(0)),
            prefix: 24,
        }
    }

    fn address(self, last: u8) -> Ipv4Addr {
        let [a, b, c] = self.0;
        Ipv4Addr::new(a, b, c, last)
    }

    /// The machine's own address there.
    pub fn gateway(self) -> Ipv4Addr {
        self.address(1)
    }

    /// The entry's own address. It is outside [`Subnet::given_out`], so no
    /// container that starts first can have it.
    pub fn entry(self) -> Ipv4Addr {
        self.address(10)
    }

    /// The address of a home's gateway, fixed as well: what is paired with
    /// it keeps it, and looks for it there when both start again.
    pub fn home_gateway(self) -> Ipv4Addr {
        self.address(11)
    }

    /// The part the engine gives the other containers their addresses from.
    pub fn given_out(self) -> String {
        format!("{}/25", self.address(128))
    }
}

impl fmt::Display for Subnet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/24", self.address(0))
    }
}

impl From<Subnet> for String {
    fn from(s: Subnet) -> String {
        s.to_string()
    }
}

impl TryFrom<String> for Subnet {
    type Error = String;

    fn try_from(s: String) -> Result<Subnet, String> {
        let bad = || format!("{s:?} is not a private network like 172.31.250.0/24");
        let address: Ipv4Addr = s
            .strip_suffix("/24")
            .and_then(|a| a.parse().ok())
            .ok_or_else(bad)?;
        let [a, b, c, last] = address.octets();
        (address.is_private() && last == 0)
            .then_some(Subnet([a, b, c]))
            .ok_or_else(bad)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn taken(list: &[&str]) -> Vec<Block> {
        list.iter().map(|s| Block::parse(s).unwrap()).collect()
    }

    #[test]
    fn the_first_network_nothing_uses_is_picked() {
        let pick = |list: &[&str]| Subnet::pick(&taken(list)).map(|s| s.to_string());
        let default = Some(Subnet::DEFAULT.to_string());
        assert_eq!(pick(&[]), default);
        assert_eq!(pick(&["172.17.0.0/16", "192.168.1.0/24"]), default);
        // One inside it, one that holds it, and the same one.
        for t in ["172.31.250.64/26", "172.31.250.0/24", "172.31.248.0/22"] {
            assert_ne!(pick(&[t]), default, "{t}");
        }
        assert_eq!(
            pick(&["172.31.250.0/24"]).as_deref(),
            Some("172.31.249.0/24")
        );
        assert_eq!(pick(&["172.16.0.0/12"]).as_deref(), Some("10.231.255.0/24"));
        assert_eq!(pick(&["172.16.0.0/12", "10.0.0.0/8"]), None);
        assert_eq!(pick(&["0.0.0.0/0"]), None);
    }

    #[test]
    fn the_entrys_address_is_never_given_to_another() {
        let s = Subnet::DEFAULT;
        assert_eq!(s.entry().to_string(), "172.31.250.10");
        assert_eq!(s.given_out(), "172.31.250.128/25");
        let entry = Block::parse(&format!("{}/32", s.entry())).unwrap();
        assert!(s.block().overlaps(entry));
        assert!(!Block::parse(&s.given_out()).unwrap().overlaps(entry));
    }

    #[test]
    fn a_network_is_private_and_of_256() {
        let read = |s: &str| Subnet::try_from(s.to_string());
        assert_eq!(read("172.31.250.0/24"), Ok(Subnet::DEFAULT));
        assert_eq!(
            read("192.168.77.0/24").unwrap().to_string(),
            "192.168.77.0/24"
        );
        for bad in [
            "",
            "172.31.250.0",
            "172.31.250.0/16",
            "172.31.250.7/24",
            "8.8.8.0/24",
            "fd00::/24",
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }
}
