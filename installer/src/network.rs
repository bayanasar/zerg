// SPDX-License-Identifier: BSD-3-Clause

//! The addresses of the containers' internal network. The entry has a fixed
//! one there, so that the services behind it can be told to believe what it
//! says of where a request came from, and what no one else says.

use std::fmt;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

/// The internal network: 256 addresses, `172.31.250.0/24`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Subnet([u8; 3]);

impl Subnet {
    /// At the far end of what Docker gives out by itself, which it reaches
    /// last.
    pub const DEFAULT: Subnet = Subnet([172, 31, 250]);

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
