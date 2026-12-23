// SPDX-License-Identifier: BSD-3-Clause

//! Asks the entry for pages as a person's browser would, with one
//! difference: it believes the install's own certificate authority and no
//! other, or, for an install that has none, the public ones that browsers
//! believe. No proxy of the environment is used, since what it asks is on
//! this machine.

use std::net::IpAddr;

use crate::verify::{Page, Web};

#[cfg(unix)]
pub use here::Browser;

#[cfg(unix)]
mod here {
    use std::net::{SocketAddr, ToSocketAddrs};
    use std::sync::Arc;
    use std::time::Duration;

    use sha2::{Digest, Sha256};
    use ureq::config::Config;
    use ureq::http::Uri;
    use ureq::tls::{Certificate, RootCerts, TlsConfig};
    use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
    use ureq::unversioned::transport::{DefaultConnector, NextTimeout};
    use ureq::{Agent, Error};

    use super::*;

    const LIMIT: Duration = Duration::from_secs(15);
    const LONGEST_PAGE: u64 = 4 * 1024 * 1024;

    pub struct Browser {
        /// None for the public ones.
        root: Option<Certificate<'static>>,
        crypto: Arc<rustls::crypto::CryptoProvider>,
    }

    impl Browser {
        /// `ca` is the certificate it believes, as PEM, if not the public
        /// ones.
        pub fn new(ca: Option<&str>) -> Result<Browser, String> {
            // Its deprecation says that it has no key exchange that would
            // hold against a quantum computer. What is asked here does not
            // leave this machine.
            #[allow(deprecated)]
            let crypto = rustls::crypto::ring::default_provider();
            Ok(Browser {
                root: ca
                    .map(|ca| Certificate::from_pem(ca.as_bytes()))
                    .transpose()
                    .map_err(|e| format!("the install's certificate could not be read: {e}"))?,
                crypto: Arc::new(crypto),
            })
        }
    }

    /// Finds every name at one address.
    #[derive(Debug)]
    struct At(IpAddr);

    impl Resolver for At {
        fn resolve(
            &self,
            uri: &Uri,
            _: &Config,
            _: NextTimeout,
        ) -> Result<ResolvedSocketAddrs, Error> {
            let port = uri.port_u16().unwrap_or(match uri.scheme_str() {
                Some("http") => 80,
                _ => 443,
            });
            let mut found = self.empty();
            found.push(SocketAddr::new(self.0, port));
            Ok(found)
        }
    }

    impl Web for Browser {
        fn look_up(&self, name: &str) -> Vec<IpAddr> {
            (name, 0)
                .to_socket_addrs()
                .map(|found| found.map(|a| a.ip()).collect())
                .unwrap_or_default()
        }

        fn ask(
            &self,
            at: IpAddr,
            url: &str,
            form: Option<&[(&str, &str)]>,
        ) -> Result<Page, String> {
            let config = Agent::config_builder()
                .timeout_global(Some(LIMIT))
                .http_status_as_error(false)
                .max_redirects(0)
                .proxy(None)
                .user_agent("zerg")
                // The entry leads people to a service's pages, and must
                // take this for one of them.
                .accept("text/html,*/*")
                .tls_config(
                    TlsConfig::builder()
                        .root_certs(match &self.root {
                            Some(root) => RootCerts::new_with_certs(std::slice::from_ref(root)),
                            None => RootCerts::WebPki,
                        })
                        .unversioned_rustls_crypto_provider(self.crypto.clone())
                        .build(),
                )
                .build();
            let agent = Agent::with_parts(config, DefaultConnector::default(), At(at));
            let mut answer = match form {
                None => agent.get(url).call(),
                Some(form) => agent.post(url).send_form(form.iter().copied()),
            }
            .map_err(in_words)?;
            let location = answer
                .headers()
                .get("location")
                .and_then(|l| l.to_str().ok())
                .map(str::to_string);
            let text = answer
                .body_mut()
                .with_config()
                .limit(LONGEST_PAGE)
                .read_to_vec()
                .map_err(in_words)?;
            Ok(Page {
                status: answer.status().as_u16(),
                location,
                text: String::from_utf8_lossy(&text).into_owned(),
            })
        }

        fn fingerprint(&self) -> Option<String> {
            let digest = Sha256::digest(self.root.as_ref()?.der());
            let bytes: Vec<String> = digest.iter().map(|b| format!("{b:02X}")).collect();
            Some(bytes.join(":"))
        }
    }

    fn in_words(e: Error) -> String {
        let not_ours = "it answers with a certificate that is not this install's";
        match e {
            Error::Rustls(rustls::Error::InvalidCertificate(_)) => not_ours.into(),
            Error::Io(e) => {
                let tls = e
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<rustls::Error>());
                match (tls, e.kind()) {
                    (Some(rustls::Error::InvalidCertificate(_)), _) => not_ours.into(),
                    (Some(e), _) => format!("it does not speak https as it should: {e}"),
                    (_, std::io::ErrorKind::ConnectionRefused) => "nothing listens there".into(),
                    _ => format!("it does not answer: {e}"),
                }
            }
            Error::Timeout(_) => format!("it had not answered after {} seconds", LIMIT.as_secs()),
            e => format!("it does not answer as it should: {e}"),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::{Read, Write};
        use std::net::{Ipv4Addr, TcpListener, TcpStream};

        // A certificate made for this test, whose key was thrown away.
        const CA: &str = include_str!("../tests/data/ca.crt");

        #[test]
        fn it_asks_the_address_it_is_given_and_follows_nothing() {
            let server = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = server.local_addr().unwrap().port();
            let served = std::thread::spawn(move || {
                let (mut c, _) = server.accept().unwrap();
                c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                let mut asked = [0u8; 1024];
                let n = c.read(&mut asked).unwrap();
                c.write_all(b"HTTP/1.1 302 Found\r\nLocation: https://elsewhere.invalid/\r\nContent-Length: 4\r\n\r\nmove")
                    .unwrap();
                String::from_utf8_lossy(&asked[..n]).into_owned()
            });
            let page = Browser::new(Some(CA))
                .unwrap()
                .ask(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    &format!("http://no-such-name.invalid:{port}/x"),
                    None,
                )
                .unwrap();
            assert_eq!(page.status, 302);
            assert_eq!(page.location.as_deref(), Some("https://elsewhere.invalid/"));
            assert_eq!(page.text, "move");
            let asked = served.join().unwrap();
            assert!(asked.starts_with("GET /x HTTP/1.1\r\n"), "{asked}");
            assert!(
                asked.to_lowercase().contains("accept: text/html"),
                "{asked}"
            );
            assert!(
                asked
                    .to_lowercase()
                    .contains(&format!("host: no-such-name.invalid:{port}\r\n")),
                "{asked}"
            );
        }

        #[test]
        fn what_does_not_answer_is_said_in_words() {
            // The port of a connection's other end: no program can listen
            // there while it lasts.
            let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let end = TcpStream::connect(l.local_addr().unwrap()).unwrap();
            let port = end.local_addr().unwrap().port();
            let e = Browser::new(Some(CA))
                .unwrap()
                .ask(
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    &format!("https://x.invalid:{port}/"),
                    None,
                )
                .unwrap_err();
            assert_eq!(e, "nothing listens there");
        }

        #[test]
        fn a_fingerprint_is_written_as_the_systems_write_it() {
            let f = Browser::new(Some(CA)).unwrap().fingerprint();
            let known = include_str!("../tests/data/ca.fingerprint").trim();
            assert_eq!(f.as_deref(), Some(known));
            assert_eq!(Browser::new(None).unwrap().fingerprint(), None);
            assert!(Browser::new(Some("not a certificate")).is_err());
        }
    }
}

/// Nothing is installed from here on Windows, and so nothing is asked.
#[cfg(not(unix))]
pub struct Browser;

#[cfg(not(unix))]
impl Browser {
    pub fn new(_: Option<&str>) -> Result<Browser, String> {
        Err("this runs inside the Linux the services run in".into())
    }
}

#[cfg(not(unix))]
impl Web for Browser {
    fn look_up(&self, _: &str) -> Vec<IpAddr> {
        Vec::new()
    }

    fn ask(&self, _: IpAddr, _: &str, _: Option<&[(&str, &str)]>) -> Result<Page, String> {
        Err("this runs inside the Linux the services run in".into())
    }

    fn fingerprint(&self) -> Option<String> {
        None
    }
}
