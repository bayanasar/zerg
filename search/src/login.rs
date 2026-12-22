// SPDX-License-Identifier: BSD-3-Clause
//! Who is asking.
//!
//! Every request carries the token that the company's login, an OpenID
//! Connect provider, gave the person who is signed in: an ID token, or an
//! access token if the provider's are JWTs. The person and their groups are
//! read from it, once its signature, issuer, audience and time have been
//! checked, and from nowhere else: nothing in a request can name another
//! person or another group.

use std::collections::BTreeSet;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::jwk::{Jwk, JwkSet, PublicKeyUse};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::config;
use crate::source::chain;

/// Someone who is signed in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    /// The provider's lasting id for them, not a name or an address.
    pub id: String,
    pub groups: BTreeSet<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LoginError {
    #[error("sign in first: the request carries no token")]
    NoToken,
    #[error("the token has expired")]
    Expired,
    #[error("the token was issued for someone else to use: its audience is not one of ours")]
    Audience,
    #[error("the token is not one the login gave out")]
    Refused,
    #[error("the login cannot be reached to check the token")]
    Unavailable,
}

/// Signatures that only the login can make. The others (HS256 and its like)
/// are made with a secret that whoever checks them also holds.
const SIGNATURES: [Algorithm; 9] = [
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

/// Keys are asked for again after this long, so that one the login has
/// withdrawn is not trusted much longer.
const FRESH: Duration = Duration::from_secs(600);
/// If the login cannot be reached then, its last keys are good this long.
const USABLE: Duration = Duration::from_secs(3600);
/// However many tokens name an unknown key, the login is not asked more often.
const PAUSE: Duration = Duration::from_secs(5);

pub struct Login {
    config: config::Login,
    http: reqwest::Client,
    keys: RwLock<Keys>,
    asking: tokio::sync::Mutex<()>,
}

#[derive(Clone, Default)]
struct Keys {
    set: Arc<Vec<Jwk>>,
    fetched: Option<Instant>,
    asked: Option<Instant>,
}

impl Keys {
    fn younger_than(&self, age: Duration) -> bool {
        self.fetched.is_some_and(|at| at.elapsed() < age)
    }

    /// The keys that may have signed a token with this header.
    fn matching(&self, header: &jsonwebtoken::Header) -> Vec<Jwk> {
        let signs = |key: &&Jwk| {
            let common = &key.common;
            !matches!(common.public_key_use, Some(PublicKeyUse::Encryption))
                && (header.kid.is_none() || common.key_id == header.kid)
        };
        self.set.iter().filter(signs).cloned().collect()
    }
}

impl Login {
    pub fn new(config: config::Login, http: reqwest::Client) -> Login {
        Login {
            config,
            http,
            keys: RwLock::default(),
            asking: tokio::sync::Mutex::new(()),
        }
    }

    /// The person whose token this is.
    pub async fn person(&self, token: &str) -> Result<Person, LoginError> {
        let header = decode_header(token).map_err(|_| LoginError::Refused)?;
        if !SIGNATURES.contains(&header.alg) {
            return Err(LoginError::Refused);
        }
        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[&self.config.issuer]);
        validation.set_audience(&self.config.audience);
        // The library checks a claim only if it is there, unless told that it
        // must be there.
        validation.set_required_spec_claims(&["exp", "iss", "aud"]);
        validation.validate_nbf = true;
        validation.leeway = 30;

        let mut refused = LoginError::Refused;
        for key in self.keys(&header).await? {
            let Ok(key) = DecodingKey::from_jwk(&key) else {
                continue;
            };
            match decode::<Map<String, Value>>(token, &key, &validation) {
                Ok(token) => return self.read(&token.claims),
                Err(error) => match error.kind() {
                    ErrorKind::ExpiredSignature => refused = LoginError::Expired,
                    ErrorKind::InvalidAudience => refused = LoginError::Audience,
                    _ => {}
                },
            }
        }
        Err(refused)
    }

    fn read(&self, claims: &Map<String, Value>) -> Result<Person, LoginError> {
        let id = claims
            .get(&self.config.person_claim)
            .and_then(Value::as_str)
            .unwrap_or("");
        if id.is_empty() {
            return Err(LoginError::Refused);
        }
        let groups = match claims.get(&self.config.groups_claim) {
            Some(Value::Array(groups)) => groups
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect(),
            Some(Value::String(group)) => BTreeSet::from([group.clone()]),
            _ => BTreeSet::new(),
        };
        Ok(Person {
            id: id.to_string(),
            groups,
        })
    }

    async fn keys(&self, header: &jsonwebtoken::Header) -> Result<Vec<Jwk>, LoginError> {
        let current = || self.keys.read().unwrap().clone();
        let good = |keys: &Keys| {
            let matching = keys.matching(header);
            (keys.younger_than(FRESH) && !matching.is_empty()).then_some(matching)
        };
        if let Some(keys) = good(&current()) {
            return Ok(keys);
        }
        // One request asks; the others wait here and find its answer.
        let _asking = self.asking.lock().await;
        let mut keys = current();
        if let Some(keys) = good(&keys) {
            return Ok(keys);
        }
        if keys.asked.is_none_or(|at| at.elapsed() >= PAUSE) {
            keys.asked = Some(Instant::now());
            match self.fetch().await {
                Ok(set) => {
                    keys.set = Arc::new(set);
                    keys.fetched = keys.asked;
                }
                Err(error) => tracing::warn!("cannot read the login's keys: {error}"),
            }
            *self.keys.write().unwrap() = keys.clone();
        }
        if keys.younger_than(USABLE) {
            Ok(keys.matching(header))
        } else {
            Err(LoginError::Unavailable)
        }
    }

    async fn fetch(&self) -> Result<Vec<Jwk>, String> {
        let url = match &self.config.jwks_url {
            Some(url) => url.clone(),
            None => {
                #[derive(Deserialize)]
                struct Discovery {
                    issuer: String,
                    jwks_uri: String,
                }
                let issuer = &self.config.issuer;
                let url = format!(
                    "{}/.well-known/openid-configuration",
                    issuer.trim_end_matches('/')
                );
                let found: Discovery = self.get(&url).await?;
                if found.issuer != *issuer {
                    return Err(format!("{url} speaks for {}, not {issuer}", found.issuer));
                }
                found.jwks_uri
            }
        };
        self.get::<JwkSet>(&url).await.map(|set| set.keys)
    }

    async fn get<T: serde::de::DeserializeOwned>(&self, url: &str) -> Result<T, String> {
        let request = self.http.get(url).timeout(Duration::from_secs(10)).send();
        let answer = async { request.await?.error_for_status()?.json().await };
        answer.await.map_err(|error: reqwest::Error| chain(&error))
    }
}
