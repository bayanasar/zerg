// SPDX-License-Identifier: BSD-3-Clause

//! Signing people in with the company's login, over OpenID Connect: the
//! authorization code flow with PKCE, and nothing else.
//!
//! The login says who a person is in an ID token. It is taken when it is
//! signed with one of the login's published keys, by RS256 or ES256, and is
//! for this gateway, for this sign-in, and not over. The signature is checked
//! by the library TLS here rests on already; one for every kind of JWT would
//! bring two dozen crates for the two kinds a login signs with.

use std::time::{Duration, Instant};

use aws_lc_rs::{digest, signature};
use base64::prelude::{Engine as _, BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::Mutex;
use url::form_urlencoded::byte_serialize;
use url::Url;

use crate::keys::random_word;
use crate::secret::Secret;
use crate::store::Identity;

/// How long what the login publishes about itself is used before it is read
/// again.
const FRESH: Duration = Duration::from_secs(60 * 60);
const PATIENCE: Duration = Duration::from_secs(15);
/// How far two machines' clocks may be apart, in seconds.
const CLOCKS: i64 = 60;

/// How the gateway is known to the login, and what it reads of a person.
pub struct Settings {
    /// The login's name for itself, which its ID tokens carry.
    pub issuer: String,
    /// Where it describes itself, if not at the issuer's own address.
    pub discovery: Option<Url>,
    pub client: String,
    pub secret: Option<Secret>,
    /// Where the login sends people back to.
    pub redirect: String,
    pub departments_claim: String,
    pub admin_claim: String,
    pub admin_value: String,
}

pub struct Login {
    settings: Settings,
    http: reqwest::Client,
    known: Mutex<Option<Known>>,
}

/// What the login publishes.
#[derive(Clone)]
struct Known {
    about: About,
    keys: Vec<Jwk>,
    read: Instant,
}

#[derive(Clone, Deserialize)]
struct About {
    issuer: String,
    authorization_endpoint: Url,
    token_endpoint: Url,
    jwks_uri: Url,
    #[serde(default)]
    scopes_supported: Vec<String>,
    token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Value>,
}

/// A public key of the login. Those of a kind not used here are left out.
#[derive(Clone, Deserialize)]
struct Jwk {
    kty: String,
    kid: Option<String>,
    alg: Option<String>,
    #[serde(rename = "use")]
    for_use: Option<String>,
    crv: Option<String>,
    x: Option<String>,
    y: Option<String>,
    n: Option<String>,
    e: Option<String>,
}

/// A sign-in that has begun: where the browser goes, and what it has to
/// bring back. The three words are kept in the browser's own cookie.
pub struct Begun {
    pub url: String,
    pub state: String,
    pub nonce: String,
    pub verifier: String,
}

/// Someone the login vouches for.
pub struct SignedIn {
    pub who: Identity,
    pub admin: bool,
}

impl Login {
    pub fn new(settings: Settings, http: reqwest::Client) -> Login {
        Login {
            settings,
            http,
            known: Mutex::new(None),
        }
    }

    pub fn issuer(&self) -> &str {
        &self.settings.issuer
    }

    pub async fn begin(&self) -> Result<Begun, String> {
        let about = self.known(false).await?.about;
        let (state, nonce, verifier) = (random_word(32), random_word(32), random_word(64));
        let challenge =
            BASE64_URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, verifier.as_bytes()));
        // `groups` is asked for only where it exists: a login that puts the
        // groups into another scope refuses one it does not have.
        let mut scope = "openid profile email".to_string();
        if about.scopes_supported.iter().any(|s| s == "groups") {
            scope += " groups";
        }
        let mut url = about.authorization_endpoint;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.settings.client)
            .append_pair("redirect_uri", &self.settings.redirect)
            .append_pair("scope", &scope)
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        Ok(Begun {
            url: url.into(),
            state,
            nonce,
            verifier,
        })
    }

    /// Turns the code the browser brought back into a person.
    pub async fn finish(
        &self,
        code: &str,
        verifier: &str,
        nonce: &str,
    ) -> Result<SignedIn, String> {
        let known = self.known(false).await?;
        let token = self.redeem(&known.about, code, verifier).await?;
        let now = jiff::Timestamp::now().as_second();
        let check = |known: &Known| verify(&token, &known.keys, &self.settings, nonce, now);
        let claims = match check(&known) {
            // The login may have a new key since its keys were read.
            Err(Wrong::UnknownKey) => check(&self.known(true).await?),
            checked => checked,
        };
        let claims = claims.map_err(|e| match e {
            Wrong::UnknownKey => {
                "the ID token is signed with a key the login does not publish".into()
            }
            Wrong::Token(e) => format!("the ID token is not right: {e}"),
        })?;
        Ok(self.person(&claims))
    }

    fn person(&self, claims: &Value) -> SignedIn {
        let text = |name: &str| {
            let value = claims[name].as_str().unwrap_or("");
            value
                .chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect::<String>()
        };
        let subject = claims["sub"].as_str().unwrap_or("").to_string();
        let name = ["name", "preferred_username", "email"]
            .iter()
            .map(|claim| text(claim))
            .find(|name| !name.is_empty())
            .unwrap_or_else(|| subject.clone());
        SignedIn {
            admin: words(claims, &self.settings.admin_claim).contains(&self.settings.admin_value),
            who: Identity {
                issuer: self.settings.issuer.clone(),
                email: text("email"),
                departments: words(claims, &self.settings.departments_claim),
                subject,
                name,
            },
        }
    }

    /// What the login publishes, read again when it is old or `anew`.
    async fn known(&self, anew: bool) -> Result<Known, String> {
        let mut known = self.known.lock().await;
        if let Some(k) = known.as_ref().filter(|k| !anew && k.read.elapsed() < FRESH) {
            return Ok(k.clone());
        }
        match self.read().await {
            Ok(fresh) => Ok(known.insert(fresh).clone()),
            Err(e) => match known.as_ref().filter(|_| !anew) {
                Some(k) => Ok(k.clone()),
                None => Err(e),
            },
        }
    }

    async fn read(&self) -> Result<Known, String> {
        let about = match &self.settings.discovery {
            Some(url) => url.to_string(),
            None => format!(
                "{}/.well-known/openid-configuration",
                self.settings.issuer.trim_end_matches('/')
            ),
        };
        let about: About = self.get(&about).await?;
        if about.issuer != self.settings.issuer {
            return Err(format!(
                "the login calls itself {}, not {}: set the login's issuer to that, letter \
                 for letter",
                about.issuer, self.settings.issuer
            ));
        }
        let keys: Jwks = self.get(about.jwks_uri.as_str()).await?;
        Ok(Known {
            keys: keys
                .keys
                .into_iter()
                .filter_map(|key| serde_json::from_value(key).ok())
                .collect(),
            about,
            read: Instant::now(),
        })
    }

    async fn get<T: serde::de::DeserializeOwned>(&self, url: &str) -> Result<T, String> {
        let answer = self.http.get(url).timeout(PATIENCE).send().await;
        let answer = answer
            .and_then(reqwest::Response::error_for_status)
            .map_err(|e| format!("the login does not answer: {}", causes(e)))?;
        answer
            .json()
            .await
            .map_err(|e| format!("{url} is not what a login publishes: {}", causes(e)))
    }

    /// Gives the login the code and gets the ID token for it.
    async fn redeem(&self, about: &About, code: &str, verifier: &str) -> Result<String, String> {
        #[derive(Deserialize)]
        struct Answer {
            id_token: Option<String>,
            error: Option<String>,
        }
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &self.settings.redirect),
            ("code_verifier", verifier),
        ];
        let mut request = self.http.post(about.token_endpoint.clone());
        let client = self.settings.client.as_str();
        match &self.settings.secret {
            None => form.push(("client_id", client)),
            Some(secret) if takes_basic(about) => {
                // RFC 6749, 2.3.1: both are encoded as in a form first.
                let encode = |s: &str| byte_serialize(s.as_bytes()).collect::<String>();
                let both = format!("{}:{}", encode(client), encode(secret.expose()));
                let mut value = reqwest::header::HeaderValue::from_str(&format!(
                    "Basic {}",
                    BASE64_STANDARD.encode(both)
                ))
                .expect("base64 fits a header");
                value.set_sensitive(true);
                request = request.header(reqwest::header::AUTHORIZATION, value);
            }
            Some(secret) => {
                form.push(("client_id", client));
                form.push(("client_secret", secret.expose()));
            }
        }
        let answer = request.form(&form).timeout(PATIENCE).send().await;
        let answer = answer.map_err(|e| format!("the login does not answer: {}", causes(e)))?;
        let status = answer.status().as_u16();
        let answer: Answer = answer
            .json()
            .await
            .map_err(|_| format!("the login answered the code with status {status} and no JSON"))?;
        answer.id_token.ok_or_else(|| {
            format!(
                "the login did not take the code: status {status}, {}",
                answer.error.as_deref().unwrap_or("no error named")
            )
        })
    }
}

fn takes_basic(about: &About) -> bool {
    match &about.token_endpoint_auth_methods_supported {
        // What the standard says when nothing is.
        None => true,
        Some(methods) => methods.iter().any(|m| m == "client_secret_basic"),
    }
}

/// An error with what caused it, without the address: a sign-in's holds
/// nothing secret, but what is not needed is not said.
fn causes(e: reqwest::Error) -> String {
    let e = e.without_url();
    let mut text = e.to_string();
    let mut cause = std::error::Error::source(&e);
    while let Some(c) = cause {
        text = format!("{text}: {c}");
        cause = c.source();
    }
    text
}

/// The words of a claim that is a list, or one word. `realm_access.roles`
/// looks inside `realm_access`, unless a claim has that very name.
fn words(claims: &Value, name: &str) -> Vec<String> {
    let value = claims.get(name).or_else(|| {
        name.split('.')
            .try_fold(claims, |inside, part| inside.get(part))
    });
    let list = match value {
        Some(Value::String(one)) => vec![one.clone()],
        Some(Value::Array(list)) => list
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    };
    list.into_iter().filter(|word| !word.is_empty()).collect()
}

#[derive(Debug, PartialEq)]
enum Wrong {
    UnknownKey,
    Token(&'static str),
}

/// The claims of an ID token, if the token is right in every way.
fn verify(
    token: &str,
    keys: &[Jwk],
    settings: &Settings,
    nonce: &str,
    now: i64,
) -> Result<Value, Wrong> {
    const NOT_ONE: Wrong = Wrong::Token("it is not a signed token");
    #[derive(Deserialize)]
    struct Header {
        alg: String,
        kid: Option<String>,
        crit: Option<Value>,
    }
    let decode = |part: &str| BASE64_URL_SAFE_NO_PAD.decode(part).map_err(|_| NOT_ONE);

    let (signed, signature) = token.rsplit_once('.').ok_or(NOT_ONE)?;
    let (header, claims) = signed.split_once('.').ok_or(NOT_ONE)?;
    let header: Header = serde_json::from_slice(&decode(header)?).map_err(|_| NOT_ONE)?;
    if header.crit.is_some() {
        return Err(Wrong::Token("it asks for something not known here"));
    }
    // What a key is for is in the key. A token that names another way to
    // check it, or none, finds no key.
    let mut fitting = keys
        .iter()
        .filter(|k| k.checks(&header.alg) && (header.kid.is_none() || k.kid == header.kid));
    let key = fitting.next().ok_or(Wrong::UnknownKey)?;
    if fitting.next().is_some() {
        return Err(Wrong::Token("it does not say which key signed it"));
    }
    if !key.signed(signed.as_bytes(), &decode(signature)?) {
        return Err(Wrong::Token("its signature is not the login's"));
    }

    let claims: Value = serde_json::from_slice(&decode(claims)?).map_err(|_| NOT_ONE)?;
    if claims["iss"] != settings.issuer.as_str() {
        return Err(Wrong::Token("it is from another issuer"));
    }
    let audience = words(&claims, "aud");
    let azp = claims.get("azp").and_then(Value::as_str);
    if !audience.contains(&settings.client)
        || (audience.len() > 1 && azp.is_none())
        || azp.is_some_and(|azp| azp != settings.client)
    {
        return Err(Wrong::Token("it is for another client"));
    }
    if claims["exp"].as_i64().is_none_or(|exp| exp <= now - CLOCKS) {
        return Err(Wrong::Token("it is over"));
    }
    if claims["iat"].as_i64().is_none_or(|iat| iat > now + CLOCKS) {
        return Err(Wrong::Token("it is from the future"));
    }
    if claims["nonce"] != nonce {
        return Err(Wrong::Token("it is for another sign-in"));
    }
    if claims["sub"].as_str().is_none_or(str::is_empty) {
        return Err(Wrong::Token("it names nobody"));
    }
    Ok(claims)
}

impl Jwk {
    /// Whether this key checks signatures of the kind `alg`.
    fn checks(&self, alg: &str) -> bool {
        let kind = match alg {
            "RS256" => self.kty == "RSA",
            "ES256" => self.kty == "EC" && self.crv.as_deref() == Some("P-256"),
            _ => false,
        };
        kind && self.alg.as_deref().is_none_or(|a| a == alg)
            && self.for_use.as_deref().is_none_or(|u| u == "sig")
    }

    fn signed(&self, message: &[u8], signature: &[u8]) -> bool {
        let number = |n: &Option<String>| {
            let n = BASE64_URL_SAFE_NO_PAD.decode(n.as_deref()?).ok()?;
            let zeros = n.iter().take_while(|b| **b == 0).count();
            Some(n[zeros..].to_vec())
        };
        match self.kty.as_str() {
            "RSA" => {
                let (Some(n), Some(e)) = (number(&self.n), number(&self.e)) else {
                    return false;
                };
                signature::RsaPublicKeyComponents { n: &n, e: &e }
                    .verify(&signature::RSA_PKCS1_2048_8192_SHA256, message, signature)
                    .is_ok()
            }
            _ => {
                let mut point = vec![4];
                for coordinate in [&self.x, &self.y] {
                    let Some(n) = number(coordinate).filter(|n| n.len() <= 32) else {
                        return false;
                    };
                    point.extend(std::iter::repeat_n(0, 32 - n.len()));
                    point.extend(n);
                }
                signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
                    .verify(message, signature)
                    .is_ok()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
    use serde_json::json;

    const NOW: i64 = 1_800_000_000;

    fn settings() -> Settings {
        Settings {
            issuer: "https://login.example".into(),
            discovery: None,
            client: "gateway".into(),
            secret: None,
            redirect: "https://models.example/login/callback".into(),
            departments_claim: "groups".into(),
            admin_claim: "roles".into(),
            admin_value: "admin".into(),
        }
    }

    struct Signer(EcdsaKeyPair);

    impl Signer {
        fn new() -> Signer {
            Signer(EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap())
        }

        fn jwk(&self, kid: &str) -> Value {
            let point = self.0.public_key().as_ref();
            json!({
                "kty": "EC", "crv": "P-256", "kid": kid, "use": "sig", "alg": "ES256",
                "x": BASE64_URL_SAFE_NO_PAD.encode(&point[1..33]),
                "y": BASE64_URL_SAFE_NO_PAD.encode(&point[33..]),
            })
        }

        fn sign(&self, header: Value, claims: &Value) -> String {
            let part = |v: &Value| BASE64_URL_SAFE_NO_PAD.encode(v.to_string());
            let signed = format!("{}.{}", part(&header), part(claims));
            let signature = self
                .0
                .sign(&SystemRandom::new(), signed.as_bytes())
                .unwrap();
            format!("{signed}.{}", BASE64_URL_SAFE_NO_PAD.encode(signature))
        }
    }

    fn keys(jwks: &[Value]) -> Vec<Jwk> {
        jwks.iter()
            .map(|k| serde_json::from_value(k.clone()).unwrap())
            .collect()
    }

    fn claims() -> Value {
        json!({
            "iss": "https://login.example", "aud": "gateway", "sub": "mem_1",
            "iat": NOW, "exp": NOW + 600, "nonce": "n", "name": "Ada",
        })
    }

    fn checked(token: &str, jwks: &[Value]) -> Result<Value, Wrong> {
        verify(token, &keys(jwks), &settings(), "n", NOW)
    }

    #[test]
    fn a_token_from_the_login_is_taken() {
        let signer = Signer::new();
        let header = json!({"alg": "ES256", "kid": "1"});
        let jwks = [Signer::new().jwk("0"), signer.jwk("1")];
        let taken = checked(&signer.sign(header, &claims()), &jwks).unwrap();
        assert_eq!(taken["name"], "Ada");

        let mut two = claims();
        two["aud"] = json!(["gateway", "other"]);
        two["azp"] = json!("gateway");
        let token = signer.sign(json!({"alg": "ES256", "kid": "1"}), &two);
        checked(&token, &jwks).unwrap();
    }

    #[test]
    fn a_token_with_anything_wrong_is_not() {
        let signer = Signer::new();
        let jwks = [signer.jwk("1")];
        let with = |name: &str, value: Value| {
            let mut claims = claims();
            claims[name] = value;
            let token = signer.sign(json!({"alg": "ES256", "kid": "1"}), &claims);
            checked(&token, &jwks).unwrap_err()
        };
        let another_client = Wrong::Token("it is for another client");
        for (name, value, wrong) in [
            (
                "iss",
                json!("https://login.example/"),
                Wrong::Token("it is from another issuer"),
            ),
            (
                "aud",
                json!("other"),
                Wrong::Token("it is for another client"),
            ),
            ("aud", json!(["gateway", "other"]), another_client),
            (
                "azp",
                json!("other"),
                Wrong::Token("it is for another client"),
            ),
            ("exp", json!(NOW - CLOCKS), Wrong::Token("it is over")),
            ("exp", Value::Null, Wrong::Token("it is over")),
            (
                "iat",
                json!(NOW + CLOCKS + 1),
                Wrong::Token("it is from the future"),
            ),
            (
                "nonce",
                json!("m"),
                Wrong::Token("it is for another sign-in"),
            ),
            (
                "nonce",
                Value::Null,
                Wrong::Token("it is for another sign-in"),
            ),
            ("sub", json!(""), Wrong::Token("it names nobody")),
        ] {
            assert_eq!(with(name, value.clone()), wrong, "{name} {value}");
        }
    }

    #[test]
    fn a_signature_by_anyone_else_is_not_taken() {
        let (signer, thief) = (Signer::new(), Signer::new());
        let jwks = [signer.jwk("1")];
        let header = json!({"alg": "ES256", "kid": "1"});
        let forged = Wrong::Token("its signature is not the login's");
        assert_eq!(
            checked(&thief.sign(header.clone(), &claims()), &jwks),
            Err(forged)
        );

        // Good, with one claim changed after.
        let token = signer.sign(header.clone(), &claims());
        let mut other = claims();
        other["sub"] = json!("mem_2");
        let parts: Vec<&str> = token.split('.').collect();
        let changed = format!(
            "{}.{}.{}",
            parts[0],
            BASE64_URL_SAFE_NO_PAD.encode(other.to_string()),
            parts[2]
        );
        assert!(matches!(checked(&changed, &jwks), Err(Wrong::Token(_))));

        // No signature, and the public key used as a shared secret.
        let unsigned = |alg: &str, signature: &[u8]| {
            let header = json!({"alg": alg, "kid": "1"}).to_string();
            format!(
                "{}.{}.{}",
                BASE64_URL_SAFE_NO_PAD.encode(header),
                parts[1],
                BASE64_URL_SAFE_NO_PAD.encode(signature)
            )
        };
        assert_eq!(
            checked(&unsigned("none", b""), &jwks),
            Err(Wrong::UnknownKey)
        );
        let point = signer.0.public_key().as_ref();
        let secret = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, point);
        let unsigned_part = unsigned("HS256", b"");
        let tag = aws_lc_rs::hmac::sign(&secret, unsigned_part.trim_end_matches('.').as_bytes());
        assert_eq!(
            checked(&unsigned("HS256", tag.as_ref()), &jwks),
            Err(Wrong::UnknownKey)
        );
        for not_one in ["", "a", "a.b", "a.b.c", ".."] {
            assert!(checked(not_one, &jwks).is_err(), "{not_one:?}");
        }
        let odd = signer.sign(
            json!({"alg": "ES256", "kid": "1", "crit": ["b64"]}),
            &claims(),
        );
        assert!(checked(&odd, &jwks).is_err());
    }

    #[test]
    fn the_key_a_token_names_is_the_one_used() {
        let signer = Signer::new();
        let named = signer.sign(json!({"alg": "ES256", "kid": "2"}), &claims());
        assert_eq!(checked(&named, &[signer.jwk("1")]), Err(Wrong::UnknownKey));
        let unnamed = signer.sign(json!({"alg": "ES256"}), &claims());
        checked(&unnamed, &[signer.jwk("1")]).unwrap();
        let two = [signer.jwk("1"), Signer::new().jwk("2")];
        assert!(checked(&unnamed, &two).is_err());
        let mut for_encryption = signer.jwk("1");
        for_encryption["use"] = json!("enc");
        assert_eq!(checked(&unnamed, &[for_encryption]), Err(Wrong::UnknownKey));
    }

    /// Made with `openssl genrsa` and `openssl dgst -sha256 -sign`; the
    /// private key was not kept.
    #[test]
    fn an_rsa_signature_is_checked() {
        let jwk = json!({
            "kty": "RSA", "alg": "RS256", "use": "sig", "kid": "r", "e": "AQAB",
            "n": include_str!("../tests/data/rsa_modulus.txt").trim(),
        });
        let token = include_str!("../tests/data/rsa_token.txt").trim();
        let taken = checked(token, std::slice::from_ref(&jwk)).unwrap();
        assert_eq!(taken["sub"], "mem_1");
        let (signed, signature) = token.rsplit_once('.').unwrap();
        let other = if signature.starts_with('A') { "B" } else { "A" };
        let changed = format!("{signed}.{other}{}", &signature[1..]);
        assert!(checked(&changed, &[jwk]).is_err());
    }

    #[test]
    fn departments_and_roles() {
        let claims = json!({
            "groups": ["dep_1", "", 5, "dep_2"], "one": "x",
            "realm_access": {"roles": ["admin"]}, "a.b": ["whole"], "a": {"b": ["inside"]},
        });
        assert_eq!(words(&claims, "groups"), ["dep_1", "dep_2"]);
        assert_eq!(words(&claims, "one"), ["x"]);
        assert_eq!(words(&claims, "realm_access.roles"), ["admin"]);
        assert_eq!(words(&claims, "a.b"), ["whole"]);
        assert!(words(&claims, "absent").is_empty());
    }
}
