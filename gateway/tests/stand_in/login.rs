// SPDX-License-Identifier: BSD-3-Clause

//! A login that asks for no password: an OpenID Connect provider whose
//! sign-in page is a list of people to be. Everything else it does as the
//! standard has it, and refuses what a careful provider refuses: a redirect
//! it was not told of, a code used twice, a code without the word (PKCE) it
//! was asked for with, a client without its secret.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest;
use aws_lc_rs::rand::{self, SystemRandom};
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_FIXED_SIGNING};
use axum::extract::{Form, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::prelude::{Engine as _, BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD};
use serde_json::{json, Value};

#[derive(Clone)]
pub struct Login {
    at: SocketAddr,
    inside: Arc<Mutex<Inside>>,
}

/// The one service that signs people in here.
#[derive(Clone)]
pub struct Client {
    pub id: String,
    pub secret: String,
    pub redirect: String,
}

struct Inside {
    client: Client,
    /// The claims of each person, by `sub`.
    people: Vec<Value>,
    codes: HashMap<String, Code>,
    /// The last one signs.
    keys: Vec<(String, EcdsaKeyPair)>,
    /// Claims put into every ID token over the right ones.
    spoiled: Value,
}

struct Code {
    sub: String,
    nonce: String,
    challenge: String,
}

type Words = HashMap<String, String>;

#[allow(dead_code)] // the example uses only some
impl Login {
    pub async fn start(at: SocketAddr, client: Client, people: Vec<Value>) -> Login {
        let inside = Arc::new(Mutex::new(Inside {
            client,
            people,
            codes: HashMap::new(),
            keys: vec![new_key()],
            spoiled: json!({}),
        }));
        // The issuer has the port in it, which is known only once it listens.
        let issuer = Arc::new(Mutex::new(String::new()));
        let state = (inside.clone(), issuer.clone());
        let router = Router::new()
            .route("/.well-known/openid-configuration", get(about))
            .route("/jwks", get(jwks))
            .route("/authorize", get(authorize))
            .route("/token", post(token))
            .with_state(state);
        let at = super::serve(router, at).await;
        *issuer.lock().unwrap() = format!("http://{at}");
        Login { at, inside }
    }

    pub fn issuer(&self) -> String {
        format!("http://{}", self.at)
    }

    /// Changes what is said of a person from the next sign-in on.
    pub fn change(&self, sub: &str, claim: &str, value: Value) {
        let mut inside = self.inside.lock().unwrap();
        let person = inside.people.iter_mut().find(|p| p["sub"] == sub).unwrap();
        person[claim] = value;
    }

    /// Signs with a new key from now on.
    pub fn rotate(&self) {
        self.inside.lock().unwrap().keys.push(new_key());
    }

    /// Puts `claims` into every ID token from now on, right or not.
    pub fn spoil(&self, claims: Value) {
        self.inside.lock().unwrap().spoiled = claims;
    }
}

type Shared = State<(Arc<Mutex<Inside>>, Arc<Mutex<String>>)>;

fn new_key() -> (String, EcdsaKeyPair) {
    let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    (word(), key)
}

fn word() -> String {
    let mut bytes = [0; 24];
    rand::fill(&mut bytes).unwrap();
    BASE64_URL_SAFE_NO_PAD.encode(bytes)
}

async fn about(State((_, issuer)): Shared) -> Json<Value> {
    let issuer = issuer.lock().unwrap().clone();
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/authorize"),
        "token_endpoint": format!("{issuer}/token"),
        "jwks_uri": format!("{issuer}/jwks"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "scopes_supported": ["openid", "profile", "email", "groups"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
        "code_challenge_methods_supported": ["S256"],
    }))
}

async fn jwks(State((inside, _)): Shared) -> Json<Value> {
    let inside = inside.lock().unwrap();
    let keys: Vec<Value> = inside
        .keys
        .iter()
        .map(|(kid, key)| {
            let point = key.public_key().as_ref();
            json!({
                "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": kid,
                "x": BASE64_URL_SAFE_NO_PAD.encode(&point[1..33]),
                "y": BASE64_URL_SAFE_NO_PAD.encode(&point[33..]),
            })
        })
        .collect();
    Json(json!({ "keys": keys }))
}

/// Shows the people to choose from; `person` in the address has chosen.
async fn authorize(State((inside, issuer)): Shared, Query(q): Query<Words>) -> Response {
    let mut inside = inside.lock().unwrap();
    let of = |name: &str| q.get(name).map_or("", String::as_str);
    let client = &inside.client;
    if of("client_id") != client.id || of("redirect_uri") != client.redirect {
        return (StatusCode::BAD_REQUEST, "unknown client or redirect").into_response();
    }
    let asks_well = of("response_type") == "code"
        && of("scope").split(' ').any(|s| s == "openid")
        && of("code_challenge_method") == "S256"
        && of("code_challenge").len() == 43
        && !of("state").is_empty();
    if !asks_well {
        return (StatusCode::BAD_REQUEST, "not a request it takes").into_response();
    }
    let encode = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
    let Some(sub) = q.get("person") else {
        let asked: String = q
            .iter()
            .map(|(k, v)| format!("{}={}&amp;", encode(k), encode(v)))
            .collect();
        let people: String = inside
            .people
            .iter()
            .map(|p| {
                let sub = encode(p["sub"].as_str().unwrap_or(""));
                let name = p["name"].as_str().unwrap_or("");
                format!("<li><a href=\"/authorize?{asked}person={sub}\">{name}</a>")
            })
            .collect();
        return Html(format!(
            "<!doctype html><h1>Who are you?</h1><ul>{people}</ul>"
        ))
        .into_response();
    };
    let code = word();
    let issued = Code {
        sub: sub.clone(),
        nonce: of("nonce").to_string(),
        challenge: of("code_challenge").to_string(),
    };
    let back = format!(
        "{}?code={code}&state={}&iss={}",
        client.redirect,
        encode(of("state")),
        encode(&issuer.lock().unwrap())
    );
    inside.codes.insert(code, issued);
    Redirect::to(&back).into_response()
}

async fn token(
    State((inside, issuer)): Shared,
    headers: HeaderMap,
    Form(form): Form<Words>,
) -> Response {
    let mut inside = inside.lock().unwrap();
    let of = |name: &str| form.get(name).map_or("", String::as_str);
    let refuse =
        |error: &str| (StatusCode::BAD_REQUEST, Json(json!({ "error": error }))).into_response();
    let basic = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok()?.strip_prefix("Basic "))
        .and_then(|v| BASE64_STANDARD.decode(v).ok())
        .and_then(|v| String::from_utf8(v).ok());
    let sent = basic.unwrap_or_else(|| format!("{}:{}", of("client_id"), of("client_secret")));
    if sent != format!("{}:{}", inside.client.id, inside.client.secret) {
        return refuse("invalid_client");
    }
    // Taken out: a code works once.
    let Some(code) = inside.codes.remove(of("code")) else {
        return refuse("invalid_grant");
    };
    let challenge = digest::digest(&digest::SHA256, of("code_verifier").as_bytes());
    if of("grant_type") != "authorization_code"
        || of("redirect_uri") != inside.client.redirect
        || BASE64_URL_SAFE_NO_PAD.encode(challenge) != code.challenge
    {
        return refuse("invalid_grant");
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut claims = inside
        .people
        .iter()
        .find(|p| p["sub"] == code.sub.as_str())
        .cloned()
        .unwrap_or(json!({}));
    claims["iss"] = json!(*issuer.lock().unwrap());
    claims["aud"] = json!(inside.client.id);
    claims["iat"] = json!(now);
    claims["exp"] = json!(now + 600);
    claims["nonce"] = json!(code.nonce);
    for (claim, value) in inside.spoiled.as_object().unwrap() {
        claims[claim] = value.clone();
    }
    let (kid, key) = inside.keys.last().unwrap();
    let part = |v: Value| BASE64_URL_SAFE_NO_PAD.encode(v.to_string());
    let signed = format!(
        "{}.{}",
        part(json!({ "alg": "ES256", "kid": kid })),
        part(claims)
    );
    let signature = key.sign(&SystemRandom::new(), signed.as_bytes()).unwrap();
    Json(json!({
        "id_token": format!("{signed}.{}", BASE64_URL_SAFE_NO_PAD.encode(signature)),
        "access_token": word(),
        "token_type": "Bearer",
        "expires_in": 600,
    }))
    .into_response()
}
