// SPDX-License-Identifier: BSD-3-Clause
//! Whose tokens are believed.

use std::sync::atomic::Ordering;
use std::time::Duration;

use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{json, Value};
use zerg_search::login::{Login, LoginError, Person};

use crate::support::{http, now, within, Provider, Signer};

fn login(provider: &Provider) -> Login {
    Login::new(provider.config(), http())
}

fn ada() -> Person {
    Person {
        id: "ada".into(),
        groups: ["hr", "staff"].map(str::to_string).into(),
    }
}

#[tokio::test]
async fn a_token_the_login_gave_out_names_the_person() {
    for signer in [Signer::elliptic("1"), Signer::rsa("1")] {
        let provider = Provider::start(signer).await;
        let login = login(&provider);
        let token = provider.token("ada", &["staff", "hr"]);
        assert_eq!(login.person(&token).await, Ok(ada()));
        // Given out for several, us among them; a single group as a string.
        let mut claims = provider.claims("ada", &[]);
        claims["aud"] = json!(["other", "portal"]);
        claims["groups"] = json!("staff");
        let person = login.person(&provider.signer.sign(&claims)).await.unwrap();
        assert_eq!(person.groups, ["staff".to_string()].into());
        // No groups at all is a person without groups.
        claims.as_object_mut().unwrap().remove("groups");
        let person = login.person(&provider.signer.sign(&claims)).await.unwrap();
        assert!(person.groups.is_empty());
        assert_eq!(provider.asked.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn every_other_token_is_refused() {
    let provider = Provider::start(Signer::elliptic("1")).await;
    let login = login(&provider);
    let good = provider.claims("ada", &["hr"]);
    let with = |claim: &str, value: Value| {
        let mut claims = good.clone();
        claims[claim] = value;
        provider.signer.sign(&claims)
    };
    let without = |claim: &str| {
        let mut claims = good.clone();
        claims.as_object_mut().unwrap().remove(claim);
        provider.signer.sign(&claims)
    };
    assert_eq!(
        login.person(&provider.signer.sign(&good)).await.unwrap().id,
        "ada"
    );
    for (what, token, error) in [
        (
            "another audience",
            with("aud", json!("wiki")),
            LoginError::Audience,
        ),
        ("no audience", without("aud"), LoginError::Refused),
        (
            "another issuer",
            with("iss", json!("http://elsewhere")),
            LoginError::Refused,
        ),
        ("no issuer", without("iss"), LoginError::Refused),
        (
            "expired",
            with("exp", json!(now() - 60)),
            LoginError::Expired,
        ),
        ("no end", without("exp"), LoginError::Refused),
        (
            "not yet valid",
            with("nbf", json!(now() + 600)),
            LoginError::Refused,
        ),
        ("nobody", with("sub", json!("")), LoginError::Refused),
        ("no person", without("sub"), LoginError::Refused),
        (
            "a number for a person",
            with("sub", json!(1)),
            LoginError::Refused,
        ),
        ("not a token", "x.y.z".into(), LoginError::Refused),
        ("nothing", String::new(), LoginError::Refused),
    ] {
        assert_eq!(login.person(&token).await, Err(error), "{what}");
    }

    let good = provider.signer.sign(&good);
    let [_, claims, signature] = good.split('.').collect::<Vec<_>>()[..] else {
        panic!("three parts");
    };
    // `{"alg":"none"}`, with and without a signature.
    for token in [
        format!("eyJhbGciOiJub25lIn0.{claims}."),
        format!("eyJhbGciOiJub25lIn0.{claims}.{signature}"),
    ] {
        assert_eq!(login.person(&token).await, Err(LoginError::Refused));
    }
    // Other claims under a signature that was given for these.
    let other = provider.token("eve", &["hr"]);
    let [header, claims, _] = other.split('.').collect::<Vec<_>>()[..] else {
        panic!("three parts");
    };
    let mixed = format!("{header}.{claims}.{signature}");
    assert_eq!(login.person(&mixed).await, Err(LoginError::Refused));
    // Another's key that goes by the same name.
    let forged = Signer::elliptic("1").sign(&provider.claims("ada", &["hr"]));
    assert_eq!(login.person(&forged).await, Err(LoginError::Refused));
}

/// A key that checks and signs alike is no proof of who signed, even if the
/// login publishes one.
#[tokio::test]
async fn a_shared_secret_signs_nothing() {
    let provider = Provider::start(Signer::elliptic("1")).await;
    let secret =
        json!({ "kty": "oct", "kid": "2", "k": "c2VjcmV0LXRoYXQtZXZlcnlvbmUtY2FuLXJlYWQ" });
    provider
        .published
        .lock()
        .unwrap()
        .push(serde_json::from_value(secret).unwrap());
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some("2".into());
    let key = EncodingKey::from_secret(b"secret-that-everyone-can-read").unwrap();
    let token = jsonwebtoken::encode(&header, &provider.claims("ada", &["hr"]), &key).unwrap();
    assert_eq!(
        login(&provider).person(&token).await,
        Err(LoginError::Refused)
    );
}

#[tokio::test]
async fn keys_change_and_the_login_is_not_flooded() {
    let mut provider = Provider::start(Signer::elliptic("1")).await;
    let login = login(&provider);
    assert_eq!(
        login.person(&provider.token("ada", &["hr", "staff"])).await,
        Ok(ada())
    );
    // However many tokens name keys that nobody knows.
    let unknown = Signer::elliptic("9").sign(&provider.claims("ada", &["hr"]));
    for _ in 0..50 {
        assert_eq!(login.person(&unknown).await, Err(LoginError::Refused));
    }
    assert_eq!(provider.asked.load(Ordering::SeqCst), 1);

    let old = std::mem::replace(&mut provider.signer, Signer::elliptic("2"));
    *provider.published.lock().unwrap() = vec![provider.signer.public()];
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(
        login.person(&provider.token("ada", &["hr", "staff"])).await,
        Ok(ada())
    );
    assert_eq!(provider.asked.load(Ordering::SeqCst), 2);
    // The old key is out of use, and with it what it signed.
    let old = old.sign(&provider.claims("ada", &["hr"]));
    assert_eq!(login.person(&old).await, Err(LoginError::Refused));

    // The login goes away for a while: who is signed in stays so.
    provider.stop().await;
    assert_eq!(
        login.person(&provider.token("ada", &["hr", "staff"])).await,
        Ok(ada())
    );
}

#[tokio::test]
async fn without_the_logins_keys_nobody_is_believed() {
    let mut provider = Provider::start(Signer::elliptic("1")).await;
    provider.stop().await;
    let login = login(&provider);
    let token = provider.token("ada", &["hr"]);
    let answer = within(20, login.person(&token)).await;
    assert_eq!(answer, Err(LoginError::Unavailable));

    // A login that speaks for another is none of ours.
    let provider = Provider::start(Signer::elliptic("1")).await;
    let mut config = provider.config();
    config.issuer += "/";
    let mut claims = provider.claims("ada", &["hr"]);
    claims["iss"] = json!(config.issuer);
    let login = Login::new(config, http());
    let token = provider.signer.sign(&claims);
    assert_eq!(login.person(&token).await, Err(LoginError::Unavailable));
}
