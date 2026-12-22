// SPDX-License-Identifier: BSD-3-Clause
//! The service's HTTP interface. `README.md` describes it for those who call
//! it.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::Semaphore;

use crate::login::{Login, LoginError, Person};
use crate::search::Service;

/// Characters in a question.
const LONGEST_QUERY: usize = 1000;
/// How far one can page through the results of a search.
const LAST_RESULT: usize = 200;
/// Requests answered at once. More are asked to come back.
const AT_ONCE: usize = 32;

pub struct Api {
    pub login: Login,
    /// Set once the index has been read; until then nothing is known.
    pub service: OnceLock<Arc<Service>>,
    pub slots: Semaphore,
}

impl Api {
    pub fn new(login: Login) -> Api {
        Api {
            login,
            service: OnceLock::new(),
            slots: Semaphore::new(AT_ONCE),
        }
    }
}

pub fn router(api: Arc<Api>) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .route("/v1/search", post(search))
        .route("/v1/questions", post(questions))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(api)
}

/// An answer that is not one.
#[derive(Debug)]
struct Refusal {
    status: StatusCode,
    code: &'static str,
    message: String,
}

fn refuse(status: StatusCode, code: &'static str, message: impl Into<String>) -> Refusal {
    Refusal {
        status,
        code,
        message: message.into(),
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        let body = json!({ "error": { "code": self.code, "message": self.message } });
        let mut response = (self.status, Json(body)).into_response();
        let headers = response.headers_mut();
        headers.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
        if self.status == StatusCode::UNAUTHORIZED {
            headers.insert(header::WWW_AUTHENTICATE, "Bearer".parse().unwrap());
        }
        if self.status == StatusCode::SERVICE_UNAVAILABLE {
            headers.insert(header::RETRY_AFTER, "2".parse().unwrap());
        }
        response
    }
}

impl From<LoginError> for Refusal {
    fn from(error: LoginError) -> Refusal {
        let (status, code) = match error {
            LoginError::NoToken => (StatusCode::UNAUTHORIZED, "not_signed_in"),
            LoginError::Expired => (StatusCode::UNAUTHORIZED, "token_expired"),
            LoginError::Audience | LoginError::Refused => {
                (StatusCode::UNAUTHORIZED, "token_refused")
            }
            LoginError::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "login_unavailable"),
        };
        refuse(status, code, error.to_string())
    }
}

impl Api {
    async fn person(&self, headers: &HeaderMap) -> Result<Person, LoginError> {
        let value = headers
            .get(header::AUTHORIZATION)
            .ok_or(LoginError::NoToken)?;
        let value = value.to_str().map_err(|_| LoginError::Refused)?;
        match value.split_once(' ') {
            Some((scheme, token)) if scheme.eq_ignore_ascii_case("bearer") => {
                self.login.person(token.trim()).await
            }
            _ => Err(LoginError::NoToken),
        }
    }

    fn service(&self) -> Result<&Arc<Service>, Refusal> {
        self.service.get().ok_or_else(|| {
            refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "starting",
                "the index is still being read",
            )
        })
    }
}

async fn health(State(api): State<Arc<Api>>) -> Response {
    let healthy = match api.service.get() {
        Some(service) => service.index.healthy().await,
        None => false,
    };
    if healthy {
        Json(json!({ "status": "ok" })).into_response()
    } else {
        let message = "the engine does not answer, or the index is still being read";
        refuse(StatusCode::SERVICE_UNAVAILABLE, "unhealthy", message).into_response()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Search {
    query: String,
    #[serde(default = "twenty")]
    limit: usize,
    #[serde(default)]
    offset: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Question {
    query: String,
    #[serde(default = "five")]
    limit: usize,
}

fn twenty() -> usize {
    20
}

fn five() -> usize {
    5
}

async fn search(
    State(api): State<Arc<Api>>,
    headers: HeaderMap,
    body: Result<Json<Search>, JsonRejection>,
) -> Result<Response, Refusal> {
    // Who is asking comes first: a stranger learns nothing, not even whether
    // the question was well put.
    let person = api.person(&headers).await?;
    let ask = read(body)?;
    check(&ask.query, ask.limit)?;
    if ask.offset > LAST_RESULT - ask.limit {
        return Err(bad("offset and limit together are at most 200"));
    }
    let service = api.service()?;
    let _slot = slot(&api)?;
    answer(service.search(&person, &ask.query, ask.limit, ask.offset)).await
}

async fn questions(
    State(api): State<Arc<Api>>,
    headers: HeaderMap,
    body: Result<Json<Question>, JsonRejection>,
) -> Result<Response, Refusal> {
    let person = api.person(&headers).await?;
    let ask = read(body)?;
    check(&ask.query, ask.limit)?;
    let service = api.service()?;
    let _slot = slot(&api)?;
    answer(service.question(&person, &ask.query, ask.limit)).await
}

fn bad(message: impl Into<String>) -> Refusal {
    refuse(StatusCode::BAD_REQUEST, "bad_request", message)
}

fn read<T>(body: Result<Json<T>, JsonRejection>) -> Result<T, Refusal> {
    body.map(|Json(body)| body)
        .map_err(|error| bad(error.body_text()))
}

fn check(query: &str, limit: usize) -> Result<(), Refusal> {
    if query.chars().count() > LONGEST_QUERY {
        return Err(bad("query is at most 1000 characters"));
    }
    if !(1..=50).contains(&limit) {
        return Err(bad("limit is 1 to 50"));
    }
    Ok(())
}

fn slot(api: &Api) -> Result<tokio::sync::SemaphorePermit<'_>, Refusal> {
    api.slots.try_acquire().map_err(|_| {
        refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "busy",
            "too many requests at once",
        )
    })
}

async fn answer<T: serde::Serialize>(
    work: impl std::future::Future<Output = Result<T, crate::engine::EngineError>>,
) -> Result<Response, Refusal> {
    let failed = || {
        refuse(
            StatusCode::SERVICE_UNAVAILABLE,
            "engine_unavailable",
            "the search engine does not answer",
        )
    };
    match tokio::time::timeout(Duration::from_secs(15), work).await {
        Ok(Ok(found)) => Ok(([(header::CACHE_CONTROL, "no-store")], Json(found)).into_response()),
        Ok(Err(error)) => {
            tracing::error!("{error}");
            Err(failed())
        }
        Err(_) => {
            tracing::error!("the engine took more than 15 seconds to answer");
            Err(failed())
        }
    }
}
