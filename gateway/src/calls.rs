// SPDX-License-Identifier: BSD-3-Clause

//! One call, from the key it comes with to the last byte of its answer.
//!
//! Once a call is let in, it runs in a task of its own, not in the
//! connection's: a program that goes away ends its connection, never the
//! recording. So every row the audit starts is also ended here, unless the
//! gateway itself is killed, and then [`crate::store::Store::end_lost`] ends
//! it.
//!
//! The audit has a call's usage before the program has the end of its answer.
//! A program that makes one call after another is therefore held to its quota
//! exactly; calls that run at the same time are all let in while anything is
//! left.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::Request;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode, Uri};
use axum::response::Response;
use futures_util::StreamExt as _;
use jiff::Timestamp;
use tokio::sync::{mpsc, oneshot, Notify};

use crate::config::{Alias, Config, Limit};
use crate::keys;
use crate::log;
use crate::protocol::{self, Ask, Operation, Reason, Refusal, Seen, Usage, Watch};
use crate::sse::Splitter;
use crate::store::{soon, Begun, Caller, Content, Ended, Refused, Store};
use crate::App;

/// The longest request taken. Anthropic's own limit is the same.
const LONGEST_REQUEST: usize = 32 * 1024 * 1024;
/// The longest answer taken whole.
const LONGEST_ANSWER: usize = 64 * 1024 * 1024;
/// How much of a request, and of an answer, is kept when they are.
const LONGEST_KEPT: usize = 1024 * 1024;
/// How long any call may run. One still running in the audit after this and
/// a little more was lost.
pub const LONGEST_CALL: Duration = Duration::from_secs(2 * 60 * 60);
/// How long the end of an answer waits for the audit to have it.
const RECORDING: Duration = Duration::from_secs(3);

// ---- the calls that are running ----

/// Why a running call is stopped before its end.
#[derive(Clone, Copy, Debug)]
pub enum Stop {
    /// Its key was revoked, or its person stopped.
    KeyGone,
    /// The gateway is being shut down.
    Closing,
}

/// The calls that are running, each with the means to stop it.
#[derive(Default)]
pub struct Running {
    calls: Mutex<HashMap<i64, oneshot::Sender<Stop>>>,
    ended: Notify,
}

impl Running {
    fn add(self: &Arc<Self>, call: i64) -> Handle {
        let (stop, stopped) = oneshot::channel();
        self.lock().insert(call, stop);
        Handle {
            running: self.clone(),
            call,
            stopped,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<i64, oneshot::Sender<Stop>>> {
        self.calls.lock().expect("nothing panics while holding it")
    }

    fn stop(&self, calls: &[i64], why: Stop) {
        let mut running = self.lock();
        for call in calls {
            // The entry goes when the call has ended; the sender can go now.
            if let Some(entry) = running.get_mut(call) {
                let (used, _) = oneshot::channel();
                let _ = std::mem::replace(entry, used).send(why);
            }
        }
    }

    fn numbers(&self) -> Vec<i64> {
        self.lock().keys().copied().collect()
    }

    /// Stops, every two seconds, the calls whose key is no longer good. A
    /// key can be revoked here, on the command line or in the database: the
    /// database is what is asked.
    pub async fn watch(self: Arc<Self>, store: Arc<Store>) {
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let calls = self.numbers();
            if calls.is_empty() {
                continue;
            }
            // A database that does not answer is said elsewhere.
            if let Ok(gone) = store.stopped(&calls).await {
                self.stop(&gone, Stop::KeyGone);
            }
        }
    }

    /// Lets the running calls end within `patience`, then stops the rest.
    pub async fn close(&self, patience: Duration) {
        let _ = tokio::time::timeout(patience, self.empty()).await;
        let stopping = async {
            // More than once: a call may have been about to be let in.
            loop {
                self.stop(&self.numbers(), Stop::Closing);
                let soon = Duration::from_millis(100);
                if tokio::time::timeout(soon, self.empty()).await.is_ok() {
                    return;
                }
            }
        };
        let _ = tokio::time::timeout(RECORDING, stopping).await;
    }

    async fn empty(&self) {
        loop {
            let ended = self.ended.notified();
            if self.lock().is_empty() {
                return;
            }
            ended.await;
        }
    }
}

/// A call's place among the running ones, given up when dropped.
struct Handle {
    running: Arc<Running>,
    call: i64,
    stopped: oneshot::Receiver<Stop>,
}

impl Handle {
    /// Waits until the call is to stop.
    async fn stopped(&mut self) -> Stop {
        match (&mut self.stopped).await {
            Ok(why) => why,
            // The sender was replaced after it had sent: that cannot be
            // waited for twice, and is not.
            Err(_) => std::future::pending().await,
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.running.lock().remove(&self.call);
        self.running.ended.notify_waiters();
    }
}

// ---- letting a call in ----

/// The key a program sent, in either protocol's header. A program can send
/// two when it was set up twice; the one that is the gateway's counts.
fn key_of(headers: &HeaderMap) -> Option<&str> {
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, key)| key.trim());
    let own = headers.get("x-api-key").and_then(|v| v.to_str().ok());
    let sent = || {
        [bearer, own]
            .into_iter()
            .flatten()
            .filter(|key| !key.is_empty())
    };
    sent().find(|k| k.starts_with(keys::MARK)).or(sent().next())
}

/// Finds out who calls. A key that is not good is refused, and that is
/// recorded.
pub async fn who(app: &App, op: Operation, headers: &HeaderMap) -> Result<Caller, Response> {
    let get_one = format!("Get one at {}.", app.public_url);
    let Some(key) = key_of(headers) else {
        let message = format!(
            "No key was sent. Send your own as `Authorization: Bearer <key>` or `x-api-key`. \
             {get_one}"
        );
        return Err(turn_away(app, op, None, None, Refusal::new(Reason::NoKey, message)).await);
    };
    let caller = match soon(app.store.caller(&keys::hash(key))).await {
        Ok(caller) => caller,
        Err(e) => return Err(no_database(op, &e)),
    };
    let day = |at: Timestamp| at.strftime("%-d %B %Y").to_string();
    let refusal = match &caller {
        None => Refusal::new(
            Reason::KeyUnknown,
            format!("This key is not one of the gateway's. {get_one}"),
        ),
        Some(c) if c.stopped => Refusal::new(
            Reason::PersonStopped,
            "An administrator of the gateway has stopped this account.",
        ),
        Some(Caller {
            revoked_at: Some(at),
            ..
        }) => Refusal::new(
            Reason::KeyRevoked,
            format!("This key was revoked on {}. {get_one}", day(*at)),
        ),
        Some(c) if c.ends_at <= Timestamp::now() => Refusal::new(
            Reason::KeyExpired,
            format!("This key ended on {}. {get_one}", day(c.ends_at)),
        ),
        Some(_) => return Ok(caller.expect("it is some")),
    };
    Err(turn_away(app, op, caller.as_ref(), None, refusal).await)
}

fn no_database(op: Operation, e: &crate::store::Error) -> Response {
    log::error(e);
    Refusal::new(
        Reason::NotReady,
        "The gateway cannot reach its database, so it lets no call in. Try again shortly.",
    )
    .response(op, None)
}

/// Records that a call is refused, and says so.
async fn turn_away(
    app: &App,
    op: Operation,
    caller: Option<&Caller>,
    alias: Option<&str>,
    refusal: Refusal,
) -> Response {
    let config = app.live.config();
    let quotas = config.as_ref().map(|c| &c.quotas);
    let now = Timestamp::now();
    let alias = alias.map(short);
    let refused = Refused {
        caller,
        department: match (quotas, caller) {
            (Some(q), Some(c)) => q.department(&c.departments),
            _ => "",
        },
        month: quotas.map_or_else(
            || {
                now.to_zoned_datetime(jiff::tz::TimeZone::UTC)
                    .date()
                    .first_of_month()
            },
            |q| q.month(now),
        ),
        operation: op.word(),
        alias: alias.as_deref(),
        reason: refusal.reason.word(),
        status: refusal.status(),
    };
    match soon(app.store.refuse(&refused)).await {
        Ok(call) => refusal.response(op, Some(call)),
        Err(e) => {
            log::error(e);
            refusal.response(op, None)
        }
    }
}

/// A program's own text, as much of it as is kept in a row.
fn short(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(100).collect()
}

/// A call that was let in.
struct Call {
    id: i64,
    op: Operation,
    ask: Ask,
    config: Arc<Config>,
    /// The estimate of its input.
    input: i64,
    began: Instant,
    /// What is kept of the answer, when it is.
    kept: Option<Vec<u8>>,
    cut: bool,
}

impl Call {
    fn alias(&self) -> &Alias {
        &self.config.aliases[&self.ask.model]
    }

    fn keep(&mut self, bytes: &[u8]) {
        if let Some(kept) = &mut self.kept {
            let room = LONGEST_KEPT.saturating_sub(kept.len());
            self.cut |= bytes.len() > room;
            kept.extend_from_slice(&bytes[..bytes.len().min(room)]);
        }
    }
}

/// Answers a call of either protocol.
pub async fn answer(app: Arc<App>, op: Operation, request: Request) -> Response {
    let (head, body) = request.into_parts();
    let caller = match who(&app, op, &head.headers).await {
        Ok(caller) => caller,
        Err(refused) => return refused,
    };
    // Only now, so that nobody without a key can fill the memory.
    let body = match axum::body::to_bytes(body, LONGEST_REQUEST).await {
        Ok(body) => body,
        Err(_) => {
            let refusal = Refusal::new(
                Reason::TooLarge,
                format!(
                    "The request did not arrive whole, or is longer than {} MB.",
                    LONGEST_REQUEST / 1024 / 1024
                ),
            );
            return turn_away(&app, op, Some(&caller), None, refusal).await;
        }
    };
    let (reply, answer) = oneshot::channel();
    tokio::spawn(async move {
        run(&app, op, &caller, &head.uri, &head.headers, &body, reply).await;
    });
    answer.await.unwrap_or_else(|_| {
        log::error("a call ended without an answer: this is a mistake in the gateway");
        Refusal::new(Reason::NotReady, "The gateway failed. Try again shortly.").response(op, None)
    })
}

async fn run(
    app: &Arc<App>,
    op: Operation,
    caller: &Caller,
    uri: &Uri,
    headers: &HeaderMap,
    body: &Bytes,
    reply: oneshot::Sender<Response>,
) {
    let began = Instant::now();
    let mut call = match let_in(app, op, caller, body, began).await {
        Ok(call) => call,
        Err(refused) => {
            let _ = reply.send(refused);
            return;
        }
    };
    let mut running = app.running.add(call.id);
    forward(app, &mut call, uri, headers, reply, &mut running).await;
    if let Some(answer) = call.kept.take() {
        let request = &body[..body.len().min(LONGEST_KEPT)];
        let content = Content {
            request: request.to_vec(),
            answer,
            cut: call.cut || request.len() < body.len(),
        };
        if let Err(e) = app.store.keep(call.id, &content).await {
            log::error(format!("the content of call {} is not kept: {e}", call.id));
        }
    }
}

/// Decides whether a call may go to a supplier, and starts its row in the
/// audit.
async fn let_in(
    app: &App,
    op: Operation,
    caller: &Caller,
    body: &[u8],
    began: Instant,
) -> Result<Call, Response> {
    let refuse = |alias: Option<String>, refusal: Refusal| async move {
        Err(turn_away(app, op, Some(caller), alias.as_deref(), refusal).await)
    };
    let ask = match Ask::read(op, body) {
        Ok(ask) => ask,
        Err(e) => return refuse(None, Refusal::new(Reason::BadRequest, e)).await,
    };
    let model = Some(ask.model.clone());
    let Some(config) = app.live.config() else {
        let message = "The gateway's configuration is not right yet. Tell its administrator.";
        return refuse(model, Refusal::new(Reason::NotReady, message)).await;
    };
    let Some(alias) = config.aliases.get(&ask.model) else {
        let names: Vec<&str> = config.aliases.keys().map(String::as_str).collect();
        let message = format!(
            "There is no model `{}` here. Use one of: {}.",
            short(&ask.model),
            names.join(", ")
        );
        return refuse(model, Refusal::new(Reason::AliasUnknown, message)).await;
    };
    if op.at(&alias.supplier).is_none() {
        let (this, other) = match op.is_anthropic() {
            true => ("Anthropic", "OpenAI"),
            false => ("OpenAI", "Anthropic"),
        };
        let message = format!(
            "The model behind `{}` does not speak {this}'s protocol, only {other}'s.",
            ask.model
        );
        return refuse(model, Refusal::new(Reason::NotOffered, message)).await;
    }

    let quotas = &config.quotas;
    let now = Timestamp::now();
    let (department, month) = (quotas.department(&caller.departments), quotas.month(now));
    if let Limit::Tokens(limit) = quotas.limit(department) {
        let used = match soon(app.store.used(department, month)).await {
            Ok(used) => used,
            Err(e) => return Err(no_database(op, &e)),
        };
        if used >= limit {
            let next = month.saturating_add(jiff::Span::new().months(1));
            let message = format!(
                "The quota of {} is used up: {used} of {limit} tokens in {}. Calls are let in \
                 again on {} ({}), or when an administrator raises the quota.",
                quotas.name(department),
                month.strftime("%B %Y"),
                next.strftime("%-d %B %Y"),
                quotas.zone.iana_name().unwrap_or("UTC"),
            );
            return refuse(model, Refusal::new(Reason::OverQuota, message)).await;
        }
    }

    let input = match op {
        Operation::CountTokens => 0,
        _ => ask.estimate(),
    };
    let begun = Begun {
        caller,
        department,
        month,
        operation: op.word(),
        streamed: ask.stream,
        alias: &ask.model,
        supplier: &alias.supplier.name,
        model: &alias.model,
        input,
    };
    let id = match soon(app.store.begin(&begun)).await {
        Ok(id) => id,
        Err(e) => return Err(no_database(op, &e)),
    };
    let kept = config.audit.keep_content.then(Vec::new);
    Ok(Call {
        id,
        op,
        ask,
        config,
        input,
        began,
        kept,
        cut: false,
    })
}

// ---- the supplier ----

/// How a call ended, for the audit.
struct End {
    result: &'static str,
    reason: Option<Reason>,
    status: u16,
    usage: Usage,
    estimated: bool,
}

impl End {
    fn failed(refusal: &Refusal, usage: (Usage, bool)) -> End {
        End {
            result: match refusal.reason {
                Reason::Stopping => "interrupted",
                _ => "failed",
            },
            reason: Some(refusal.reason),
            status: refusal.status(),
            usage: usage.0,
            estimated: usage.1,
        }
    }
}

/// Records how a call ended, trying again for a minute if the database is
/// away.
async fn record(app: &App, call: &Call, end: End) {
    let ended = Ended {
        result: end.result,
        reason: end.reason.map(Reason::word),
        status: end.status,
        usage: end.usage,
        estimated: end.estimated,
        took: call.began.elapsed(),
    };
    let since = Instant::now();
    let mut wait = Duration::from_millis(100);
    while let Err(e) = soon(app.store.finish(call.id, &ended)).await {
        if since.elapsed() > Duration::from_secs(60) {
            log::error(format!(
                "the end of call {} is not recorded: {e}; its {} tokens are not counted",
                call.id,
                end.usage.input + end.usage.output
            ));
            return;
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(Duration::from_secs(5));
    }
}

/// Records how a call ended, then does `last`: what gives the program the
/// end of its answer. It does not wait long for a database that is away.
async fn record_then(app: &App, call: &Call, end: End, last: impl std::future::Future) {
    let mut recording = std::pin::pin!(record(app, call, end));
    let recorded = tokio::time::timeout(RECORDING, &mut recording)
        .await
        .is_ok();
    last.await;
    if !recorded {
        recording.await;
    }
}

fn why_stopped(why: Stop) -> Refusal {
    match why {
        Stop::KeyGone => Refusal::new(
            Reason::KeyRevoked,
            "The key of this call was revoked while it ran.",
        ),
        Stop::Closing => Refusal::new(
            Reason::Stopping,
            "The gateway is being restarted. Try again shortly.",
        ),
    }
}

/// Sends the call to its supplier and the answer back.
async fn forward(
    app: &Arc<App>,
    call: &mut Call,
    uri: &Uri,
    headers: &HeaderMap,
    mut reply: oneshot::Sender<Response>,
    running: &mut Handle,
) {
    let supplier = call.alias().supplier.clone();
    let sending = request(app, call, uri, headers).send();
    // A program that streams and goes away wants no more of it. One that
    // waits for a whole answer is charged for it by the supplier whether it
    // still waits or not, so that answer is waited for, and counted.
    let streams = call.ask.stream;
    let answered = tokio::select! {
        answered = tokio::time::timeout(supplier.quiet, sending) => match answered {
            Ok(Ok(answer)) => Ok(answer),
            Ok(Err(e)) => {
                // The error names the address, never a header.
                log::warn(format!("supplier {}: {}", supplier.name, causes(&e)));
                Err(Refusal::new(
                    Reason::SupplierUnreachable,
                    format!("The model supplier {} cannot be reached. Try again shortly.", supplier.name),
                ))
            }
            Err(_) => Err(silent(&supplier)),
        },
        () = reply.closed(), if streams => {
            let usage = Usage { input: call.input, ..Usage::default() };
            let end = End { result: "cut", reason: None, status: 200, usage, estimated: true };
            record(app, call, end).await;
            return;
        }
        why = running.stopped() => Err(why_stopped(why)),
    };
    match answered {
        Ok(answer) if answer.status().is_success() && is_event_stream(&answer) => {
            stream(app, call, answer, reply, running).await;
        }
        Ok(answer) => whole(app, call, answer, reply, running).await,
        Err(refusal) => {
            // Nothing is known to have been used. A supplier that was silent
            // to the end most likely did work: its input is counted.
            let input = match refusal.reason {
                Reason::SupplierUnreachable => 0,
                _ => call.input,
            };
            let usage = Usage {
                input,
                ..Usage::default()
            };
            let response = refusal.response(call.op, Some(call.id));
            record_then(
                app,
                call,
                End::failed(&refusal, (usage, input > 0)),
                async {
                    let _ = reply.send(response);
                },
            )
            .await;
        }
    }
}

fn silent(supplier: &crate::config::Supplier) -> Refusal {
    Refusal::new(
        Reason::SupplierSilent,
        format!(
            "The model supplier {} sent nothing for {} seconds.",
            supplier.name,
            supplier.quiet.as_secs()
        ),
    )
}

/// An error with what caused it. The libraries below keep addresses and
/// causes in it, not headers or bodies.
fn causes(e: &dyn std::error::Error) -> String {
    let mut text = e.to_string();
    let mut cause = e.source();
    while let Some(c) = cause {
        text = format!("{text}: {c}");
        cause = c.source();
    }
    text
}

/// The request as the supplier gets it: the program's body for the real
/// model, the gateway's key, and of the program's headers only those that
/// change what the protocol means.
fn request(app: &App, call: &Call, uri: &Uri, headers: &HeaderMap) -> reqwest::RequestBuilder {
    let alias = call.alias();
    let mut at = call.op.at(&alias.supplier).expect("it was let in");
    if uri.query() == Some("beta=true") {
        at += "?beta=true";
    }
    let accept = if call.ask.stream {
        "text/event-stream"
    } else {
        "application/json"
    };
    let mut request = app
        .suppliers
        .post(at)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, accept)
        .body(call.ask.body(call.op, &alias.model));
    if call.op.is_anthropic() {
        for name in ["anthropic-version", "anthropic-beta"] {
            for value in headers.get_all(name) {
                request = request.header(name, value);
            }
        }
    }
    if let Some(key) = &alias.supplier.key {
        let mut value = HeaderValue::from_str(&format!("Bearer {}", key.expose()))
            .expect("the configuration takes only keys that fit a header");
        value.set_sensitive(true);
        request = request.header(header::AUTHORIZATION, value);
    }
    request
}

fn is_event_stream(answer: &reqwest::Response) -> bool {
    content_type(answer).is_some_and(|t| {
        t.as_bytes()
            .to_ascii_lowercase()
            .starts_with(b"text/event-stream")
    })
}

fn content_type(answer: &reqwest::Response) -> Option<&HeaderValue> {
    answer.headers().get(header::CONTENT_TYPE)
}

/// Seconds to wait, when the supplier said how many. A date is left out.
fn retry_after(answer: &reqwest::Response) -> Option<u64> {
    let value = answer.headers().get(header::RETRY_AFTER)?;
    value.to_str().ok()?.trim().parse().ok()
}

/// Passes on an answer that comes whole.
async fn whole(
    app: &App,
    call: &mut Call,
    answer: reqwest::Response,
    reply: oneshot::Sender<Response>,
    running: &mut Handle,
) {
    let supplier = call.alias().supplier.clone();
    let status = answer.status();
    let retry_after = retry_after(&answer);
    let mut headers = HeaderMap::new();
    for name in [
        header::CONTENT_TYPE,
        HeaderName::from_static("x-should-retry"),
    ] {
        if let Some(value) = answer.headers().get(&name) {
            headers.insert(name, value.clone());
        }
    }
    let read = tokio::select! {
        read = tokio::time::timeout(supplier.quiet, all(answer)) => match read {
            Ok(Some(body)) => Ok(body),
            Ok(None) => Err(Refusal::new(
                Reason::StreamBroken,
                format!("The answer of the model supplier {} broke off.", supplier.name),
            )),
            Err(_) => Err(silent(&supplier)),
        },
        why = running.stopped() => Err(why_stopped(why)),
    };
    let read = read.map(|body| match &supplier.key {
        Some(key) => Bytes::from(key.scrub(&body).into_owned()),
        None => body,
    });
    let json = match &read {
        Ok(body) if status.is_success() => serde_json::from_slice(body).unwrap_or_default(),
        _ => serde_json::Value::Null,
    };
    let estimate = |output: i64| {
        let usage = Usage {
            input: call.input,
            cached: 0,
            output,
        };
        (usage, true)
    };
    let refusal = match &read {
        Ok(body) if !status.is_success() => {
            protocol::supplier_error(&supplier.name, status.as_u16(), retry_after, body)
        }
        _ => protocol::error_inside(&json)
            .map(|(reason, said)| protocol::of_supplier(&supplier.name, reason, &said)),
    };
    let (end, response) = match (read, refusal) {
        (Err(refusal), _) => (
            End::failed(&refusal, estimate(0)),
            refusal.response(call.op, Some(call.id)),
        ),
        (Ok(_), Some(refusal)) => {
            did_not_do(&supplier.name, status, refusal.reason);
            let usage = Usage::of_answer(call.op, &json).unwrap_or_default();
            (
                End::failed(&refusal, (usage, false)),
                refusal.response(call.op, Some(call.id)),
            )
        }
        (Ok(body), None) => {
            let (result, reason) = match status.is_success() {
                false => ("failed", Some(Reason::SupplierRejected)),
                // An answer of Responses says in itself that it failed.
                true if !json["error"].is_null() => ("failed", Some(Reason::SupplierFailed)),
                true if reply.is_closed() => ("cut", None),
                true => ("ok", None),
            };
            let (usage, estimated) = match Usage::of_answer(call.op, &json) {
                Some(usage) => (usage, false),
                None if reason.is_some() => (Usage::default(), false),
                None => {
                    let mut said = protocol::Rough::default();
                    said.walk(&json);
                    estimate(said.tokens())
                }
            };
            let end = End {
                result,
                reason,
                status: status.as_u16(),
                usage,
                estimated,
            };
            call.keep(&body);
            let mut response = Response::new(Body::from(body));
            *response.status_mut() =
                StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            *response.headers_mut() = headers;
            protocol::identify(&mut response, call.op, Some(call.id));
            (end, response)
        }
    };
    record_then(app, call, end, async {
        let _ = reply.send(response);
    })
    .await;
}

/// Tells the administrator that a supplier answered, but did not do what it
/// was asked.
fn did_not_do(supplier: &str, status: reqwest::StatusCode, reason: Reason) {
    log::warn(format!(
        "supplier {supplier} answered with status {} ({})",
        status.as_u16(),
        reason.word()
    ));
}

/// The body of an answer, or None if it broke off or never ended.
async fn all(answer: reqwest::Response) -> Option<Bytes> {
    let mut body = Vec::new();
    let mut pieces = answer.bytes_stream();
    while let Some(piece) = pieces.next().await {
        let piece = piece.ok()?;
        if body.len() + piece.len() > LONGEST_ANSWER {
            return None;
        }
        body.extend_from_slice(&piece);
    }
    Some(body.into())
}

/// Passes on an answer event by event, as each comes.
async fn stream(
    app: &App,
    call: &mut Call,
    answer: reqwest::Response,
    reply: oneshot::Sender<Response>,
    running: &mut Handle,
) {
    /// How a stream came to stop.
    enum Stopped {
        /// With its last event, which is not sent yet.
        Ended(Option<Bytes>),
        Broken,
        ProgramGone,
        By(Refusal),
    }

    let supplier = call.alias().supplier.clone();
    let status = answer.status();
    let (events, coming) = mpsc::channel::<Bytes>(16);
    let mut response = Response::new(Body::from_stream(futures_util::stream::unfold(
        coming,
        |mut coming| async move {
            let event = coming.recv().await?;
            Some((Ok::<_, std::convert::Infallible>(event), coming))
        },
    )));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    // For a proxy that would otherwise gather the events up (nginx does).
    headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
    protocol::identify(&mut response, call.op, Some(call.id));

    let mut watch = Watch::new(call.op, &call.ask);
    let mut splitter = Splitter::default();
    let mut pieces = answer.bytes_stream();
    let give_up = tokio::time::Instant::now() + LONGEST_CALL.saturating_sub(call.began.elapsed());
    let mut over = false;

    let mut stopped = match reply.send(response) {
        Ok(()) => None,
        Err(_) => Some(Stopped::ProgramGone),
    };
    let stopped = loop {
        if let Some(stopped) = stopped.take() {
            break stopped;
        }
        let event = match splitter.next_event() {
            None if over => splitter.rest(),
            event => event,
        };
        let Some(event) = event else {
            if over {
                break match watch.finished() || watch.error {
                    true => Stopped::Ended(None),
                    false => Stopped::Broken,
                };
            }
            tokio::select! {
                piece = tokio::time::timeout(supplier.quiet, pieces.next()) => match piece {
                    Ok(Some(Ok(piece))) => {
                        if splitter.push(&piece).is_err() {
                            stopped = Some(Stopped::Broken);
                        }
                    }
                    Ok(None) => over = true,
                    Ok(Some(Err(_))) => stopped = Some(Stopped::Broken),
                    Err(_) => stopped = Some(Stopped::By(silent(&supplier))),
                },
                () = events.closed() => stopped = Some(Stopped::ProgramGone),
                () = tokio::time::sleep_until(give_up) => {
                    stopped = Some(Stopped::By(Refusal::new(
                        Reason::StreamBroken,
                        "The answer went on for longer than any may.",
                    )));
                }
                why = running.stopped() => stopped = Some(Stopped::By(why_stopped(why))),
            }
            continue;
        };
        let event = match &supplier.key {
            Some(key) => match key.scrub(&event) {
                std::borrow::Cow::Borrowed(_) => event,
                std::borrow::Cow::Owned(clean) => clean.into(),
            },
            None => event,
        };
        match watch.see(&event) {
            Seen::Pass => call.keep(&event),
            Seen::Drop => continue,
            Seen::Last => {
                call.keep(&event);
                break Stopped::Ended(Some(event));
            }
            Seen::Error(reason, said) => {
                did_not_do(&supplier.name, status, reason);
                break Stopped::By(protocol::of_supplier(&supplier.name, reason, &said));
            }
        }
        tokio::select! {
            sent = events.send(event) => if sent.is_err() {
                stopped = Some(Stopped::ProgramGone);
            },
            () = tokio::time::sleep_until(give_up) => stopped = Some(Stopped::ProgramGone),
            why = running.stopped() => stopped = Some(Stopped::By(why_stopped(why))),
        }
    };
    // Closes the connection, which tells the supplier to stop.
    drop(pieces);

    let usage = watch.usage(call.input);
    let end = |result, reason| End {
        result,
        reason,
        status: 200,
        usage: usage.0,
        estimated: usage.1,
    };
    let (end, last) = match stopped {
        Stopped::Ended(last) if watch.error => (end("failed", Some(Reason::SupplierFailed)), last),
        Stopped::Ended(last) => (end("ok", None), last),
        Stopped::ProgramGone => (end("cut", None), None),
        Stopped::Broken => {
            let refusal = Refusal::new(
                Reason::StreamBroken,
                format!(
                    "The answer of the model supplier {} broke off.",
                    supplier.name
                ),
            );
            let last = refusal.event(call.op, call.id);
            (end("failed", Some(refusal.reason)), Some(last))
        }
        Stopped::By(refusal) => {
            let last = refusal.event(call.op, call.id);
            let result = End::failed(&refusal, usage).result;
            (end(result, Some(refusal.reason)), Some(last))
        }
    };
    // `events` goes with the last of them: that ends the answer, even when
    // the recording takes longer.
    record_then(app, call, end, async move {
        if let Some(last) = last {
            let _ = tokio::time::timeout(RECORDING, events.send(last)).await;
        }
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_gateways_own_key_counts_wherever_it_is() {
        let of = |bearer: Option<&str>, own: Option<&str>| {
            let mut headers = HeaderMap::new();
            if let Some(v) = bearer {
                headers.insert(header::AUTHORIZATION, v.parse().unwrap());
            }
            if let Some(v) = own {
                headers.insert("x-api-key", v.parse().unwrap());
            }
            key_of(&headers).map(str::to_string)
        };
        assert_eq!(of(None, None), None);
        assert_eq!(of(Some("Bearer "), Some("")), None);
        assert_eq!(of(Some("Basic sk-zerg-1"), None), None);
        assert_eq!(of(Some("bearer sk-zerg-1"), None).unwrap(), "sk-zerg-1");
        assert_eq!(of(None, Some("sk-zerg-1")).unwrap(), "sk-zerg-1");
        assert_eq!(
            of(Some("Bearer other"), Some("sk-zerg-1")).unwrap(),
            "sk-zerg-1"
        );
        assert_eq!(of(Some("Bearer a"), Some("b")).unwrap(), "a");
    }

    #[tokio::test]
    async fn running_calls_are_stopped_once_and_waited_for() {
        let running = Arc::new(Running::default());
        let mut one = running.add(1);
        let two = running.add(2);
        running.stop(&[1, 7], Stop::KeyGone);
        running.stop(&[1], Stop::Closing);
        assert!(matches!(one.stopped().await, Stop::KeyGone));
        drop(one);
        assert_eq!(running.numbers(), [2]);
        let closing = running.close(Duration::from_secs(60));
        let ending = async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            drop(two);
        };
        let both = async { tokio::join!(closing, ending) };
        tokio::time::timeout(Duration::from_secs(10), both)
            .await
            .expect("closing ends as soon as the calls have");
    }
}
