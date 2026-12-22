// SPDX-License-Identifier: BSD-3-Clause

//! A model supplier that has no model: it answers "You said: " and the last
//! thing it was told. It speaks OpenAI's protocol under `/v1` (Chat
//! Completions and Responses) and Anthropic's under `/anthropic`, whole and
//! streamed, with the events and the usage fields the real suppliers
//! document.
//!
//! Words in brackets in what it is told make it misbehave:
//!
//! - `[endless]`: a stream that never ends by itself
//! - `[pause]`: one that never ends, and says nothing more after its text
//! - `[slow]`: an answer that takes a second to come
//! - `[silent]`: no answer at all
//! - `[break]`: a stream that breaks off in the middle
//! - `[error event]`: a stream that ends with an error
//! - `[no usage]`: an answer that does not say its usage
//! - `[echo key]`: an answer with the key it was called with in it
//! - `[status 503]`: that status, with the key in the message
//! - `[out of credit]`: what Kimi says when an account is empty
//! - `[error 1008]`: that error as MiniMax's Chat Completions say theirs, by
//!   a number in an answer with status 200
//! - `[failed]`: an answer that says in itself that it failed, as those of
//!   Responses can
//! - `[elsewhere]`: a redirect to another address

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::sync::mpsc;

/// Tokens it says the input was, besides one for each word it was told.
pub const INPUT: i64 = 100;
/// How many of them it says it had cached.
pub const CACHED: i64 = 60;

#[derive(Clone)]
pub struct Supplier {
    at: SocketAddr,
    seen: Arc<Mutex<Seen>>,
}

#[derive(Default)]
struct Seen {
    key: String,
    requests: Vec<Got>,
    cut: usize,
}

/// A request as it arrived.
#[derive(Clone)]
#[allow(dead_code)] // the example looks at none
pub struct Got {
    pub path: String,
    pub headers: HeaderMap,
    pub body: Value,
}

#[allow(dead_code)] // the example uses only some
impl Supplier {
    pub async fn start(at: SocketAddr, key: &str) -> Supplier {
        let seen = Arc::new(Mutex::new(Seen {
            key: key.to_string(),
            ..Seen::default()
        }));
        let router = Router::new()
            .fallback(answer)
            // Real suppliers take tens of megabytes, not two.
            .layer(DefaultBodyLimit::disable())
            .with_state(seen.clone());
        Supplier {
            at: super::serve(router, at).await,
            seen,
        }
    }

    pub fn openai(&self) -> String {
        format!("http://{}/v1", self.at)
    }

    pub fn anthropic(&self) -> String {
        format!("http://{}/anthropic", self.at)
    }

    /// Takes only this key from now on.
    pub fn change_key(&self, key: &str) {
        self.seen.lock().unwrap().key = key.to_string();
    }

    pub fn requests(&self) -> Vec<Got> {
        self.seen.lock().unwrap().requests.clone()
    }

    /// How many streams were cut before their end by whoever asked.
    pub fn cut(&self) -> usize {
        self.seen.lock().unwrap().cut
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Protocol {
    Chat,
    Responses,
    Messages,
}

async fn answer(
    State(seen): State<Arc<Mutex<Seen>>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let body: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let sent = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("")
        .to_string();
    let good = {
        let mut seen = seen.lock().unwrap();
        seen.requests.push(Got {
            path: uri.to_string(),
            headers,
            body: body.clone(),
        });
        seen.key.is_empty() || sent == seen.key
    };
    if !good {
        return error(401, &format!("Incorrect API key provided: {sent}"));
    }
    let protocol = match uri.path() {
        "/v1/chat/completions" => Protocol::Chat,
        "/v1/responses" => Protocol::Responses,
        "/anthropic/v1/messages" => Protocol::Messages,
        "/anthropic/v1/messages/count_tokens" => {
            return Json(json!({ "input_tokens": INPUT })).into_response();
        }
        _ => return error(404, "no such path"),
    };
    let told = told(protocol, &body);
    let is = |word: &str| told.contains(word);
    let number = |word: &str| -> Option<u16> {
        let (_, rest) = told.split_once(word)?;
        rest.split_once(']')?.0.parse().ok()
    };
    let refusal = format!("The key {sent} of org-1 did not do.");
    if let Some(status) = number("[status ") {
        return error(status, &refusal);
    }
    if let Some(number) = number("[error ") {
        let error = json!({ "choices": null, "usage": null,
            "base_resp": { "status_code": number, "status_msg": refusal } });
        if body["stream"] == true {
            let headers = [(header::CONTENT_TYPE, "text/event-stream")];
            return (headers, format!("data: {error}\n\n")).into_response();
        }
        return Json(error).into_response();
    }
    if is("[out of credit]") {
        let error = json!({ "type": "exceeded_current_quota_error",
            "message": format!("The account org-1 <{sent}> is suspended") });
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": error })),
        )
            .into_response();
    }
    if is("[elsewhere]") {
        let headers = [(header::LOCATION, "/v1/elsewhere")];
        return (StatusCode::TEMPORARY_REDIRECT, headers).into_response();
    }
    if is("[silent]") {
        std::future::pending::<()>().await;
    }
    if is("[slow]") {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let mut text = format!("You said: {told}");
    if is("[echo key]") {
        text += &format!(" The key is {sent}.");
    }
    let usage = Usage {
        input: INPUT + words(&told),
        output: words(&text),
        told: !is("[no usage]"),
    };
    let model = body["model"].as_str().unwrap_or("").to_string();
    if body["stream"] == true {
        let events = events(protocol, &model, &text, usage, &body);
        return stream(events, &told, protocol, seen);
    }
    let mut whole = whole(protocol, &model, &text, usage);
    if is("[failed]") {
        whole["status"] = json!("failed");
        whole["error"] = json!({ "code": "server_error", "message": "It failed." });
        whole["output"] = json!([]);
        whole["usage"] = Value::Null;
    }
    Json(whole).into_response()
}

fn error(status: u16, message: &str) -> Response {
    let status = StatusCode::from_u16(status).unwrap();
    let error = json!({ "type": "some_error", "message": message });
    let headers = [("retry-after", "7"), ("x-supplier-says", "org-1")];
    let body = Json(json!({ "type": "error", "error": error }));
    (status, headers, body).into_response()
}

fn words(text: &str) -> i64 {
    text.split_whitespace().count() as i64
}

/// The last thing a request says, as a person wrote it.
fn told(protocol: Protocol, body: &Value) -> String {
    let content = match protocol {
        Protocol::Responses if body["input"].is_string() => &body["input"],
        Protocol::Responses => last(&body["input"]),
        _ => last(&body["messages"]),
    };
    match content {
        Value::String(text) => text.clone(),
        Value::Array(parts) => parts
            .iter()
            .filter_map(|p| p["text"].as_str())
            .collect::<Vec<_>>()
            .join(" "),
        _ => String::new(),
    }
}

fn last(messages: &Value) -> &Value {
    let list = messages.as_array().map_or(&[][..], Vec::as_slice);
    list.last().map_or(&Value::Null, |m| &m["content"])
}

#[derive(Clone, Copy)]
struct Usage {
    input: i64,
    output: i64,
    told: bool,
}

impl Usage {
    fn json(self, protocol: Protocol) -> Value {
        if !self.told {
            return Value::Null;
        }
        match protocol {
            Protocol::Chat => json!({
                "prompt_tokens": self.input,
                "completion_tokens": self.output,
                "total_tokens": self.input + self.output,
                "prompt_tokens_details": { "cached_tokens": CACHED },
            }),
            Protocol::Responses => json!({
                "input_tokens": self.input,
                "output_tokens": self.output,
                "total_tokens": self.input + self.output,
                "input_tokens_details": { "cached_tokens": CACHED },
            }),
            Protocol::Messages => json!({
                "input_tokens": self.input - CACHED,
                "cache_read_input_tokens": CACHED,
                "cache_creation_input_tokens": 0,
                "output_tokens": self.output,
            }),
        }
    }
}

fn whole(protocol: Protocol, model: &str, text: &str, usage: Usage) -> Value {
    let usage = usage.json(protocol);
    match protocol {
        Protocol::Chat => json!({
            "id": "chatcmpl-1", "object": "chat.completion", "created": 0, "model": model,
            "choices": [{ "index": 0, "finish_reason": "stop",
                "message": { "role": "assistant", "content": text } }],
            "usage": usage,
        }),
        Protocol::Responses => json!({
            "id": "resp_1", "object": "response", "status": "completed", "model": model,
            "output": [{ "id": "msg_1", "type": "message", "status": "completed",
                "role": "assistant",
                "content": [{ "type": "output_text", "text": text, "annotations": [] }] }],
            "usage": usage,
        }),
        Protocol::Messages => json!({
            "id": "msg_1", "type": "message", "role": "assistant", "model": model,
            "content": [{ "type": "text", "text": text }],
            "stop_reason": "end_turn", "stop_sequence": null, "usage": usage,
        }),
    }
}

/// The events of a stream: what goes before the text, one for each word, and
/// what goes after.
struct Events {
    before: Vec<String>,
    text: Vec<String>,
    after: Vec<String>,
}

fn events(protocol: Protocol, model: &str, text: &str, usage: Usage, body: &Value) -> Events {
    let named = |event: Value| {
        format!(
            "event: {}\ndata: {event}\n\n",
            event["type"].as_str().unwrap()
        )
    };
    let chunk = |choices: Value, usage: Value| {
        let chunk = json!({ "id": "chatcmpl-1", "object": "chat.completion.chunk", "created": 0,
            "model": model, "choices": choices, "usage": usage });
        format!("data: {chunk}\n\n")
    };
    let pieces = text.split_inclusive(' ');
    match protocol {
        Protocol::Chat => {
            let delta = |delta: Value, finish: Value| {
                let choice = json!([{ "index": 0, "delta": delta, "finish_reason": finish }]);
                chunk(choice, Value::Null)
            };
            let mut after = vec![delta(json!({}), json!("stop"))];
            if body["stream_options"]["include_usage"] == true && usage.told {
                after.push(chunk(json!([]), usage.json(protocol)));
            }
            after.push("data: [DONE]\n\n".into());
            Events {
                before: vec![delta(
                    json!({ "role": "assistant", "content": "" }),
                    Value::Null,
                )],
                text: pieces
                    .map(|word| delta(json!({ "content": word }), Value::Null))
                    .collect(),
                after,
            }
        }
        Protocol::Responses => {
            let done = whole(protocol, model, text, usage);
            let mut begun = done.clone();
            begun["status"] = json!("in_progress");
            begun["output"] = json!([]);
            begun["usage"] = Value::Null;
            let item = done["output"][0].clone();
            let mut empty = item.clone();
            empty["status"] = json!("in_progress");
            empty["content"] = json!([]);
            // Each of these says where in the answer it belongs.
            let of_text = |kind: &str, what: &str, value: Value| {
                let mut event = json!({ "type": format!("response.{kind}"), "item_id": "msg_1",
                    "output_index": 0, "content_index": 0 });
                event[what] = value;
                named(event)
            };
            let part = json!({ "type": "output_text", "text": "", "annotations": [] });
            Events {
                before: vec![
                    named(json!({ "type": "response.created", "response": begun })),
                    named(
                        json!({ "type": "response.output_item.added", "output_index": 0,
                        "item": empty }),
                    ),
                    of_text("content_part.added", "part", part),
                ],
                text: pieces
                    .map(|word| of_text("output_text.delta", "delta", json!(word)))
                    .collect(),
                after: vec![
                    of_text("output_text.done", "text", json!(text)),
                    of_text("content_part.done", "part", item["content"][0].clone()),
                    named(
                        json!({ "type": "response.output_item.done", "output_index": 0,
                        "item": item }),
                    ),
                    named(json!({ "type": "response.completed", "response": done })),
                ],
            }
        }
        Protocol::Messages => {
            let mut start = whole(protocol, model, "", usage);
            start["content"] = json!([]);
            if usage.told {
                start["usage"]["output_tokens"] = json!(1);
            }
            let block = json!({ "type": "text", "text": "" });
            Events {
                before: vec![
                    named(json!({ "type": "message_start", "message": start })),
                    named(
                        json!({ "type": "content_block_start", "index": 0, "content_block": block }),
                    ),
                    named(json!({ "type": "ping" })),
                ],
                text: pieces
                    .map(|word| {
                        let delta = json!({ "type": "text_delta", "text": word });
                        named(json!({ "type": "content_block_delta", "index": 0, "delta": delta }))
                    })
                    .collect(),
                after: vec![
                    named(json!({ "type": "content_block_stop", "index": 0 })),
                    named(json!({ "type": "message_delta",
                        "delta": { "stop_reason": "end_turn" }, "usage": usage.json(protocol) })),
                    named(json!({ "type": "message_stop" })),
                ],
            }
        }
    }
}

fn stream(events: Events, told: &str, protocol: Protocol, seen: Arc<Mutex<Seen>>) -> Response {
    let is = |word: &str| told.contains(word);
    let (endless, pauses) = (is("[endless]"), is("[pause]"));
    let (breaks, errs) = (is("[break]"), is("[error event]"));
    let (send, coming) = mpsc::channel::<Result<Bytes, std::io::Error>>(1);
    tokio::spawn(async move {
        // Each event in two pieces, cut anywhere: networks do that.
        let put = |event: String| {
            let send = send.clone();
            async move {
                let (a, b) = event.as_bytes().split_at(event.len() / 3);
                send.send(Ok(Bytes::copy_from_slice(a))).await?;
                send.send(Ok(Bytes::copy_from_slice(b))).await
            }
        };
        let all = async {
            for event in events.before {
                put(event).await?;
            }
            for event in &events.text {
                put(event.clone()).await?;
            }
            if pauses {
                send.closed().await;
            }
            if endless {
                for event in events.text.iter().cycle() {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    put(event.clone()).await?;
                }
            }
            if breaks {
                return send.send(Err(std::io::Error::other("broken off"))).await;
            }
            if errs {
                let error = json!({ "type": "overloaded_error", "message": "Overloaded" });
                return match protocol {
                    Protocol::Chat => put(format!("data: {}\n\n", json!({ "error": error }))).await,
                    _ => {
                        let event = json!({ "type": "error", "error": error });
                        put(format!("event: error\ndata: {event}\n\n")).await
                    }
                };
            }
            for event in events.after {
                put(event).await?;
            }
            Ok(())
        };
        if all.await.is_err() {
            seen.lock().unwrap().cut += 1;
        }
    });
    let body = futures_util::stream::unfold(coming, |mut coming| async move {
        coming.recv().await.map(|piece| (piece, coming))
    });
    (
        [(header::CONTENT_TYPE, "text/event-stream; charset=utf-8")],
        Body::from_stream(body),
    )
        .into_response()
}
