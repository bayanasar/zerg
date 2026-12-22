// SPDX-License-Identifier: BSD-3-Clause

//! The two protocols, OpenAI's and Anthropic's: where a call goes, how many
//! tokens it took, what an error looks like.
//!
//! Nothing is translated from one to the other. The suppliers speak both,
//! and a translation loses what only one of them can say. Of a request only
//! the name of the model is changed, and answers are passed on as they come.

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;
use bytes::Bytes;
use serde_json::value::{to_raw_value, RawValue};
use serde_json::{json, Value};

use crate::config::Supplier;
use crate::sse;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    /// OpenAI's Chat Completions.
    Chat,
    /// OpenAI's Responses.
    Responses,
    /// Anthropic's Messages.
    Messages,
    /// Anthropic's count of the tokens a message would take.
    CountTokens,
}

impl Operation {
    /// What the audit calls it.
    pub fn word(self) -> &'static str {
        match self {
            Operation::Chat => "chat",
            Operation::Responses => "responses",
            Operation::Messages => "messages",
            Operation::CountTokens => "count_tokens",
        }
    }

    pub fn is_anthropic(self) -> bool {
        matches!(self, Operation::Messages | Operation::CountTokens)
    }

    /// Its address at `supplier`, if that speaks the protocol.
    pub fn at(self, supplier: &Supplier) -> Option<String> {
        let (start, path) = match self {
            Operation::Chat => (&supplier.openai, "/chat/completions"),
            Operation::Responses => (&supplier.openai, "/responses"),
            Operation::Messages => (&supplier.anthropic, "/v1/messages"),
            Operation::CountTokens => (&supplier.anthropic, "/v1/messages/count_tokens"),
        };
        start.as_ref().map(|start| format!("{start}{path}"))
    }
}

// ---- requests ----

/// A request as far as the gateway reads it. Every field but the model is
/// kept as it was written.
#[derive(Debug)]
pub struct Ask {
    fields: BTreeMap<String, Box<RawValue>>,
    pub model: String,
    pub stream: bool,
    /// The program asked for the usage at the end of a chat stream itself.
    wants_usage: bool,
}

impl Ask {
    pub fn read(op: Operation, body: &[u8]) -> Result<Ask, String> {
        let fields: BTreeMap<String, Box<RawValue>> =
            serde_json::from_slice(body).map_err(|e| format!("The body is not JSON: {e}."))?;
        let flag = |name: &str| match fields.get(name).map(|v| v.get()) {
            None | Some("false" | "null") => Ok(false),
            Some("true") => Ok(true),
            Some(_) => Err(format!("`{name}` is true or false.")),
        };
        let model = fields.get("model").map(|v| v.get()).unwrap_or("null");
        let model: Option<String> =
            serde_json::from_str(model).map_err(|_| "`model` is a string.")?;
        if op == Operation::Responses && flag("background")? {
            return Err(
                "`background` is not offered: the usage of an answer that is fetched later \
                 could not be counted."
                    .into(),
            );
        }
        Ok(Ask {
            model: model.ok_or("`model` is missing.")?,
            stream: flag("stream")?,
            wants_usage: options(&fields)
                .get("include_usage")
                .is_some_and(|v| v.get() == "true"),
            fields,
        })
    }

    /// The request for the supplier: for its `model`, and for a chat stream
    /// with the usage at the end.
    pub fn body(&self, op: Operation, model: &str) -> Vec<u8> {
        let model = raw(model);
        let mut with_usage = options(&self.fields);
        with_usage.insert("include_usage".into(), raw(&true));
        let with_usage = raw(&with_usage);

        let mut fields: BTreeMap<&str, &RawValue> =
            self.fields.iter().map(|(k, v)| (&**k, &**v)).collect();
        fields.insert("model", &model);
        if op == Operation::Chat && self.stream {
            fields.insert("stream_options", &with_usage);
        }
        serde_json::to_vec(&fields).expect("it is JSON")
    }

    /// About how many tokens the request is.
    pub fn estimate(&self) -> i64 {
        let mut rough = Rough::default();
        for value in self.fields.values() {
            match serde_json::from_str(value.get()) {
                Ok(value) => rough.walk(&value),
                Err(_) => rough.add(value.get()),
            }
        }
        rough.tokens()
    }
}

fn raw(value: &(impl serde::Serialize + ?Sized)) -> Box<RawValue> {
    to_raw_value(value).expect("it is JSON")
}

fn options(fields: &BTreeMap<String, Box<RawValue>>) -> BTreeMap<String, Box<RawValue>> {
    fields
        .get("stream_options")
        .and_then(|v| serde_json::from_str(v.get()).ok())
        .unwrap_or_default()
}

// ---- usage ----

/// The tokens of one call.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    /// All of the input, what the supplier had cached included.
    pub input: i64,
    /// The part of the input that was read from the supplier's cache.
    pub cached: i64,
    /// All of the output, thinking included.
    pub output: i64,
}

impl Usage {
    /// The usage in a `usage` object of `op`'s protocol.
    fn read(op: Operation, usage: &Value) -> Option<Usage> {
        if !usage.is_object() {
            return None;
        }
        // No call takes more; a number past it is a supplier's mistake that
        // must not use up a quota for good.
        let n = |path: &str| {
            let value = usage.pointer(path).and_then(Value::as_u64).unwrap_or(0);
            value.min(100_000_000) as i64
        };
        Some(match op {
            Operation::Chat => Usage {
                input: n("/prompt_tokens"),
                cached: n("/prompt_tokens_details/cached_tokens"),
                output: n("/completion_tokens"),
            },
            Operation::Responses => Usage {
                input: n("/input_tokens"),
                cached: n("/input_tokens_details/cached_tokens"),
                output: n("/output_tokens"),
            },
            // Here `input_tokens` is only what the cache had nothing of.
            Operation::Messages | Operation::CountTokens => Usage {
                input: n("/input_tokens")
                    + n("/cache_read_input_tokens")
                    + n("/cache_creation_input_tokens"),
                cached: n("/cache_read_input_tokens"),
                output: n("/output_tokens"),
            },
        })
    }

    /// The usage of an answer given whole.
    pub fn of_answer(op: Operation, answer: &Value) -> Option<Usage> {
        match op {
            // The count is the answer here, not something used.
            Operation::CountTokens => Some(Usage::default()),
            _ => Usage::read(op, &answer["usage"]),
        }
    }

    /// Streams give usage more than once, and it only grows.
    fn or_more(self, other: Usage) -> Usage {
        Usage {
            input: self.input.max(other.input),
            cached: self.cached.max(other.cached),
            output: self.output.max(other.output),
        }
    }
}

/// A rough count of tokens, for calls whose supplier did not come to say how
/// many they took. A token is about four letters of a Western language, or
/// 1.6 Chinese characters.
#[derive(Debug, Default)]
pub struct Rough {
    narrow: i64,
    wide: i64,
    files: i64,
}

impl Rough {
    pub fn add(&mut self, text: &str) {
        for c in text.chars() {
            match c.is_ascii() {
                true => self.narrow += 1,
                false => self.wide += 1,
            }
        }
    }

    /// Adds every string in `value`.
    pub fn walk(&mut self, value: &Value) {
        match value {
            Value::String(s) if is_file(s) => self.files += 1,
            Value::String(s) => self.add(s),
            Value::Array(list) => list.iter().for_each(|v| self.walk(v)),
            Value::Object(map) => map.values().for_each(|v| self.walk(v)),
            _ => {}
        }
    }

    pub fn tokens(&self) -> i64 {
        (self.narrow + 3) / 4 + (self.wide * 5 + 7) / 8 + self.files * 1000
    }
}

/// Whether a string is a picture or a file in base64, whose length says
/// nothing of its tokens. Each is taken for a thousand.
fn is_file(text: &str) -> bool {
    let start = text.as_bytes().get(..1000).unwrap_or_default();
    let in_base64 = |b: &u8| b.is_ascii_alphanumeric() || b"+/=-_:;,.".contains(b);
    !start.is_empty() && start.iter().all(in_base64)
}

/// What to do with an event of a stream.
#[derive(Debug, PartialEq, Eq)]
pub enum Seen {
    Pass,
    /// It is only there because the gateway asked for it.
    Drop,
    /// The answer is complete with it.
    Last,
}

/// Follows a stream: its usage, what it said so far, whether it came to its
/// end.
pub struct Watch {
    op: Operation,
    wants_usage: bool,
    usage: Option<Usage>,
    said: Rough,
    finished: bool,
    /// The supplier sent an error in the stream.
    pub error: bool,
}

impl Watch {
    pub fn new(op: Operation, ask: &Ask) -> Watch {
        Watch {
            op,
            wants_usage: ask.wants_usage,
            usage: None,
            said: Rough::default(),
            finished: false,
            error: false,
        }
    }

    pub fn see(&mut self, event: &[u8]) -> Seen {
        let data = sse::data(event);
        if self.op == Operation::Chat && data == b"[DONE]" {
            self.finished = true;
            return Seen::Last;
        }
        // A comment, or something newer than this program: passed on.
        let Ok(value) = serde_json::from_slice::<Value>(&data) else {
            return Seen::Pass;
        };
        match self.op {
            Operation::Chat => self.chat(&value),
            Operation::Responses => self.responses(&value),
            Operation::Messages | Operation::CountTokens => self.messages(&value),
        }
    }

    fn chat(&mut self, chunk: &Value) -> Seen {
        self.error |= chunk.get("error").is_some_and(|e| !e.is_null());
        let choices = chunk["choices"].as_array().map_or(&[][..], Vec::as_slice);
        for choice in choices {
            let delta = &choice["delta"];
            for part in ["content", "reasoning_content", "refusal"] {
                self.say(&delta[part]);
            }
            for call in delta["tool_calls"].as_array().unwrap_or(&Vec::new()) {
                self.say(&call["function"]["name"]);
                self.say(&call["function"]["arguments"]);
            }
            self.finished |= choice["finish_reason"].is_string();
        }
        let has_usage = self.count(&chunk["usage"]);
        if has_usage && choices.is_empty() && !self.wants_usage {
            return Seen::Drop;
        }
        Seen::Pass
    }

    fn responses(&mut self, event: &Value) -> Seen {
        let kind = event["type"].as_str().unwrap_or("");
        if kind.ends_with(".delta") {
            self.say(&event["delta"]);
        }
        self.count(&event["response"]["usage"]);
        self.error |= matches!(kind, "error" | "response.failed");
        match kind {
            "response.completed" | "response.incomplete" | "response.failed" => {
                self.finished = true;
                Seen::Last
            }
            _ => Seen::Pass,
        }
    }

    fn messages(&mut self, event: &Value) -> Seen {
        match event["type"].as_str().unwrap_or("") {
            "message_start" => {
                self.count(&event["message"]["usage"]);
            }
            "content_block_start" => self.say(&event["content_block"]["name"]),
            "content_block_delta" => {
                for part in ["text", "thinking", "partial_json"] {
                    self.say(&event["delta"][part]);
                }
            }
            "message_delta" => {
                self.count(&event["usage"]);
            }
            "message_stop" => {
                self.finished = true;
                return Seen::Last;
            }
            "error" => self.error = true,
            _ => {}
        }
        Seen::Pass
    }

    fn say(&mut self, text: &Value) {
        if let Some(text) = text.as_str() {
            self.said.add(text);
        }
    }

    fn count(&mut self, usage: &Value) -> bool {
        let usage = Usage::read(self.op, usage);
        if let Some(usage) = usage {
            self.usage = Some(self.usage.unwrap_or_default().or_more(usage));
        }
        usage.is_some()
    }

    /// Whether a stream that has ended had come to its end. Some servers
    /// leave the last mark of a chat stream out.
    pub fn finished(&self) -> bool {
        self.finished
    }

    /// The tokens of the stream, and whether they are an estimate: they are
    /// when it did not come to its end, or its supplier did not count.
    /// `input` is the estimate of the request.
    pub fn usage(&self, input: i64) -> (Usage, bool) {
        match self.usage {
            Some(usage) if self.finished => (usage, false),
            seen => {
                let seen = seen.unwrap_or_default();
                let usage = Usage {
                    input: if seen.input > 0 { seen.input } else { input },
                    cached: seen.cached,
                    output: seen.output.max(self.said.tokens()),
                };
                (usage, true)
            }
        }
    }
}

// ---- errors ----

/// Why a call was refused, or failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    NoKey,
    KeyUnknown,
    KeyRevoked,
    KeyExpired,
    PersonStopped,
    OverQuota,
    AliasUnknown,
    NotOffered,
    BadRequest,
    TooLarge,
    NotReady,
    Stopping,
    SupplierUnreachable,
    SupplierSilent,
    SupplierRefusedKey,
    SupplierNoCredit,
    SupplierBusy,
    SupplierFailed,
    SupplierRejected,
    StreamBroken,
}

/// How a reason is told: the status, OpenAI's `type` and `code`, Anthropic's
/// `type`, and whether trying again can help (`x-should-retry`, which both
/// protocols' own clients go by; without it they go by the status).
struct Telling(u16, &'static str, &'static str, &'static str, Option<bool>);

impl Reason {
    /// What the audit calls it.
    pub fn word(self) -> &'static str {
        match self {
            Reason::NoKey => "no_key",
            Reason::KeyUnknown => "key_unknown",
            Reason::KeyRevoked => "key_revoked",
            Reason::KeyExpired => "key_expired",
            Reason::PersonStopped => "person_stopped",
            Reason::OverQuota => "over_quota",
            Reason::AliasUnknown => "alias_unknown",
            Reason::NotOffered => "not_offered",
            Reason::BadRequest => "bad_request",
            Reason::TooLarge => "too_large",
            Reason::NotReady => "not_ready",
            Reason::Stopping => "gateway_stopping",
            Reason::SupplierUnreachable => "supplier_unreachable",
            Reason::SupplierSilent => "supplier_silent",
            Reason::SupplierRefusedKey => "supplier_refused_key",
            Reason::SupplierNoCredit => "supplier_no_credit",
            Reason::SupplierBusy => "supplier_busy",
            Reason::SupplierFailed => "supplier_failed",
            Reason::SupplierRejected => "supplier_rejected",
            Reason::StreamBroken => "stream_broken",
        }
    }

    fn telling(self) -> Telling {
        const REQUEST: &str = "invalid_request_error";
        const SERVER: &str = "server_error";
        const KEY: Telling = Telling(
            401,
            REQUEST,
            "invalid_api_key",
            "authentication_error",
            Some(false),
        );
        match self {
            Reason::NoKey | Reason::KeyUnknown | Reason::KeyRevoked | Reason::KeyExpired => KEY,
            Reason::PersonStopped => {
                Telling(403, REQUEST, self.word(), "permission_error", Some(false))
            }
            Reason::OverQuota => Telling(
                429,
                "insufficient_quota",
                "insufficient_quota",
                "rate_limit_error",
                Some(false),
            ),
            Reason::AliasUnknown => Telling(
                404,
                REQUEST,
                "model_not_found",
                "not_found_error",
                Some(false),
            ),
            Reason::NotOffered | Reason::BadRequest => {
                Telling(400, REQUEST, self.word(), REQUEST, Some(false))
            }
            Reason::TooLarge => {
                Telling(413, REQUEST, self.word(), "request_too_large", Some(false))
            }
            Reason::NotReady | Reason::Stopping => {
                Telling(503, SERVER, self.word(), "api_error", None)
            }
            Reason::SupplierSilent => Telling(504, SERVER, self.word(), "timeout_error", None),
            Reason::SupplierRefusedKey | Reason::SupplierNoCredit => {
                Telling(502, SERVER, self.word(), "api_error", Some(false))
            }
            Reason::SupplierBusy => Telling(
                429,
                "rate_limit_error",
                "rate_limit_exceeded",
                "rate_limit_error",
                None,
            ),
            Reason::SupplierUnreachable
            | Reason::SupplierFailed
            | Reason::SupplierRejected
            | Reason::StreamBroken => Telling(502, SERVER, self.word(), "api_error", None),
        }
    }
}

/// What a program is told instead of an answer.
#[derive(Debug)]
pub struct Refusal {
    pub reason: Reason,
    pub message: String,
    /// Seconds to wait, when the supplier said how many.
    pub retry_after: Option<u64>,
}

impl Refusal {
    pub fn new(reason: Reason, message: impl Into<String>) -> Refusal {
        Refusal {
            reason,
            message: message.into(),
            retry_after: None,
        }
    }

    pub fn status(&self) -> u16 {
        self.reason.telling().0
    }

    fn json(&self, op: Operation, id: &str) -> Value {
        let Telling(_, kind, code, anthropic, _) = self.reason.telling();
        if op.is_anthropic() {
            return json!({
                "type": "error",
                "error": { "type": anthropic, "message": self.message },
                "request_id": id,
            });
        }
        json!({ "error": { "message": self.message, "type": kind, "param": null, "code": code } })
    }

    /// The refusal as an answer. `call` is its number in the audit.
    pub fn response(&self, op: Operation, call: Option<i64>) -> Response {
        let Telling(status, .., retry) = self.reason.telling();
        let id = request_id(call);
        let mut response = Response::new(Body::from(self.json(op, &id).to_string()));
        *response.status_mut() = StatusCode::from_u16(status).expect("a status");
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        if let Some(retry) = retry {
            let retry = if retry { "true" } else { "false" };
            headers.insert("x-should-retry", HeaderValue::from_static(retry));
        }
        if let Some(seconds) = self.retry_after {
            headers.insert(header::RETRY_AFTER, seconds.into());
        }
        if self.reason.telling().0 == 401 {
            headers.insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        identify(&mut response, op, call);
        response
    }

    /// The refusal as the last event of a stream that has begun.
    pub fn event(&self, op: Operation, call: i64) -> Bytes {
        let json = self.json(op, &request_id(Some(call)));
        match op {
            Operation::Chat => format!("data: {json}\n\n"),
            Operation::Responses => {
                let error = &json["error"];
                let event = json!({
                    "type": "error",
                    "code": error["code"],
                    "message": error["message"],
                    "param": null,
                });
                format!("event: error\ndata: {event}\n\n")
            }
            _ => format!("event: error\ndata: {json}\n\n"),
        }
        .into()
    }
}

fn request_id(call: Option<i64>) -> String {
    call.map_or("call_0".into(), |id| format!("call_{id}"))
}

/// Puts the call's number in the audit on an answer, in the headers each
/// protocol's clients show in their own errors.
pub fn identify(response: &mut Response, op: Operation, call: Option<i64>) {
    let name = if op.is_anthropic() {
        "request-id"
    } else {
        "x-request-id"
    };
    if let Ok(id) = HeaderValue::from_str(&request_id(call)) {
        response.headers_mut().insert(name, id);
    }
}

/// What to tell a program when `supplier` answered with an error status.
/// None: what the supplier said, which is about the program's own request.
/// Whatever is about the company's account there is said in the gateway's
/// words, since the supplier's name the account, and could name the key.
pub fn supplier_error(
    supplier: &str,
    status: u16,
    retry_after: Option<u64>,
    body: &[u8],
) -> Option<Refusal> {
    let refusal = match status {
        401..=403 => Refusal::new(
            Reason::SupplierRefusedKey,
            format!(
                "The model supplier {supplier} does not accept the gateway's own key. \
                 This is for the gateway's administrator to put right, not your key."
            ),
        ),
        429 if out_of_credit(body) => Refusal::new(
            Reason::SupplierNoCredit,
            format!(
                "The company's account at the model supplier {supplier} has run out. \
                 Tell the gateway's administrator."
            ),
        ),
        429 => Refusal {
            reason: Reason::SupplierBusy,
            message: format!(
                "The model supplier {supplier} takes no more calls from the company at \
                 the moment. Try again shortly."
            ),
            retry_after,
        },
        400..=499 => return None,
        _ => Refusal {
            reason: Reason::SupplierFailed,
            message: format!(
                "The model supplier {supplier} failed (status {status}). Try again shortly."
            ),
            retry_after,
        },
    };
    Some(refusal)
}

/// Whether a supplier's 429 is about money, which waiting does not bring.
/// Kimi says `exceeded_current_quota_error`; others say insufficient balance
/// or quota.
fn out_of_credit(body: &[u8]) -> bool {
    let body = String::from_utf8_lossy(body).to_ascii_lowercase();
    [
        "exceeded_current_quota",
        "insufficient_quota",
        "insufficient quota",
        "insufficient_balance",
        "insufficient balance",
    ]
    .iter()
    .any(|word| body.contains(word))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Operation; 4] = [
        Operation::Chat,
        Operation::Responses,
        Operation::Messages,
        Operation::CountTokens,
    ];

    fn ask(op: Operation, body: Value) -> Ask {
        Ask::read(op, body.to_string().as_bytes()).unwrap()
    }

    fn sent(op: Operation, body: &str) -> String {
        let ask = Ask::read(op, body.as_bytes()).unwrap();
        String::from_utf8(ask.body(op, "real-model")).unwrap()
    }

    #[test]
    fn only_the_model_of_a_request_is_changed() {
        let body = r#"{"messages":[{"role":"user","content":"a\u00e9 1.0"}],"model":"code","temperature":1.0,"x":{"b":1,"a":2}}"#;
        for op in ALL {
            assert_eq!(
                sent(op, body),
                body.replace("\"code\"", "\"real-model\""),
                "{op:?}"
            );
        }
    }

    #[test]
    fn a_model_named_twice_is_named_once() {
        let body = r#"{"model":"cheap","model":"code"}"#;
        assert_eq!(
            Ask::read(Operation::Chat, body.as_bytes()).unwrap().model,
            "code"
        );
        assert_eq!(sent(Operation::Chat, body), r#"{"model":"real-model"}"#);
    }

    #[test]
    fn a_chat_stream_is_asked_for_its_usage() {
        let with = |options: &str| {
            let body = format!(r#"{{"model":"m","stream":true{options}}}"#);
            let sent: Value = serde_json::from_str(&sent(Operation::Chat, &body)).unwrap();
            sent["stream_options"].clone()
        };
        assert_eq!(with(""), json!({"include_usage": true}));
        assert_eq!(
            with(r#","stream_options":{"include_usage":false,"x":1}"#),
            json!({"include_usage": true, "x": 1})
        );
        assert_eq!(
            with(r#","stream_options":null"#),
            json!({"include_usage": true})
        );
        for body in [r#"{"model":"m"}"#, r#"{"model":"m","stream":false}"#] {
            assert!(!sent(Operation::Chat, body).contains("stream_options"));
        }
        let body = r#"{"model":"m","stream":true}"#;
        assert!(!sent(Operation::Messages, body).contains("stream_options"));
        assert!(!sent(Operation::Responses, body).contains("stream_options"));
    }

    #[test]
    fn requests_that_cannot_be_served_are_refused() {
        for (op, body, says) in [
            (Operation::Chat, "", "not JSON"),
            (Operation::Chat, "[]", "not JSON"),
            (Operation::Chat, "{}", "`model` is missing"),
            (Operation::Chat, r#"{"model":5}"#, "`model` is a string"),
            (Operation::Chat, r#"{"model":"m","stream":1}"#, "`stream`"),
            (
                Operation::Responses,
                r#"{"model":"m","background":true}"#,
                "`background`",
            ),
        ] {
            let e = Ask::read(op, body.as_bytes()).unwrap_err();
            assert!(e.contains(says), "{e}");
        }
    }

    #[test]
    fn usage_is_the_whole_input_in_every_protocol() {
        let expected = Usage {
            input: 100,
            cached: 60,
            output: 7,
        };
        for (op, usage) in [
            (
                Operation::Chat,
                json!({"prompt_tokens": 100, "completion_tokens": 7, "total_tokens": 107,
                    "prompt_tokens_details": {"cached_tokens": 60}}),
            ),
            (
                Operation::Responses,
                json!({"input_tokens": 100, "output_tokens": 7,
                    "input_tokens_details": {"cached_tokens": 60}}),
            ),
            (
                Operation::Messages,
                json!({"input_tokens": 30, "cache_read_input_tokens": 60,
                    "cache_creation_input_tokens": 10, "output_tokens": 7}),
            ),
        ] {
            let answer = json!({ "usage": usage });
            assert_eq!(Usage::of_answer(op, &answer), Some(expected), "{op:?}");
            assert_eq!(Usage::of_answer(op, &json!({"usage": null})), None);
        }
        let count = json!({"input_tokens": 12});
        assert_eq!(
            Usage::of_answer(Operation::CountTokens, &count),
            Some(Usage::default())
        );
    }

    #[test]
    fn a_senseless_count_does_not_use_up_a_quota() {
        let usage = json!({"prompt_tokens": u64::MAX, "completion_tokens": -5});
        let usage = Usage::read(Operation::Chat, &usage).unwrap();
        assert_eq!((usage.input, usage.output), (100_000_000, 0));
    }

    fn watch(op: Operation, request: Value, events: &[Value]) -> (Watch, Vec<Seen>) {
        let mut watch = Watch::new(op, &ask(op, request));
        let seen = events
            .iter()
            .map(|e| match e.as_str() {
                Some(text) => watch.see(format!("data: {text}\n\n").as_bytes()),
                None => watch.see(format!("event: x\ndata: {e}\n\n").as_bytes()),
            })
            .collect();
        (watch, seen)
    }

    #[test]
    fn a_chat_stream_from_beginning_to_end() {
        let events = [
            json!({"choices": [{"delta": {"content": "Hello"}}], "usage": null}),
            json!({"choices": [{"delta": {}, "finish_reason": "stop"}]}),
            json!({"choices": [], "usage": {"prompt_tokens": 9, "completion_tokens": 2}}),
            json!("[DONE]"),
        ];
        let request = json!({"model": "m", "stream": true});
        let (w, seen) = watch(Operation::Chat, request, &events);
        assert_eq!(seen, [Seen::Pass, Seen::Pass, Seen::Drop, Seen::Last]);
        let usage = Usage {
            input: 9,
            cached: 0,
            output: 2,
        };
        assert_eq!(w.usage(1000), (usage, false));

        let request = json!({"model": "m", "stream": true,
            "stream_options": {"include_usage": true}});
        let (_, seen) = watch(Operation::Chat, request, &events);
        assert_eq!(seen[2], Seen::Pass, "it asked for the usage itself");
    }

    #[test]
    fn a_stream_cut_short_is_estimated() {
        let request = json!({"model": "m", "stream": true});
        let said = |text: &str| json!({"choices": [{"delta": {"content": text}}]});
        let events = [said("12345678"), said("一二三四五六七八")];
        let (w, _) = watch(Operation::Chat, request.clone(), &events);
        assert!(!w.finished());
        let usage = Usage {
            input: 1000,
            cached: 0,
            output: 2 + 5,
        };
        assert_eq!(w.usage(1000), (usage, true));

        // Anthropic's protocol says the input at the beginning.
        let events = [
            json!({"type": "message_start", "message": {"usage":
                {"input_tokens": 40, "cache_read_input_tokens": 2, "output_tokens": 1}}}),
            json!({"type": "content_block_delta", "delta": {"type": "thinking_delta", "thinking": "12345678"}}),
            json!({"type": "ping"}),
        ];
        let (w, seen) = watch(Operation::Messages, request, &events);
        assert_eq!(seen, [Seen::Pass, Seen::Pass, Seen::Pass]);
        let usage = Usage {
            input: 42,
            cached: 2,
            output: 2,
        };
        assert_eq!(w.usage(1000), (usage, true));
    }

    #[test]
    fn messages_and_responses_streams_end() {
        let request = json!({"model": "m", "stream": true});
        let (w, seen) = watch(
            Operation::Messages,
            request.clone(),
            &[
                json!({"type": "message_start", "message": {"usage": {"input_tokens": 0}}}),
                json!({"type": "message_delta", "usage": {"input_tokens": 5, "output_tokens": 3}}),
                json!({"type": "message_stop"}),
            ],
        );
        assert_eq!(seen[2], Seen::Last);
        let usage = Usage {
            input: 5,
            cached: 0,
            output: 3,
        };
        assert_eq!(w.usage(1000), (usage, false));

        let (w, seen) = watch(
            Operation::Responses,
            request.clone(),
            &[
                json!({"type": "response.output_text.delta", "delta": "Hello"}),
                json!({"type": "response.completed", "response": {"usage":
                    {"input_tokens": 5, "output_tokens": 3}}}),
            ],
        );
        assert_eq!(seen, [Seen::Pass, Seen::Last]);
        assert_eq!(w.usage(1000), (usage, false));

        for (op, event) in [
            (Operation::Chat, json!({"error": {"message": "no"}})),
            (Operation::Responses, json!({"type": "error"})),
            (Operation::Responses, json!({"type": "response.failed"})),
            (Operation::Messages, json!({"type": "error"})),
        ] {
            assert!(watch(op, request.clone(), &[event]).0.error, "{op:?}");
        }
    }

    #[test]
    fn a_picture_is_not_counted_by_its_length() {
        let picture = format!("data:image/png;base64,{}", "iVBORw0KGgo".repeat(10_000));
        let content = json!([{"type": "image_url", "image_url": {"url": picture}}]);
        let ask = ask(
            Operation::Chat,
            json!({"model": "m", "messages": [{"role": "user", "content": content}]}),
        );
        assert!((1000..1100).contains(&ask.estimate()), "{}", ask.estimate());
    }

    #[test]
    fn errors_are_in_the_protocol_of_the_call() {
        let refusal = Refusal::new(Reason::OverQuota, "All used.");
        let openai = refusal.json(Operation::Chat, "call_1");
        assert_eq!(openai["error"]["code"], "insufficient_quota");
        assert_eq!(openai["error"]["message"], "All used.");
        let anthropic = refusal.json(Operation::Messages, "call_1");
        assert_eq!(anthropic["type"], "error");
        assert_eq!(anthropic["error"]["type"], "rate_limit_error");
        assert_eq!(anthropic["request_id"], "call_1");

        let response = refusal.response(Operation::Messages, Some(1));
        assert_eq!(response.status(), 429);
        assert_eq!(response.headers()["x-should-retry"], "false");
        assert_eq!(response.headers()["request-id"], "call_1");
        let event = refusal.event(Operation::Messages, 1);
        assert!(event.starts_with(b"event: error\ndata: {"));
        assert!(event.ends_with(b"}\n\n"));
    }

    #[test]
    fn what_a_supplier_says_of_the_account_is_not_passed_on() {
        let reason = |status, body: &str| {
            supplier_error("one", status, Some(7), body.as_bytes()).map(|r| {
                assert!(!r.message.contains("org-1"));
                (r.reason, r.retry_after)
            })
        };
        let quota = r#"{"error":{"type":"exceeded_current_quota_error","message":"org-1"}}"#;
        assert_eq!(
            reason(401, "org-1"),
            Some((Reason::SupplierRefusedKey, None))
        );
        assert_eq!(
            reason(403, "org-1"),
            Some((Reason::SupplierRefusedKey, None))
        );
        assert_eq!(reason(429, quota), Some((Reason::SupplierNoCredit, None)));
        assert_eq!(reason(429, "org-1"), Some((Reason::SupplierBusy, Some(7))));
        assert_eq!(
            reason(503, "org-1"),
            Some((Reason::SupplierFailed, Some(7)))
        );
        for status in [400, 404, 413, 422] {
            assert_eq!(reason(status, "your request"), None);
        }
    }
}
