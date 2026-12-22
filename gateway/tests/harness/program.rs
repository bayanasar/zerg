// SPDX-License-Identifier: BSD-3-Clause

//! A program that calls models through the gateway, by either protocol.

use reqwest::header::HeaderMap;
use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Way {
    Chat,
    Responses,
    Messages,
}

pub const WAYS: [Way; 3] = [Way::Chat, Way::Responses, Way::Messages];

impl Way {
    pub fn path(self) -> &'static str {
        match self {
            Way::Chat => "/v1/chat/completions",
            Way::Responses => "/v1/responses",
            Way::Messages => "/v1/messages",
        }
    }

    /// What the audit calls it.
    pub fn word(self) -> &'static str {
        match self {
            Way::Chat => "chat",
            Way::Responses => "responses",
            Way::Messages => "messages",
        }
    }

    pub fn body(self, model: &str, say: &str, stream: bool) -> Value {
        match self {
            Way::Responses => json!({ "model": model, "input": say, "stream": stream }),
            _ => json!({ "model": model, "max_tokens": 100, "stream": stream,
                "messages": [{ "role": "user", "content": say }] }),
        }
    }
}

#[derive(Clone)]
pub struct Program {
    http: reqwest::Client,
    at: String,
    pub key: String,
}

pub struct Answer {
    pub status: u16,
    pub headers: HeaderMap,
    pub text: String,
}

/// A client that goes nowhere but where it is told.
pub fn http() -> reqwest::Client {
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .unwrap()
}

impl Program {
    pub fn new(at: &str, key: &str) -> Program {
        Program {
            http: http(),
            at: at.to_string(),
            key: key.to_string(),
        }
    }

    /// A request, before it is sent, with the key where each protocol has it.
    pub fn request(&self, way: Way, body: &Value) -> reqwest::RequestBuilder {
        let request = self
            .http
            .post(format!("{}{}", self.at, way.path()))
            .header("content-type", "application/json")
            .body(body.to_string());
        match way {
            Way::Messages => request
                .header("x-api-key", &self.key)
                .header("anthropic-version", "2023-06-01"),
            _ => request.bearer_auth(&self.key),
        }
    }

    /// Asks, and gives the answer while it may still be coming.
    pub async fn ask(&self, way: Way, model: &str, say: &str, stream: bool) -> reqwest::Response {
        let request = self.request(way, &way.body(model, say, stream));
        request.send().await.unwrap()
    }

    pub async fn call(&self, way: Way, model: &str, say: &str, stream: bool) -> Answer {
        Answer::read(self.ask(way, model, say, stream).await).await
    }

    pub async fn get(&self, path: &str) -> Answer {
        let request = self
            .http
            .get(format!("{}{path}", self.at))
            .bearer_auth(&self.key);
        Answer::read(request.send().await.unwrap()).await
    }
}

impl Answer {
    pub async fn read(answer: reqwest::Response) -> Answer {
        Answer {
            status: answer.status().as_u16(),
            headers: answer.headers().clone(),
            text: answer.text().await.unwrap(),
        }
    }

    pub fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or_else(|e| panic!("{e}: {}", self.text))
    }

    /// The events of a stream: what each one's `data` is.
    pub fn events(&self) -> Vec<Value> {
        let data = self.text.lines().filter_map(|l| l.strip_prefix("data: "));
        data.map(|d| serde_json::from_str(d).unwrap_or(Value::Null))
            .collect()
    }

    /// What the model said, whole or put together from a stream.
    pub fn said(&self, way: Way) -> String {
        let text = |v: &Value| v.as_str().unwrap_or("").to_string();
        if self.headers["content-type"] == "text/event-stream" {
            let events = self.events();
            let pieces = events.iter().map(|e| match way {
                Way::Chat => text(&e["choices"][0]["delta"]["content"]),
                Way::Responses => text(&e["delta"]),
                Way::Messages => text(&e["delta"]["text"]),
            });
            return pieces.collect();
        }
        let answer = self.json();
        match way {
            Way::Chat => text(&answer["choices"][0]["message"]["content"]),
            Way::Responses => text(&answer["output"][0]["content"][0]["text"]),
            Way::Messages => text(&answer["content"][0]["text"]),
        }
    }

    /// The type and the message of an error, in the protocol's own shape.
    pub fn error(&self, way: Way) -> (String, String) {
        let answer = self.json();
        let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
        let error = &answer["error"];
        assert_eq!(
            answer["type"] == "error",
            way == Way::Messages,
            "{}",
            self.text
        );
        (text(&error["type"]), text(&error["message"]))
    }
}
