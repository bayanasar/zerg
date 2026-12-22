// SPDX-License-Identifier: BSD-3-Clause
//! The few calls of the engine's HTTP interface that the service makes.

use std::time::{Duration, Instant};

use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("the engine cannot be reached: {0}")]
    Unreachable(#[source] reqwest::Error),
    #[error("the engine refused {call}: {status}, {code}")]
    Refused {
        call: String,
        status: StatusCode,
        code: String,
    },
    #[error("the engine failed at task {task}: {code}")]
    Failed { task: u64, code: String },
    #[error("the engine did not finish task {task} in {} seconds", .after.as_secs())]
    Slow { task: u64, after: Duration },
}

impl From<reqwest::Error> for EngineError {
    fn from(error: reqwest::Error) -> Self {
        EngineError::Unreachable(error.without_url())
    }
}

#[derive(Clone)]
pub struct Engine {
    http: reqwest::Client,
    url: String,
    key: String,
}

/// A piece of work the engine has taken on.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Task {
    pub task_uid: u64,
}

#[derive(Deserialize)]
struct TaskState {
    status: String,
    error: Option<Complaint>,
}

/// The engine's own words about what went wrong can quote a document, so only
/// the code is kept.
#[derive(Deserialize)]
struct Complaint {
    code: String,
}

impl Engine {
    pub fn new(url: &str, key: String) -> Result<Engine, EngineError> {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(60))
            // The engine is next door, never behind a proxy, and every
            // request carries its key.
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Engine {
            http,
            url: url.trim_end_matches('/').to_string(),
            key,
        })
    }

    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, EngineError> {
        self.call(Method::GET, path, None::<&()>).await
    }

    pub async fn post<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &impl Serialize,
    ) -> Result<T, EngineError> {
        self.call(Method::POST, path, Some(body)).await
    }

    pub async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&impl Serialize>,
    ) -> Result<T, EngineError> {
        let mut request = self
            .http
            .request(method.clone(), format!("{}{path}", self.url))
            .bearer_auth(&self.key);
        if let Some(body) = body {
            request = request.json(body);
        }
        let response = request.send().await?;
        let status = response.status();
        if !status.is_success() {
            let code = match response.json::<Complaint>().await {
                Ok(complaint) => complaint.code,
                Err(_) => "no reason given".to_string(),
            };
            let call = format!("{method} {path}");
            return Err(EngineError::Refused { call, status, code });
        }
        Ok(response.json().await?)
    }

    /// Waits until the engine has done the work, and fails if it could not.
    pub async fn finish(&self, task: Task, limit: Duration) -> Result<(), EngineError> {
        let task = task.task_uid;
        let begun = Instant::now();
        let mut pause = Duration::from_millis(5);
        loop {
            let state: TaskState = self.get(&format!("/tasks/{task}")).await?;
            match state.status.as_str() {
                "succeeded" => return Ok(()),
                "enqueued" | "processing" if begun.elapsed() < limit => {
                    tokio::time::sleep(pause).await;
                    pause = (pause * 2).min(Duration::from_millis(250));
                }
                "enqueued" | "processing" => {
                    return Err(EngineError::Slow { task, after: limit });
                }
                _ => {
                    let code = state.error.map_or(state.status, |error| error.code);
                    return Err(EngineError::Failed { task, code });
                }
            }
        }
    }
}
