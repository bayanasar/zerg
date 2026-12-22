// SPDX-License-Identifier: BSD-3-Clause
//! Putting the parts together and running them.

use std::future::IntoFuture;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use tokio::net::TcpListener;

use crate::api::{router, Api};
use crate::catalog::Catalog;
use crate::config::{self, Config};
use crate::engine::{Engine, EngineError};
use crate::extract::{Extractor, Limits};
use crate::index::Index;
use crate::login::Login;
use crate::search::Service;
use crate::source::bookstack::BookStack;
use crate::source::s3::S3;
use crate::source::Source;
use crate::sync::{follow, note_name, Followed};

/// Runs until `stop` is done.
pub async fn run(
    config: Config,
    program: &Path,
    listener: TcpListener,
    stop: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), String> {
    let http = config::http_client(config.ca_file.as_deref())?;
    let key = config::secret(&config.engine.key_file)?;
    let engine = Engine::new(&config.engine.url, key).map_err(|error| error.to_string())?;
    let api = Arc::new(Api::new(Login::new(config.login.clone(), http.clone())));
    let answering = axum::serve(listener, router(api.clone())).with_graceful_shutdown(stop);
    tokio::select! {
        answered = answering.into_future() => answered.map_err(|error| error.to_string()),
        Err(error) = start(config, engine, http, program, &api) => Err(error),
    }
}

/// Reads back what the engine holds, then follows the sources for good.
async fn start(
    config: Config,
    engine: Engine,
    http: reqwest::Client,
    program: &Path,
    api: &Api,
) -> Result<(), String> {
    // Reading the dictionary takes a moment. Better now than at the first
    // question.
    tokio::task::spawn_blocking(|| crate::words::cut("开始"));
    let index = loop {
        match Index::open(engine.clone(), &config.engine.index).await {
            Ok(index) => break index,
            Err(error @ EngineError::Unreachable(_)) => {
                tracing::warn!("{error}; trying again");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Err(error) => return Err(error.to_string()),
        }
    };
    let extractor = Arc::new(Extractor::new(
        program.to_path_buf(),
        Limits {
            time: Duration::from_secs(config.files.time_limit_seconds),
            memory: config.files.memory_limit_mib << 20,
        },
        config.files.at_once,
    ));
    let mut sources = Vec::new();
    for source in &config.sources {
        let connector: Box<dyn Source> = match source {
            config::Source::Bookstack(source) => {
                let note = index.note(&note_name(&source.name)).await;
                let note = note.map_err(|error| error.to_string())?;
                Box::new(BookStack::new(source, http.clone(), note.as_deref())?)
            }
            config::Source::S3(source) => Box::new(S3::new(
                source,
                http.clone(),
                extractor.clone(),
                config.files.largest_mib << 20,
            )?),
        };
        let every = Duration::from_secs(source.every_seconds());
        sources.push(Followed::new(source.name(), connector, every));
    }
    serve(
        index,
        sources,
        Duration::from_secs(config.hide_after_seconds),
        api,
    )
    .await
    .map_err(|error| error.to_string())
}

/// The same with connectors already made.
pub async fn serve(
    index: Index,
    sources: Vec<Followed>,
    hide_after: Duration,
    api: &Api,
) -> Result<(), EngineError> {
    let names: Vec<&str> = sources.iter().map(|source| &*source.name).collect();
    index.keep_only(&names).await?;
    let catalog = Catalog::restore(index.stored().await?);
    tracing::info!(documents = catalog.len(), "read back what the engine holds");
    let count = sources.len();
    let service = Arc::new(Service {
        index,
        catalog: RwLock::new(catalog),
        sources,
        hide_after,
    });
    let _ = api.service.set(service.clone());
    let mut tasks = tokio::task::JoinSet::new();
    for at in 0..count {
        tasks.spawn(follow(service.clone(), at));
    }
    // They never end, unless one breaks: then the service had better stop
    // than go on with a source that nobody follows.
    if let Some(Err(error)) = tasks.join_next().await {
        std::panic::resume_unwind(error.into_panic());
    }
    std::future::pending().await
}
