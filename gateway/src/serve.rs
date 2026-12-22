// SPDX-License-Identifier: BSD-3-Clause

//! The command line, and the server it starts.

use std::fs;
use std::future::IntoFuture as _;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{self, State};
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::{Args, Parser, Subcommand};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::CertificateDer;
use rustls::{ClientConfig, RootCertStore};
use serde_json::{json, Value};
use tokio::signal::unix::{signal, SignalKind};
use url::{Host, Url};

use crate::calls::{self, Running, LONGEST_CALL};
use crate::config::{self, Config, Live};
use crate::protocol::{Operation, Reason, Refusal};
use crate::secret::Secret;
use crate::store::{Deed, Store};
use crate::{keys, log, oidc, pages, App};

/// How long running calls may go on once the gateway is told to stop.
/// Docker kills a container ten seconds after it asks.
const LAST_CALLS: Duration = Duration::from_secs(4);

#[derive(Parser)]
#[command(
    version,
    about = "Zerg's model gateway: one address for the models a company uses, \
             one key a person, department quotas, and a record of every call",
    after_help = "Secrets are not given on the command line, where others on the machine could \
                  read them. Each is read from the file a variable names, or from a variable:\n  \
                  ZERG_GATEWAY_DATABASE_PASSWORD_FILE, or ZERG_GATEWAY_DATABASE_PASSWORD\n  \
                  ZERG_GATEWAY_LOGIN_SECRET_FILE, or ZERG_GATEWAY_LOGIN_SECRET\n\
                  The suppliers' keys are in files only, named in gateway.yaml."
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Serve programs and people until told to stop.
    Serve(Box<Serve>),
    /// Read gateway.yaml as `serve` would, and say what it means or what is
    /// wrong with it.
    Check {
        #[command(flatten)]
        config: ConfigFile,
    },
    /// Ask the gateway on this machine whether it is well, for a container's
    /// health check.
    Health {
        #[command(flatten)]
        listen: Listen,
    },
    /// Revoke a key while login is down. Give the key, or its beginning as
    /// the pages show it.
    Revoke {
        key: String,
        #[command(flatten)]
        database: Database,
    },
}

#[derive(Args)]
struct ConfigFile {
    /// The suppliers, aliases and quotas. It is read again when it changes.
    #[arg(
        long,
        env = "ZERG_GATEWAY_CONFIG",
        value_name = "FILE",
        default_value = "gateway.yaml"
    )]
    config: PathBuf,
}

#[derive(Args)]
struct Listen {
    /// The address and port to serve on.
    #[arg(
        long,
        env = "ZERG_GATEWAY_LISTEN",
        value_name = "ADDRESS",
        default_value = "127.0.0.1:8080"
    )]
    listen: SocketAddr,
}

#[derive(Args)]
struct Database {
    /// The PostgreSQL database, like
    /// postgres://zerg_gateway@postgres/zerg_gateway.
    #[arg(
        long,
        env = "ZERG_GATEWAY_DATABASE",
        value_name = "URL",
        hide_env_values = true
    )]
    database: String,
}

#[derive(Args)]
struct Serve {
    #[command(flatten)]
    config: ConfigFile,
    #[command(flatten)]
    listen: Listen,
    #[command(flatten)]
    database: Database,
    /// Where people and programs reach the gateway, like
    /// https://models.example.com. The login sends people back to
    /// /login/callback under it.
    #[arg(long, env = "ZERG_GATEWAY_PUBLIC_URL", value_name = "URL")]
    public_url: Url,
    /// The company's login, an OpenID Connect provider: its issuer, letter
    /// for letter as it writes it itself.
    #[arg(long, env = "ZERG_GATEWAY_LOGIN_ISSUER", value_name = "URL")]
    login_issuer: String,
    /// Where to read the login's description, if the gateway does not reach
    /// it at the issuer's address: the whole address of its
    /// openid-configuration.
    #[arg(long, env = "ZERG_GATEWAY_LOGIN_DISCOVERY", value_name = "URL")]
    login_discovery: Option<Url>,
    /// The gateway's client id at the login.
    #[arg(
        long,
        env = "ZERG_GATEWAY_LOGIN_CLIENT",
        value_name = "ID",
        default_value = "gateway"
    )]
    login_client: String,
    /// The claim that lists a person's departments.
    #[arg(
        long,
        env = "ZERG_GATEWAY_DEPARTMENTS_CLAIM",
        value_name = "CLAIM",
        default_value = "groups"
    )]
    departments_claim: String,
    /// The claim that says who is an administrator, and the word it says it
    /// with.
    #[arg(
        long,
        env = "ZERG_GATEWAY_ADMIN_CLAIM",
        value_name = "CLAIM",
        default_value = "roles"
    )]
    admin_claim: String,
    #[arg(
        long,
        env = "ZERG_GATEWAY_ADMIN_VALUE",
        value_name = "WORD",
        default_value = "admin"
    )]
    admin_value: String,
    /// Certificates of your own authorities, in PEM, to trust besides the
    /// public ones: for a login or a private model with such a certificate.
    #[arg(long, env = "ZERG_GATEWAY_CA_FILE", value_name = "FILE")]
    ca_file: Option<PathBuf>,
}

pub fn main() -> ExitCode {
    let done = match Cli::parse().command {
        Cmd::Serve(settings) => in_runtime(serve(*settings)),
        Cmd::Check { config } => config::check(&config.config).map(|says| print!("{says}")),
        Cmd::Health { listen } => health(listen.listen),
        Cmd::Revoke { key, database } => in_runtime(revoke(key, database)),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            log::error(e);
            ExitCode::FAILURE
        }
    }
}

fn in_runtime(work: impl std::future::Future<Output = Result<(), String>>) -> Result<(), String> {
    tokio::runtime::Runtime::new()
        .map_err(|e| format!("cannot start: {e}"))?
        .block_on(work)
}

/// The secret `NAME_FILE` or `NAME` gives, if either is set.
fn secret(name: &str) -> Result<Option<Secret>, String> {
    let file = std::env::var_os(format!("{name}_FILE")).filter(|v| !v.is_empty());
    let value = std::env::var(name).ok().filter(|v| !v.is_empty());
    match (file, value) {
        (Some(_), Some(_)) => Err(format!("both {name} and {name}_FILE are set: set one")),
        (Some(file), None) => Secret::read(Path::new(&file))
            .map(Some)
            .map_err(|e| format!("{name}_FILE: {e}")),
        (None, Some(value)) => Secret::new(&value)
            .map(Some)
            .map_err(|e| format!("{name}: {e}")),
        (None, None) => Ok(None),
    }
}

fn open_store(database: &Database) -> Result<Store, String> {
    let mut to: tokio_postgres::Config = database
        .database
        .parse()
        .map_err(|_| "--database: not an address like postgres://user@host/database")?;
    if to.get_ssl_mode() == tokio_postgres::config::SslMode::Require {
        return Err(
            "--database: the gateway does not encrypt its way to the database; keep the two on \
             one internal network"
                .into(),
        );
    }
    if let Some(password) = secret("ZERG_GATEWAY_DATABASE_PASSWORD")? {
        to.password(password.expose());
    }
    Store::new(to).map_err(|e| e.to_string())
}

/// The address without a slash at its end, if it is one the gateway can be
/// at: https, or http on this machine for trying it.
fn public_url(url: &Url) -> Result<String, String> {
    let here = match url.host() {
        Some(Host::Domain(name)) => name == "localhost",
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    if url.scheme() != "https" && !(url.scheme() == "http" && here) {
        return Err(
            "--public-url: it must start with https://, since people's keys pass through it. \
             http:// is taken for this machine only, to try the gateway"
                .into(),
        );
    }
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return Err(
            "--public-url: the gateway needs a host name of its own: write the address without \
             a path"
                .into(),
        );
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

/// The client for everything the gateway calls. It follows no redirect: one
/// could take a key elsewhere.
fn http_client(ca_file: Option<&Path>) -> Result<reqwest::Client, String> {
    let mut roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    if let Some(path) = ca_file {
        let wrong = |e: &dyn std::fmt::Display| format!("--ca-file: {}: {e}", path.display());
        let pem = fs::read(path).map_err(|e| wrong(&e))?;
        let before = roots.len();
        for certificate in CertificateDer::pem_slice_iter(&pem) {
            let certificate = certificate.map_err(|e| wrong(&e))?;
            roots.add(certificate).map_err(|e| wrong(&e))?;
        }
        if roots.len() == before {
            return Err(wrong(&"there is no certificate in it"));
        }
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(10))
        // Shorter than suppliers keep one that is idle: a call sent just as
        // the other end closes its connection would fail.
        .pool_idle_timeout(Duration::from_secs(30))
        .user_agent("zerg-gateway")
        .build()
        .map_err(|e| format!("the HTTP client: {e}"))
}

async fn serve(settings: Serve) -> Result<(), String> {
    let public_url = public_url(&settings.public_url)?;
    let store = Arc::new(open_store(&settings.database)?);
    let http = http_client(settings.ca_file.as_deref())?;
    let login = oidc::Settings {
        issuer: settings.login_issuer,
        discovery: settings.login_discovery,
        client: settings.login_client,
        secret: secret("ZERG_GATEWAY_LOGIN_SECRET")?,
        redirect: format!("{public_url}/login/callback"),
        departments_claim: settings.departments_claim,
        admin_claim: settings.admin_claim,
        admin_value: settings.admin_value,
    };
    let live = Arc::new(Live::open(settings.config.config));
    // From here on, so that it can be stopped while it waits: the first
    // program of a container is not ended by a signal it does not take.
    let mut stop = signal(SignalKind::terminate()).map_err(|e| format!("signals: {e}"))?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|e| format!("signals: {e}"))?;
    tokio::select! {
        ready = wait_for(&store) => ready?,
        _ = stop.recv() => return Ok(()),
        _ = interrupt.recv() => return Ok(()),
    }

    let running = Arc::new(Running::default());
    let app = Arc::new(App {
        login: oidc::Login::new(login, http.clone()),
        sessions: pages::Sessions::default(),
        suppliers: http,
        store: store.clone(),
        live: live.clone(),
        running: running.clone(),
        public_url,
    });
    tokio::spawn(live.clone().watch());
    tokio::spawn(running.clone().watch(store.clone()));
    tokio::spawn(clean(store, live));

    let listener = tokio::net::TcpListener::bind(settings.listen.listen)
        .await
        .map_err(|e| format!("cannot listen on {}: {e}", settings.listen.listen))?;
    let at = listener.local_addr().map_err(|e| e.to_string())?;
    log::info(format!(
        "version {} serves on {at}, as {}",
        env!("CARGO_PKG_VERSION"),
        app.public_url
    ));

    let (closing, told) = tokio::sync::oneshot::channel::<()>();
    let server = axum::serve(listener, router(app)).with_graceful_shutdown(async {
        let _ = told.await;
    });
    let server = tokio::spawn(server.into_future());
    tokio::select! {
        _ = stop.recv() => {}
        _ = interrupt.recv() => {}
    }
    log::info("told to stop: no more calls are taken");
    drop(closing);
    running.close(LAST_CALLS).await;
    // What is left are programs that keep their connection open.
    let _ = tokio::time::timeout(Duration::from_secs(1), server).await;
    log::info("stopped");
    Ok(())
}

/// Waits for the database, which may be starting too, and brings its tables
/// up to date.
async fn wait_for(store: &Store) -> Result<(), String> {
    let since = Instant::now();
    loop {
        match store.migrate().await {
            Ok(()) => return Ok(()),
            Err(e) if since.elapsed() > Duration::from_secs(60) => return Err(e.to_string()),
            Err(e) => log::warn(format!("{e}; trying again")),
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// Each minute, ends the calls that a killed gateway left; each hour,
/// forgets what is older than is kept.
async fn clean(store: Arc<Store>, live: Arc<Live>) {
    let mut forgotten: Option<Instant> = None;
    loop {
        match store
            .end_lost(LONGEST_CALL + Duration::from_secs(300))
            .await
        {
            Ok(0) => {}
            Ok(n) => log::warn(format!("{n} calls were lost when the gateway was killed")),
            Err(e) => log::error(e),
        }
        let config = live.config();
        let due = forgotten.is_none_or(|at| at.elapsed() > Duration::from_secs(60 * 60));
        if let Some(audit) = config.filter(|_| due).map(|c| c.audit.clone()) {
            match store.forget(audit.keep_days, audit.keep_content_days).await {
                Ok(_) => forgotten = Some(Instant::now()),
                Err(e) => log::error(e),
            }
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}

fn router(app: Arc<App>) -> Router {
    let calls = |op: Operation| {
        post(
            move |State(app): State<Arc<App>>, request: extract::Request| {
                calls::answer(app, op, request)
            },
        )
    };
    Router::new()
        .route("/v1/chat/completions", calls(Operation::Chat))
        .route("/v1/responses", calls(Operation::Responses))
        .route("/v1/messages", calls(Operation::Messages))
        .route("/v1/messages/count_tokens", calls(Operation::CountTokens))
        .route("/v1/models", get(models))
        .route("/v1/models/{*name}", get(one_model))
        .route("/healthz", get(healthz))
        .merge(pages::router(app.clone()))
        .fallback(elsewhere)
        .with_state(app)
}

/// Programs that look for something that is not here are told so in JSON,
/// people on a page.
async fn elsewhere(uri: Uri) -> Response {
    if !uri.path().starts_with("/v1/") {
        return pages::nothing_here().await.into_response();
    }
    let message = "The gateway has /v1/chat/completions, /v1/responses, /v1/messages, \
                   /v1/messages/count_tokens and /v1/models, and nothing else under /v1.";
    let error = json!({ "message": message, "type": "invalid_request_error", "param": null,
        "code": "not_found" });
    let body = json!({ "type": "error", "error": error });
    (StatusCode::NOT_FOUND, Json(body)).into_response()
}

/// An alias as a model, with the fields of either protocol.
fn model(name: &str) -> Value {
    json!({
        "id": name,
        "object": "model",
        "created": 0,
        "owned_by": "zerg",
        "type": "model",
        "display_name": name,
        "created_at": "1970-01-01T00:00:00Z",
    })
}

/// Which protocol a program speaks that asks for the models: only
/// Anthropic's names its version.
fn asking(headers: &HeaderMap) -> Operation {
    match headers.contains_key("anthropic-version") {
        true => Operation::Messages,
        false => Operation::Chat,
    }
}

async fn configuration(app: &App, headers: &HeaderMap) -> Result<Arc<Config>, Response> {
    let op = asking(headers);
    calls::who(app, op, headers).await?;
    app.live.config().ok_or_else(|| {
        let message = "The gateway's configuration is not right yet. Tell its administrator.";
        Refusal::new(Reason::NotReady, message).response(op, None)
    })
}

async fn models(State(app): State<Arc<App>>, headers: HeaderMap) -> Response {
    let config = match configuration(&app, &headers).await {
        Ok(config) => config,
        Err(refused) => return refused,
    };
    let names: Vec<&String> = config.aliases.keys().collect();
    Json(json!({
        "object": "list",
        "data": names.iter().map(|name| model(name)).collect::<Vec<_>>(),
        "first_id": names.first(),
        "last_id": names.last(),
        "has_more": false,
    }))
    .into_response()
}

async fn one_model(
    State(app): State<Arc<App>>,
    extract::Path(name): extract::Path<String>,
    headers: HeaderMap,
) -> Response {
    match configuration(&app, &headers).await {
        Err(refused) => refused,
        Ok(config) if config.aliases.contains_key(&name) => Json(model(&name)).into_response(),
        Ok(_) => Refusal::new(Reason::AliasUnknown, "There is no such model here.")
            .response(asking(&headers), None),
    }
}

async fn healthz(State(app): State<Arc<App>>) -> Response {
    let (status, says) = if app.store.is_there().await.is_err() {
        (StatusCode::SERVICE_UNAVAILABLE, "no database\n")
    } else if app.live.config().is_none() {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "gateway.yaml is not right yet; the log says why\n",
        )
    } else {
        (StatusCode::OK, "ok\n")
    };
    (status, [(header::CACHE_CONTROL, "no-store")], says).into_response()
}

/// `health`: one plain request, so that an image needs no other program for
/// it.
fn health(mut at: SocketAddr) -> Result<(), String> {
    if at.ip().is_unspecified() {
        at.set_ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    let patience = Duration::from_secs(8);
    let mut answer = String::new();
    TcpStream::connect_timeout(&at, patience)
        .and_then(|mut stream| {
            stream.set_read_timeout(Some(patience))?;
            write!(
                stream,
                "GET /healthz HTTP/1.1\r\nHost: {at}\r\nConnection: close\r\n\r\n"
            )?;
            stream.read_to_string(&mut answer)
        })
        .map_err(|e| format!("no gateway answers on {at}: {e}"))?;
    let says = answer.lines().last().unwrap_or("nothing");
    match answer.split(' ').nth(1) {
        Some("200") => Ok(()),
        _ => Err(says.to_string()),
    }
}

async fn revoke(key: String, database: Database) -> Result<(), String> {
    let store = open_store(&database)?;
    // The pages show the beginning with an ellipsis after it.
    let key = key.trim().trim_end_matches(['…', '.']);
    let owners = store.owners(key).await.map_err(|e| e.to_string())?;
    let [(person, name)] = &owners[..] else {
        return Err(match owners.len() {
            0 => "this is no working key, nor the beginning of one".into(),
            n => format!("{n} working keys begin like that: give the whole key"),
        });
    };
    store
        .administer(None, Deed::RevokeKey, *person)
        .await
        .map_err(|e| e.to_string())?;
    println!("Revoked the key {}… of {name}.", keys::start(key));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_line_is_sound() {
        use clap::CommandFactory as _;
        Cli::command().debug_assert();
    }

    #[test]
    fn the_public_address_is_encrypted_or_here() {
        let check = |url: &str| public_url(&url.parse().unwrap());
        assert_eq!(
            check("https://models.example.com/").unwrap(),
            "https://models.example.com"
        );
        check("http://localhost:8080").unwrap();
        check("http://127.0.0.1:8080").unwrap();
        check("http://[::1]:8080").unwrap();
        for wrong in [
            "http://models.example.com",
            "http://10.0.0.1",
            "ftp://localhost",
            "https://example.com/models",
            "https://example.com/?a",
        ] {
            assert!(check(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn certificates_to_trust_are_read() {
        let file = std::env::temp_dir().join(format!("zerg-gateway-ca-{}", std::process::id()));
        fs::write(&file, "not a certificate").unwrap();
        let e = http_client(Some(&file)).unwrap_err();
        assert!(e.contains("no certificate"), "{e}");
        fs::remove_file(&file).unwrap();
        assert!(http_client(Some(&file)).is_err());
        http_client(None).unwrap();
    }
}
