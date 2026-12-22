// SPDX-License-Identifier: BSD-3-Clause
//! `zerg-search`: the service, and the process it starts for each file it
//! reads.

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::main()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("zerg-search runs on Linux only");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::IsTerminal;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;
    use std::time::Duration;

    use clap::{Parser, Subcommand};
    use zerg_search::config::Config;
    use zerg_search::extract::{child, Kind};
    use zerg_search::service;

    /// One search over a company's internal documents, answered by who may
    /// read them.
    #[derive(Parser)]
    #[command(version)]
    struct Cli {
        #[command(subcommand)]
        command: Command,
    }

    #[derive(Subcommand)]
    enum Command {
        /// Follow the sources and answer searches.
        Serve {
            /// The configuration: see config.example.yaml.
            #[arg(long)]
            config: PathBuf,
        },
        /// Ask the running service whether it can answer: a health check for a
        /// container.
        Health {
            /// The configuration the service was started with.
            #[arg(long)]
            config: PathBuf,
        },
        /// Read the file on standard input and write its text. The service
        /// starts this for each file.
        #[command(hide = true)]
        Extract {
            #[arg(long)]
            kind: Kind,
            #[arg(long)]
            seconds: u64,
            #[arg(long)]
            memory: u64,
        },
    }

    pub fn main() -> ExitCode {
        let done = match Cli::parse().command {
            Command::Extract {
                kind,
                seconds,
                memory,
            } => return child::run(kind, seconds, memory),
            Command::Serve { config } => serve(&config),
            Command::Health { config } => health(&config),
        };
        match done {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("zerg-search: {error}");
                ExitCode::FAILURE
            }
        }
    }

    fn runtime() -> Result<tokio::runtime::Runtime, String> {
        tokio::runtime::Runtime::new().map_err(|error| error.to_string())
    }

    fn serve(config: &Path) -> Result<(), String> {
        let filter =
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            // Colours are for people, not for files.
            .with_ansi(std::io::stdout().is_terminal())
            .init();
        let config = Config::read(config)?;
        // This very program, also when a newer one has taken its place since.
        let program = Path::new("/proc/self/exe");
        runtime()?.block_on(async {
            let listener = tokio::net::TcpListener::bind(config.listen)
                .await
                .map_err(|error| format!("cannot listen on {}: {error}", config.listen))?;
            tracing::info!("listening on {}", config.listen);
            service::run(config, program, listener, stopped()).await
        })
    }

    fn health(config: &Path) -> Result<(), String> {
        let mut address = Config::read(config)?.listen;
        if address.ip().is_unspecified() {
            address.set_ip(match address.is_ipv4() {
                true => Ipv4Addr::LOCALHOST.into(),
                false => Ipv6Addr::LOCALHOST.into(),
            });
        }
        runtime()?.block_on(async {
            let client = reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(5));
            let client = client.build().map_err(|error| error.to_string())?;
            let answer = client.get(format!("http://{address}/healthz")).send().await;
            let answer = answer.map_err(|error| format!("the service does not answer: {error}"))?;
            answer
                .error_for_status()
                .map_err(|error| error.to_string())?;
            Ok(())
        })
    }

    /// Done when the service is told to stop.
    async fn stopped() {
        use tokio::signal::unix::{signal, SignalKind};
        let mut terminate = signal(SignalKind::terminate()).expect("signals can be handled");
        tokio::select! {
            _ = terminate.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    }
}
