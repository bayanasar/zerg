// SPDX-License-Identifier: BSD-3-Clause

//! Stand-ins for what the gateway talks to, on this machine: a model
//! supplier that speaks both protocols, and a login. The tests use them, and
//! so does `examples/stand-in.rs`, for trying the gateway without an account
//! anywhere.

pub mod login;
pub mod supplier;

use std::net::SocketAddr;

use axum::Router;

/// Serves `router` at `at` until the program ends; port 0 takes a free one.
async fn serve(router: Router, at: SocketAddr) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind(at)
        .await
        .unwrap_or_else(|e| panic!("cannot listen on {at}: {e}"));
    let at = listener.local_addr().expect("it listens");
    tokio::spawn(async move { axum::serve(listener, router).await });
    at
}
