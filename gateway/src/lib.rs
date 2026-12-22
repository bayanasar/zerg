// SPDX-License-Identifier: BSD-3-Clause

//! Zerg's model gateway. Programs inside a company call one address, with a
//! key of the person they work for, and name an alias: `default`, `code`,
//! `cheap`. The gateway knows which supplier and model that is today, holds
//! the supplier's key, counts the department's tokens, and records the call.
//!
//! - [`config`]: `gateway.yaml`, read again while the gateway runs
//! - [`calls`]: one call, from its key to the last byte of its answer
//! - [`protocol`]: OpenAI's and Anthropic's protocols, as far as they differ
//! - [`store`]: people, keys, audit and usage, in PostgreSQL
//! - [`oidc`]: signing in with the company's login
//! - [`pages`]: where people get a key and administrators read the audit

#![cfg(unix)]

mod calls;
mod config;
mod keys;
mod log;
mod oidc;
mod pages;
mod protocol;
mod secret;
mod serve;
mod sse;
mod store;

use std::sync::Arc;

pub use serve::main;

/// What every request has at hand.
struct App {
    store: Arc<store::Store>,
    live: Arc<config::Live>,
    login: oidc::Login,
    sessions: pages::Sessions,
    running: Arc<calls::Running>,
    /// The way to the suppliers.
    suppliers: reqwest::Client,
    /// Where people and programs find the gateway, without a slash at the
    /// end.
    public_url: String,
}

impl App {
    fn is_https(&self) -> bool {
        self.public_url.starts_with("https://")
    }
}
