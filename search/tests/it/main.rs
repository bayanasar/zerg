// SPDX-License-Identifier: BSD-3-Clause
//! Tests of the parts together. Those that need the engine itself are
//! ignored unless asked for; `README.md` says how to run them.
#![cfg(target_os = "linux")]

mod bucket;
mod engine;
mod extract;
mod login;
mod measure;
mod support;
mod wiki;
