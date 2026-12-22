// SPDX-License-Identifier: BSD-3-Clause
//! One search over a company's internal documents, answered by who may read
//! them. `README.md` says what it does and how to run it.
#![cfg(target_os = "linux")]

pub mod access;
pub mod api;
pub mod catalog;
pub mod config;
pub mod engine;
pub mod extract;
pub mod fold;
pub mod html;
pub mod id;
pub mod index;
pub mod login;
pub mod passage;
pub mod search;
pub mod service;
pub mod source;
pub mod sync;
pub mod words;
