//! mxshield — Modern Rust anti-spam, email authentication, and deep MIME/macro security engine.

#![forbid(unsafe_code)]

pub mod auth;
pub mod bayes;
pub mod core;
pub mod guard;
pub mod inspect;
pub mod server;
