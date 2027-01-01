//! What every way to sign in shares, framework-free: the service and its one way to a session, the
//! settings, the model, the audit log, the rules of expiry, and everything outside but the store, each
//! a trait ([`ports`]).

pub mod admin;
pub mod allow;
pub mod audit;
pub mod config;
pub mod emails;
pub mod error;
pub mod expiry;
pub mod input;
pub(crate) mod jwt;
pub mod keys;
pub mod language;
pub mod logout;
pub mod model;
pub mod ports;
pub mod rate;
pub mod redirect;
pub mod secret;
pub mod service;
