//! Ronde: engines find, rules decide, and the user's own AI only explains.
//!
//! Nothing in this crate opens a connection to another computer. The only socket it uses
//! talks to an AI running on this Mac, and refuses any other address. New malware lists are
//! fetched by ClamAV's own updater, in a closed room (`lists`).
#![deny(unsafe_code)]

pub mod ai;
pub mod app;
pub mod checks;
pub mod copies;
pub mod filter;
pub mod guard;
pub mod health;
pub mod incident;
pub mod install;
pub mod lists;
pub mod mac;
pub mod network;
pub mod page;
pub mod quarantine;
pub mod round;
pub mod sample;
pub mod scanner;
pub mod sentinel;
pub mod settings;
mod share;
pub mod store;
pub mod text;
pub mod watch;
