//! Ronde: engines find, rules decide, and the user's own AI only explains.
//!
//! Nothing about this Mac ever leaves it. The only socket used here talks to an AI running on this Mac,
//! and refuses any other address. Lists of threats are fetched whole, each in a closed room that cannot
//! read the owner's files: ClamAV's by its own updater (`lists`), dangerous sites by macOS (`sites`).
#![deny(unsafe_code)]

pub mod ai;
pub mod app;
pub mod checks;
pub mod copies;
pub mod disks;
pub mod filter;
pub mod guard;
pub mod health;
pub mod incident;
pub mod install;
pub mod lists;
pub mod mac;
pub mod network;
pub mod outside;
pub mod page;
pub mod pipes;
pub mod quarantine;
pub mod round;
pub mod sample;
pub mod scanner;
pub mod sentinel;
pub mod settings;
mod share;
pub mod sites;
pub mod store;
pub mod text;
pub mod traps;
pub mod version;
pub mod watch;
