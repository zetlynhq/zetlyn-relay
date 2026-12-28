//! The relay for Zetlyn's public agents (Zetlyn's PRODUCT.md §7.4): a person's own agent made
//! reachable through a server that keeps what passes sealed. `core` is what Zetlyn and the relay
//! share (the profile's form and signature, sealing, base64url, dates); `server` is the relay;
//! `devices` is your devices' channel to your Zetlyn.

pub mod core;
pub mod devices;
pub mod meet;
pub mod shared;
pub mod catalog;
pub mod server;
