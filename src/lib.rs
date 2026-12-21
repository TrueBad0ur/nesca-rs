//! nesca-rs: a Rust port of the original NESCA 3 network scanner.
//!
//! The crate separates a testable scan core ([`scanner`], [`ip`], [`brute`],
//! [`fingerprint`], [`net`]) from the egui desktop UI ([`app`], [`ui`]).

pub mod analytics;
pub mod auth;
pub mod app;
pub mod brute;
pub mod camera;
pub mod config;
pub mod fingerprint;
pub mod ftp;
pub mod geo;
pub mod image_decode;
pub mod ip;
pub mod model;
pub mod net;
pub mod netmap;
pub mod player;
pub mod ports;
pub mod results;
pub mod scanner;
pub mod ssh;
pub mod terminal;
pub mod theme;
pub mod tracker;
pub mod ui;
pub mod wordlists;
