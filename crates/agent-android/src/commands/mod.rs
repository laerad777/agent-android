//! Command-group modules extracted from `main.rs` (health / wait-for / fleet / ilux CLI).
//! Keeps `main.rs` slimmer while preserving identical CLI behavior.

pub mod fleet_cli;
pub mod guard_cli;
pub mod health;
pub mod ilux;
pub mod mux_cli;
pub mod purchase_cli;
pub mod screen_cli;
pub mod wait_for;
