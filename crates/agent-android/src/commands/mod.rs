//! Command-group modules extracted from `main.rs` (health / wait-for / fleet CLI).
//! Keeps `main.rs` slimmer while preserving identical CLI behavior.

pub mod fleet_cli;
pub mod health;
pub mod wait_for;
