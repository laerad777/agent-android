//! `agent-android mux` CLI subcommand group (offline simulation, benchmark, lease, and breaker).

use std::path::{Path, PathBuf};
use std::time::Duration;

use agent_android_adb_mux::{BreakerConfig, DeviceHealthBreaker};
use agent_android_core::safety_wiring::{
    MuxLeaseRequest, MuxSimulateParams, mux_lease_op, run_mux_bench, run_mux_simulation,
};
use agent_android_core::{
    CoreError, CoreResult, validate_mcp_output_path, write_private_bytes,
};
use clap::Subcommand;
use serde_json::{Value, json};

#[derive(Debug, Subcommand)]
pub enum MuxCommand {
    /// Run deterministic offline multi-device scheduler + lease + breaker simulation.
    Simulate {
        /// Comma-separated synthetic device serials.
        #[arg(long, default_value = "S21+,S8,G7")]
        devices: String,
        #[arg(long, default_value_t = 120)]
        tasks: u32,
        #[arg(long, default_value_t = 42)]
        seed: u64,
        #[arg(long, default_value_t = 50)]
        aging_ms: u64,
        #[arg(long, default_value_t = 300)]
        cooldown_ms: u64,
        #[arg(long, default_value_t = 3)]
        failure_threshold: u32,
        #[arg(long, default_value_t = 200)]
        ttl_ms: u64,
        /// Optional JSONL audit output path (all fields redacted).
        #[arg(long)]
        audit: Option<PathBuf>,
    },
    /// Run offline dispatch/lease/reclaim benchmark.
    Bench {
        #[arg(long, default_value = "S21+,S8,G7")]
        devices: String,
        #[arg(long, default_value_t = 50_000)]
        tasks: u32,
        #[arg(long, default_value_t = 42)]
        seed: u64,
        #[arg(long)]
        lease_dir: Option<PathBuf>,
        #[arg(long, default_value_t = 500)]
        ttl_ms: u64,
        #[arg(long, default_value_t = 500)]
        stale_every: u32,
    },
    /// Inspect or manage a per-serial ADB mux lease (routed through the single effective authority).
    Lease {
        /// Operation: status | acquire | release | renew.
        #[arg(value_parser = ["status", "acquire", "release", "renew"])]
        action: String,
        /// Explicit target device serial.
        #[arg(long)]
        serial: String,
        #[arg(long)]
        owner: Option<String>,
        #[arg(long, default_value_t = 30_000)]
        ttl_ms: u64,
        #[arg(long)]
        lease_dir: Option<PathBuf>,
    },
    /// Inspect or reset in-process mock breaker state (never probes live devices).
    Breaker {
        /// Action: status | reset.
        #[arg(value_parser = ["status", "reset"])]
        action: String,
        #[arg(long)]
        serial: String,
    },
}

fn parse_devices(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

pub fn run_mux(
    cmd: &MuxCommand,
    runtime_dir: &Path,
    session_key: Option<&str>,
    mock: bool,
) -> CoreResult<Value> {
    match cmd {
        MuxCommand::Simulate {
            devices,
            tasks,
            seed,
            aging_ms,
            cooldown_ms,
            failure_threshold,
            ttl_ms,
            audit,
        } => {
            let confined_audit = if let Some(path) = audit {
                let path_str = path.to_str().ok_or_else(|| {
                    CoreError::coded("UNSAFE_OUTPUT_PATH", "Audit path must be valid UTF-8.")
                })?;
                Some(validate_mcp_output_path(path_str, runtime_dir, "")?)
            } else {
                None
            };
            let devs = parse_devices(devices);
            let mut out = run_mux_simulation(&MuxSimulateParams {
                devices: devs,
                tasks: *tasks,
                seed: *seed,
                aging_ms: *aging_ms,
                cooldown_ms: *cooldown_ms,
                failure_threshold: *failure_threshold,
                ttl_ms: *ttl_ms,
                include_audit: confined_audit.is_some(),
            })?;
            if let Some(ref path) = confined_audit {
                let mut lines = String::new();
                if let Some(arr) = out.get("audit").and_then(Value::as_array) {
                    for entry in arr {
                        lines.push_str(&serde_json::to_string(entry)?);
                        lines.push('\n');
                    }
                }
                write_private_bytes(path, lines.as_bytes())?;
                if let Some(obj) = out.as_object_mut() {
                    obj.insert(
                        "audit_path".to_string(),
                        Value::String(path.display().to_string()),
                    );
                }
            }
            Ok(out)
        }
        MuxCommand::Bench {
            devices,
            tasks,
            seed,
            lease_dir,
            ttl_ms,
            stale_every,
        } => {
            let confined_lease_dir = if let Some(path) = lease_dir {
                let path_str = path.to_str().ok_or_else(|| {
                    CoreError::coded("UNSAFE_OUTPUT_PATH", "Lease dir must be valid UTF-8.")
                })?;
                Some(validate_mcp_output_path(path_str, runtime_dir, "")?)
            } else {
                None
            };
            let devs = parse_devices(devices);
            run_mux_bench(
                &devs,
                *tasks,
                *seed,
                confined_lease_dir.as_deref(),
                *ttl_ms,
                *stale_every,
            )
        }
        MuxCommand::Lease {
            action,
            serial,
            owner,
            ttl_ms,
            lease_dir,
        } => {
            let report = mux_lease_op(MuxLeaseRequest {
                operation: action,
                serial,
                owner: owner.as_deref(),
                ttl_ms: *ttl_ms,
                lease_dir: lease_dir.as_deref(),
                runtime_dir,
                control_dir: None,
                session_key,
                mock,
                restrict_paths: true,
            })?;
            Ok(serde_json::to_value(report)?)
        }
        MuxCommand::Breaker { action, serial } => {
            if !mock {
                return Err(CoreError::coded(
                    "MOCK_REQUIRED",
                    "mux breaker only operates in-process with --mock (never probes live devices).",
                ));
            }
            let serial_trimmed = serial.trim();
            if serial_trimmed.is_empty() {
                return Err(CoreError::coded(
                    "INVALID_PARAMS",
                    "Explicit --serial is required.",
                ));
            }
            let breaker = DeviceHealthBreaker::new(BreakerConfig::new(3, Duration::from_millis(300)));
            let snap = breaker.snapshot(serial_trimmed);
            Ok(json!({
                "ok": true,
                "action": action,
                "serial": serial_trimmed,
                "mock": true,
                "state": snap.map(|s| format!("{:?}", s.state)).unwrap_or_else(|| "Closed".to_string()),
            }))
        }
    }
}
