//! `agent-android ilux` CLI subcommand group for staged ilux Rust core cutover.

use agent_android_core::{
    CoreError, CoreResult, PurchaseIntentInput, PurchaseProofInput, direct_ilux_lease_op,
    evaluate_purchase_gate_with_runtime, ilux_cutover::config_error_to_core, probe_ilux_status,
};
use android_ilux_cutover::runtime::IluxRuntime;
use clap::Subcommand;
use serde_json::Value;

#[derive(Debug, Subcommand)]
pub enum IluxCommand {
    /// Inspect effective ILUX_CORE_MODE/ADDR/URL/TIMEOUT_MS config and optionally probe /healthz.
    Status {
        /// Actively probe GET /healthz on the configured loopback ilux-core-server.
        #[arg(long)]
        probe: bool,
        /// Optional correlation ID (scrubbed before transmission and audit logging).
        #[arg(long)]
        request_id: Option<String>,
    },
    /// Evaluate a checkout proof against trusted purchase intent (off|shadow|primary).
    PurchaseGate {
        /// Trusted PurchaseIntent JSON object, or `@/path/to/intent.json`.
        #[arg(long)]
        intent_json: String,
        /// Observed PurchaseProof JSON object, or `@/path/to/proof.json`.
        #[arg(long)]
        proof_json: String,
        /// Optional correlation ID (scrubbed before transmission and audit logging).
        #[arg(long)]
        request_id: Option<String>,
    },
    /// Acquire or release an ADB device lease via the configured cutover router.
    Lease {
        /// Lease operation: acquire | release.
        #[arg(value_parser = ["acquire", "release"])]
        action: String,
        /// Target Android device serial (key becomes `adb:<serial>`).
        #[arg(long)]
        serial: String,
        /// Non-whitespace lease owner identifier.
        #[arg(long)]
        owner: String,
        /// Lease TTL in milliseconds (used by `acquire`).
        #[arg(long, default_value_t = 30_000)]
        ttl_ms: u64,
        /// Positive fencing token returned by `acquire` (required for `release`).
        #[arg(long)]
        fencing_token: Option<u64>,
        /// Optional correlation ID (scrubbed before transmission and audit logging).
        #[arg(long)]
        request_id: Option<String>,
    },
}

fn load_json_arg(raw: &str, flag: &str) -> CoreResult<String> {
    let trimmed = raw.trim();
    if let Some(path) = trimmed.strip_prefix('@') {
        std::fs::read_to_string(path).map_err(|err| {
            CoreError::coded(
                "INVALID_PARAMS",
                format!("Failed to read {flag} file '{path}': {err}"),
            )
        })
    } else {
        Ok(trimmed.to_string())
    }
}

pub fn run_ilux(cmd: &IluxCommand) -> CoreResult<Value> {
    let runtime = IluxRuntime::from_env().map_err(config_error_to_core)?;
    run_ilux_with_runtime(&runtime, cmd)
}

pub fn run_ilux_with_runtime(runtime: &IluxRuntime, cmd: &IluxCommand) -> CoreResult<Value> {
    match cmd {
        IluxCommand::Status { probe, request_id } => {
            let report = probe_ilux_status(runtime, *probe, request_id.as_deref())?;
            Ok(serde_json::to_value(report)?)
        }
        IluxCommand::PurchaseGate {
            intent_json,
            proof_json,
            request_id,
        } => {
            let intent_raw = load_json_arg(intent_json, "--intent-json")?;
            let proof_raw = load_json_arg(proof_json, "--proof-json")?;
            let intent: PurchaseIntentInput = serde_json::from_str(&intent_raw).map_err(|err| {
                CoreError::coded("INVALID_PARAMS", format!("Invalid --intent-json: {err}"))
            })?;
            let proof: PurchaseProofInput = serde_json::from_str(&proof_raw).map_err(|err| {
                CoreError::coded("INVALID_PARAMS", format!("Invalid --proof-json: {err}"))
            })?;
            let report = evaluate_purchase_gate_with_runtime(
                runtime,
                &intent,
                &proof,
                request_id.as_deref(),
            )?;
            Ok(serde_json::to_value(report)?)
        }
        IluxCommand::Lease {
            action,
            serial,
            owner,
            ttl_ms,
            fencing_token,
            request_id,
        } => {
            let report = direct_ilux_lease_op(
                runtime,
                action,
                serial,
                owner,
                *ttl_ms,
                *fencing_token,
                request_id.as_deref(),
            )?;
            Ok(serde_json::to_value(report)?)
        }
    }
}
