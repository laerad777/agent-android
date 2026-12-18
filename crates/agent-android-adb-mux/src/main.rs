use std::collections::BTreeMap;
use std::env;
use std::fmt;
use std::fs;
use std::path::PathBuf;
use std::process;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agent_android_adb_mux::{
    is_sensitive_field, AdbLeaseManager, AuditEntry, AuditLog, AuditResult, BreakerConfig,
    DeviceFailure, DeviceHealthBreaker, DeviceMuxScheduler, LeaseError, Priority, SchedulerConfig,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_DEVICES: &str = "S21+,S8,G7";
const EPOCH_BASE_MS: u64 = 1_700_000_000_000;
const SIM_ROUND_MS: u64 = 25;
const SIM_AUTH_APPROVE_MS: u64 = 100;
const SIM_STALE_ARM_MS: u64 = 75;
const SIM_DEFAULT_TASKS: u64 = 120;
const SIM_DEFAULT_AGING_MS: u64 = 50;
const SIM_DEFAULT_COOLDOWN_MS: u64 = 300;
const SIM_DEFAULT_TTL_MS: u64 = 200;
const BENCH_DEFAULT_TASKS: u64 = 50_000;
const BENCH_DEFAULT_TTL_MS: u64 = 500;
const BENCH_DEFAULT_STALE_EVERY: u64 = 500;

enum CliError {
    Usage(String),
    Runtime(String),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(message) => write!(f, "usage error: {message}"),
            Self::Runtime(message) => write!(f, "runtime error: {message}"),
        }
    }
}

fn main() {
    match run(env::args().skip(1).collect()) {
        Ok(()) => {}
        Err(CliError::Usage(message)) => {
            eprintln!("adb-mux: {message}");
            eprintln!("Run 'adb-mux --help' for usage.");
            process::exit(2);
        }
        Err(CliError::Runtime(message)) => {
            eprintln!("adb-mux: {message}");
            process::exit(1);
        }
    }
}

fn run(args: Vec<String>) -> Result<(), CliError> {
    let Some(first) = args.first() else {
        return Err(CliError::Usage(
            "missing subcommand (expected 'simulate' or 'bench')".to_string(),
        ));
    };
    match first.as_str() {
        "--help" | "-h" | "help" => {
            print_main_help();
            Ok(())
        }
        "--version" | "-V" | "version" => {
            println!("adb-mux {VERSION}");
            Ok(())
        }
        "simulate" => {
            let options = parse_simulate_options(&args[1..])?;
            match options {
                SimulateAction::Help => {
                    print_simulate_help();
                    Ok(())
                }
                SimulateAction::Run(options) => run_simulate(&options),
            }
        }
        "bench" => {
            let options = parse_bench_options(&args[1..])?;
            match options {
                BenchAction::Help => {
                    print_bench_help();
                    Ok(())
                }
                BenchAction::Run(options) => run_bench(&options),
            }
        }
        other => Err(CliError::Usage(format!(
            "unknown subcommand {other:?} (expected 'simulate' or 'bench')"
        ))),
    }
}

fn print_main_help() {
    println!(
        "adb-mux {VERSION}
Zero-dependency ADB multi-device scheduler, lease manager, circuit breaker and audit simulator

USAGE:
    adb-mux <COMMAND> [OPTIONS]

COMMANDS:
    simulate    Deterministic multi-device simulation (scheduler + leases + breaker + JSONL audit)
    bench       Multi-device dispatch + lease acquire/release + stale reclaim benchmark
    help        Print this help

OPTIONS:
    -h, --help       Print help
    -V, --version    Print version"
    );
}

fn print_simulate_help() {
    println!(
        "adb-mux simulate [OPTIONS]

Deterministic multi-device simulation. Emits a deterministic JSON summary and
writes a JSONL audit log with fail-closed masking of secret/PIN/OTP fields.

OPTIONS:
    --devices <csv>             Comma-separated serials (default: {DEFAULT_DEVICES})
    --tasks <n>                 Total tasks to simulate (default: {SIM_DEFAULT_TASKS})
    --seed <n>                  Deterministic PRNG seed (default: 42)
    --audit <path>              JSONL audit path (default: unique temp file)
    --aging-ms <n>              Aging quantum in ms (default: {SIM_DEFAULT_AGING_MS})
    --cooldown-ms <n>           Breaker cooldown in ms (default: {SIM_DEFAULT_COOLDOWN_MS})
    --failure-threshold <n>     Consecutive failures before OPEN (default: 3)
    --ttl-ms <n>                Lease TTL in ms (default: {SIM_DEFAULT_TTL_MS})
    -h, --help                  Print simulate help"
    );
}

fn print_bench_help() {
    println!(
        "adb-mux bench [OPTIONS]

Benchmarks multi-device priority dispatch, atomic lease acquire/release, and
stale lease reclamation. Emits a JSON summary with timing and counters.

OPTIONS:
    --devices <csv>             Comma-separated serials (default: {DEFAULT_DEVICES})
    --tasks <n>                 Number of tasks (default: {BENCH_DEFAULT_TASKS})
    --seed <n>                  Deterministic PRNG seed (default: 42)
    --lease-dir <path>          Lease directory (default: unique temp dir)
    --ttl-ms <n>                Lease TTL in ms (default: {BENCH_DEFAULT_TTL_MS})
    --stale-every <n>           Leak every Nth lease as stale (default: {BENCH_DEFAULT_STALE_EVERY}; 0 disables)
    -h, --help                  Print bench help"
    );
}

#[derive(Clone, Debug)]
struct SimulateOptions {
    devices: Vec<String>,
    tasks: u64,
    seed: u64,
    audit_path: Option<PathBuf>,
    aging_ms: u64,
    cooldown_ms: u64,
    failure_threshold: u32,
    ttl_ms: u64,
}

#[derive(Debug)]
struct BenchOptions {
    devices: Vec<String>,
    tasks: u64,
    seed: u64,
    lease_dir: Option<PathBuf>,
    ttl_ms: u64,
    stale_every: u64,
}

enum SimulateAction {
    Help,
    Run(SimulateOptions),
}

enum BenchAction {
    Help,
    Run(BenchOptions),
}

fn option_value(
    flag: &str,
    inline: Option<&str>,
    args: &[String],
    index: &mut usize,
) -> Result<String, CliError> {
    if let Some(value) = inline {
        if value.is_empty() {
            return Err(CliError::Usage(format!("empty value for {flag}")));
        }
        return Ok(value.to_string());
    }
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| CliError::Usage(format!("missing value for {flag}")))
}

fn split_option(raw: &str) -> (&str, Option<&str>) {
    match raw.split_once('=') {
        Some((flag, value)) => (flag, Some(value)),
        None => (raw, None),
    }
}

fn parse_u64_flag(flag: &str, value: &str) -> Result<u64, CliError> {
    value
        .parse::<u64>()
        .map_err(|_| CliError::Usage(format!("invalid integer for {flag}: {value:?}")))
}

fn parse_u32_flag(flag: &str, value: &str) -> Result<u32, CliError> {
    value
        .parse::<u32>()
        .map_err(|_| CliError::Usage(format!("invalid integer for {flag}: {value:?}")))
}

fn parse_devices(value: &str) -> Result<Vec<String>, CliError> {
    let mut devices = Vec::new();
    for part in value.split(',') {
        let serial = part.trim();
        if serial.is_empty() {
            return Err(CliError::Usage(
                "device serial list contains an empty entry".to_string(),
            ));
        }
        if devices.iter().any(|existing: &String| existing == serial) {
            return Err(CliError::Usage(format!(
                "duplicate device serial {serial:?}"
            )));
        }
        devices.push(serial.to_string());
    }
    if devices.is_empty() {
        return Err(CliError::Usage(
            "at least one device serial is required".to_string(),
        ));
    }
    Ok(devices)
}

fn parse_simulate_options(args: &[String]) -> Result<SimulateAction, CliError> {
    let mut options = SimulateOptions {
        devices: parse_devices(DEFAULT_DEVICES)?,
        tasks: SIM_DEFAULT_TASKS,
        seed: 42,
        audit_path: None,
        aging_ms: SIM_DEFAULT_AGING_MS,
        cooldown_ms: SIM_DEFAULT_COOLDOWN_MS,
        failure_threshold: 3,
        ttl_ms: SIM_DEFAULT_TTL_MS,
    };
    let mut index = 0usize;
    while index < args.len() {
        let (flag, inline) = split_option(&args[index]);
        match flag {
            "-h" | "--help" => return Ok(SimulateAction::Help),
            "--devices" => {
                let value = option_value(flag, inline, args, &mut index)?;
                options.devices = parse_devices(&value)?;
            }
            "--tasks" => {
                let value = option_value(flag, inline, args, &mut index)?;
                options.tasks = parse_u64_flag(flag, &value)?;
                if options.tasks == 0 {
                    return Err(CliError::Usage(
                        "--tasks must be greater than 0".to_string(),
                    ));
                }
            }
            "--seed" => {
                let value = option_value(flag, inline, args, &mut index)?;
                options.seed = parse_u64_flag(flag, &value)?;
            }
            "--audit" => {
                let value = option_value(flag, inline, args, &mut index)?;
                options.audit_path = Some(PathBuf::from(value));
            }
            "--aging-ms" => {
                let value = option_value(flag, inline, args, &mut index)?;
                options.aging_ms = parse_u64_flag(flag, &value)?;
            }
            "--cooldown-ms" => {
                let value = option_value(flag, inline, args, &mut index)?;
                options.cooldown_ms = parse_u64_flag(flag, &value)?;
            }
            "--failure-threshold" => {
                let value = option_value(flag, inline, args, &mut index)?;
                let threshold = parse_u32_flag(flag, &value)?;
                if threshold == 0 {
                    return Err(CliError::Usage(
                        "--failure-threshold must be at least 1".to_string(),
                    ));
                }
                options.failure_threshold = threshold;
            }
            "--ttl-ms" => {
                let value = option_value(flag, inline, args, &mut index)?;
                options.ttl_ms = parse_u64_flag(flag, &value)?;
                if options.ttl_ms == 0 {
                    return Err(CliError::Usage(
                        "--ttl-ms must be greater than 0".to_string(),
                    ));
                }
            }
            other => {
                return Err(CliError::Usage(format!(
                    "unknown simulate argument {other:?}"
                )));
            }
        }
        index += 1;
    }
    Ok(SimulateAction::Run(options))
}

fn parse_bench_options(args: &[String]) -> Result<BenchAction, CliError> {
    let mut options = BenchOptions {
        devices: parse_devices(DEFAULT_DEVICES)?,
        tasks: BENCH_DEFAULT_TASKS,
        seed: 42,
        lease_dir: None,
        ttl_ms: BENCH_DEFAULT_TTL_MS,
        stale_every: BENCH_DEFAULT_STALE_EVERY,
    };
    let mut index = 0usize;
    while index < args.len() {
        let (flag, inline) = split_option(&args[index]);
        match flag {
            "-h" | "--help" => return Ok(BenchAction::Help),
            "--devices" => {
                let value = option_value(flag, inline, args, &mut index)?;
                options.devices = parse_devices(&value)?;
            }
            "--tasks" => {
                let value = option_value(flag, inline, args, &mut index)?;
                options.tasks = parse_u64_flag(flag, &value)?;
                if options.tasks == 0 {
                    return Err(CliError::Usage(
                        "--tasks must be greater than 0".to_string(),
                    ));
                }
            }
            "--seed" => {
                let value = option_value(flag, inline, args, &mut index)?;
                options.seed = parse_u64_flag(flag, &value)?;
            }
            "--lease-dir" => {
                let value = option_value(flag, inline, args, &mut index)?;
                options.lease_dir = Some(PathBuf::from(value));
            }
            "--ttl-ms" => {
                let value = option_value(flag, inline, args, &mut index)?;
                options.ttl_ms = parse_u64_flag(flag, &value)?;
                if options.ttl_ms == 0 {
                    return Err(CliError::Usage(
                        "--ttl-ms must be greater than 0".to_string(),
                    ));
                }
            }
            "--stale-every" => {
                let value = option_value(flag, inline, args, &mut index)?;
                options.stale_every = parse_u64_flag(flag, &value)?;
            }
            other => {
                return Err(CliError::Usage(format!("unknown bench argument {other:?}")));
            }
        }
        index += 1;
    }
    Ok(BenchAction::Run(options))
}

struct TempDirGuard {
    path: PathBuf,
    cleanup: bool,
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if self.cleanup {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn unique_temp_path(prefix: &str, extension: &str) -> PathBuf {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    env::temp_dir().join(format!(
        "{prefix}-{}-{nanos:x}-{seq}.{extension}",
        process::id()
    ))
}

fn epoch_base() -> SystemTime {
    UNIX_EPOCH + Duration::from_millis(EPOCH_BASE_MS)
}

fn json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_string_array(values: &[String]) -> String {
    let joined = values
        .iter()
        .map(|value| json_string(value))
        .collect::<Vec<_>>()
        .join(",");
    format!("[{joined}]")
}

struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    fn new(seed: u64) -> Self {
        let mut state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        if state == 0 {
            state = 0xdead_beef_cafe_babe;
        }
        Self { state }
    }

    fn next_u64(&mut self) -> u64 {
        let mut value = self.state;
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        self.state = value;
        value
    }

    fn below(&mut self, bound: u64) -> u64 {
        if bound == 0 {
            0
        } else {
            self.next_u64() % bound
        }
    }
}

struct PlannedTask {
    serial: String,
    priority: Priority,
    action: &'static str,
    arrival_ms: u64,
}

fn plan_simulation(options: &SimulateOptions) -> Vec<PlannedTask> {
    let mut rng = XorShift64::new(options.seed);
    let device_count = options.devices.len();
    let mut plan = Vec::with_capacity(
        usize::try_from(options.tasks)
            .unwrap_or(usize::MAX)
            .min(1_000_000),
    );
    for index in 0..options.tasks {
        let serial_index = if index < 12 {
            (index as usize) % device_count
        } else {
            (rng.below(device_count as u64) as usize) % device_count
        };
        let roll = rng.below(100);
        let priority = match roll {
            0..=4 => Priority::EmergencyStop,
            5..=39 => Priority::InteractiveAct,
            40..=69 => Priority::ReadOnlySms,
            _ => Priority::BackgroundHealth,
        };
        let action = match priority {
            Priority::EmergencyStop => "emergency.stop",
            Priority::InteractiveAct => {
                ["interactive.tap", "interactive.swipe", "purchase.approve"][rng.below(3) as usize]
            }
            Priority::ReadOnlySms => ["sms.read", "sms.list"][rng.below(2) as usize],
            Priority::BackgroundHealth => ["health.ping", "battery.poll"][rng.below(2) as usize],
        };
        plan.push(PlannedTask {
            serial: options.devices[serial_index].clone(),
            priority,
            action,
            arrival_ms: index.saturating_mul(2),
        });
    }
    plan
}

struct SimCounters {
    succeeded: u64,
    failed: u64,
    rejected: u64,
    stale_reclaims: u64,
    breaker_rejections: u64,
    unauthorized_rejections: u64,
    half_open_probes: u64,
    unauthorized_latches: u64,
    auth_approvals: u64,
    audit_entries: u64,
    masked_fields: u64,
}

fn action_fields(
    action: &str,
    serial: &str,
    priority: Priority,
    effective_priority: Priority,
    ticket: &agent_android_adb_mux::DispatchTicket,
    extra: Option<(&str, &str)>,
) -> BTreeMap<String, String> {
    let mut fields = BTreeMap::new();
    fields.insert("device_model".to_string(), serial.to_string());
    fields.insert("priority".to_string(), priority.as_str().to_string());
    fields.insert(
        "effective_priority".to_string(),
        effective_priority.as_str().to_string(),
    );
    fields.insert(
        "wait_ms".to_string(),
        ticket.wait_time.as_millis().to_string(),
    );
    fields.insert("aged".to_string(), ticket.was_aged().to_string());
    if let Some((key, value)) = extra {
        fields.insert(key.to_string(), value.to_string());
    }
    if action == "purchase.approve" {
        let task_id = ticket.task_id;
        fields.insert(
            "pin".to_string(),
            format!("{:04}", 1000 + (task_id.saturating_mul(37) % 9000)),
        );
        fields.insert(
            "otp".to_string(),
            format!("{:06}", 100_000 + (task_id.saturating_mul(7919) % 900_000)),
        );
        fields.insert(
            "secret".to_string(),
            format!(
                "card-token-{:08x}",
                task_id.wrapping_mul(2_654_435_761) as u32
            ),
        );
        fields.insert(
            "amount_krw".to_string(),
            (task_id.saturating_mul(1_500) % 120_000 + 10_000).to_string(),
        );
    } else if action == "sms.read" {
        fields.insert(
            "otp_code".to_string(),
            format!(
                "{:06}",
                100_000 + (ticket.task_id.saturating_mul(3571) % 900_000)
            ),
        );
        fields.insert("sender".to_string(), "unknown".to_string());
    }
    fields
}

fn record_sim_audit(
    audit: &AuditLog,
    counters: &mut SimCounters,
    entry: AuditEntry,
) -> Result<(), CliError> {
    let masked = entry
        .fields
        .keys()
        .filter(|key| is_sensitive_field(key))
        .count() as u64;
    audit
        .record(entry)
        .map_err(|err| CliError::Runtime(format!("audit write failed: {err}")))?;
    counters.audit_entries = counters.audit_entries.saturating_add(1);
    counters.masked_fields = counters.masked_fields.saturating_add(masked);
    Ok(())
}

fn run_simulate(options: &SimulateOptions) -> Result<(), CliError> {
    let plan = plan_simulation(options);
    let devices = options.devices.clone();
    let device_index: BTreeMap<String, usize> = devices
        .iter()
        .cloned()
        .enumerate()
        .map(|(index, serial)| (serial, index))
        .collect();
    let failure_device = (devices.len() >= 2).then_some(1usize);
    let auth_device = (devices.len() >= 3).then_some(2usize);
    let failure_quota = options.failure_threshold.max(1);

    let lease_dir = unique_temp_path("adb-mux-sim-leases", "dir");
    fs::create_dir_all(&lease_dir)
        .map_err(|err| CliError::Runtime(format!("create lease dir failed: {err}")))?;
    let _lease_cleanup = TempDirGuard {
        path: lease_dir.clone(),
        cleanup: true,
    };

    let lease_clock = Arc::new(AtomicU64::new(0));
    let lease_clock_handle = Arc::clone(&lease_clock);
    let leases = AdbLeaseManager::new(&lease_dir, Duration::from_millis(options.ttl_ms))
        .with_clock(move || {
            epoch_base() + Duration::from_millis(lease_clock_handle.load(Ordering::SeqCst))
        });

    let audit_path = options
        .audit_path
        .clone()
        .unwrap_or_else(|| unique_temp_path("adb-mux-audit", "jsonl"));
    let audit_clock = Arc::new(AtomicU64::new(0));
    let audit_clock_handle = Arc::clone(&audit_clock);
    let audit = AuditLog::new_with_clock(&audit_path, move || {
        epoch_base() + Duration::from_millis(audit_clock_handle.load(Ordering::SeqCst))
    })
    .map_err(|err| CliError::Runtime(format!("audit open failed: {err}")))?;

    let mut scheduler = DeviceMuxScheduler::new(SchedulerConfig::new(
        Duration::from_millis(options.aging_ms),
        3,
    ));
    let mut breaker = DeviceHealthBreaker::new(BreakerConfig::new(
        options.failure_threshold,
        Duration::from_millis(options.cooldown_ms),
    ));
    let instant_base = Instant::now();

    let mut counters = SimCounters {
        succeeded: 0,
        failed: 0,
        rejected: 0,
        stale_reclaims: 0,
        breaker_rejections: 0,
        unauthorized_rejections: 0,
        half_open_probes: 0,
        unauthorized_latches: 0,
        auth_approvals: 0,
        audit_entries: 0,
        masked_fields: 0,
    };
    let mut device_starts = vec![0u32; devices.len()];
    let mut next_task = 0usize;
    let mut sim_ms = 0u64;
    let mut approved = false;
    let mut stale_armed = false;
    let mut stale_outstanding = false;

    let max_rounds = options.tasks.saturating_mul(40).saturating_add(1_000);
    let mut rounds = 0u64;

    while next_task < plan.len() || scheduler.pending_total() > 0 || scheduler.active_count() > 0 {
        if rounds >= max_rounds {
            return Err(CliError::Runtime(format!(
                "simulation exceeded {max_rounds} rounds"
            )));
        }
        lease_clock.fetch_max(sim_ms, Ordering::SeqCst);
        audit_clock.store(sim_ms, Ordering::SeqCst);
        let now = instant_base + Duration::from_millis(sim_ms);

        while next_task < plan.len() && plan[next_task].arrival_ms <= sim_ms {
            let task = &plan[next_task];
            scheduler.submit_at(
                task.serial.clone(),
                task.priority,
                task.action,
                instant_base + Duration::from_millis(task.arrival_ms),
            );
            next_task += 1;
        }

        if let Some(auth_index) = auth_device {
            if !approved
                && sim_ms >= SIM_AUTH_APPROVE_MS
                && breaker.requires_usb_debug_auth(&devices[auth_index])
            {
                let serial = devices[auth_index].clone();
                if breaker.approve_usb_debug_auth(&serial, now) {
                    approved = true;
                    counters.auth_approvals = counters.auth_approvals.saturating_add(1);
                    let mut fields = BTreeMap::new();
                    fields.insert("device_model".to_string(), serial.clone());
                    fields.insert("manual_approval".to_string(), "true".to_string());
                    record_sim_audit(
                        &audit,
                        &mut counters,
                        AuditEntry::new(
                            serial,
                            "usb_debug_auth.approve",
                            Duration::ZERO,
                            AuditResult::Success,
                        )
                        .with_fields(fields),
                    )?;
                }
            }
        }

        if !stale_armed
            && !stale_outstanding
            && sim_ms >= SIM_STALE_ARM_MS
            && (next_task < plan.len() || scheduler.pending_total() > 0)
        {
            let target = &devices[0];
            match leases.acquire(target) {
                Ok(lease) => {
                    // Simulate a crashed owner: never release this lease and
                    // advance the lease clock past its TTL.
                    drop(lease);
                    lease_clock.fetch_add(options.ttl_ms.saturating_add(1), Ordering::SeqCst);
                    stale_outstanding = true;
                    stale_armed = true;
                }
                Err(LeaseError::Busy { .. }) => {}
                Err(err) => {
                    return Err(CliError::Runtime(format!(
                        "failed to arm stale lease: {err}"
                    )));
                }
            }
        }

        let tickets = scheduler.dispatch_ready_at(now);
        if tickets.is_empty() {
            if next_task < plan.len() {
                let next_arrival = plan[next_task].arrival_ms;
                let advance = next_arrival.saturating_sub(sim_ms).clamp(1, SIM_ROUND_MS);
                sim_ms = sim_ms.saturating_add(advance);
            } else if scheduler.pending_total() > 0 {
                sim_ms = sim_ms.saturating_add(SIM_ROUND_MS);
            } else {
                break;
            }
            rounds = rounds.saturating_add(1);
            continue;
        }

        for ticket in tickets {
            let index = device_index.get(&ticket.serial).copied().ok_or_else(|| {
                CliError::Runtime(format!("unknown serial in ticket: {:?}", ticket.serial))
            })?;

            let permit = match breaker.allow_request(&ticket.serial, now) {
                Ok(permit) => permit,
                Err(rejection) => {
                    counters.rejected = counters.rejected.saturating_add(1);
                    counters.breaker_rejections = counters.breaker_rejections.saturating_add(1);
                    if rejection.requires_usb_debug_auth() {
                        counters.unauthorized_rejections =
                            counters.unauthorized_rejections.saturating_add(1);
                    }
                    let fields = action_fields(
                        &ticket.action,
                        &ticket.serial,
                        ticket.priority,
                        ticket.effective_priority,
                        &ticket,
                        Some(("rejection", &rejection.to_string())),
                    );
                    record_sim_audit(
                        &audit,
                        &mut counters,
                        AuditEntry::new(
                            ticket.serial.clone(),
                            ticket.action.clone(),
                            Duration::ZERO,
                            AuditResult::Rejected,
                        )
                        .with_detail(rejection.to_string())
                        .with_fields(fields),
                    )?;
                    scheduler
                        .complete(&ticket.serial, ticket.task_id)
                        .map_err(|err| CliError::Runtime(format!("complete failed: {err}")))?;
                    continue;
                }
            };
            if permit.is_probe {
                counters.half_open_probes = counters.half_open_probes.saturating_add(1);
            }

            let stale_pending_for_ticket = stale_outstanding
                && index == 0
                && matches!(leases.inspect(&ticket.serial), Ok(Some(_)));
            let lease = match leases.acquire(&ticket.serial) {
                Ok(lease) => lease,
                Err(LeaseError::Busy { .. }) => {
                    counters.failed = counters.failed.saturating_add(1);
                    breaker.record_failure(&ticket.serial, DeviceFailure::AdbTimeout, now);
                    let fields = action_fields(
                        &ticket.action,
                        &ticket.serial,
                        ticket.priority,
                        ticket.effective_priority,
                        &ticket,
                        Some(("failure_kind", "LEASE_BUSY")),
                    );
                    record_sim_audit(
                        &audit,
                        &mut counters,
                        AuditEntry::new(
                            ticket.serial.clone(),
                            ticket.action.clone(),
                            Duration::ZERO,
                            AuditResult::Failure,
                        )
                        .with_detail("lease busy".to_string())
                        .with_fields(fields),
                    )?;
                    scheduler
                        .complete(&ticket.serial, ticket.task_id)
                        .map_err(|err| CliError::Runtime(format!("complete failed: {err}")))?;
                    continue;
                }
                Err(err) => {
                    return Err(CliError::Runtime(format!("lease acquire failed: {err}")));
                }
            };
            if stale_pending_for_ticket {
                counters.stale_reclaims = counters.stale_reclaims.saturating_add(1);
                stale_outstanding = false;
            }

            let start_number = device_starts[index];
            device_starts[index] = device_starts[index].saturating_add(1);
            let injected_failure = if failure_device == Some(index) && start_number < failure_quota
            {
                Some(match start_number % 3 {
                    0 => DeviceFailure::DeviceOffline,
                    1 => DeviceFailure::AdbTimeout,
                    _ => DeviceFailure::UsbDisconnect,
                })
            } else if auth_device == Some(index) && start_number == 0 {
                Some(DeviceFailure::Unauthorized)
            } else {
                None
            };

            let duration_ms = 5 + (ticket.task_id % 16);
            let (result, detail, outcome_field) = if let Some(failure) = injected_failure {
                breaker.record_failure(&ticket.serial, failure, now);
                counters.failed = counters.failed.saturating_add(1);
                if failure == DeviceFailure::Unauthorized {
                    counters.unauthorized_latches = counters.unauthorized_latches.saturating_add(1);
                }
                (
                    AuditResult::Failure,
                    Some(failure.as_str().to_string()),
                    Some(("failure_kind", failure.as_str())),
                )
            } else {
                breaker.record_success(&ticket.serial, now);
                counters.succeeded = counters.succeeded.saturating_add(1);
                (AuditResult::Success, None, None)
            };

            match lease.release() {
                Ok(true) => {}
                Ok(false) => {
                    return Err(CliError::Runtime(format!(
                        "lease for {:?} vanished before release",
                        ticket.serial
                    )));
                }
                Err(err) => {
                    return Err(CliError::Runtime(format!("lease release failed: {err}")));
                }
            }

            let fields = action_fields(
                &ticket.action,
                &ticket.serial,
                ticket.priority,
                ticket.effective_priority,
                &ticket,
                outcome_field,
            );
            let mut entry = AuditEntry::new(
                ticket.serial.clone(),
                ticket.action.clone(),
                Duration::from_millis(duration_ms),
                result,
            )
            .with_fields(fields);
            if let Some(detail) = detail {
                entry = entry.with_detail(detail);
            }
            record_sim_audit(&audit, &mut counters, entry)?;
            scheduler
                .complete(&ticket.serial, ticket.task_id)
                .map_err(|err| CliError::Runtime(format!("complete failed: {err}")))?;
        }
        sim_ms = sim_ms.saturating_add(SIM_ROUND_MS);
        rounds = rounds.saturating_add(1);
    }

    if stale_outstanding {
        lease_clock.fetch_max(sim_ms, Ordering::SeqCst);
        if leases
            .reclaim_stale(&devices[0])
            .map_err(|err| CliError::Runtime(format!("stale reclaim failed: {err}")))?
            .is_some()
        {
            counters.stale_reclaims = counters.stale_reclaims.saturating_add(1);
        }
    }

    let stats = scheduler.stats();
    let requires_auth_at_end = devices
        .iter()
        .filter(|serial| breaker.requires_usb_debug_auth(serial))
        .count();
    let max_wait_ms = stats.max_wait.as_millis().min(u128::from(u64::MAX)) as u64;
    let audit_path_display = audit_path.to_string_lossy().to_string();

    println!(
        concat!(
            "{{\"mode\":\"simulate\",",
            "\"devices\":{},",
            "\"tasks_submitted\":{},",
            "\"tasks_dispatched\":{},",
            "\"tasks_completed\":{},",
            "\"tasks_succeeded\":{},",
            "\"tasks_failed\":{},",
            "\"tasks_rejected\":{},",
            "\"dispatches_by_priority\":{{\"EMERGENCY_STOP\":{},\"INTERACTIVE_ACT\":{},\"READ_ONLY_SMS\":{},\"BACKGROUND_HEALTH\":{}}},",
            "\"aged_dispatches\":{},",
            "\"max_wait_ms\":{},",
            "\"stale_reclaims\":{},",
            "\"breaker\":{{\"isolations\":{},\"rejections\":{},\"unauthorized_rejections\":{},\"half_open_probes\":{},\"unauthorized_latches\":{},\"auth_approvals\":{},\"requires_usb_debug_auth_at_end\":{}}},",
            "\"audit_entries\":{},",
            "\"masked_fields\":{},",
            "\"audit_log\":{}",
            "}}"
        ),
        json_string_array(&devices),
        stats.submitted,
        stats.dispatched,
        stats.completed,
        counters.succeeded,
        counters.failed,
        counters.rejected,
        stats.dispatched_by_priority[0],
        stats.dispatched_by_priority[1],
        stats.dispatched_by_priority[2],
        stats.dispatched_by_priority[3],
        stats.aged_dispatches,
        max_wait_ms,
        counters.stale_reclaims,
        breaker.total_isolations(),
        counters.breaker_rejections,
        counters.unauthorized_rejections,
        counters.half_open_probes,
        counters.unauthorized_latches,
        counters.auth_approvals,
        requires_auth_at_end,
        counters.audit_entries,
        counters.masked_fields,
        json_string(&audit_path_display)
    );
    Ok(())
}

fn run_bench(options: &BenchOptions) -> Result<(), CliError> {
    let lease_dir = match &options.lease_dir {
        Some(dir) => {
            fs::create_dir_all(dir)
                .map_err(|err| CliError::Runtime(format!("create lease dir failed: {err}")))?;
            dir.clone()
        }
        None => {
            let dir = unique_temp_path("adb-mux-bench-leases", "dir");
            fs::create_dir_all(&dir)
                .map_err(|err| CliError::Runtime(format!("create lease dir failed: {err}")))?;
            dir
        }
    };
    let cleanup = options.lease_dir.is_none();
    let _lease_cleanup = TempDirGuard {
        path: lease_dir.clone(),
        cleanup,
    };

    let mut scheduler = DeviceMuxScheduler::new(SchedulerConfig::new(Duration::from_secs(3600), 3));
    let submit_now = Instant::now();
    let devices = &options.devices;
    let device_count = devices.len();
    let mut rng = XorShift64::new(options.seed);
    for index in 0..options.tasks {
        let serial = devices[(index as usize) % device_count].clone();
        let priority = Priority::ALL[(index as usize) % 4];
        let action = match priority {
            Priority::EmergencyStop => "emergency.stop",
            Priority::InteractiveAct => {
                if rng.below(3) == 0 {
                    "purchase.approve"
                } else {
                    "interactive.tap"
                }
            }
            Priority::ReadOnlySms => ["sms.read", "sms.list"][rng.below(2) as usize],
            Priority::BackgroundHealth => ["health.ping", "battery.poll"][rng.below(2) as usize],
        };
        scheduler.submit_at(serial, priority, action, submit_now);
    }

    let lease_clock = Arc::new(AtomicU64::new(0));
    let lease_clock_handle = Arc::clone(&lease_clock);
    let leases = AdbLeaseManager::new(&lease_dir, Duration::from_millis(options.ttl_ms))
        .with_clock(move || {
            epoch_base() + Duration::from_millis(lease_clock_handle.load(Ordering::SeqCst))
        });
    let device_index: BTreeMap<&str, usize> = devices
        .iter()
        .enumerate()
        .map(|(index, serial)| (serial.as_str(), index))
        .collect();

    let mut stale_pending = vec![false; device_count];
    let mut stale_leased = 0u64;
    let mut leases_released = 0u64;
    let mut stale_reclaims = 0u64;
    let mut completed = 0u64;
    let mut dispatches_by_priority = [0u64; 4];
    let mut aged_dispatches = 0u64;
    let mut max_wait_ms = 0u64;
    let mut rounds = 0u64;

    let start = Instant::now();
    while completed < options.tasks {
        rounds = rounds.saturating_add(1);
        if rounds > options.tasks.saturating_mul(4).saturating_add(1000) {
            return Err(CliError::Runtime(
                "benchmark scheduler stalled without making progress".to_string(),
            ));
        }
        let tickets = scheduler.dispatch_ready();
        if tickets.is_empty() {
            return Err(CliError::Runtime(
                "benchmark scheduler returned no tickets while tasks remain".to_string(),
            ));
        }
        for ticket in tickets {
            let index = *device_index.get(ticket.serial.as_str()).ok_or_else(|| {
                CliError::Runtime(format!("unknown serial in ticket: {:?}", ticket.serial))
            })?;
            let expected_stale = stale_pending[index];
            if expected_stale {
                match leases.inspect(&ticket.serial) {
                    Ok(Some(info)) => {
                        let now_ms = leases.now_ms();
                        if !info.is_expired_at(now_ms) {
                            return Err(CliError::Runtime(format!(
                                "leaked lease for {:?} is not expired",
                                ticket.serial
                            )));
                        }
                    }
                    Ok(None) => {
                        stale_pending[index] = false;
                    }
                    Err(err) => {
                        return Err(CliError::Runtime(format!("lease inspect failed: {err}")));
                    }
                }
            }
            let lease = match leases.acquire(&ticket.serial) {
                Ok(lease) => lease,
                Err(LeaseError::Busy { .. }) => {
                    return Err(CliError::Runtime(format!(
                        "unexpected busy lease during benchmark for {:?}",
                        ticket.serial
                    )));
                }
                Err(err) => {
                    return Err(CliError::Runtime(format!("lease acquire failed: {err}")));
                }
            };
            if expected_stale && stale_pending[index] {
                stale_reclaims = stale_reclaims.saturating_add(1);
                stale_pending[index] = false;
            }

            let ordinal = completed.saturating_add(1);
            let should_leak =
                options.stale_every > 0 && ordinal.is_multiple_of(options.stale_every);
            if should_leak {
                stale_leased = stale_leased.saturating_add(1);
                stale_pending[index] = true;
                lease_clock.fetch_add(options.ttl_ms.saturating_add(1), Ordering::SeqCst);
                drop(lease);
            } else {
                match lease.release() {
                    Ok(true) => {
                        leases_released = leases_released.saturating_add(1);
                    }
                    Ok(false) => {
                        return Err(CliError::Runtime(format!(
                            "lease for {:?} vanished before release",
                            ticket.serial
                        )));
                    }
                    Err(err) => {
                        return Err(CliError::Runtime(format!("lease release failed: {err}")));
                    }
                }
            }

            scheduler
                .complete_ticket(&ticket)
                .map_err(|err| CliError::Runtime(format!("complete failed: {err}")))?;
            dispatches_by_priority[ticket.priority.rank() as usize] =
                dispatches_by_priority[ticket.priority.rank() as usize].saturating_add(1);
            if ticket.was_aged() {
                aged_dispatches = aged_dispatches.saturating_add(1);
            }
            max_wait_ms =
                max_wait_ms.max(ticket.wait_time.as_millis().min(u128::from(u64::MAX)) as u64);
            completed = completed.saturating_add(1);
        }
    }

    for index in 0..device_count {
        if stale_pending[index] {
            match leases.reclaim_stale(&devices[index]) {
                Ok(Some(_)) => {
                    stale_reclaims = stale_reclaims.saturating_add(1);
                    stale_pending[index] = false;
                }
                Ok(None) => {
                    return Err(CliError::Runtime(format!(
                        "expected stale lease for {:?} to be reclaimable",
                        devices[index]
                    )));
                }
                Err(err) => {
                    return Err(CliError::Runtime(format!(
                        "final stale reclaim failed: {err}"
                    )));
                }
            }
        }
    }
    let elapsed = start.elapsed();
    let stale_pending_at_end = stale_pending.iter().filter(|pending| **pending).count();
    if leases_released.saturating_add(stale_leased) != completed {
        return Err(CliError::Runtime(format!(
            "lease accounting mismatch: released={leases_released} leaked={stale_leased} completed={completed}"
        )));
    }
    if stale_reclaims != stale_leased {
        return Err(CliError::Runtime(format!(
            "stale reclaim mismatch: reclaimed={stale_reclaims} leaked={stale_leased}"
        )));
    }
    if stale_pending_at_end != 0 {
        return Err(CliError::Runtime(
            "stale leases remained pending after final reclaim".to_string(),
        ));
    }

    let elapsed_us = elapsed.as_micros().min(u128::from(u64::MAX)) as u64;
    let elapsed_ms = elapsed.as_millis().min(u128::from(u64::MAX)) as u64;
    let tasks_per_sec = options.tasks as f64 / elapsed.as_secs_f64().max(1e-9);
    println!(
        concat!(
            "{{\"mode\":\"bench\",",
            "\"tasks\":{},",
            "\"completed\":{},",
            "\"devices\":{},",
            "\"elapsed_ms\":{},",
            "\"elapsed_us\":{},",
            "\"tasks_per_sec\":{:.2},",
            "\"dispatches\":{},",
            "\"dispatches_by_priority\":{{\"EMERGENCY_STOP\":{},\"INTERACTIVE_ACT\":{},\"READ_ONLY_SMS\":{},\"BACKGROUND_HEALTH\":{}}},",
            "\"aged_dispatches\":{},",
            "\"max_wait_ms\":{},",
            "\"leases_acquired\":{},",
            "\"leases_released\":{},",
            "\"stale_leases_leaked\":{},",
            "\"stale_reclaims\":{},",
            "\"stale_pending_at_end\":{},",
            "\"rounds\":{},",
            "\"errors\":0",
            "}}"
        ),
        options.tasks,
        completed,
        json_string_array(devices),
        elapsed_ms,
        elapsed_us,
        tasks_per_sec,
        completed,
        dispatches_by_priority[0],
        dispatches_by_priority[1],
        dispatches_by_priority[2],
        dispatches_by_priority[3],
        aged_dispatches,
        max_wait_ms,
        completed,
        leases_released,
        stale_leased,
        stale_reclaims,
        stale_pending_at_end,
        rounds
    );
    Ok(())
}
