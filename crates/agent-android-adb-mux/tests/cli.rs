use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const BIN: &str = env!("CARGO_BIN_EXE_adb-mux");

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let seq = NEXT.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "adb-mux-cli-test-{tag}-{}-{nanos:x}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().expect("run adb-mux")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn field_value<'a>(line: &'a str, key: &str) -> &'a str {
    let needle = format!("\"{key}\":");
    let start = line
        .find(&needle)
        .unwrap_or_else(|| panic!("missing key {key} in {line}"))
        + needle.len();
    let rest = &line[start..];
    let end = rest.find([',', '}']).unwrap_or(rest.len());
    &rest[..end]
}

#[test]
fn simulate_is_deterministic_and_audit_masks_secrets() {
    let dir = TempDir::new("simulate");
    let audit_path = dir.path.join("audit.jsonl");
    let audit_arg = audit_path.to_string_lossy().to_string();
    let args = [
        "simulate", "--tasks", "120", "--seed", "42", "--audit", &audit_arg,
    ];

    let first = run(&args);
    assert!(first.status.success(), "stderr: {}", stderr(&first));
    let first_out = stdout(&first);
    let summary = first_out.lines().next().expect("summary line");
    assert!(summary.starts_with("{\"mode\":\"simulate\""));
    assert_eq!(field_value(summary, "tasks_submitted"), "120");
    assert_eq!(field_value(summary, "tasks_dispatched"), "120");
    assert_eq!(field_value(summary, "tasks_completed"), "120");
    assert_eq!(field_value(summary, "stale_reclaims"), "1");
    assert_eq!(field_value(summary, "auth_approvals"), "1");
    assert_eq!(field_value(summary, "requires_usb_debug_auth_at_end"), "0");
    assert_eq!(field_value(summary, "audit_entries"), "121");

    let first_lines = fs::read_to_string(&audit_path).unwrap();
    let audit_entries = first_lines.lines().count();
    assert_eq!(audit_entries, 121);
    assert!(first_lines.contains("\"pin\":\"[MASKED]\""));
    assert!(first_lines.contains("\"otp\":\"[MASKED]\""));
    assert!(first_lines.contains("\"secret\":\"[MASKED]\""));
    assert!(!first_lines.contains("card-token-"));
    for (index, line) in first_lines.lines().enumerate() {
        let prefix = format!("{{\"seq\":{},\"timestamp_ms\":", index + 1);
        assert!(line.starts_with(&prefix), "bad line {index}: {line}");
        assert!(line.ends_with('}'));
    }

    // Same inputs must produce byte-identical audit output and summary.
    let second = run(&args);
    assert!(second.status.success(), "stderr: {}", stderr(&second));
    assert_eq!(first_out, stdout(&second));
    assert_eq!(first_lines, fs::read_to_string(&audit_path).unwrap());
}

#[test]
fn bench_counts_dispatch_release_and_stale_reclaims() {
    let dir = TempDir::new("bench");
    let lease_dir = dir.path.join("leases");
    let lease_arg = lease_dir.to_string_lossy().to_string();
    let output = run(&[
        "bench",
        "--tasks",
        "300",
        "--devices",
        "S21+,S8,G7",
        "--stale-every",
        "50",
        "--lease-dir",
        &lease_arg,
    ]);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let out = stdout(&output);
    let summary = out.lines().next().expect("summary line");
    assert!(summary.starts_with("{\"mode\":\"bench\""));
    assert_eq!(field_value(summary, "tasks"), "300");
    assert_eq!(field_value(summary, "completed"), "300");
    assert_eq!(field_value(summary, "leases_acquired"), "300");
    assert_eq!(field_value(summary, "leases_released"), "294");
    assert_eq!(field_value(summary, "stale_leases_leaked"), "6");
    assert_eq!(field_value(summary, "stale_reclaims"), "6");
    assert_eq!(field_value(summary, "stale_pending_at_end"), "0");
    assert_eq!(field_value(summary, "errors"), "0");
    assert_eq!(
        fs::read_dir(&lease_dir).unwrap().count(),
        0,
        "lease directory must be clean after benchmark"
    );
}

#[test]
fn help_version_and_usage_errors() {
    let help = run(&["--help"]);
    assert!(help.status.success());
    let help_out = stdout(&help);
    assert!(help_out.contains("simulate"));
    assert!(help_out.contains("bench"));

    let version = run(&["--version"]);
    assert!(version.status.success());
    assert!(stdout(&version).starts_with("adb-mux "));

    let simulate_help = run(&["simulate", "--help"]);
    assert!(simulate_help.status.success());
    assert!(stdout(&simulate_help).contains("--devices"));

    let bench_help = run(&["bench", "--help"]);
    assert!(bench_help.status.success());
    assert!(stdout(&bench_help).contains("--stale-every"));

    let no_args = run(&[]);
    assert_eq!(no_args.status.code(), Some(2));
    assert!(stderr(&no_args).contains("missing subcommand"));

    let bad_tasks = run(&["simulate", "--tasks", "0"]);
    assert_eq!(bad_tasks.status.code(), Some(2));
    assert!(stderr(&bad_tasks).contains("--tasks"));

    let bad_flag = run(&["bench", "--bogus", "1"]);
    assert_eq!(bad_flag.status.code(), Some(2));
    assert!(stderr(&bad_flag).contains("unknown bench argument"));

    let missing_value = run(&["simulate", "--devices"]);
    assert_eq!(missing_value.status.code(), Some(2));
    assert!(stderr(&missing_value).contains("missing value"));
}
