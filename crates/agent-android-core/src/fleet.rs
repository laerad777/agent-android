//! Bounded-concurrency multi-device parallel fleet orchestrator (`status` / `qa` / `flow`)
//! with aggregate JSON & JUnit XML reporting.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::driver::{DeviceDriver, DriverRegistry};
use crate::error::CoreResult;
use crate::flow::{JunitFailure, JunitSuite, JunitTestCase, render_junit_xml};

/// Configuration for running an operation across a fleet of Android devices in parallel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetConfig {
    pub serials: Vec<String>,
    pub max_concurrency: usize,
    pub fail_fast: bool,
}

impl Default for FleetConfig {
    fn default() -> Self {
        Self {
            serials: Vec::new(),
            max_concurrency: 4,
            fail_fast: false,
        }
    }
}

/// Per-device execution outcome inside a [`FleetReport`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FleetDeviceOutcome {
    pub serial: String,
    pub ok: bool,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Aggregate multi-device execution summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FleetReport {
    pub ok: bool,
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub duration_ms: u64,
    pub devices: Vec<FleetDeviceOutcome>,
}

async fn run_fleet_items<T, F, Fut>(
    items: Vec<(String, CoreResult<T>)>,
    max_concurrency: usize,
    fail_fast: bool,
    f: F,
) -> FleetReport
where
    T: Send + 'static,
    F: Fn(T) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = CoreResult<Value>> + Send + 'static,
{
    let fleet_started = Instant::now();
    if items.is_empty() {
        return FleetReport {
            ok: true,
            total: 0,
            passed: 0,
            failed: 0,
            duration_ms: 0,
            devices: Vec::new(),
        };
    }

    let total = items.len();
    let serials: Vec<String> = items.iter().map(|(s, _)| s.clone()).collect();
    let concurrency = max_concurrency.max(1);
    let sem = Arc::new(Semaphore::new(concurrency));
    let aborted = Arc::new(AtomicBool::new(false));
    let runner = Arc::new(f);

    let mut join_set: JoinSet<(usize, FleetDeviceOutcome)> = JoinSet::new();

    for (idx, (serial_owned, item_res)) in items.into_iter().enumerate() {
        let sem = Arc::clone(&sem);
        let aborted = Arc::clone(&aborted);
        let runner = Arc::clone(&runner);

        join_set.spawn(async move {
            if aborted.load(Ordering::Acquire) {
                return (
                    idx,
                    FleetDeviceOutcome {
                        serial: serial_owned,
                        ok: false,
                        duration_ms: 0,
                        result: None,
                        error: Some("Aborted due to fail_fast on peer device.".into()),
                    },
                );
            }

            let Ok(_permit) = sem.acquire_owned().await else {
                return (
                    idx,
                    FleetDeviceOutcome {
                        serial: serial_owned,
                        ok: false,
                        duration_ms: 0,
                        result: None,
                        error: Some("Fleet semaphore closed unexpectedly.".into()),
                    },
                );
            };

            if aborted.load(Ordering::Acquire) {
                return (
                    idx,
                    FleetDeviceOutcome {
                        serial: serial_owned,
                        ok: false,
                        duration_ms: 0,
                        result: None,
                        error: Some("Aborted due to fail_fast on peer device.".into()),
                    },
                );
            }

            let dev_started = Instant::now();
            let res = match item_res {
                Ok(item) => runner(item).await,
                Err(err) => Err(err),
            };
            let duration_ms = dev_started.elapsed().as_millis() as u64;
            let outcome = match res {
                Ok(val) => FleetDeviceOutcome {
                    serial: serial_owned,
                    ok: true,
                    duration_ms,
                    result: Some(val),
                    error: None,
                },
                Err(err) => FleetDeviceOutcome {
                    serial: serial_owned,
                    ok: false,
                    duration_ms,
                    result: None,
                    error: Some(format!("{}: {err}", err.code())),
                },
            };
            (idx, outcome)
        });
    }

    let mut slots: Vec<Option<FleetDeviceOutcome>> = vec![None; total];
    while let Some(joined) = join_set.join_next().await {
        if let Ok((idx, outcome)) = joined {
            let failed = !outcome.ok;
            slots[idx] = Some(outcome);
            if failed && fail_fast {
                aborted.store(true, Ordering::SeqCst);
                join_set.abort_all();
            }
        }
    }

    let devices: Vec<FleetDeviceOutcome> = slots
        .into_iter()
        .enumerate()
        .map(|(idx, slot)| {
            slot.unwrap_or_else(|| FleetDeviceOutcome {
                serial: serials[idx].clone(),
                ok: false,
                duration_ms: 0,
                result: None,
                error: Some("Aborted due to fail_fast on peer device.".into()),
            })
        })
        .collect();

    let passed = devices.iter().filter(|d| d.ok).count();
    let failed = total.saturating_sub(passed);
    FleetReport {
        ok: failed == 0,
        total,
        passed,
        failed,
        duration_ms: fleet_started.elapsed().as_millis() as u64,
        devices,
    }
}

/// Execute `f(serial)` concurrently across `cfg.serials` with concurrency bounded by
/// `cfg.max_concurrency` (`tokio::sync::Semaphore` + `tokio::task::JoinSet`).
///
/// Preserves the input `cfg.serials` ordering in `FleetReport.devices`. When `cfg.fail_fast`
/// is `true`, the first device failure triggers cancellation/skipping of remaining devices.
pub async fn run_fleet_parallel<F, Fut>(cfg: FleetConfig, f: F) -> FleetReport
where
    F: Fn(String) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = CoreResult<Value>> + Send + 'static,
{
    let items: Vec<(String, CoreResult<String>)> = cfg
        .serials
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|s| (s.clone(), Ok(s)))
        .collect();
    run_fleet_items(items, cfg.max_concurrency, cfg.fail_fast, f).await
}

/// Execute `f(driver)` concurrently across drivers resolved from `registry`.
///
/// When `cfg.serials` is non-empty, each serial is resolved via [`DriverRegistry::resolve`]
/// (unresolved serials fail closed with `DEVICE_NOT_FOUND` / `MULTIPLE_DEVICES` inside their
/// `FleetDeviceOutcome`). When `cfg.serials` is empty, dispatches across every driver currently
/// registered in `registry.list()`.
pub async fn run_fleet_with_registry<F, Fut>(
    registry: &DriverRegistry,
    cfg: FleetConfig,
    f: F,
) -> FleetReport
where
    F: Fn(Arc<dyn DeviceDriver>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = CoreResult<Value>> + Send + 'static,
{
    let serials: Vec<String> = cfg
        .serials
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let items: Vec<(String, CoreResult<Arc<dyn DeviceDriver>>)> = if serials.is_empty() {
        registry
            .list()
            .iter()
            .map(|drv| {
                let label = drv
                    .serial()
                    .map(ToString::to_string)
                    .unwrap_or_else(|| drv.platform().as_str().to_string());
                (label, Ok(Arc::clone(drv)))
            })
            .collect()
    } else {
        serials
            .into_iter()
            .map(|s| {
                let res = registry.resolve(Some(&s));
                (s, res)
            })
            .collect()
    };
    run_fleet_items(items, cfg.max_concurrency, cfg.fail_fast, f).await
}

/// Convert a [`FleetReport`] into a [`JunitSuite`] (one test case per device serial).
pub fn fleet_report_to_junit(report: &FleetReport, suite_name: &str) -> JunitSuite {
    let cases = report
        .devices
        .iter()
        .map(|d| JunitTestCase {
            name: d.serial.clone(),
            classname: suite_name.to_string(),
            time_secs: d.duration_ms as f64 / 1000.0,
            failure: d.error.as_ref().map(|err| JunitFailure {
                message: err.clone(),
                failure_type: "FleetDeviceError".into(),
                details: None,
            }),
            skipped: None,
            system_out: d.result.as_ref().map(|v| v.to_string()),
        })
        .collect();
    JunitSuite::from_cases(suite_name, cases)
}

/// Render a [`FleetReport`] directly as a JUnit XML document string.
pub fn fleet_report_to_junit_xml(report: &FleetReport, suite_name: &str) -> String {
    let suite = fleet_report_to_junit(report, suite_name);
    render_junit_xml(&suite)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::CoreError;
    use serde_json::json;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    #[tokio::test]
    async fn run_fleet_parallel_bounds_concurrency_and_preserves_order() {
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));

        let active_c = Arc::clone(&active);
        let peak_c = Arc::clone(&peak);

        let cfg = FleetConfig {
            serials: vec![
                "emu-1".into(),
                "emu-2".into(),
                "emu-3".into(),
                "emu-4".into(),
                "emu-5".into(),
            ],
            max_concurrency: 2,
            fail_fast: false,
        };

        let report = run_fleet_parallel(cfg, move |serial| {
            let active = Arc::clone(&active_c);
            let peak = Arc::clone(&peak_c);
            async move {
                let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(cur, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(15)).await;
                active.fetch_sub(1, Ordering::SeqCst);
                if serial == "emu-3" {
                    Err(CoreError::coded("DEVICE_OFFLINE", "emu-3 offline"))
                } else {
                    Ok(json!({ "serial": serial, "status": "ready" }))
                }
            }
        })
        .await;

        assert!(!report.ok);
        assert_eq!(report.total, 5);
        assert_eq!(report.passed, 4);
        assert_eq!(report.failed, 1);
        assert!(
            peak.load(Ordering::SeqCst) <= 2,
            "peak concurrency {} exceeded max_concurrency=2",
            peak.load(Ordering::SeqCst)
        );
        let order: Vec<&str> = report.devices.iter().map(|d| d.serial.as_str()).collect();
        assert_eq!(order, vec!["emu-1", "emu-2", "emu-3", "emu-4", "emu-5"]);
        assert!(!report.devices[2].ok);
        assert!(
            report.devices[2]
                .error
                .as_deref()
                .unwrap()
                .contains("DEVICE_OFFLINE")
        );

        let xml = fleet_report_to_junit_xml(&report, "fleet-smoke");
        assert!(xml.contains("tests=\"5\" failures=\"1\""));
        assert!(xml.contains("emu-3"));
    }

    #[tokio::test]
    async fn run_fleet_parallel_fail_fast_aborts_remaining_devices() {
        let cfg = FleetConfig {
            serials: vec!["dev-fail".into(), "dev-slow-1".into(), "dev-slow-2".into()],
            max_concurrency: 1,
            fail_fast: true,
        };

        let report = run_fleet_parallel(cfg, |serial| async move {
            if serial == "dev-fail" {
                return Err(CoreError::coded("CONTROL_DISABLED", "read-only"));
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            Ok(json!({ "serial": serial }))
        })
        .await;

        assert!(!report.ok);
        assert_eq!(report.total, 3);
        assert_eq!(report.passed, 0);
        assert_eq!(report.failed, 3);
    }

    #[tokio::test]
    async fn run_fleet_with_registry_dispatches_android_drivers_and_handles_missing_serial() {
        use crate::backend::MockAndroidBackend;
        use crate::driver::AndroidDriver;
        use crate::service::AndroidClient;

        let tmp1 = tempfile::tempdir().unwrap();
        let tmp2 = tempfile::tempdir().unwrap();
        let c1 = Arc::new(AndroidClient::with_backend(
            Arc::new(MockAndroidBackend::new()),
            Some("R58M-DEV-1".into()),
            false,
            false,
            false,
            None,
            tmp1.path().to_path_buf(),
        ));
        let c2 = Arc::new(AndroidClient::with_backend(
            Arc::new(MockAndroidBackend::new()),
            Some("emulator-5554".into()),
            false,
            false,
            false,
            None,
            tmp2.path().to_path_buf(),
        ));

        let mut registry = DriverRegistry::new();
        registry.register(Arc::new(AndroidDriver::new(c1))).unwrap();
        registry.register(Arc::new(AndroidDriver::new(c2))).unwrap();

        // 1. Empty serials auto-dispatches across all registered drivers.
        let report_all = run_fleet_with_registry(
            &registry,
            FleetConfig {
                serials: Vec::new(),
                max_concurrency: 2,
                fail_fast: false,
            },
            |driver| async move { driver.status().await },
        )
        .await;
        assert!(report_all.ok, "unexpected fleet failure: {report_all:?}");
        assert_eq!(report_all.total, 2);
        assert_eq!(report_all.passed, 2);

        // 2. Explicit serials include missing serial -> fails closed with DEVICE_NOT_FOUND.
        let report_subset = run_fleet_with_registry(
            &registry,
            FleetConfig {
                serials: vec!["emulator-5554".into(), "missing-serial".into()],
                max_concurrency: 2,
                fail_fast: false,
            },
            |driver| async move {
                let obs = driver.observe(&json!({"elements_mode": "ax"})).await?;
                Ok(obs.payload)
            },
        )
        .await;
        assert!(!report_subset.ok);
        assert_eq!(report_subset.total, 2);
        assert_eq!(report_subset.passed, 1);
        assert_eq!(report_subset.failed, 1);
        assert!(report_subset.devices[0].ok);
        assert!(
            report_subset.devices[1]
                .error
                .as_deref()
                .is_some_and(|e| e.contains("DEVICE_NOT_FOUND"))
        );
    }
}
