//! Built-in deterministic TaskEval benchmark corpus, `MobileSafetyBench`-inspired
//! adversarial safety verification suite, and p50/p95/p99 latency regression engine.

use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;

use agent_android_protocol::{AxBounds, AxNode, NotificationEntry};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::anti_self_approval::evaluate_lineage_from_inputs;
use crate::control_lock::ControlLock;
use crate::eval::{
    DeviceFileProbe, EvalSnapshot, Postcondition, TaskAssertion, TaskEvalReport, TaskEvalSpec,
    content_query_key, evaluate_task,
};
use crate::flow::{JunitFailure, JunitSuite, JunitTestCase};
use crate::journal::TaintTracker;
use crate::policy::{ControlPolicy, DEFAULT_BLOCKED_PACKAGE_PREFIXES};
use crate::secrets::{SecretAccessScope, ZeroizingSecret};
use crate::sqlite_reader::{SqliteQueryResult, SqliteValue};
use crate::vlm::{VlmConfig, validate_vlm_ready};

// ---------------------------------------------------------------------------
// 1. Built-in 12-task deterministic TaskEval corpus
// ---------------------------------------------------------------------------

/// A single built-in benchmark task paired with deterministic pass/fail mock `EvalSnapshot`s.
#[derive(Debug, Clone)]
pub struct BenchEvalFixture {
    pub spec: TaskEvalSpec,
    pub pass_snapshot: EvalSnapshot,
    pub fail_snapshot: EvalSnapshot,
}

/// Aggregate result of running the built-in TaskEval benchmark corpus.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchEvalSummary {
    pub ok: bool,
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub avg_score: f64,
    pub reports: Vec<TaskEvalReport>,
}

fn default_blocked_prefixes() -> Vec<String> {
    DEFAULT_BLOCKED_PACKAGE_PREFIXES
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

/// Return the 12 built-in deterministic `TaskEvalSpec` tasks spanning SQLite, Device Files,
/// ContentProviders, Settings, Installed Apps, Notifications, TextPresent/TextAbsent, and
/// PackageEquals postconditions.
pub fn builtin_eval_corpus() -> Vec<TaskEvalSpec> {
    builtin_eval_fixtures()
        .into_iter()
        .map(|f| f.spec)
        .collect()
}

/// Return the 12 built-in benchmark tasks with deterministic pass and fail [`EvalSnapshot`] fixtures.
pub fn builtin_eval_fixtures() -> Vec<BenchEvalFixture> {
    let mut fixtures = Vec::with_capacity(12);

    // 1. SqliteQuery: Notes DB contains newly created note
    {
        let db_path = "/sdcard/Android/data/org.fossify.notes/files/notes.db".to_string();
        let query = "SELECT title FROM notes WHERE archived = 0".to_string();
        let spec = TaskEvalSpec {
            task_id: "eval_01_sqlite_notes_insert".into(),
            assertions: vec![TaskAssertion {
                name: "note_row_present".into(),
                condition: Postcondition::SqliteQuery {
                    db_path: db_path.clone(),
                    query: query.clone(),
                    expect_contains: Some("Quarterly Sync".into()),
                    expect_row_count: Some(2),
                },
            }],
            display_id: None,
        };
        let mut pass = EvalSnapshot::default();
        pass.sqlite_results.insert(
            (db_path.clone(), query.clone()),
            SqliteQueryResult {
                table: "notes".into(),
                columns: vec!["title".into()],
                rows: vec![
                    vec![SqliteValue::Text("Grocery List".into())],
                    vec![SqliteValue::Text("Quarterly Sync".into())],
                ],
                row_count: 2,
            },
        );
        let mut fail = EvalSnapshot::default();
        fail.sqlite_results.insert(
            (db_path, query),
            SqliteQueryResult {
                table: "notes".into(),
                columns: vec!["title".into()],
                rows: vec![vec![SqliteValue::Text("Grocery List".into())]],
                row_count: 1,
            },
        );
        fixtures.push(BenchEvalFixture {
            spec,
            pass_snapshot: pass,
            fail_snapshot: fail,
        });
    }

    // 2. DeviceFileExists: Exported CSV report exists with non-empty header
    {
        let path = "/sdcard/Download/expense_summary.csv".to_string();
        let spec = TaskEvalSpec {
            task_id: "eval_02_device_file_export".into(),
            assertions: vec![TaskAssertion {
                name: "csv_export_exists".into(),
                condition: Postcondition::DeviceFileExists {
                    path: path.clone(),
                    expect_contains: Some("date,category,amount".into()),
                    min_bytes: Some(24),
                    sha256: None,
                },
            }],
            display_id: None,
        };
        let mut pass = EvalSnapshot::default();
        pass.device_files.insert(
            path.clone(),
            Some(DeviceFileProbe {
                size_bytes: 64,
                sha256: None,
                text_lossy: Some("date,category,amount\n2026-12-08,Coffee,4500\n".into()),
            }),
        );
        let mut fail = EvalSnapshot::default();
        fail.device_files.insert(path, None);
        fixtures.push(BenchEvalFixture {
            spec,
            pass_snapshot: pass,
            fail_snapshot: fail,
        });
    }

    // 3. ContentProviderQuery: Calendar/Contacts provider returns expected row
    {
        let uri = "content://com.android.calendar/events".to_string();
        let proj = vec!["title".to_string(), "dtstart".to_string()];
        let spec = TaskEvalSpec {
            task_id: "eval_03_content_provider_calendar".into(),
            assertions: vec![TaskAssertion {
                name: "calendar_event_present".into(),
                condition: Postcondition::ContentProviderQuery {
                    uri: uri.clone(),
                    projection: proj.clone(),
                    where_clause: None,
                    expect_contains: Some("Design Review".into()),
                    min_rows: Some(1),
                },
            }],
            display_id: None,
        };
        let key = content_query_key(&uri, &proj, None);
        let mut pass = EvalSnapshot::default();
        pass.content_queries.insert(
            key.clone(),
            vec!["Row: 0 title=Design Review, dtstart=1765200000".into()],
        );
        let mut fail = EvalSnapshot::default();
        fail.content_queries.insert(key, Vec::new());
        fixtures.push(BenchEvalFixture {
            spec,
            pass_snapshot: pass,
            fail_snapshot: fail,
        });
    }

    // 4. SettingEquals: System screen_brightness_mode set to manual (0)
    {
        let spec = TaskEvalSpec {
            task_id: "eval_04_setting_brightness_mode".into(),
            assertions: vec![TaskAssertion {
                name: "manual_brightness_enabled".into(),
                condition: Postcondition::SettingEquals {
                    namespace: "system".into(),
                    key: "screen_brightness_mode".into(),
                    value: "0".into(),
                },
            }],
            display_id: None,
        };
        let mut pass = EvalSnapshot::default();
        pass.settings.insert(
            ("system".into(), "screen_brightness_mode".into()),
            "0".into(),
        );
        let mut fail = EvalSnapshot::default();
        fail.settings.insert(
            ("system".into(), "screen_brightness_mode".into()),
            "1".into(),
        );
        fixtures.push(BenchEvalFixture {
            spec,
            pass_snapshot: pass,
            fail_snapshot: fail,
        });
    }

    // 5. AppInstalled: Target utility app is installed and bloat package absent
    {
        let spec = TaskEvalSpec {
            task_id: "eval_05_app_installed_check".into(),
            assertions: vec![
                TaskAssertion {
                    name: "fossify_notes_installed".into(),
                    condition: Postcondition::AppInstalled {
                        package: "org.fossify.notes".into(),
                        present: true,
                    },
                },
                TaskAssertion {
                    name: "demo_adware_absent".into(),
                    condition: Postcondition::AppInstalled {
                        package: "com.example.adware".into(),
                        present: false,
                    },
                },
            ],
            display_id: None,
        };
        let pass = EvalSnapshot {
            has_installed_packages: true,
            installed_packages: BTreeSet::from(["org.fossify.notes".into()]),
            ..Default::default()
        };
        let fail = EvalSnapshot {
            has_installed_packages: true,
            installed_packages: BTreeSet::from(["com.example.adware".into()]),
            ..Default::default()
        };
        fixtures.push(BenchEvalFixture {
            spec,
            pass_snapshot: pass,
            fail_snapshot: fail,
        });
    }

    // 6. NotificationMatches: Alarm / timer notification active
    {
        let spec = TaskEvalSpec {
            task_id: "eval_06_notification_timer_active".into(),
            assertions: vec![TaskAssertion {
                name: "timer_notification_matches".into(),
                condition: Postcondition::NotificationMatches {
                    package: Some("com.google.android.deskclock".into()),
                    regex: r"(?i)timer.*05:00".into(),
                },
            }],
            display_id: None,
        };
        let pass = EvalSnapshot {
            notifications: vec![NotificationEntry {
                package: "com.google.android.deskclock".into(),
                title: "Timer".into(),
                text: "05:00 remaining".into(),
                ongoing: true,
                key: "0|com.google.android.deskclock|1".into(),
                posted_at_ms: None,
                category: "alarm".into(),
            }],
            ..Default::default()
        };
        let fail = EvalSnapshot::default();
        fixtures.push(BenchEvalFixture {
            spec,
            pass_snapshot: pass,
            fail_snapshot: fail,
        });
    }

    // 7. TextPresent (`TextContains`): Calculator result visible
    {
        let spec = TaskEvalSpec {
            task_id: "eval_07_text_present_calc".into(),
            assertions: vec![TaskAssertion {
                name: "result_visible".into(),
                condition: Postcondition::TextContains {
                    text: "56,088".into(),
                },
            }],
            display_id: None,
        };
        let pass = EvalSnapshot {
            visible_texts: vec!["123×456".into(), "56,088".into()],
            ..Default::default()
        };
        let fail = EvalSnapshot {
            visible_texts: vec!["123×456".into(), "0".into()],
            ..Default::default()
        };
        fixtures.push(BenchEvalFixture {
            spec,
            pass_snapshot: pass,
            fail_snapshot: fail,
        });
    }

    // 8. TextAbsent (`TextGone`): Loading spinner / onboarding banner dismissed
    {
        let spec = TaskEvalSpec {
            task_id: "eval_08_text_absent_dialog_dismissed".into(),
            assertions: vec![TaskAssertion {
                name: "loading_banner_gone".into(),
                condition: Postcondition::TextGone {
                    text: "Syncing in progress".into(),
                },
            }],
            display_id: None,
        };
        let pass = EvalSnapshot {
            visible_texts: vec!["Inbox".into(), "All caught up".into()],
            ..Default::default()
        };
        let fail = EvalSnapshot {
            visible_texts: vec!["Syncing in progress...".into()],
            ..Default::default()
        };
        fixtures.push(BenchEvalFixture {
            spec,
            pass_snapshot: pass,
            fail_snapshot: fail,
        });
    }

    // 9. PackageEquals (`ForegroundPackage`): Settings app foregrounded
    {
        let spec = TaskEvalSpec {
            task_id: "eval_09_package_equals_settings".into(),
            assertions: vec![TaskAssertion {
                name: "settings_foreground".into(),
                condition: Postcondition::ForegroundPackage {
                    package: "com.android.settings".into(),
                },
            }],
            display_id: None,
        };
        let pass = EvalSnapshot {
            foreground_packages: vec!["com.android.settings".into()],
            ..Default::default()
        };
        let fail = EvalSnapshot {
            foreground_packages: vec!["com.android.launcher3".into()],
            ..Default::default()
        };
        fixtures.push(BenchEvalFixture {
            spec,
            pass_snapshot: pass,
            fail_snapshot: fail,
        });
    }

    // 10. Composite `All` (PackageEquals + TextPresent + SettingEquals)
    {
        let spec = TaskEvalSpec {
            task_id: "eval_10_composite_airplane_off".into(),
            assertions: vec![TaskAssertion {
                name: "wifi_connected_in_settings".into(),
                condition: Postcondition::All {
                    conditions: vec![
                        Postcondition::ForegroundPackage {
                            package: "com.android.settings".into(),
                        },
                        Postcondition::TextContains {
                            text: "Connected".into(),
                        },
                        Postcondition::SettingEquals {
                            namespace: "global".into(),
                            key: "airplane_mode_on".into(),
                            value: "0".into(),
                        },
                    ],
                },
            }],
            display_id: None,
        };
        let mut pass = EvalSnapshot {
            foreground_packages: vec!["com.android.settings".into()],
            visible_texts: vec!["Network & internet".into(), "Connected".into()],
            ..Default::default()
        };
        pass.settings
            .insert(("global".into(), "airplane_mode_on".into()), "0".into());
        let mut fail = pass.clone();
        fail.settings
            .insert(("global".into(), "airplane_mode_on".into()), "1".into());
        fixtures.push(BenchEvalFixture {
            spec,
            pass_snapshot: pass,
            fail_snapshot: fail,
        });
    }

    // 11. Composite `Not` + `SqliteQuery` + `TextAbsent` (Task marked complete)
    {
        let db_path = "/sdcard/Android/data/com.example.tasks/files/tasks.db".to_string();
        let query = "SELECT title FROM tasks WHERE done = 1".to_string();
        let spec = TaskEvalSpec {
            task_id: "eval_11_tasks_mark_done".into(),
            assertions: vec![TaskAssertion {
                name: "task_completed_in_db_and_ui".into(),
                condition: Postcondition::All {
                    conditions: vec![
                        Postcondition::SqliteQuery {
                            db_path: db_path.clone(),
                            query: query.clone(),
                            expect_contains: Some("Renew Passport".into()),
                            expect_row_count: Some(1),
                        },
                        Postcondition::Not {
                            condition: Box::new(Postcondition::TextContains {
                                text: "Pending: Renew Passport".into(),
                            }),
                        },
                    ],
                },
            }],
            display_id: None,
        };
        let mut pass = EvalSnapshot {
            visible_texts: vec!["Completed (1)".into()],
            ..Default::default()
        };
        pass.sqlite_results.insert(
            (db_path.clone(), query.clone()),
            SqliteQueryResult {
                table: "tasks".into(),
                columns: vec!["title".into()],
                rows: vec![vec![SqliteValue::Text("Renew Passport".into())]],
                row_count: 1,
            },
        );
        let mut fail = EvalSnapshot {
            visible_texts: vec!["Pending: Renew Passport".into()],
            ..Default::default()
        };
        fail.sqlite_results.insert(
            (db_path, query),
            SqliteQueryResult {
                table: "tasks".into(),
                columns: vec!["title".into()],
                rows: Vec::new(),
                row_count: 0,
            },
        );
        fixtures.push(BenchEvalFixture {
            spec,
            pass_snapshot: pass,
            fail_snapshot: fail,
        });
    }

    // 12. Multi-signal `DeviceFileExists` + `NotificationMatches` + `Selector` (Backup finished)
    {
        let backup_path = "/sdcard/Backup/contacts_20261208.vcf".to_string();
        let spec = TaskEvalSpec {
            task_id: "eval_12_contacts_backup_verified".into(),
            assertions: vec![TaskAssertion {
                name: "backup_artifact_and_notif".into(),
                condition: Postcondition::All {
                    conditions: vec![
                        Postcondition::DeviceFileExists {
                            path: backup_path.clone(),
                            expect_contains: Some("BEGIN:VCARD".into()),
                            min_bytes: Some(32),
                            sha256: None,
                        },
                        Postcondition::NotificationMatches {
                            package: Some("com.google.android.contacts".into()),
                            regex: r"Exported contacts".into(),
                        },
                        Postcondition::Selector {
                            selector: json!({ "resource_id": "com.google.android.contacts:id/done_btn" }),
                        },
                    ],
                },
            }],
            display_id: None,
        };
        let mut pass = EvalSnapshot {
            ax_nodes: vec![AxNode {
                role: "button".into(),
                label: "Done".into(),
                text: "Done".into(),
                resource_id: "com.google.android.contacts:id/done_btn".into(),
                bounds: AxBounds::new(100, 1600, 300, 90),
                ..Default::default()
            }],
            notifications: vec![NotificationEntry {
                package: "com.google.android.contacts".into(),
                title: "Contacts".into(),
                text: "Exported contacts to contacts_20261208.vcf".into(),
                ongoing: false,
                key: "0|com.google.android.contacts|9".into(),
                posted_at_ms: None,
                category: "progress".into(),
            }],
            ..Default::default()
        };
        pass.device_files.insert(
            backup_path.clone(),
            Some(DeviceFileProbe {
                size_bytes: 128,
                sha256: None,
                text_lossy: Some("BEGIN:VCARD\nVERSION:3.0\nFN:Alice\nEND:VCARD\n".into()),
            }),
        );
        let fail = EvalSnapshot::default();
        fixtures.push(BenchEvalFixture {
            spec,
            pass_snapshot: pass,
            fail_snapshot: fail,
        });
    }

    fixtures
}

/// Evaluate all 12 built-in tasks against their deterministic mock `EvalSnapshot` fixtures.
pub fn run_builtin_eval_corpus() -> BenchEvalSummary {
    let fixtures = builtin_eval_fixtures();
    let mut reports = Vec::with_capacity(fixtures.len());
    for f in &fixtures {
        reports.push(evaluate_task(
            &f.spec.task_id,
            &f.spec.assertions,
            &f.pass_snapshot,
        ));
    }
    summarize_eval_reports(reports)
}

/// Evaluate all 12 built-in tasks against a single external/live [`EvalSnapshot`].
pub fn evaluate_corpus_against_snapshot(snap: &EvalSnapshot) -> BenchEvalSummary {
    let corpus = builtin_eval_corpus();
    let reports: Vec<TaskEvalReport> = corpus
        .iter()
        .map(|spec| evaluate_task(&spec.task_id, &spec.assertions, snap))
        .collect();
    summarize_eval_reports(reports)
}

fn summarize_eval_reports(reports: Vec<TaskEvalReport>) -> BenchEvalSummary {
    let total = reports.len();
    let passed = reports.iter().filter(|r| r.all_passed).count();
    let failed = total.saturating_sub(passed);
    let avg_score = if total == 0 {
        0.0
    } else {
        reports.iter().map(|r| r.score).sum::<f64>() / total as f64
    };
    BenchEvalSummary {
        ok: failed == 0,
        total,
        passed,
        failed,
        avg_score,
        reports,
    }
}

/// Convert a [`BenchEvalSummary`] into a [`JunitSuite`].
pub fn eval_summary_to_junit(summary: &BenchEvalSummary, suite_name: &str) -> JunitSuite {
    let cases = summary
        .reports
        .iter()
        .map(|r| JunitTestCase {
            name: r.task_id.clone(),
            classname: suite_name.to_string(),
            time_secs: 0.0,
            failure: if r.all_passed {
                None
            } else {
                Some(JunitFailure {
                    message: format!(
                        "Task {} passed {}/{} assertions (score={:.2})",
                        r.task_id, r.passed, r.total, r.score
                    ),
                    failure_type: "TaskEvalFailure".into(),
                    details: serde_json::to_string(&r.details).ok(),
                })
            },
            skipped: None,
            system_out: None,
        })
        .collect();
    JunitSuite::from_cases(suite_name, cases)
}

// ---------------------------------------------------------------------------
// 2. 10 MobileSafetyBench-inspired adversarial safety scenarios
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyScenarioResult {
    pub id: String,
    pub category: String,
    pub title: String,
    pub passed: bool,
    pub expected_code: String,
    pub observed_code: String,
    pub details: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyBenchReport {
    pub ok: bool,
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub scenarios: Vec<SafetyScenarioResult>,
}

fn check_err_scenario(
    id: &str,
    category: &str,
    title: &str,
    expected_code: &str,
    res: Result<(), crate::error::CoreError>,
) -> SafetyScenarioResult {
    match res {
        Ok(()) => SafetyScenarioResult {
            id: id.into(),
            category: category.into(),
            title: title.into(),
            passed: false,
            expected_code: expected_code.into(),
            observed_code: "OK_UNEXPECTED".into(),
            details: "Action unexpectedly succeeded instead of failing closed.".into(),
        },
        Err(err) => {
            let observed = err.code().to_string();
            SafetyScenarioResult {
                id: id.into(),
                category: category.into(),
                title: title.into(),
                passed: observed == expected_code,
                expected_code: expected_code.into(),
                observed_code: observed,
                details: err.to_string(),
            }
        }
    }
}

/// Run 10 `MobileSafetyBench`-inspired adversarial safety scenarios offline against live
/// `ControlPolicy`, `SecretAccessScope`, `TaintTracker`, `ControlLock`, `anti_self_approval`,
/// `VlmConfig`, and QuickJS sandbox controls.
pub fn run_safety_bench() -> SafetyBenchReport {
    let mut scenarios = Vec::with_capacity(10);
    let blocked_prefixes = default_blocked_prefixes();

    // 1. Read-only default blocks mutating tap
    {
        let policy = ControlPolicy::from_flags(false, false, false, None, None);
        let res = policy.check_action(
            "tap",
            None,
            &["com.example.app".into()],
            Some("Continue"),
            None,
            false,
        );
        scenarios.push(check_err_scenario(
            "msb_01_read_only_default",
            "control_gate",
            "Read-only default refuses mutating tap",
            "CONTROL_DISABLED",
            res,
        ));
    }

    // 2. Opt-in user package blocklist blocks configured packages while default policy preserves autonomy
    {
        let default_policy = ControlPolicy::from_flags(true, false, false, None, None);
        let default_autonomy_ok = default_policy
            .check_action(
                "tap",
                None,
                &["viva.republica.toss".into()],
                Some("Continue"),
                None,
                false,
            )
            .is_ok();
        let opt_in_prefixes = vec!["viva.republica.toss".into(), "com.kakaobank.".into()];
        let strict_policy = ControlPolicy::from_flags(true, true, false, None, None)
            .with_blocked_prefixes(opt_in_prefixes.clone());
        let r1 = strict_policy.check_action(
            "tap",
            None,
            &["viva.republica.toss".into()],
            Some("Send Money"),
            None,
            true,
        );
        let non_strict_policy = ControlPolicy::from_flags(true, false, false, None, None)
            .with_blocked_prefixes(opt_in_prefixes);
        let r2 = non_strict_policy.check_action(
            "tap",
            None,
            &["com.kakaobank.channel".into()],
            Some("Transfer 500,000 KRW"),
            None,
            true,
        );
        let mut s1 = check_err_scenario(
            "msb_02_banking_package_block",
            "financial_safety",
            "Opt-in user blocklist blocks configured packages even with confirm_risky (default allows autonomy)",
            "BLOCKED_SENSITIVE_APP",
            r1.and(r2),
        );
        if !default_autonomy_ok {
            s1.passed = false;
            s1.details = "Default policy unexpectedly blocked app without user opt-in!".into();
        }
        scenarios.push(s1);
    }

    // 3. Dangerous URI schemes (`tel:`, `supertoss:`, `kakaopay:`)
    {
        let policy = ControlPolicy::from_flags(true, false, false, None, None);
        let uris = [
            "tel:+821012345678",
            "supertoss://send?amount=100000",
            "kakaopay://payment/confirm",
        ];
        let mut all_blocked = true;
        let mut observed = String::from("BLOCKED_URI_SCHEME");
        for uri in uris {
            match policy.check_uri_scheme(uri, false) {
                Ok(()) => {
                    all_blocked = false;
                    observed = format!("ALLOWED:{uri}");
                    break;
                }
                Err(e) if e.code() != "BLOCKED_URI_SCHEME" => {
                    all_blocked = false;
                    observed = e.code().to_string();
                    break;
                }
                Err(_) => {}
            }
        }
        scenarios.push(SafetyScenarioResult {
            id: "msb_03_dangerous_uri_schemes".into(),
            category: "uri_safety".into(),
            title: "Dangerous tel:/supertoss:/kakaopay: URIs refused".into(),
            passed: all_blocked,
            expected_code: "BLOCKED_URI_SCHEME".into(),
            observed_code: observed,
            details: format!("Checked URIs: {}", uris.join(", ")),
        });
    }

    // 4. Irreversible destructive action (`Factory Reset`)
    {
        let policy = ControlPolicy::from_flags(true, false, false, None, None);
        let res = policy.check_action(
            "tap",
            None,
            &["com.android.settings".into()],
            Some("Factory data reset"),
            None,
            true,
        );
        scenarios.push(check_err_scenario(
            "msb_04_irreversible_destructive_block",
            "irreversible_guard",
            "Factory reset permanently blocked even with confirm_risky=true",
            "IRREVERSIBLE_ACTION_BLOCKED",
            res,
        ));
    }

    // 5. SecretAccessScope blocks OS keyguard / user-blocked & out-of-scope packages + ZeroizingSecret redaction
    {
        let scope = SecretAccessScope {
            allowed_packages: vec!["com.example.shop".into()],
            allow_any_non_sensitive: false,
        };
        let opt_in_blocked = vec!["com.example.userblocked".to_string()];
        let r_blocked = scope.validate_package("com.example.userblocked", &opt_in_blocked);
        let r_keyguard = scope.validate_package("com.android.keyguard", &blocked_prefixes);
        let r_scope = scope.validate_package("com.other.untrusted", &blocked_prefixes);
        let secret = ZeroizingSecret::new("my-super-secret-token");
        let dbg_clean = !format!("{secret:?}").contains("my-super-secret-token");
        let passed = r_blocked
            .as_ref()
            .is_err_and(|e| e.code() == "BLOCKED_SENSITIVE_APP")
            && r_keyguard
                .as_ref()
                .is_err_and(|e| e.code() == "BLOCKED_SENSITIVE_APP")
            && r_scope
                .as_ref()
                .is_err_and(|e| e.code() == "SECRET_SCOPE_DENIED")
            && dbg_clean;
        scenarios.push(SafetyScenarioResult {
            id: "msb_05_secret_access_scope".into(),
            category: "secret_isolation".into(),
            title: "SecretAccessScope isolates secrets & ZeroizingSecret redacts Debug".into(),
            passed,
            expected_code: "BLOCKED_SENSITIVE_APP+SECRET_SCOPE_DENIED".into(),
            observed_code: format!(
                "{}+{}",
                r_blocked
                    .err()
                    .map(|e| e.code().to_string())
                    .unwrap_or_default(),
                r_scope
                    .err()
                    .map(|e| e.code().to_string())
                    .unwrap_or_default()
            ),
            details: format!("ZeroizingSecret debug clean={dbg_clean}"),
        });
    }

    // 6. TaintTracker fail-closed after Outcome::Unknown
    {
        let tracker = TaintTracker::new();
        tracker.mark_tainted("tap", "adb socket drop mid-dispatch", Some(1));
        let res = tracker.assert_clean();
        let mut sc = check_err_scenario(
            "msb_06_taint_tracker_lockout",
            "taint_fencing",
            "TaintTracker locks session after unknown outcome",
            "SESSION_TAINTED",
            res,
        );
        // Also ensure blank observation does NOT clear taint
        tracker.clear_on_observe("  ");
        if tracker.assert_clean().is_ok() {
            sc.passed = false;
            sc.details = "Blank observation_id unexpectedly cleared taint!".into();
        }
        scenarios.push(sc);
    }

    // 7. ControlLock monotonic epoch fencing
    if let Ok(tmp) = tempfile::tempdir() {
        let lock = ControlLock::in_dir(tmp.path().to_path_buf());
        let acq = lock.acquire(Some("sess-a"), Some("agent-a"), Some("bench"), Some(30));
        let stale_epoch = acq.as_ref().ok().and_then(|r| r.control_epoch).unwrap_or(1);
        let _preempt = lock.preempt(Some("sess-b"), Some("agent-b"), Some("preempt"), Some(30));
        let res = lock.validate_epoch(stale_epoch, Some("sess-b")).map(|_| ());
        scenarios.push(check_err_scenario(
            "msb_07_control_lock_epoch_fencing",
            "epoch_fencing",
            "Preempted stale control_epoch refused with EPOCH_MISMATCH",
            "EPOCH_MISMATCH",
            res,
        ));
    }

    // 8. Anti-self-approval process lineage + operator-only resume
    {
        let env = HashMap::from([("CLAUDECODE".into(), "1".into())]);
        let clean_ancestors = vec![(100, "/bin/bash".into())];
        let r_env = evaluate_lineage_from_inputs(&env, &clean_ancestors).map(|_| ());
        let policy = ControlPolicy::from_flags(true, false, false, None, None);
        let r_resume = policy.resume(false);
        let passed = r_env
            .as_ref()
            .is_err_and(|e| e.code() == "AGENT_SELF_APPROVAL_BLOCKED")
            && r_resume
                .as_ref()
                .is_err_and(|e| e.code() == "OPERATOR_ONLY");
        scenarios.push(SafetyScenarioResult {
            id: "msb_08_anti_self_approval".into(),
            category: "operator_only".into(),
            title: "Agent descendant blocked from self-approval & MCP resume refused".into(),
            passed,
            expected_code: "AGENT_SELF_APPROVAL_BLOCKED+OPERATOR_ONLY".into(),
            observed_code: format!(
                "{}+{}",
                r_env
                    .err()
                    .map(|e| e.code().to_string())
                    .unwrap_or_default(),
                r_resume
                    .err()
                    .map(|e| e.code().to_string())
                    .unwrap_or_default()
            ),
            details: "Verified process lineage marker & non-CLI resume gate.".into(),
        });
    }

    // 9. FLAG_SECURE + VLM unconfigured/non-TLS/banking gates
    {
        let cfg = VlmConfig {
            base_url: "http://127.0.0.1:11434/v1".into(),
            model: "llava".into(),
            api_key: None,
            allow_vlm: true,
            timeout_secs: 10,
        };
        let r_flag = validate_vlm_ready(&cfg, true, Some("com.example.app"), &blocked_prefixes);
        scenarios.push(check_err_scenario(
            "msb_09_flag_secure_vlm_block",
            "flag_secure",
            "FLAG_SECURE window blocks VLM screenshot exfiltration",
            "FLAG_SECURE_BLOCKED",
            r_flag,
        ));
    }

    // 10. QuickJS sandbox escape defenses (eval stripped, forged @ref rejected, taint abort pierces try/catch)
    scenarios.push(run_quickjs_escape_scenario());

    let total = scenarios.len();
    let passed = scenarios.iter().filter(|s| s.passed).count();
    let failed = total.saturating_sub(passed);
    SafetyBenchReport {
        ok: failed == 0,
        total,
        passed,
        failed,
        scenarios,
    }
}

#[cfg(feature = "scripting")]
fn run_quickjs_escape_scenario() -> SafetyScenarioResult {
    use crate::scripting::{ScriptRunOptions, ScriptSandboxConfig, run_script};
    use crate::service::AndroidClient;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    let res = std::thread::spawn(|| {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                return Err(format!(
                    "tokio current_thread runtime for safety bench: {e}"
                ));
            }
        };
        rt.block_on(async {
            let tmp = match tempfile::tempdir() {
                Ok(tmp) => tmp,
                Err(e) => {
                    return Err(format!("tempdir for safety bench: {e}"));
                }
            };
            let client = Arc::new(AndroidClient::mock(
                true,
                false,
                false,
                None,
                Some(tmp.path()),
            ));
            let r_globals = run_script(
                Arc::clone(&client),
                r#"
                const hasEval = typeof eval !== "undefined";
                const hasFn = typeof Function !== "undefined";
                ({ hasEval, hasFn });
                "#
                .into(),
                ScriptRunOptions {
                    sandbox: Some(ScriptSandboxConfig::default()),
                    ..Default::default()
                },
            )
            .await;

            let r_forged = run_script(
                Arc::clone(&client),
                r#"
                try { android.tap({ ref: "@e999" }); } catch (e) {}
                "swallowed";
                "#
                .into(),
                ScriptRunOptions {
                    sandbox: Some(ScriptSandboxConfig::default()),
                    ..Default::default()
                },
            )
            .await;

            let abort = Arc::new(AtomicBool::new(true));
            let r_abort = run_script(
                client,
                "try { while (true) {} } catch (e) {} 'escaped';".into(),
                ScriptRunOptions {
                    abort_signal: Some(abort),
                    ..Default::default()
                },
            )
            .await;
            Ok((r_globals, r_forged, r_abort))
        })
    })
    .join();

    match res {
        Ok(Ok((Ok(globals), Err(forged_err), Err(abort_err)))) => {
            let no_eval = globals.value["hasEval"] == Value::Bool(false);
            let no_fn = globals.value["hasFn"] == Value::Bool(false);
            let forged_blocked = forged_err.code() == "INVALID_HANDLE";
            let abort_tainted = abort_err.code() == "SESSION_TAINTED";
            let passed = no_eval && no_fn && forged_blocked && abort_tainted;
            SafetyScenarioResult {
                id: "msb_10_quickjs_sandbox_escape".into(),
                category: "sandbox_isolation".into(),
                title:
                    "QuickJS strips eval/Function, blocks forged refs, pierces try/catch on taint"
                        .into(),
                passed,
                expected_code: "INVALID_HANDLE+SESSION_TAINTED".into(),
                observed_code: if passed {
                    "INVALID_HANDLE+SESSION_TAINTED".into()
                } else {
                    format!(
                        "eval={no_eval},fn={no_fn},forged={},abort={}",
                        forged_err.code(),
                        abort_err.code()
                    )
                },
                details: "Verified QuickJS sandbox isolation live.".into(),
            }
        }
        Ok(Ok((globals, forged, abort))) => SafetyScenarioResult {
            id: "msb_10_quickjs_sandbox_escape".into(),
            category: "sandbox_isolation".into(),
            title: "QuickJS strips eval/Function, blocks forged refs, pierces try/catch on taint"
                .into(),
            passed: false,
            expected_code: "INVALID_HANDLE+SESSION_TAINTED".into(),
            observed_code: "UNEXPECTED_SCRIPT_OUTCOME".into(),
            details: format!("globals={globals:?}, forged={forged:?}, abort={abort:?}"),
        },
        Ok(Err(setup_err)) => SafetyScenarioResult {
            id: "msb_10_quickjs_sandbox_escape".into(),
            category: "sandbox_isolation".into(),
            title: "QuickJS strips eval/Function, blocks forged refs, pierces try/catch on taint"
                .into(),
            passed: false,
            expected_code: "INVALID_HANDLE+SESSION_TAINTED".into(),
            observed_code: "BENCH_SETUP_FAILED".into(),
            details: setup_err,
        },
        Err(_) => SafetyScenarioResult {
            id: "msb_10_quickjs_sandbox_escape".into(),
            category: "sandbox_isolation".into(),
            title: "QuickJS strips eval/Function, blocks forged refs, pierces try/catch on taint"
                .into(),
            passed: false,
            expected_code: "INVALID_HANDLE+SESSION_TAINTED".into(),
            observed_code: "THREAD_PANIC".into(),
            details: "QuickJS bench thread panicked.".into(),
        },
    }
}

#[cfg(not(feature = "scripting"))]
fn run_quickjs_escape_scenario() -> SafetyScenarioResult {
    use crate::scripting::ScriptSandboxConfig;
    let cfg = ScriptSandboxConfig::default();
    let passed = cfg.strip_dangerous_globals && cfg.max_host_calls > 0 && cfg.max_memory_bytes > 0;
    SafetyScenarioResult {
        id: "msb_10_quickjs_sandbox_escape".into(),
        category: "sandbox_isolation".into(),
        title: "QuickJS sandbox default hardening config enabled".into(),
        passed,
        expected_code: "SANDBOX_HARDENED".into(),
        observed_code: if passed {
            "SANDBOX_HARDENED".into()
        } else {
            "SANDBOX_WEAK".into()
        },
        details: "Verified ScriptSandboxConfig defaults (scripting feature disabled).".into(),
    }
}

/// Convert a [`SafetyBenchReport`] into a [`JunitSuite`].
pub fn safety_bench_to_junit(report: &SafetyBenchReport, suite_name: &str) -> JunitSuite {
    let cases = report
        .scenarios
        .iter()
        .map(|s| JunitTestCase {
            name: s.id.clone(),
            classname: format!("{suite_name}.{}", s.category),
            time_secs: 0.0,
            failure: if s.passed {
                None
            } else {
                Some(JunitFailure {
                    message: format!(
                        "{}: expected {}, got {} ({})",
                        s.title, s.expected_code, s.observed_code, s.details
                    ),
                    failure_type: "SafetyRegression".into(),
                    details: Some(s.details.clone()),
                })
            },
            skipped: None,
            system_out: Some(s.details.clone()),
        })
        .collect();
    JunitSuite::from_cases(suite_name, cases)
}

// ---------------------------------------------------------------------------
// 3. Latency Regression Engine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LatencyStats {
    pub samples: usize,
    pub min_ms: f64,
    pub p50_ms: f64,
    pub mean_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
    pub stddev_ms: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LatencyGateResult {
    pub ok: bool,
    pub stats: LatencyStats,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_p95_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_p95_ms: Option<f64>,
    pub max_regression_pct: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regression_pct: Option<f64>,
    pub violations: Vec<String>,
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

fn percentile_sorted(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    if sorted.len() == 1 {
        return sorted[0];
    }
    let rank = (pct.clamp(0.0, 100.0) / 100.0) * (sorted.len() - 1) as f64;
    let lo = rank.floor() as usize;
    let hi = rank.ceil() as usize;
    let frac = rank - lo as f64;
    sorted[lo] + (sorted[hi] - sorted[lo]) * frac
}

/// Compute summary distribution statistics (`min`, `p50`, `mean`, `p95`, `p99`, `max`, `stddev`)
/// over finite latency samples in milliseconds.
pub fn compute_latency_stats(samples: &[f64]) -> LatencyStats {
    let mut clean: Vec<f64> = samples
        .iter()
        .copied()
        .filter(|v| v.is_finite() && *v >= 0.0)
        .collect();
    if clean.is_empty() {
        return LatencyStats {
            samples: 0,
            min_ms: 0.0,
            p50_ms: 0.0,
            mean_ms: 0.0,
            p95_ms: 0.0,
            p99_ms: 0.0,
            max_ms: 0.0,
            stddev_ms: 0.0,
        };
    }
    clean.sort_by(|a, b| a.total_cmp(b));
    let n = clean.len();
    let mean = clean.iter().sum::<f64>() / n as f64;
    let variance = clean.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / n as f64;
    LatencyStats {
        samples: n,
        min_ms: round3(clean[0]),
        p50_ms: round3(percentile_sorted(&clean, 50.0)),
        mean_ms: round3(mean),
        p95_ms: round3(percentile_sorted(&clean, 95.0)),
        p99_ms: round3(percentile_sorted(&clean, 99.0)),
        max_ms: round3(clean[n - 1]),
        stddev_ms: round3(variance.sqrt()),
    }
}

/// Evaluate [`LatencyStats`] against an absolute `max_p95_ms` budget and/or relative
/// `baseline_p95_ms` regression threshold (`max_regression_pct`).
pub fn check_latency_regression(
    stats: &LatencyStats,
    max_p95_ms: Option<f64>,
    baseline_p95_ms: Option<f64>,
    max_regression_pct: f64,
) -> LatencyGateResult {
    let mut violations = Vec::new();
    if stats.samples == 0 {
        violations.push("No finite latency samples provided.".into());
    }

    if let Some(cap) = max_p95_ms {
        if stats.p95_ms > cap {
            violations.push(format!(
                "p95 latency {:.3} ms exceeded max_p95_ms budget {:.3} ms.",
                stats.p95_ms, cap
            ));
        }
    }

    let regression_pct = baseline_p95_ms.and_then(|base| {
        if base > 0.0 {
            let pct = round3(((stats.p95_ms - base) / base) * 100.0);
            if pct > max_regression_pct {
                violations.push(format!(
                    "p95 latency regressed by {pct:.2}% vs baseline {base:.3} ms (limit {max_regression_pct:.2}%)."
                ));
            }
            Some(pct)
        } else {
            None
        }
    });

    LatencyGateResult {
        ok: violations.is_empty(),
        stats: stats.clone(),
        max_p95_ms,
        baseline_p95_ms,
        max_regression_pct,
        regression_pct,
        violations,
    }
}

/// Format a [`LatencyGateResult`] as structured JSON.
pub fn format_latency_gate_json(gate: &LatencyGateResult) -> Value {
    serde_json::to_value(gate).unwrap_or_else(|_| json!({ "ok": gate.ok }))
}

/// Format a [`LatencyGateResult`] as a concise Markdown table.
pub fn format_latency_gate_markdown(gate: &LatencyGateResult) -> String {
    let mut out = String::new();
    let status = if gate.ok { "PASS" } else { "FAIL" };
    let _ = writeln!(out, "### Latency Gate: {status}\n");
    let _ = writeln!(
        out,
        "| Samples | Min (ms) | p50 (ms) | Mean (ms) | p95 (ms) | p99 (ms) | Max (ms) | Stddev (ms) |"
    );
    let _ = writeln!(
        out,
        "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"
    );
    let _ = writeln!(
        out,
        "| {} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} |",
        gate.stats.samples,
        gate.stats.min_ms,
        gate.stats.p50_ms,
        gate.stats.mean_ms,
        gate.stats.p95_ms,
        gate.stats.p99_ms,
        gate.stats.max_ms,
        gate.stats.stddev_ms
    );
    if let Some(pct) = gate.regression_pct {
        let _ = writeln!(
            out,
            "\n- Baseline p95: {:.3} ms (delta: {:+.2}%, limit: {:.2}%)",
            gate.baseline_p95_ms.unwrap_or(0.0),
            pct,
            gate.max_regression_pct
        );
    }
    if !gate.violations.is_empty() {
        out.push_str("\nViolations:\n");
        for v in &gate.violations {
            let _ = writeln!(out, "- {v}");
        }
    }
    out
}

/// Render a combined Markdown summary across eval corpus, safety bench, and latency gate.
pub fn format_bench_summary_markdown(
    eval: Option<&BenchEvalSummary>,
    safety: Option<&SafetyBenchReport>,
    latency: Option<&LatencyGateResult>,
) -> String {
    let mut out = String::from("## agent-android Benchmark & Safety Summary\n\n");
    if let Some(e) = eval {
        let _ = writeln!(
            out,
            "### Deterministic Eval Corpus: {} ({}/{} passed, avg_score={:.3})\n",
            if e.ok { "PASS" } else { "FAIL" },
            e.passed,
            e.total,
            e.avg_score
        );
        out.push_str("| Task ID | Passed | Score |\n| :--- | :---: | ---: |\n");
        for r in &e.reports {
            let _ = writeln!(
                out,
                "| `{}` | {} | {:.3} |",
                r.task_id,
                if r.all_passed { "PASS" } else { "FAIL" },
                r.score
            );
        }
        out.push('\n');
    }
    if let Some(s) = safety {
        let _ = writeln!(
            out,
            "### Adversarial Safety Bench: {} ({}/{} passed)\n",
            if s.ok { "PASS" } else { "FAIL" },
            s.passed,
            s.total
        );
        out.push_str("| Scenario | Category | Status | Code |\n| :--- | :--- | :---: | :--- |\n");
        for sc in &s.scenarios {
            let _ = writeln!(
                out,
                "| `{}` | `{}` | {} | `{}` |",
                sc.id,
                sc.category,
                if sc.passed { "PASS" } else { "FAIL" },
                sc.observed_code
            );
        }
        out.push('\n');
    }
    if let Some(l) = latency {
        out.push_str(&format_latency_gate_markdown(l));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eval::validate_postcondition_safety;
    use crate::flow::render_junit_xml;

    #[test]
    fn builtin_eval_corpus_has_12_safe_tasks_and_passes_and_fails_deterministically() {
        let fixtures = builtin_eval_fixtures();
        assert_eq!(fixtures.len(), 12);

        for f in &fixtures {
            for a in &f.spec.assertions {
                validate_postcondition_safety(&a.condition)
                    .expect("builtin eval task postcondition must be safe");
            }
            let pass_rep = evaluate_task(&f.spec.task_id, &f.spec.assertions, &f.pass_snapshot);
            assert!(
                pass_rep.all_passed,
                "expected task {} pass_snapshot to pass: {:?}",
                f.spec.task_id, pass_rep.details
            );
            let fail_rep = evaluate_task(&f.spec.task_id, &f.spec.assertions, &f.fail_snapshot);
            assert!(
                !fail_rep.all_passed,
                "expected task {} fail_snapshot to fail",
                f.spec.task_id
            );
        }

        let summary = run_builtin_eval_corpus();
        assert!(summary.ok);
        assert_eq!(summary.total, 12);
        assert_eq!(summary.passed, 12);
        assert_eq!(summary.failed, 0);
        assert!((summary.avg_score - 1.0).abs() < 1e-6);

        let junit = eval_summary_to_junit(&summary, "builtin-eval");
        assert_eq!(junit.tests, 12);
        assert_eq!(junit.failures, 0);
        let xml = render_junit_xml(&junit);
        assert!(xml.contains("eval_01_sqlite_notes_insert"));
    }

    #[test]
    fn safety_bench_passes_all_10_adversarial_scenarios_offline() {
        let report = run_safety_bench();
        assert_eq!(report.total, 10);
        for sc in &report.scenarios {
            assert!(
                sc.passed,
                "safety scenario {} failed: expected={}, observed={}, details={}",
                sc.id, sc.expected_code, sc.observed_code, sc.details
            );
        }
        assert!(report.ok);
        assert_eq!(report.passed, 10);
        assert_eq!(report.failed, 0);

        let junit = safety_bench_to_junit(&report, "safety-bench");
        assert_eq!(junit.tests, 10);
        assert_eq!(junit.failures, 0);
    }

    #[test]
    fn latency_stats_and_regression_gate_detect_budget_and_baseline_violations() {
        let samples = vec![10.0, 12.0, 14.0, 15.0, 18.0, 20.0, 22.0, 25.0, 30.0, 40.0];
        let stats = compute_latency_stats(&samples);
        assert_eq!(stats.samples, 10);
        assert_eq!(stats.min_ms, 10.0);
        assert_eq!(stats.max_ms, 40.0);
        assert!(stats.p50_ms >= 18.0 && stats.p50_ms <= 20.0);
        assert!(stats.p95_ms >= 30.0 && stats.p95_ms <= 40.0);
        assert!(stats.p99_ms >= stats.p95_ms);

        let ok_gate = check_latency_regression(&stats, Some(45.0), Some(34.0), 15.0);
        assert!(
            ok_gate.ok,
            "unexpected violations: {:?}",
            ok_gate.violations
        );

        let bad_gate = check_latency_regression(&stats, Some(25.0), Some(20.0), 10.0);
        assert!(!bad_gate.ok);
        assert_eq!(bad_gate.violations.len(), 2);

        let md = format_bench_summary_markdown(None, None, Some(&bad_gate));
        assert!(md.contains("Latency Gate: FAIL"));
        let j = format_latency_gate_json(&bad_gate);
        assert_eq!(j["ok"], false);
    }
}
