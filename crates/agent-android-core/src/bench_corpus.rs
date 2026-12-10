//! 116-task `android_world`-scale deterministic benchmark corpus for `agent-android`.
//!
//! Covers 12 realistic Android automation categories (`Contacts`, `Clock`, `Calendar`, `Notes`,
//! `Files`, `Settings`, `Messaging`, `FinanceLedger`, `Recipes`, `Media`, `Tasks`, `CrossApp`)
//! with zero dummy duplicates: each task defines a unique Android package, composable
//! [`Postcondition`] AST, safety-validated probes, and verified `mock_pass_snapshot` +
//! `mock_fail_snapshot` fixtures.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::eval::{
    DeviceFileProbe, EvalSnapshot, Postcondition, TaskAssertion, TaskEvalSpec, content_query_key,
    evaluate_task,
};
use crate::sqlite_reader::{SqliteQueryResult, SqliteValue};
use agent_android_protocol::NotificationEntry;

/// 12 `android_world`-aligned Android benchmark categories totaling 116 tasks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BenchCategory {
    Contacts,
    Clock,
    Calendar,
    Notes,
    Files,
    Settings,
    Messaging,
    FinanceLedger,
    Recipes,
    Media,
    Tasks,
    CrossApp,
}

impl BenchCategory {
    pub const ALL: [BenchCategory; 12] = [
        Self::Contacts,
        Self::Clock,
        Self::Calendar,
        Self::Notes,
        Self::Files,
        Self::Settings,
        Self::Messaging,
        Self::FinanceLedger,
        Self::Recipes,
        Self::Media,
        Self::Tasks,
        Self::CrossApp,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Contacts => "contacts",
            Self::Clock => "clock",
            Self::Calendar => "calendar",
            Self::Notes => "notes",
            Self::Files => "files",
            Self::Settings => "settings",
            Self::Messaging => "messaging",
            Self::FinanceLedger => "finance_ledger",
            Self::Recipes => "recipes",
            Self::Media => "media",
            Self::Tasks => "tasks",
            Self::CrossApp => "cross_app",
        }
    }
}

impl fmt::Display for BenchCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single deterministic benchmark task with both passing and failing evaluation fixtures.
#[derive(Debug, Clone)]
pub struct CorpusTask {
    pub id: String,
    pub name: String,
    pub category: BenchCategory,
    pub difficulty: &'static str,
    pub package: &'static str,
    pub spec: TaskEvalSpec,
    pub mock_pass_snapshot: EvalSnapshot,
    pub mock_fail_snapshot: EvalSnapshot,
}

/// Per-category pass/fail fixture verification stats.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryBreakdown {
    pub category: BenchCategory,
    pub total: usize,
    pub pass_snapshots_passed: usize,
    pub fail_snapshots_rejected: usize,
}

/// Aggregate result of running [`run_116_task_corpus_offline`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorpusReport {
    pub mode: String,
    pub live_emulator_harness: bool,
    pub total_tasks: usize,
    pub pass_snapshots_passed: usize,
    pub fail_snapshots_rejected: usize,
    pub all_verified: bool,
    pub categories: Vec<CategoryBreakdown>,
    pub failures: Vec<String>,
}

// ---------------------------------------------------------------------------
// Fixture construction helpers (zero duplication across 116 tasks)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn mk_task(
    id: &str,
    name: &str,
    category: BenchCategory,
    difficulty: &'static str,
    package: &'static str,
    assertions: Vec<(&str, Postcondition)>,
    mock_pass_snapshot: EvalSnapshot,
    mock_fail_snapshot: EvalSnapshot,
) -> CorpusTask {
    let task_assertions = assertions
        .into_iter()
        .map(|(aname, condition)| TaskAssertion {
            name: aname.to_string(),
            condition,
        })
        .collect();
    CorpusTask {
        id: id.to_string(),
        name: name.to_string(),
        category,
        difficulty,
        package,
        spec: TaskEvalSpec {
            task_id: id.to_string(),
            assertions: task_assertions,
            display_id: None,
        },
        mock_pass_snapshot,
        mock_fail_snapshot,
    }
}

fn sql_cond(
    db_path: &str,
    query: &str,
    expect_contains: Option<&str>,
    expect_row_count: Option<usize>,
) -> Postcondition {
    Postcondition::SqliteQuery {
        db_path: db_path.to_string(),
        query: query.to_string(),
        expect_contains: expect_contains.map(ToString::to_string),
        expect_row_count,
    }
}

fn sql_result(table: &str, cols: &[&str], rows: Vec<Vec<&str>>) -> SqliteQueryResult {
    let row_count = rows.len();
    SqliteQueryResult {
        table: table.to_string(),
        columns: cols.iter().map(ToString::to_string).collect(),
        rows: rows
            .into_iter()
            .map(|r| {
                r.into_iter()
                    .map(|v| SqliteValue::Text(v.to_string()))
                    .collect()
            })
            .collect(),
        row_count,
    }
}

fn snap_sql(db: &str, q: &str, res: SqliteQueryResult) -> EvalSnapshot {
    let mut s = EvalSnapshot::default();
    s.sqlite_results
        .insert((db.to_string(), q.to_string()), res);
    s
}

fn cp_cond(
    uri: &str,
    projection: &[&str],
    where_clause: Option<&str>,
    expect_contains: Option<&str>,
    min_rows: Option<usize>,
) -> Postcondition {
    Postcondition::ContentProviderQuery {
        uri: uri.to_string(),
        projection: projection.iter().map(ToString::to_string).collect(),
        where_clause: where_clause.map(ToString::to_string),
        expect_contains: expect_contains.map(ToString::to_string),
        min_rows,
    }
}

fn snap_cp(
    uri: &str,
    projection: &[&str],
    where_clause: Option<&str>,
    rows: Vec<&str>,
) -> EvalSnapshot {
    let mut s = EvalSnapshot::default();
    let proj: Vec<String> = projection.iter().map(ToString::to_string).collect();
    let key = content_query_key(uri, &proj, where_clause);
    s.content_queries
        .insert(key, rows.into_iter().map(ToString::to_string).collect());
    s
}

fn file_cond(
    path: &str,
    expect_contains: Option<&str>,
    min_bytes: Option<u64>,
    sha256: Option<&str>,
) -> Postcondition {
    Postcondition::DeviceFileExists {
        path: path.to_string(),
        expect_contains: expect_contains.map(ToString::to_string),
        min_bytes,
        sha256: sha256.map(ToString::to_string),
    }
}

fn snap_file(
    path: &str,
    size_bytes: u64,
    text: Option<&str>,
    sha256: Option<&str>,
) -> EvalSnapshot {
    let mut s = EvalSnapshot::default();
    s.device_files.insert(
        path.to_string(),
        Some(DeviceFileProbe {
            size_bytes,
            sha256: sha256.map(ToString::to_string),
            text_lossy: text.map(ToString::to_string),
        }),
    );
    s
}

fn snap_missing_file(path: &str) -> EvalSnapshot {
    let mut s = EvalSnapshot::default();
    s.device_files.insert(path.to_string(), None);
    s
}

fn snap_setting(ns: &str, key: &str, val: &str) -> EvalSnapshot {
    let mut s = EvalSnapshot::default();
    s.settings
        .insert((ns.to_string(), key.to_string()), val.to_string());
    s
}

fn notif(package: &str, title: &str, text: &str) -> NotificationEntry {
    NotificationEntry {
        package: package.to_string(),
        key: format!("0|{package}|1"),
        title: title.to_string(),
        text: text.to_string(),
        posted_at_ms: Some(1_733_600_000_000),
        ongoing: false,
        category: "status".to_string(),
    }
}

// ---------------------------------------------------------------------------
// Category builders (10+10+10+10+10+10+10+10+9+9+9+9 = 116 distinct tasks)
// ---------------------------------------------------------------------------

fn build_contacts_tasks() -> Vec<CorpusTask> {
    let db = "/data/data/com.android.providers.contacts/databases/contacts2.db";
    let pkg = "com.google.android.contacts";
    let uri = "content://com.android.contacts/data/phones";
    vec![
        mk_task(
            "contacts_01",
            "Create contact Minjun Kim with mobile number",
            BenchCategory::Contacts,
            "easy",
            pkg,
            vec![(
                "phone_row",
                cp_cond(
                    uri,
                    &["display_name", "data1"],
                    Some("display_name='Minjun Kim'"),
                    Some("010-5550-1234"),
                    Some(1),
                ),
            )],
            snap_cp(
                uri,
                &["display_name", "data1"],
                Some("display_name='Minjun Kim'"),
                vec!["Row: 0 display_name=Minjun Kim, data1=010-5550-1234"],
            ),
            snap_cp(
                uri,
                &["display_name", "data1"],
                Some("display_name='Minjun Kim'"),
                vec![],
            ),
        ),
        mk_task(
            "contacts_02",
            "Add work email to contact Sora Park",
            BenchCategory::Contacts,
            "easy",
            pkg,
            vec![(
                "email_row",
                cp_cond(
                    "content://com.android.contacts/data/emails",
                    &["display_name", "data1"],
                    Some("display_name='Sora Park'"),
                    Some("sora@example.org"),
                    Some(1),
                ),
            )],
            snap_cp(
                "content://com.android.contacts/data/emails",
                &["display_name", "data1"],
                Some("display_name='Sora Park'"),
                vec!["Row: 0 display_name=Sora Park, data1=sora@example.org"],
            ),
            snap_cp(
                "content://com.android.contacts/data/emails",
                &["display_name", "data1"],
                Some("display_name='Sora Park'"),
                vec!["Row: 0 display_name=Sora Park, data1=old@example.org"],
            ),
        ),
        mk_task(
            "contacts_03",
            "Star favorite contact Jihoon Lee",
            BenchCategory::Contacts,
            "easy",
            pkg,
            vec![(
                "starred_sql",
                sql_cond(
                    db,
                    "SELECT display_name, starred FROM raw_contacts WHERE display_name = 'Jihoon Lee' AND starred = '1'",
                    Some("Jihoon Lee"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT display_name, starred FROM raw_contacts WHERE display_name = 'Jihoon Lee' AND starred = '1'",
                sql_result(
                    "raw_contacts",
                    &["display_name", "starred"],
                    vec![vec!["Jihoon Lee", "1"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT display_name, starred FROM raw_contacts WHERE display_name = 'Jihoon Lee' AND starred = '1'",
                sql_result("raw_contacts", &["display_name", "starred"], vec![]),
            ),
        ),
        mk_task(
            "contacts_04",
            "Delete temporary vendor contact",
            BenchCategory::Contacts,
            "medium",
            pkg,
            vec![(
                "deleted_sql",
                sql_cond(
                    db,
                    "SELECT display_name FROM raw_contacts WHERE display_name = 'Temp Vendor' AND deleted = '0'",
                    None,
                    Some(0),
                ),
            )],
            snap_sql(
                db,
                "SELECT display_name FROM raw_contacts WHERE display_name = 'Temp Vendor' AND deleted = '0'",
                sql_result("raw_contacts", &["display_name"], vec![]),
            ),
            snap_sql(
                db,
                "SELECT display_name FROM raw_contacts WHERE display_name = 'Temp Vendor' AND deleted = '0'",
                sql_result("raw_contacts", &["display_name"], vec![vec!["Temp Vendor"]]),
            ),
        ),
        mk_task(
            "contacts_05",
            "Set company Acme Robotics and title Staff Engineer on contact",
            BenchCategory::Contacts,
            "medium",
            pkg,
            vec![(
                "org_info",
                Postcondition::All {
                    conditions: vec![
                        sql_cond(
                            db,
                            "SELECT data1, data4 FROM data WHERE mimetype = 'vnd.android.cursor.item/organization'",
                            Some("Acme Robotics"),
                            Some(1),
                        ),
                        sql_cond(
                            db,
                            "SELECT data1, data4 FROM data WHERE mimetype = 'vnd.android.cursor.item/organization'",
                            Some("Staff Engineer"),
                            Some(1),
                        ),
                    ],
                },
            )],
            snap_sql(
                db,
                "SELECT data1, data4 FROM data WHERE mimetype = 'vnd.android.cursor.item/organization'",
                sql_result(
                    "data",
                    &["data1", "data4"],
                    vec![vec!["Acme Robotics", "Staff Engineer"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT data1, data4 FROM data WHERE mimetype = 'vnd.android.cursor.item/organization'",
                sql_result(
                    "data",
                    &["data1", "data4"],
                    vec![vec!["Acme Robotics", "Intern"]],
                ),
            ),
        ),
        mk_task(
            "contacts_06",
            "Assign contact Hana Cho to VIP group",
            BenchCategory::Contacts,
            "medium",
            pkg,
            vec![(
                "vip_group",
                cp_cond(
                    "content://com.android.contacts/groups",
                    &["title", "member"],
                    Some("title='VIP'"),
                    Some("Hana Cho"),
                    Some(1),
                ),
            )],
            snap_cp(
                "content://com.android.contacts/groups",
                &["title", "member"],
                Some("title='VIP'"),
                vec!["Row: 0 title=VIP, member=Hana Cho"],
            ),
            snap_cp(
                "content://com.android.contacts/groups",
                &["title", "member"],
                Some("title='VIP'"),
                vec![],
            ),
        ),
        mk_task(
            "contacts_07",
            "Add birthday 1994-08-19 to contact Noah Kang",
            BenchCategory::Contacts,
            "medium",
            pkg,
            vec![(
                "birthday_row",
                sql_cond(
                    db,
                    "SELECT display_name, birthday FROM contact_events WHERE display_name = 'Noah Kang'",
                    Some("1994-08-19"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT display_name, birthday FROM contact_events WHERE display_name = 'Noah Kang'",
                sql_result(
                    "contact_events",
                    &["display_name", "birthday"],
                    vec![vec!["Noah Kang", "1994-08-19"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT display_name, birthday FROM contact_events WHERE display_name = 'Noah Kang'",
                sql_result("contact_events", &["display_name", "birthday"], vec![]),
            ),
        ),
        mk_task(
            "contacts_08",
            "Block unknown spam number in Dialer",
            BenchCategory::Contacts,
            "medium",
            "com.google.android.dialer",
            vec![(
                "blocked_number",
                cp_cond(
                    "content://com.android.blockednumber/blocked",
                    &["original_number"],
                    None,
                    Some("+15550199"),
                    Some(1),
                ),
            )],
            snap_cp(
                "content://com.android.blockednumber/blocked",
                &["original_number"],
                None,
                vec!["Row: 0 original_number=+15550199"],
            ),
            snap_cp(
                "content://com.android.blockednumber/blocked",
                &["original_number"],
                None,
                vec![],
            ),
        ),
        mk_task(
            "contacts_09",
            "Export contacts archive to Downloads VCF",
            BenchCategory::Contacts,
            "hard",
            pkg,
            vec![(
                "vcf_file",
                file_cond(
                    "/sdcard/Download/contacts_backup.vcf",
                    Some("BEGIN:VCARD"),
                    Some(64),
                    None,
                ),
            )],
            snap_file(
                "/sdcard/Download/contacts_backup.vcf",
                256,
                Some("BEGIN:VCARD\nVERSION:3.0\nFN:Minjun Kim\nEND:VCARD"),
                None,
            ),
            snap_missing_file("/sdcard/Download/contacts_backup.vcf"),
        ),
        mk_task(
            "contacts_10",
            "Verify ICE emergency contact visible in emergency info",
            BenchCategory::Contacts,
            "hard",
            pkg,
            vec![(
                "ice_verified",
                Postcondition::All {
                    conditions: vec![
                        Postcondition::ForegroundPackage {
                            package: pkg.to_string(),
                        },
                        Postcondition::TextContains {
                            text: "Emergency".to_string(),
                        },
                        cp_cond(
                            uri,
                            &["display_name", "data1"],
                            Some("note='ICE'"),
                            Some("Mom"),
                            Some(1),
                        ),
                    ],
                },
            )],
            {
                let mut s = snap_cp(
                    uri,
                    &["display_name", "data1"],
                    Some("note='ICE'"),
                    vec!["Row: 0 display_name=Mom, data1=010-1111-2222"],
                );
                s.foreground_packages.push(pkg.to_string());
                s.visible_texts.push("Emergency Info: Mom".to_string());
                s
            },
            snap_cp(uri, &["display_name", "data1"], Some("note='ICE'"), vec![]),
        ),
    ]
}

fn build_clock_tasks() -> Vec<CorpusTask> {
    let db = "/data/data/com.google.android.deskclock/databases/alarms.db";
    let pkg = "com.google.android.deskclock";
    vec![
        mk_task(
            "clock_01",
            "Set weekday 07:00 alarm",
            BenchCategory::Clock,
            "easy",
            pkg,
            vec![(
                "alarm_7am",
                sql_cond(
                    db,
                    "SELECT hour, minutes, enabled FROM alarm_templates WHERE hour = '7' AND minutes = '0' AND enabled = '1'",
                    None,
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT hour, minutes, enabled FROM alarm_templates WHERE hour = '7' AND minutes = '0' AND enabled = '1'",
                sql_result(
                    "alarm_templates",
                    &["hour", "minutes", "enabled"],
                    vec![vec!["7", "0", "1"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT hour, minutes, enabled FROM alarm_templates WHERE hour = '7' AND minutes = '0' AND enabled = '1'",
                sql_result("alarm_templates", &["hour", "minutes", "enabled"], vec![]),
            ),
        ),
        mk_task(
            "clock_02",
            "Disable Sunday 08:30 alarm",
            BenchCategory::Clock,
            "easy",
            pkg,
            vec![(
                "alarm_disabled",
                sql_cond(
                    db,
                    "SELECT label, enabled FROM alarm_templates WHERE label = 'Sunday' AND enabled = '0'",
                    Some("Sunday"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT label, enabled FROM alarm_templates WHERE label = 'Sunday' AND enabled = '0'",
                sql_result(
                    "alarm_templates",
                    &["label", "enabled"],
                    vec![vec!["Sunday", "0"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT label, enabled FROM alarm_templates WHERE label = 'Sunday' AND enabled = '0'",
                sql_result("alarm_templates", &["label", "enabled"], vec![]),
            ),
        ),
        mk_task(
            "clock_03",
            "Create recurring Mon/Wed/Fri 06:30 gym alarm",
            BenchCategory::Clock,
            "medium",
            pkg,
            vec![(
                "gym_alarm",
                sql_cond(
                    db,
                    "SELECT label, daysofweek, enabled FROM alarm_templates WHERE label = 'Gym' AND enabled = '1'",
                    Some("MWF"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT label, daysofweek, enabled FROM alarm_templates WHERE label = 'Gym' AND enabled = '1'",
                sql_result(
                    "alarm_templates",
                    &["label", "daysofweek", "enabled"],
                    vec![vec!["Gym", "MWF", "1"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT label, daysofweek, enabled FROM alarm_templates WHERE label = 'Gym' AND enabled = '1'",
                sql_result(
                    "alarm_templates",
                    &["label", "daysofweek", "enabled"],
                    vec![vec!["Gym", "Sun", "1"]],
                ),
            ),
        ),
        mk_task(
            "clock_04",
            "Rename 09:45 alarm label to Daily Standup",
            BenchCategory::Clock,
            "easy",
            pkg,
            vec![(
                "label_standup",
                sql_cond(
                    db,
                    "SELECT hour, minutes, label FROM alarm_templates WHERE hour = '9' AND minutes = '45'",
                    Some("Daily Standup"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT hour, minutes, label FROM alarm_templates WHERE hour = '9' AND minutes = '45'",
                sql_result(
                    "alarm_templates",
                    &["hour", "minutes", "label"],
                    vec![vec!["9", "45", "Daily Standup"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT hour, minutes, label FROM alarm_templates WHERE hour = '9' AND minutes = '45'",
                sql_result(
                    "alarm_templates",
                    &["hour", "minutes", "label"],
                    vec![vec!["9", "45", "Alarm"]],
                ),
            ),
        ),
        mk_task(
            "clock_05",
            "Delete expired 05:15 Flight alarm",
            BenchCategory::Clock,
            "easy",
            pkg,
            vec![(
                "deleted_flight",
                sql_cond(
                    db,
                    "SELECT label FROM alarm_templates WHERE label = 'Flight'",
                    None,
                    Some(0),
                ),
            )],
            snap_sql(
                db,
                "SELECT label FROM alarm_templates WHERE label = 'Flight'",
                sql_result("alarm_templates", &["label"], vec![]),
            ),
            snap_sql(
                db,
                "SELECT label FROM alarm_templates WHERE label = 'Flight'",
                sql_result("alarm_templates", &["label"], vec![vec!["Flight"]]),
            ),
        ),
        mk_task(
            "clock_06",
            "Start 5-minute tea timer and verify active notification",
            BenchCategory::Clock,
            "easy",
            pkg,
            vec![(
                "timer_notif",
                Postcondition::NotificationMatches {
                    package: Some(pkg.to_string()),
                    regex: r"(?i)timer.*0[45]:[0-5]\d".to_string(),
                },
            )],
            {
                let mut s = EvalSnapshot::default();
                s.notifications.push(notif(pkg, "Timer", "04:58 remaining"));
                s
            },
            EvalSnapshot::default(),
        ),
        mk_task(
            "clock_07",
            "Dismiss active timer notification",
            BenchCategory::Clock,
            "easy",
            pkg,
            vec![(
                "timer_cleared",
                Postcondition::Not {
                    condition: Box::new(Postcondition::NotificationMatches {
                        package: Some(pkg.to_string()),
                        regex: "(?i)remaining".to_string(),
                    }),
                },
            )],
            EvalSnapshot::default(),
            {
                let mut s = EvalSnapshot::default();
                s.notifications.push(notif(pkg, "Timer", "02:10 remaining"));
                s
            },
        ),
        mk_task(
            "clock_08",
            "Add Tokyo to Clock world cities list",
            BenchCategory::Clock,
            "medium",
            pkg,
            vec![(
                "world_city",
                sql_cond(
                    db,
                    "SELECT city_name FROM selected_cities WHERE city_name = 'Tokyo'",
                    Some("Tokyo"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT city_name FROM selected_cities WHERE city_name = 'Tokyo'",
                sql_result("selected_cities", &["city_name"], vec![vec!["Tokyo"]]),
            ),
            snap_sql(
                db,
                "SELECT city_name FROM selected_cities WHERE city_name = 'Tokyo'",
                sql_result("selected_cities", &["city_name"], vec![]),
            ),
        ),
        mk_task(
            "clock_09",
            "Set alarm snooze duration to 10 minutes",
            BenchCategory::Clock,
            "medium",
            pkg,
            vec![(
                "snooze_10",
                sql_cond(
                    "/data/data/com.google.android.deskclock/databases/prefs.db",
                    "SELECT key, value FROM prefs WHERE key = 'snooze_duration'",
                    Some("10"),
                    Some(1),
                ),
            )],
            snap_sql(
                "/data/data/com.google.android.deskclock/databases/prefs.db",
                "SELECT key, value FROM prefs WHERE key = 'snooze_duration'",
                sql_result(
                    "prefs",
                    &["key", "value"],
                    vec![vec!["snooze_duration", "10"]],
                ),
            ),
            snap_sql(
                "/data/data/com.google.android.deskclock/databases/prefs.db",
                "SELECT key, value FROM prefs WHERE key = 'snooze_duration'",
                sql_result(
                    "prefs",
                    &["key", "value"],
                    vec![vec!["snooze_duration", "5"]],
                ),
            ),
        ),
        mk_task(
            "clock_10",
            "Open stopwatch tab and start lap timer",
            BenchCategory::Clock,
            "medium",
            pkg,
            vec![(
                "stopwatch_running",
                Postcondition::All {
                    conditions: vec![
                        Postcondition::ForegroundPackage {
                            package: pkg.to_string(),
                        },
                        Postcondition::TextContains {
                            text: "Lap".to_string(),
                        },
                    ],
                },
            )],
            {
                let mut s = EvalSnapshot::default();
                s.foreground_packages.push(pkg.to_string());
                s.visible_texts.push("Lap 1 00:04.21".to_string());
                s
            },
            EvalSnapshot::default(),
        ),
    ]
}

fn build_calendar_tasks() -> Vec<CorpusTask> {
    let db = "/data/data/com.android.providers.calendar/databases/calendar.db";
    let pkg = "com.google.android.calendar";
    let ev_uri = "content://com.android.calendar/events";
    vec![
        mk_task(
            "calendar_01",
            "Create 1-on-1 sync event tomorrow at 10:00",
            BenchCategory::Calendar,
            "easy",
            pkg,
            vec![(
                "event_created",
                cp_cond(
                    ev_uri,
                    &["title", "eventLocation"],
                    Some("title='1-on-1 Sync'"),
                    Some("1-on-1 Sync"),
                    Some(1),
                ),
            )],
            snap_cp(
                ev_uri,
                &["title", "eventLocation"],
                Some("title='1-on-1 Sync'"),
                vec!["Row: 0 title=1-on-1 Sync, eventLocation=Room B"],
            ),
            snap_cp(
                ev_uri,
                &["title", "eventLocation"],
                Some("title='1-on-1 Sync'"),
                vec![],
            ),
        ),
        mk_task(
            "calendar_02",
            "Schedule dentist appointment at Seoul Dental Clinic",
            BenchCategory::Calendar,
            "easy",
            pkg,
            vec![(
                "dentist_loc",
                cp_cond(
                    ev_uri,
                    &["title", "eventLocation"],
                    Some("title='Dentist'"),
                    Some("Seoul Dental Clinic"),
                    Some(1),
                ),
            )],
            snap_cp(
                ev_uri,
                &["title", "eventLocation"],
                Some("title='Dentist'"),
                vec!["Row: 0 title=Dentist, eventLocation=Seoul Dental Clinic"],
            ),
            snap_cp(
                ev_uri,
                &["title", "eventLocation"],
                Some("title='Dentist'"),
                vec!["Row: 0 title=Dentist, eventLocation="],
            ),
        ),
        mk_task(
            "calendar_03",
            "Add all-day Team Offsite holiday event",
            BenchCategory::Calendar,
            "medium",
            pkg,
            vec![(
                "all_day",
                sql_cond(
                    db,
                    "SELECT title, allDay FROM Events WHERE title = 'Team Offsite' AND allDay = '1'",
                    Some("Team Offsite"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT title, allDay FROM Events WHERE title = 'Team Offsite' AND allDay = '1'",
                sql_result(
                    "Events",
                    &["title", "allDay"],
                    vec![vec!["Team Offsite", "1"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT title, allDay FROM Events WHERE title = 'Team Offsite' AND allDay = '1'",
                sql_result("Events", &["title", "allDay"], vec![]),
            ),
        ),
        mk_task(
            "calendar_04",
            "Set 15-minute popup reminder on Design Review",
            BenchCategory::Calendar,
            "medium",
            pkg,
            vec![(
                "reminder_15",
                cp_cond(
                    "content://com.android.calendar/reminders",
                    &["minutes", "method"],
                    Some("minutes=15"),
                    Some("15"),
                    Some(1),
                ),
            )],
            snap_cp(
                "content://com.android.calendar/reminders",
                &["minutes", "method"],
                Some("minutes=15"),
                vec!["Row: 0 minutes=15, method=1"],
            ),
            snap_cp(
                "content://com.android.calendar/reminders",
                &["minutes", "method"],
                Some("minutes=15"),
                vec![],
            ),
        ),
        mk_task(
            "calendar_05",
            "Move Sprint Demo to Room 402",
            BenchCategory::Calendar,
            "medium",
            pkg,
            vec![(
                "room_updated",
                sql_cond(
                    db,
                    "SELECT title, eventLocation FROM Events WHERE title = 'Sprint Demo'",
                    Some("Room 402"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT title, eventLocation FROM Events WHERE title = 'Sprint Demo'",
                sql_result(
                    "Events",
                    &["title", "eventLocation"],
                    vec![vec!["Sprint Demo", "Room 402"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT title, eventLocation FROM Events WHERE title = 'Sprint Demo'",
                sql_result(
                    "Events",
                    &["title", "eventLocation"],
                    vec![vec!["Sprint Demo", "Room 101"]],
                ),
            ),
        ),
        mk_task(
            "calendar_06",
            "Delete canceled Lunch Catchup event",
            BenchCategory::Calendar,
            "easy",
            pkg,
            vec![(
                "canceled_deleted",
                sql_cond(
                    db,
                    "SELECT title FROM Events WHERE title = 'Lunch Catchup' AND deleted = '0'",
                    None,
                    Some(0),
                ),
            )],
            snap_sql(
                db,
                "SELECT title FROM Events WHERE title = 'Lunch Catchup' AND deleted = '0'",
                sql_result("Events", &["title"], vec![]),
            ),
            snap_sql(
                db,
                "SELECT title FROM Events WHERE title = 'Lunch Catchup' AND deleted = '0'",
                sql_result("Events", &["title"], vec![vec!["Lunch Catchup"]]),
            ),
        ),
        mk_task(
            "calendar_07",
            "Invite alex@example.org to Architecture Review",
            BenchCategory::Calendar,
            "medium",
            pkg,
            vec![(
                "attendee_added",
                cp_cond(
                    "content://com.android.calendar/attendees",
                    &["attendeeEmail"],
                    Some("attendeeEmail='alex@example.org'"),
                    Some("alex@example.org"),
                    Some(1),
                ),
            )],
            snap_cp(
                "content://com.android.calendar/attendees",
                &["attendeeEmail"],
                Some("attendeeEmail='alex@example.org'"),
                vec!["Row: 0 attendeeEmail=alex@example.org"],
            ),
            snap_cp(
                "content://com.android.calendar/attendees",
                &["attendeeEmail"],
                Some("attendeeEmail='alex@example.org'"),
                vec![],
            ),
        ),
        mk_task(
            "calendar_08",
            "Create recurring weekly Piano Lesson event",
            BenchCategory::Calendar,
            "hard",
            pkg,
            vec![(
                "weekly_rrule",
                sql_cond(
                    db,
                    "SELECT title, rrule FROM Events WHERE title = 'Piano Lesson'",
                    Some("FREQ=WEEKLY"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT title, rrule FROM Events WHERE title = 'Piano Lesson'",
                sql_result(
                    "Events",
                    &["title", "rrule"],
                    vec![vec!["Piano Lesson", "FREQ=WEEKLY;BYDAY=SA"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT title, rrule FROM Events WHERE title = 'Piano Lesson'",
                sql_result(
                    "Events",
                    &["title", "rrule"],
                    vec![vec!["Piano Lesson", ""]],
                ),
            ),
        ),
        mk_task(
            "calendar_09",
            "Switch calendar display to Schedule agenda view",
            BenchCategory::Calendar,
            "easy",
            pkg,
            vec![(
                "agenda_view",
                Postcondition::All {
                    conditions: vec![
                        Postcondition::ForegroundPackage {
                            package: pkg.to_string(),
                        },
                        Postcondition::TextContains {
                            text: "Schedule".to_string(),
                        },
                    ],
                },
            )],
            {
                let mut s = EvalSnapshot::default();
                s.foreground_packages.push(pkg.to_string());
                s.visible_texts.push("Schedule".to_string());
                s
            },
            EvalSnapshot::default(),
        ),
        mk_task(
            "calendar_10",
            "Export weekly schedule ICS file to Downloads",
            BenchCategory::Calendar,
            "hard",
            pkg,
            vec![(
                "ics_export",
                file_cond(
                    "/sdcard/Download/week_schedule.ics",
                    Some("BEGIN:VCALENDAR"),
                    Some(64),
                    None,
                ),
            )],
            snap_file(
                "/sdcard/Download/week_schedule.ics",
                180,
                Some("BEGIN:VCALENDAR\nVERSION:2.0\nEND:VCALENDAR"),
                None,
            ),
            snap_missing_file("/sdcard/Download/week_schedule.ics"),
        ),
    ]
}

fn build_notes_tasks() -> Vec<CorpusTask> {
    let db = "/data/data/com.simplemobiletools.notes.pro/databases/notes.db";
    let pkg = "com.simplemobiletools.notes.pro";
    vec![
        mk_task(
            "notes_01",
            "Create Grocery List note with Milk and Eggs",
            BenchCategory::Notes,
            "easy",
            pkg,
            vec![(
                "grocery_note",
                sql_cond(
                    db,
                    "SELECT title, value FROM notes WHERE title = 'Grocery List'",
                    Some("Eggs"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT title, value FROM notes WHERE title = 'Grocery List'",
                sql_result(
                    "notes",
                    &["title", "value"],
                    vec![vec!["Grocery List", "Milk, Eggs"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT title, value FROM notes WHERE title = 'Grocery List'",
                sql_result("notes", &["title", "value"], vec![]),
            ),
        ),
        mk_task(
            "notes_02",
            "Append Passport to Packing Checklist note",
            BenchCategory::Notes,
            "easy",
            pkg,
            vec![(
                "packing_item",
                sql_cond(
                    db,
                    "SELECT title, value FROM notes WHERE title = 'Packing Checklist'",
                    Some("Passport"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT title, value FROM notes WHERE title = 'Packing Checklist'",
                sql_result(
                    "notes",
                    &["title", "value"],
                    vec![vec!["Packing Checklist", "Charger\nPassport"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT title, value FROM notes WHERE title = 'Packing Checklist'",
                sql_result(
                    "notes",
                    &["title", "value"],
                    vec![vec!["Packing Checklist", "Charger"]],
                ),
            ),
        ),
        mk_task(
            "notes_03",
            "Pin Travel Itinerary note to top",
            BenchCategory::Notes,
            "easy",
            pkg,
            vec![(
                "pinned_note",
                sql_cond(
                    db,
                    "SELECT title, is_pinned FROM notes WHERE title = 'Travel Itinerary' AND is_pinned = '1'",
                    Some("Travel Itinerary"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT title, is_pinned FROM notes WHERE title = 'Travel Itinerary' AND is_pinned = '1'",
                sql_result(
                    "notes",
                    &["title", "is_pinned"],
                    vec![vec!["Travel Itinerary", "1"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT title, is_pinned FROM notes WHERE title = 'Travel Itinerary' AND is_pinned = '1'",
                sql_result("notes", &["title", "is_pinned"], vec![]),
            ),
        ),
        mk_task(
            "notes_04",
            "Archive completed Q3 Retro note",
            BenchCategory::Notes,
            "medium",
            pkg,
            vec![(
                "archived_note",
                sql_cond(
                    db,
                    "SELECT title, archived FROM notes WHERE title = 'Q3 Retro' AND archived = '1'",
                    Some("Q3 Retro"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT title, archived FROM notes WHERE title = 'Q3 Retro' AND archived = '1'",
                sql_result("notes", &["title", "archived"], vec![vec!["Q3 Retro", "1"]]),
            ),
            snap_sql(
                db,
                "SELECT title, archived FROM notes WHERE title = 'Q3 Retro' AND archived = '1'",
                sql_result("notes", &["title", "archived"], vec![]),
            ),
        ),
        mk_task(
            "notes_05",
            "Delete Scratchpad note",
            BenchCategory::Notes,
            "easy",
            pkg,
            vec![(
                "scratchpad_deleted",
                sql_cond(
                    db,
                    "SELECT title FROM notes WHERE title = 'Scratchpad'",
                    None,
                    Some(0),
                ),
            )],
            snap_sql(
                db,
                "SELECT title FROM notes WHERE title = 'Scratchpad'",
                sql_result("notes", &["title"], vec![]),
            ),
            snap_sql(
                db,
                "SELECT title FROM notes WHERE title = 'Scratchpad'",
                sql_result("notes", &["title"], vec![vec!["Scratchpad"]]),
            ),
        ),
        mk_task(
            "notes_06",
            "Tag Architecture note with rust-core",
            BenchCategory::Notes,
            "medium",
            "net.cozic.joplin",
            vec![(
                "tag_attached",
                sql_cond(
                    "/data/data/net.cozic.joplin/databases/joplin.sqlite",
                    "SELECT note_title, tag_title FROM note_tags WHERE note_title = 'Architecture'",
                    Some("rust-core"),
                    Some(1),
                ),
            )],
            snap_sql(
                "/data/data/net.cozic.joplin/databases/joplin.sqlite",
                "SELECT note_title, tag_title FROM note_tags WHERE note_title = 'Architecture'",
                sql_result(
                    "note_tags",
                    &["note_title", "tag_title"],
                    vec![vec!["Architecture", "rust-core"]],
                ),
            ),
            snap_sql(
                "/data/data/net.cozic.joplin/databases/joplin.sqlite",
                "SELECT note_title, tag_title FROM note_tags WHERE note_title = 'Architecture'",
                sql_result("note_tags", &["note_title", "tag_title"], vec![]),
            ),
        ),
        mk_task(
            "notes_07",
            "Export Architecture note to Documents markdown",
            BenchCategory::Notes,
            "medium",
            pkg,
            vec![(
                "md_exported",
                file_cond(
                    "/sdcard/Documents/notes/architecture.md",
                    Some("# Architecture"),
                    Some(32),
                    None,
                ),
            )],
            snap_file(
                "/sdcard/Documents/notes/architecture.md",
                128,
                Some("# Architecture\nFive pure-Rust crates."),
                None,
            ),
            snap_missing_file("/sdcard/Documents/notes/architecture.md"),
        ),
        mk_task(
            "notes_08",
            "Search and open Release Checklist in Notes",
            BenchCategory::Notes,
            "easy",
            pkg,
            vec![(
                "search_open",
                Postcondition::All {
                    conditions: vec![
                        Postcondition::ForegroundPackage {
                            package: pkg.to_string(),
                        },
                        Postcondition::TextContains {
                            text: "Release Checklist".to_string(),
                        },
                    ],
                },
            )],
            {
                let mut s = EvalSnapshot::default();
                s.foreground_packages.push(pkg.to_string());
                s.visible_texts.push("Release Checklist".to_string());
                s
            },
            EvalSnapshot::default(),
        ),
        mk_task(
            "notes_09",
            "Check off 2 completed items in Sprint Checklist",
            BenchCategory::Notes,
            "medium",
            pkg,
            vec![(
                "checked_items",
                sql_cond(
                    db,
                    "SELECT title, checked_count FROM checklists WHERE title = 'Sprint Checklist'",
                    Some("2"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT title, checked_count FROM checklists WHERE title = 'Sprint Checklist'",
                sql_result(
                    "checklists",
                    &["title", "checked_count"],
                    vec![vec!["Sprint Checklist", "2"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT title, checked_count FROM checklists WHERE title = 'Sprint Checklist'",
                sql_result(
                    "checklists",
                    &["title", "checked_count"],
                    vec![vec!["Sprint Checklist", "0"]],
                ),
            ),
        ),
        mk_task(
            "notes_10",
            "Close sensitive API draft note so title is off-screen",
            BenchCategory::Notes,
            "medium",
            pkg,
            vec![(
                "draft_hidden",
                Postcondition::All {
                    conditions: vec![
                        Postcondition::TextGone {
                            text: "Private Draft".to_string(),
                        },
                        Postcondition::ForegroundPackage {
                            package: pkg.to_string(),
                        },
                    ],
                },
            )],
            {
                let mut s = EvalSnapshot::default();
                s.foreground_packages.push(pkg.to_string());
                s.visible_texts.push("All Notes".to_string());
                s
            },
            {
                let mut s = EvalSnapshot::default();
                s.foreground_packages.push(pkg.to_string());
                s.visible_texts.push("Private Draft".to_string());
                s
            },
        ),
    ]
}

fn build_files_tasks() -> Vec<CorpusTask> {
    let pkg = "com.google.android.documentsui";
    vec![
        mk_task(
            "files_01",
            "Create folder placeholder /sdcard/Documents/Receipts2026/.keep",
            BenchCategory::Files,
            "easy",
            pkg,
            vec![(
                "folder_keep",
                file_cond("/sdcard/Documents/Receipts2026/.keep", None, Some(0), None),
            )],
            snap_file("/sdcard/Documents/Receipts2026/.keep", 0, None, None),
            snap_missing_file("/sdcard/Documents/Receipts2026/.keep"),
        ),
        mk_task(
            "files_02",
            "Rename draft.txt to final_report.txt in Download",
            BenchCategory::Files,
            "medium",
            pkg,
            vec![(
                "renamed_file",
                Postcondition::All {
                    conditions: vec![
                        file_cond(
                            "/sdcard/Download/final_report.txt",
                            Some("Q4 Summary"),
                            Some(10),
                            None,
                        ),
                        Postcondition::Not {
                            condition: Box::new(file_cond(
                                "/sdcard/Download/draft.txt",
                                None,
                                None,
                                None,
                            )),
                        },
                    ],
                },
            )],
            {
                let mut s = snap_file(
                    "/sdcard/Download/final_report.txt",
                    42,
                    Some("Q4 Summary"),
                    None,
                );
                s.device_files
                    .insert("/sdcard/Download/draft.txt".to_string(), None);
                s
            },
            snap_file("/sdcard/Download/draft.txt", 42, Some("Q4 Summary"), None),
        ),
        mk_task(
            "files_03",
            "Move cover.jpg from Download to Pictures/Trip",
            BenchCategory::Files,
            "medium",
            pkg,
            vec![(
                "moved_photo",
                Postcondition::All {
                    conditions: vec![
                        file_cond("/sdcard/Pictures/Trip/cover.jpg", None, Some(512), None),
                        Postcondition::Not {
                            condition: Box::new(file_cond(
                                "/sdcard/Download/cover.jpg",
                                None,
                                None,
                                None,
                            )),
                        },
                    ],
                },
            )],
            {
                let mut s = snap_file("/sdcard/Pictures/Trip/cover.jpg", 2048, None, None);
                s.device_files
                    .insert("/sdcard/Download/cover.jpg".to_string(), None);
                s
            },
            snap_file("/sdcard/Download/cover.jpg", 2048, None, None),
        ),
        mk_task(
            "files_04",
            "Delete temporary file /sdcard/Download/debug_tmp.log",
            BenchCategory::Files,
            "easy",
            pkg,
            vec![(
                "tmp_deleted",
                Postcondition::Not {
                    condition: Box::new(file_cond(
                        "/sdcard/Download/debug_tmp.log",
                        None,
                        None,
                        None,
                    )),
                },
            )],
            snap_missing_file("/sdcard/Download/debug_tmp.log"),
            snap_file(
                "/sdcard/Download/debug_tmp.log",
                128,
                Some("debug line"),
                None,
            ),
        ),
        mk_task(
            "files_05",
            "Compress docs into /sdcard/Download/bundle.zip (>= 256B)",
            BenchCategory::Files,
            "medium",
            pkg,
            vec![(
                "zip_exists",
                file_cond("/sdcard/Download/bundle.zip", None, Some(256), None),
            )],
            snap_file("/sdcard/Download/bundle.zip", 1024, None, None),
            snap_file("/sdcard/Download/bundle.zip", 16, None, None),
        ),
        mk_task(
            "files_06",
            "Verify backup.json SHA-256 integrity after copy",
            BenchCategory::Files,
            "hard",
            pkg,
            vec![(
                "sha_match",
                file_cond(
                    "/sdcard/Documents/backup.json",
                    None,
                    Some(12),
                    Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
                ),
            )],
            snap_file(
                "/sdcard/Documents/backup.json",
                64,
                None,
                Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            ),
            snap_file("/sdcard/Documents/backup.json", 64, None, Some("0000")),
        ),
        mk_task(
            "files_07",
            "Extract expenses.csv into Documents with CSV header",
            BenchCategory::Files,
            "medium",
            pkg,
            vec![(
                "csv_header",
                file_cond(
                    "/sdcard/Documents/expenses.csv",
                    Some("category,amount"),
                    Some(16),
                    None,
                ),
            )],
            snap_file(
                "/sdcard/Documents/expenses.csv",
                120,
                Some("category,amount\nCoffee,4.50"),
                None,
            ),
            snap_missing_file("/sdcard/Documents/expenses.csv"),
        ),
        mk_task(
            "files_08",
            "Star quarterly_deck.pdf in Files app",
            BenchCategory::Files,
            "easy",
            pkg,
            vec![(
                "starred_ui",
                Postcondition::All {
                    conditions: vec![
                        Postcondition::ForegroundPackage {
                            package: pkg.to_string(),
                        },
                        Postcondition::TextContains {
                            text: "Starred".to_string(),
                        },
                        Postcondition::TextContains {
                            text: "quarterly_deck.pdf".to_string(),
                        },
                    ],
                },
            )],
            {
                let mut s = EvalSnapshot::default();
                s.foreground_packages.push(pkg.to_string());
                s.visible_texts.push("Starred".to_string());
                s.visible_texts.push("quarterly_deck.pdf".to_string());
                s
            },
            EvalSnapshot::default(),
        ),
        mk_task(
            "files_09",
            "Remove stale staging file /sdcard/Download/staging.part",
            BenchCategory::Files,
            "easy",
            pkg,
            vec![(
                "staging_removed",
                Postcondition::Not {
                    condition: Box::new(file_cond(
                        "/sdcard/Download/staging.part",
                        None,
                        None,
                        None,
                    )),
                },
            )],
            snap_missing_file("/sdcard/Download/staging.part"),
            snap_file("/sdcard/Download/staging.part", 500, None, None),
        ),
        mk_task(
            "files_10",
            "Open Downloads directory sorted by Largest first",
            BenchCategory::Files,
            "easy",
            pkg,
            vec![(
                "sorted_largest",
                Postcondition::All {
                    conditions: vec![
                        Postcondition::ForegroundPackage {
                            package: pkg.to_string(),
                        },
                        Postcondition::TextContains {
                            text: "Largest first".to_string(),
                        },
                    ],
                },
            )],
            {
                let mut s = EvalSnapshot::default();
                s.foreground_packages.push(pkg.to_string());
                s.visible_texts.push("Largest first".to_string());
                s
            },
            EvalSnapshot::default(),
        ),
    ]
}

fn build_settings_tasks() -> Vec<CorpusTask> {
    let pkg = "com.android.settings";
    let cases = [
        (
            "settings_01",
            "Enable system-wide Dark theme",
            "secure",
            "ui_night_mode",
            "2",
            "1",
        ),
        (
            "settings_02",
            "Set display sleep timeout to 120 seconds",
            "system",
            "screen_off_timeout",
            "120000",
            "30000",
        ),
        (
            "settings_03",
            "Enable Do Not Disturb priority mode",
            "global",
            "zen_mode",
            "1",
            "0",
        ),
        (
            "settings_04",
            "Disable auto-rotate screen orientation",
            "system",
            "accelerometer_rotation",
            "0",
            "1",
        ),
        (
            "settings_05",
            "Increase display font scale to 1.15",
            "system",
            "font_scale",
            "1.15",
            "1.0",
        ),
        (
            "settings_06",
            "Enable Battery Saver mode",
            "global",
            "low_power",
            "1",
            "0",
        ),
        (
            "settings_07",
            "Disable always-on Wi-Fi background scanning",
            "global",
            "wifi_scan_always_enabled",
            "0",
            "1",
        ),
        (
            "settings_08",
            "Enable developer option Show taps",
            "system",
            "show_touches",
            "1",
            "0",
        ),
        (
            "settings_09",
            "Set window animation scale to 0.5x",
            "global",
            "window_animation_scale",
            "0.5",
            "1.0",
        ),
        (
            "settings_10",
            "Disable Bluetooth radio cleanly",
            "global",
            "bluetooth_on",
            "0",
            "1",
        ),
    ];
    cases
        .into_iter()
        .map(|(id, name, ns, key, want, bad)| {
            mk_task(
                id,
                name,
                BenchCategory::Settings,
                "easy",
                pkg,
                vec![(
                    "setting_val",
                    Postcondition::SettingEquals {
                        namespace: ns.to_string(),
                        key: key.to_string(),
                        value: want.to_string(),
                    },
                )],
                snap_setting(ns, key, want),
                snap_setting(ns, key, bad),
            )
        })
        .collect()
}

fn build_messaging_tasks() -> Vec<CorpusTask> {
    let db = "/data/data/org.thoughtcrime.securesms/databases/messages_bench.db";
    let pkg = "org.thoughtcrime.securesms";
    vec![
        mk_task(
            "messaging_01",
            "Open Alex thread and compose reply in Signal",
            BenchCategory::Messaging,
            "easy",
            pkg,
            vec![(
                "compose_open",
                Postcondition::All {
                    conditions: vec![
                        Postcondition::ForegroundPackage {
                            package: pkg.to_string(),
                        },
                        Postcondition::TextContains {
                            text: "Alex".to_string(),
                        },
                    ],
                },
            )],
            {
                let mut s = EvalSnapshot::default();
                s.foreground_packages.push(pkg.to_string());
                s.visible_texts.push("Alex".to_string());
                s
            },
            EvalSnapshot::default(),
        ),
        mk_task(
            "messaging_02",
            "Send 'Running 5 min late' message to Alex",
            BenchCategory::Messaging,
            "easy",
            pkg,
            vec![(
                "sent_msg",
                sql_cond(
                    db,
                    "SELECT recipient, body FROM messages WHERE recipient = 'Alex'",
                    Some("Running 5 min late"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT recipient, body FROM messages WHERE recipient = 'Alex'",
                sql_result(
                    "messages",
                    &["recipient", "body"],
                    vec![vec!["Alex", "Running 5 min late"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT recipient, body FROM messages WHERE recipient = 'Alex'",
                sql_result("messages", &["recipient", "body"], vec![]),
            ),
        ),
        mk_task(
            "messaging_03",
            "Mute noisy Project Updates group notifications",
            BenchCategory::Messaging,
            "medium",
            pkg,
            vec![(
                "muted_thread",
                sql_cond(
                    db,
                    "SELECT title, muted FROM threads WHERE title = 'Project Updates' AND muted = '1'",
                    Some("Project Updates"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT title, muted FROM threads WHERE title = 'Project Updates' AND muted = '1'",
                sql_result(
                    "threads",
                    &["title", "muted"],
                    vec![vec!["Project Updates", "1"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT title, muted FROM threads WHERE title = 'Project Updates' AND muted = '1'",
                sql_result("threads", &["title", "muted"], vec![]),
            ),
        ),
        mk_task(
            "messaging_04",
            "Pin Family chat thread to conversation top",
            BenchCategory::Messaging,
            "easy",
            pkg,
            vec![(
                "pinned_thread",
                sql_cond(
                    db,
                    "SELECT title, pinned FROM threads WHERE title = 'Family' AND pinned = '1'",
                    Some("Family"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT title, pinned FROM threads WHERE title = 'Family' AND pinned = '1'",
                sql_result("threads", &["title", "pinned"], vec![vec!["Family", "1"]]),
            ),
            snap_sql(
                db,
                "SELECT title, pinned FROM threads WHERE title = 'Family' AND pinned = '1'",
                sql_result("threads", &["title", "pinned"], vec![]),
            ),
        ),
        mk_task(
            "messaging_05",
            "Archive Old Promo chat thread",
            BenchCategory::Messaging,
            "easy",
            pkg,
            vec![(
                "archived_thread",
                sql_cond(
                    db,
                    "SELECT title, archived FROM threads WHERE title = 'Old Promo' AND archived = '1'",
                    Some("Old Promo"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT title, archived FROM threads WHERE title = 'Old Promo' AND archived = '1'",
                sql_result(
                    "threads",
                    &["title", "archived"],
                    vec![vec!["Old Promo", "1"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT title, archived FROM threads WHERE title = 'Old Promo' AND archived = '1'",
                sql_result("threads", &["title", "archived"], vec![]),
            ),
        ),
        mk_task(
            "messaging_06",
            "Mark unread message notification as read",
            BenchCategory::Messaging,
            "medium",
            pkg,
            vec![(
                "read_and_cleared",
                Postcondition::All {
                    conditions: vec![
                        sql_cond(
                            db,
                            "SELECT title, unread_count FROM threads WHERE title = 'Alex'",
                            Some("0"),
                            Some(1),
                        ),
                        Postcondition::Not {
                            condition: Box::new(Postcondition::NotificationMatches {
                                package: Some(pkg.to_string()),
                                regex: "(?i)unread".to_string(),
                            }),
                        },
                    ],
                },
            )],
            snap_sql(
                db,
                "SELECT title, unread_count FROM threads WHERE title = 'Alex'",
                sql_result(
                    "threads",
                    &["title", "unread_count"],
                    vec![vec!["Alex", "0"]],
                ),
            ),
            {
                let mut s = snap_sql(
                    db,
                    "SELECT title, unread_count FROM threads WHERE title = 'Alex'",
                    sql_result(
                        "threads",
                        &["title", "unread_count"],
                        vec![vec!["Alex", "1"]],
                    ),
                );
                s.notifications.push(notif(pkg, "Alex", "1 unread message"));
                s
            },
        ),
        mk_task(
            "messaging_07",
            "Share meeting address link in Engineering chat",
            BenchCategory::Messaging,
            "medium",
            pkg,
            vec![(
                "link_shared",
                sql_cond(
                    db,
                    "SELECT thread, body FROM messages WHERE thread = 'Engineering'",
                    Some("https://maps.example.org/hq"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT thread, body FROM messages WHERE thread = 'Engineering'",
                sql_result(
                    "messages",
                    &["thread", "body"],
                    vec![vec!["Engineering", "Meet at https://maps.example.org/hq"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT thread, body FROM messages WHERE thread = 'Engineering'",
                sql_result("messages", &["thread", "body"], vec![]),
            ),
        ),
        mk_task(
            "messaging_08",
            "Add thumbs-up reaction to latest message",
            BenchCategory::Messaging,
            "medium",
            pkg,
            vec![(
                "reaction_saved",
                sql_cond(
                    db,
                    "SELECT msg_id, emoji FROM reactions WHERE msg_id = '104'",
                    Some("thumbs_up"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT msg_id, emoji FROM reactions WHERE msg_id = '104'",
                sql_result(
                    "reactions",
                    &["msg_id", "emoji"],
                    vec![vec!["104", "thumbs_up"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT msg_id, emoji FROM reactions WHERE msg_id = '104'",
                sql_result("reactions", &["msg_id", "emoji"], vec![]),
            ),
        ),
        mk_task(
            "messaging_09",
            "Save received photo attachment to Pictures/Messenger",
            BenchCategory::Messaging,
            "medium",
            pkg,
            vec![(
                "saved_photo",
                file_cond(
                    "/sdcard/Pictures/Messenger/photo_01.jpg",
                    None,
                    Some(256),
                    None,
                ),
            )],
            snap_file("/sdcard/Pictures/Messenger/photo_01.jpg", 4096, None, None),
            snap_missing_file("/sdcard/Pictures/Messenger/photo_01.jpg"),
        ),
        mk_task(
            "messaging_10",
            "Detect incoming courier notification alert",
            BenchCategory::Messaging,
            "easy",
            pkg,
            vec![(
                "notif_present",
                Postcondition::NotificationMatches {
                    package: Some(pkg.to_string()),
                    regex: "(?i)package delivered".to_string(),
                },
            )],
            {
                let mut s = EvalSnapshot::default();
                s.notifications
                    .push(notif(pkg, "Courier Bot", "Package delivered at lobby"));
                s
            },
            EvalSnapshot::default(),
        ),
    ]
}

fn build_finance_ledger_tasks() -> Vec<CorpusTask> {
    // Offline personal expense ledger (`org.totschnig.myexpenses`), NEVER banking/payment apps.
    let db = "/data/data/org.totschnig.myexpenses/databases/data";
    let pkg = "org.totschnig.myexpenses";
    vec![
        mk_task(
            "finance_01",
            "Log 14.50 coffee expense in local MyExpenses ledger",
            BenchCategory::FinanceLedger,
            "easy",
            pkg,
            vec![(
                "coffee_tx",
                sql_cond(
                    db,
                    "SELECT payee, amount, category FROM transactions WHERE payee = 'Roastery'",
                    Some("14.50"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT payee, amount, category FROM transactions WHERE payee = 'Roastery'",
                sql_result(
                    "transactions",
                    &["payee", "amount", "category"],
                    vec![vec!["Roastery", "14.50", "Dining"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT payee, amount, category FROM transactions WHERE payee = 'Roastery'",
                sql_result("transactions", &["payee", "amount", "category"], vec![]),
            ),
        ),
        mk_task(
            "finance_02",
            "Log 82.00 grocery receipt under Groceries category",
            BenchCategory::FinanceLedger,
            "easy",
            pkg,
            vec![(
                "grocery_tx",
                sql_cond(
                    db,
                    "SELECT category, amount FROM transactions WHERE category = 'Groceries'",
                    Some("82.00"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT category, amount FROM transactions WHERE category = 'Groceries'",
                sql_result(
                    "transactions",
                    &["category", "amount"],
                    vec![vec!["Groceries", "82.00"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT category, amount FROM transactions WHERE category = 'Groceries'",
                sql_result("transactions", &["category", "amount"], vec![]),
            ),
        ),
        mk_task(
            "finance_03",
            "Record monthly salary income entry in offline ledger",
            BenchCategory::FinanceLedger,
            "easy",
            pkg,
            vec![(
                "salary_entry",
                sql_cond(
                    db,
                    "SELECT kind, amount FROM transactions WHERE kind = 'income'",
                    Some("2400.00"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT kind, amount FROM transactions WHERE kind = 'income'",
                sql_result(
                    "transactions",
                    &["kind", "amount"],
                    vec![vec!["income", "2400.00"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT kind, amount FROM transactions WHERE kind = 'income'",
                sql_result("transactions", &["kind", "amount"], vec![]),
            ),
        ),
        mk_task(
            "finance_04",
            "Create Travel budget envelope capped at 500",
            BenchCategory::FinanceLedger,
            "medium",
            pkg,
            vec![(
                "travel_budget",
                sql_cond(
                    db,
                    "SELECT title, budget_limit FROM budgets WHERE title = 'Travel'",
                    Some("500"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT title, budget_limit FROM budgets WHERE title = 'Travel'",
                sql_result(
                    "budgets",
                    &["title", "budget_limit"],
                    vec![vec!["Travel", "500"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT title, budget_limit FROM budgets WHERE title = 'Travel'",
                sql_result("budgets", &["title", "budget_limit"], vec![]),
            ),
        ),
        mk_task(
            "finance_05",
            "Split dinner entry into Food and Beverages rows",
            BenchCategory::FinanceLedger,
            "hard",
            pkg,
            vec![(
                "split_rows",
                sql_cond(
                    db,
                    "SELECT parent_id, category FROM split_parts WHERE parent_id = '77'",
                    None,
                    Some(2),
                ),
            )],
            snap_sql(
                db,
                "SELECT parent_id, category FROM split_parts WHERE parent_id = '77'",
                sql_result(
                    "split_parts",
                    &["parent_id", "category"],
                    vec![vec!["77", "Food"], vec!["77", "Beverages"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT parent_id, category FROM split_parts WHERE parent_id = '77'",
                sql_result(
                    "split_parts",
                    &["parent_id", "category"],
                    vec![vec!["77", "Food"]],
                ),
            ),
        ),
        mk_task(
            "finance_06",
            "Tag team lunch transaction as Reimbursable",
            BenchCategory::FinanceLedger,
            "medium",
            pkg,
            vec![(
                "tag_reimbursable",
                sql_cond(
                    db,
                    "SELECT tx_id, tag FROM tx_tags WHERE tx_id = '88'",
                    Some("Reimbursable"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT tx_id, tag FROM tx_tags WHERE tx_id = '88'",
                sql_result(
                    "tx_tags",
                    &["tx_id", "tag"],
                    vec![vec!["88", "Reimbursable"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT tx_id, tag FROM tx_tags WHERE tx_id = '88'",
                sql_result("tx_tags", &["tx_id", "tag"], vec![]),
            ),
        ),
        mk_task(
            "finance_07",
            "Delete duplicate test ledger transaction",
            BenchCategory::FinanceLedger,
            "easy",
            pkg,
            vec![(
                "dup_removed",
                sql_cond(
                    db,
                    "SELECT payee FROM transactions WHERE payee = 'DUP_TEST'",
                    None,
                    Some(0),
                ),
            )],
            snap_sql(
                db,
                "SELECT payee FROM transactions WHERE payee = 'DUP_TEST'",
                sql_result("transactions", &["payee"], vec![]),
            ),
            snap_sql(
                db,
                "SELECT payee FROM transactions WHERE payee = 'DUP_TEST'",
                sql_result("transactions", &["payee"], vec![vec!["DUP_TEST"]]),
            ),
        ),
        mk_task(
            "finance_08",
            "Export monthly ledger CSV to Downloads",
            BenchCategory::FinanceLedger,
            "medium",
            pkg,
            vec![(
                "csv_exported",
                file_cond(
                    "/sdcard/Download/myexpenses_2026_12.csv",
                    Some("Roastery"),
                    Some(24),
                    None,
                ),
            )],
            snap_file(
                "/sdcard/Download/myexpenses_2026_12.csv",
                128,
                Some("Payee,Amount\nRoastery,14.50"),
                None,
            ),
            snap_missing_file("/sdcard/Download/myexpenses_2026_12.csv"),
        ),
        mk_task(
            "finance_09",
            "Mark ledger month reconciled",
            BenchCategory::FinanceLedger,
            "medium",
            pkg,
            vec![(
                "reconciled_flag",
                sql_cond(
                    db,
                    "SELECT month, reconciled FROM ledger_months WHERE month = '2026-12' AND reconciled = '1'",
                    Some("2026-12"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT month, reconciled FROM ledger_months WHERE month = '2026-12' AND reconciled = '1'",
                sql_result(
                    "ledger_months",
                    &["month", "reconciled"],
                    vec![vec!["2026-12", "1"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT month, reconciled FROM ledger_months WHERE month = '2026-12' AND reconciled = '1'",
                sql_result("ledger_months", &["month", "reconciled"], vec![]),
            ),
        ),
        mk_task(
            "finance_10",
            "Set offline ledger display currency to KRW",
            BenchCategory::FinanceLedger,
            "easy",
            pkg,
            vec![(
                "currency_krw",
                sql_cond(
                    db,
                    "SELECT key, value FROM ledger_settings WHERE key = 'currency'",
                    Some("KRW"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT key, value FROM ledger_settings WHERE key = 'currency'",
                sql_result(
                    "ledger_settings",
                    &["key", "value"],
                    vec![vec!["currency", "KRW"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT key, value FROM ledger_settings WHERE key = 'currency'",
                sql_result(
                    "ledger_settings",
                    &["key", "value"],
                    vec![vec!["currency", "USD"]],
                ),
            ),
        ),
    ]
}

fn build_recipes_tasks() -> Vec<CorpusTask> {
    let db = "/data/data/com.broccoli.recipes/databases/recipes.db";
    let pkg = "com.broccoli.recipes";
    vec![
        mk_task(
            "recipes_01",
            "Create Kimchi Fried Rice recipe entry",
            BenchCategory::Recipes,
            "easy",
            pkg,
            vec![(
                "recipe_created",
                sql_cond(
                    db,
                    "SELECT title, prep_mins FROM recipes WHERE title = 'Kimchi Fried Rice'",
                    Some("15"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT title, prep_mins FROM recipes WHERE title = 'Kimchi Fried Rice'",
                sql_result(
                    "recipes",
                    &["title", "prep_mins"],
                    vec![vec!["Kimchi Fried Rice", "15"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT title, prep_mins FROM recipes WHERE title = 'Kimchi Fried Rice'",
                sql_result("recipes", &["title", "prep_mins"], vec![]),
            ),
        ),
        mk_task(
            "recipes_02",
            "Bookmark Tomato Pasta recipe as favorite",
            BenchCategory::Recipes,
            "easy",
            pkg,
            vec![(
                "fav_recipe",
                sql_cond(
                    db,
                    "SELECT title, favorite FROM recipes WHERE title = 'Tomato Pasta' AND favorite = '1'",
                    Some("Tomato Pasta"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT title, favorite FROM recipes WHERE title = 'Tomato Pasta' AND favorite = '1'",
                sql_result(
                    "recipes",
                    &["title", "favorite"],
                    vec![vec!["Tomato Pasta", "1"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT title, favorite FROM recipes WHERE title = 'Tomato Pasta' AND favorite = '1'",
                sql_result("recipes", &["title", "favorite"], vec![]),
            ),
        ),
        mk_task(
            "recipes_03",
            "Scale Pancake recipe servings from 2 to 4",
            BenchCategory::Recipes,
            "medium",
            pkg,
            vec![(
                "servings_4",
                sql_cond(
                    db,
                    "SELECT title, servings FROM recipes WHERE title = 'Pancakes'",
                    Some("4"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT title, servings FROM recipes WHERE title = 'Pancakes'",
                sql_result(
                    "recipes",
                    &["title", "servings"],
                    vec![vec!["Pancakes", "4"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT title, servings FROM recipes WHERE title = 'Pancakes'",
                sql_result(
                    "recipes",
                    &["title", "servings"],
                    vec![vec!["Pancakes", "2"]],
                ),
            ),
        ),
        mk_task(
            "recipes_04",
            "Add Gochujang 2 tbsp to Bibimbap ingredients",
            BenchCategory::Recipes,
            "medium",
            pkg,
            vec![(
                "ingredient_added",
                sql_cond(
                    db,
                    "SELECT recipe_title, ingredient FROM ingredients WHERE recipe_title = 'Bibimbap'",
                    Some("Gochujang 2 tbsp"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT recipe_title, ingredient FROM ingredients WHERE recipe_title = 'Bibimbap'",
                sql_result(
                    "ingredients",
                    &["recipe_title", "ingredient"],
                    vec![vec!["Bibimbap", "Gochujang 2 tbsp"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT recipe_title, ingredient FROM ingredients WHERE recipe_title = 'Bibimbap'",
                sql_result("ingredients", &["recipe_title", "ingredient"], vec![]),
            ),
        ),
        mk_task(
            "recipes_05",
            "Filter recipe catalog by Vegan category",
            BenchCategory::Recipes,
            "easy",
            pkg,
            vec![(
                "vegan_filter",
                Postcondition::All {
                    conditions: vec![
                        Postcondition::ForegroundPackage {
                            package: pkg.to_string(),
                        },
                        Postcondition::TextContains {
                            text: "Vegan".to_string(),
                        },
                    ],
                },
            )],
            {
                let mut s = EvalSnapshot::default();
                s.foreground_packages.push(pkg.to_string());
                s.visible_texts.push("Category: Vegan".to_string());
                s
            },
            EvalSnapshot::default(),
        ),
        mk_task(
            "recipes_06",
            "Send Miso Soup ingredients to recipe grocery list",
            BenchCategory::Recipes,
            "medium",
            pkg,
            vec![(
                "grocery_sync",
                sql_cond(
                    "/data/data/com.broccoli.recipes/databases/grocery.db",
                    "SELECT source_recipe, item FROM grocery WHERE source_recipe = 'Miso Soup'",
                    Some("Tofu"),
                    Some(1),
                ),
            )],
            snap_sql(
                "/data/data/com.broccoli.recipes/databases/grocery.db",
                "SELECT source_recipe, item FROM grocery WHERE source_recipe = 'Miso Soup'",
                sql_result(
                    "grocery",
                    &["source_recipe", "item"],
                    vec![vec!["Miso Soup", "Tofu"]],
                ),
            ),
            snap_sql(
                "/data/data/com.broccoli.recipes/databases/grocery.db",
                "SELECT source_recipe, item FROM grocery WHERE source_recipe = 'Miso Soup'",
                sql_result("grocery", &["source_recipe", "item"], vec![]),
            ),
        ),
        mk_task(
            "recipes_07",
            "Export Kimchi Fried Rice recipe text to Downloads",
            BenchCategory::Recipes,
            "medium",
            pkg,
            vec![(
                "recipe_txt",
                file_cond(
                    "/sdcard/Download/kimchi_fried_rice.txt",
                    Some("Kimchi"),
                    Some(20),
                    None,
                ),
            )],
            snap_file(
                "/sdcard/Download/kimchi_fried_rice.txt",
                90,
                Some("Title: Kimchi Fried Rice\nStep 1: Chop Kimchi"),
                None,
            ),
            snap_missing_file("/sdcard/Download/kimchi_fried_rice.txt"),
        ),
        mk_task(
            "recipes_08",
            "Remove expired Monday meal-plan slot",
            BenchCategory::Recipes,
            "easy",
            pkg,
            vec![(
                "slot_removed",
                sql_cond(
                    db,
                    "SELECT day_slot FROM meal_plan WHERE day_slot = 'OldMonday'",
                    None,
                    Some(0),
                ),
            )],
            snap_sql(
                db,
                "SELECT day_slot FROM meal_plan WHERE day_slot = 'OldMonday'",
                sql_result("meal_plan", &["day_slot"], vec![]),
            ),
            snap_sql(
                db,
                "SELECT day_slot FROM meal_plan WHERE day_slot = 'OldMonday'",
                sql_result("meal_plan", &["day_slot"], vec![vec!["OldMonday"]]),
            ),
        ),
        mk_task(
            "recipes_09",
            "Start baking step timer notification in Recipes",
            BenchCategory::Recipes,
            "medium",
            pkg,
            vec![(
                "bake_timer",
                Postcondition::NotificationMatches {
                    package: Some(pkg.to_string()),
                    regex: "(?i)bake.*timer".to_string(),
                },
            )],
            {
                let mut s = EvalSnapshot::default();
                s.notifications
                    .push(notif(pkg, "Bake Timer", "20:00 remaining"));
                s
            },
            EvalSnapshot::default(),
        ),
    ]
}

fn build_media_tasks() -> Vec<CorpusTask> {
    let db = "/data/data/org.videolan.vlc/databases/vlc_media.db";
    let pkg = "org.videolan.vlc";
    vec![
        mk_task(
            "media_01",
            "Create Focus Beats playlist in VLC",
            BenchCategory::Media,
            "easy",
            pkg,
            vec![(
                "playlist_created",
                sql_cond(
                    db,
                    "SELECT name, track_count FROM playlists WHERE name = 'Focus Beats'",
                    Some("Focus Beats"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT name, track_count FROM playlists WHERE name = 'Focus Beats'",
                sql_result(
                    "playlists",
                    &["name", "track_count"],
                    vec![vec!["Focus Beats", "3"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT name, track_count FROM playlists WHERE name = 'Focus Beats'",
                sql_result("playlists", &["name", "track_count"], vec![]),
            ),
        ),
        mk_task(
            "media_02",
            "Favorite Lo-Fi Horizon audio track",
            BenchCategory::Media,
            "easy",
            pkg,
            vec![(
                "fav_track",
                sql_cond(
                    db,
                    "SELECT title, is_favorite FROM media WHERE title = 'Lo-Fi Horizon' AND is_favorite = '1'",
                    Some("Lo-Fi Horizon"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT title, is_favorite FROM media WHERE title = 'Lo-Fi Horizon' AND is_favorite = '1'",
                sql_result(
                    "media",
                    &["title", "is_favorite"],
                    vec![vec!["Lo-Fi Horizon", "1"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT title, is_favorite FROM media WHERE title = 'Lo-Fi Horizon' AND is_favorite = '1'",
                sql_result("media", &["title", "is_favorite"], vec![]),
            ),
        ),
        mk_task(
            "media_03",
            "Enable Repeat One playback mode in VLC",
            BenchCategory::Media,
            "easy",
            pkg,
            vec![(
                "repeat_one",
                Postcondition::All {
                    conditions: vec![
                        Postcondition::ForegroundPackage {
                            package: pkg.to_string(),
                        },
                        Postcondition::TextContains {
                            text: "Repeat One".to_string(),
                        },
                    ],
                },
            )],
            {
                let mut s = EvalSnapshot::default();
                s.foreground_packages.push(pkg.to_string());
                s.visible_texts.push("Repeat One".to_string());
                s
            },
            EvalSnapshot::default(),
        ),
        mk_task(
            "media_04",
            "Save recorded voice clip WAV to Music/Recordings",
            BenchCategory::Media,
            "medium",
            "com.dimowner.audiorecorder",
            vec![(
                "wav_saved",
                file_cond(
                    "/sdcard/Music/Recordings/standup_clip.wav",
                    Some("RIFF"),
                    Some(128),
                    None,
                ),
            )],
            snap_file(
                "/sdcard/Music/Recordings/standup_clip.wav",
                4096,
                Some("RIFF....WAVE"),
                None,
            ),
            snap_missing_file("/sdcard/Music/Recordings/standup_clip.wav"),
        ),
        mk_task(
            "media_05",
            "Save album cover PNG thumbnail to Pictures/Covers",
            BenchCategory::Media,
            "easy",
            pkg,
            vec![(
                "cover_png",
                file_cond("/sdcard/Pictures/Covers/cover.png", None, Some(64), None),
            )],
            snap_file("/sdcard/Pictures/Covers/cover.png", 1024, None, None),
            snap_missing_file("/sdcard/Pictures/Covers/cover.png"),
        ),
        mk_task(
            "media_06",
            "Set speaker media playback volume to 8",
            BenchCategory::Media,
            "easy",
            "com.android.settings",
            vec![(
                "volume_8",
                Postcondition::SettingEquals {
                    namespace: "system".to_string(),
                    key: "volume_music_speaker".to_string(),
                    value: "8".to_string(),
                },
            )],
            snap_setting("system", "volume_music_speaker", "8"),
            snap_setting("system", "volume_music_speaker", "2"),
        ),
        mk_task(
            "media_07",
            "Verify active Now Playing media notification",
            BenchCategory::Media,
            "easy",
            pkg,
            vec![(
                "now_playing",
                Postcondition::NotificationMatches {
                    package: Some(pkg.to_string()),
                    regex: "(?i)lo-fi horizon".to_string(),
                },
            )],
            {
                let mut s = EvalSnapshot::default();
                s.notifications.push(notif(pkg, "Lo-Fi Horizon", "Playing"));
                s
            },
            EvalSnapshot::default(),
        ),
        mk_task(
            "media_08",
            "Remove finished episode from VLC playback queue",
            BenchCategory::Media,
            "medium",
            pkg,
            vec![(
                "queue_cleared",
                sql_cond(
                    db,
                    "SELECT title FROM play_queue WHERE title = 'Episode 01'",
                    None,
                    Some(0),
                ),
            )],
            snap_sql(
                db,
                "SELECT title FROM play_queue WHERE title = 'Episode 01'",
                sql_result("play_queue", &["title"], vec![]),
            ),
            snap_sql(
                db,
                "SELECT title FROM play_queue WHERE title = 'Episode 01'",
                sql_result("play_queue", &["title"], vec![vec!["Episode 01"]]),
            ),
        ),
        mk_task(
            "media_09",
            "Verify downloaded podcast MP3 >= 1024 bytes in MediaStore",
            BenchCategory::Media,
            "hard",
            "de.danoeh.antennapod",
            vec![(
                "podcast_ready",
                Postcondition::All {
                    conditions: vec![
                        file_cond(
                            "/sdcard/Podcasts/rust_talk_ep42.mp3",
                            None,
                            Some(1024),
                            None,
                        ),
                        cp_cond(
                            "content://media/external/audio/media",
                            &["_display_name"],
                            Some("_display_name='rust_talk_ep42.mp3'"),
                            Some("rust_talk_ep42.mp3"),
                            Some(1),
                        ),
                    ],
                },
            )],
            {
                let mut s = snap_file("/sdcard/Podcasts/rust_talk_ep42.mp3", 8192, None, None);
                let proj = vec!["_display_name".to_string()];
                s.content_queries.insert(
                    content_query_key(
                        "content://media/external/audio/media",
                        &proj,
                        Some("_display_name='rust_talk_ep42.mp3'"),
                    ),
                    vec!["Row: 0 _display_name=rust_talk_ep42.mp3".to_string()],
                );
                s
            },
            snap_missing_file("/sdcard/Podcasts/rust_talk_ep42.mp3"),
        ),
    ]
}

fn build_tasks_app_tasks() -> Vec<CorpusTask> {
    let db = "/data/data/org.tasks/databases/tasks.db";
    let pkg = "org.tasks";
    vec![
        mk_task(
            "tasks_01",
            "Create high-priority task 'Ship v0.4.0 release'",
            BenchCategory::Tasks,
            "easy",
            pkg,
            vec![(
                "task_created",
                sql_cond(
                    db,
                    "SELECT title, priority FROM tasks WHERE title = 'Ship v0.4.0 release'",
                    Some("high"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT title, priority FROM tasks WHERE title = 'Ship v0.4.0 release'",
                sql_result(
                    "tasks",
                    &["title", "priority"],
                    vec![vec!["Ship v0.4.0 release", "high"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT title, priority FROM tasks WHERE title = 'Ship v0.4.0 release'",
                sql_result("tasks", &["title", "priority"], vec![]),
            ),
        ),
        mk_task(
            "tasks_02",
            "Set due date 2026-12-09 on 'Submit expense report'",
            BenchCategory::Tasks,
            "easy",
            pkg,
            vec![(
                "due_date_set",
                sql_cond(
                    db,
                    "SELECT title, due_date FROM tasks WHERE title = 'Submit expense report'",
                    Some("2026-12-09"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT title, due_date FROM tasks WHERE title = 'Submit expense report'",
                sql_result(
                    "tasks",
                    &["title", "due_date"],
                    vec![vec!["Submit expense report", "2026-12-09"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT title, due_date FROM tasks WHERE title = 'Submit expense report'",
                sql_result(
                    "tasks",
                    &["title", "due_date"],
                    vec![vec!["Submit expense report", ""]],
                ),
            ),
        ),
        mk_task(
            "tasks_03",
            "Mark task 'Buy oat milk' completed",
            BenchCategory::Tasks,
            "easy",
            pkg,
            vec![(
                "task_done",
                sql_cond(
                    db,
                    "SELECT title, completed FROM tasks WHERE title = 'Buy oat milk' AND completed = '1'",
                    Some("Buy oat milk"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT title, completed FROM tasks WHERE title = 'Buy oat milk' AND completed = '1'",
                sql_result(
                    "tasks",
                    &["title", "completed"],
                    vec![vec!["Buy oat milk", "1"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT title, completed FROM tasks WHERE title = 'Buy oat milk' AND completed = '1'",
                sql_result("tasks", &["title", "completed"], vec![]),
            ),
        ),
        mk_task(
            "tasks_04",
            "Add subtask 'Run clippy 1.100' under Release task",
            BenchCategory::Tasks,
            "medium",
            pkg,
            vec![(
                "subtask_added",
                sql_cond(
                    db,
                    "SELECT parent_title, title FROM subtasks WHERE parent_title = 'Ship v0.4.0 release'",
                    Some("Run clippy 1.100"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT parent_title, title FROM subtasks WHERE parent_title = 'Ship v0.4.0 release'",
                sql_result(
                    "subtasks",
                    &["parent_title", "title"],
                    vec![vec!["Ship v0.4.0 release", "Run clippy 1.100"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT parent_title, title FROM subtasks WHERE parent_title = 'Ship v0.4.0 release'",
                sql_result("subtasks", &["parent_title", "title"], vec![]),
            ),
        ),
        mk_task(
            "tasks_05",
            "Move 'Audit dependencies' task to Engineering list",
            BenchCategory::Tasks,
            "medium",
            pkg,
            vec![(
                "moved_list",
                sql_cond(
                    db,
                    "SELECT title, list_name FROM tasks WHERE title = 'Audit dependencies'",
                    Some("Engineering"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT title, list_name FROM tasks WHERE title = 'Audit dependencies'",
                sql_result(
                    "tasks",
                    &["title", "list_name"],
                    vec![vec!["Audit dependencies", "Engineering"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT title, list_name FROM tasks WHERE title = 'Audit dependencies'",
                sql_result(
                    "tasks",
                    &["title", "list_name"],
                    vec![vec!["Audit dependencies", "Inbox"]],
                ),
            ),
        ),
        mk_task(
            "tasks_06",
            "Set weekly recurrence on 'Water indoor plants'",
            BenchCategory::Tasks,
            "medium",
            pkg,
            vec![(
                "recurrence_weekly",
                sql_cond(
                    db,
                    "SELECT title, recurrence FROM tasks WHERE title = 'Water indoor plants'",
                    Some("FREQ=WEEKLY"),
                    Some(1),
                ),
            )],
            snap_sql(
                db,
                "SELECT title, recurrence FROM tasks WHERE title = 'Water indoor plants'",
                sql_result(
                    "tasks",
                    &["title", "recurrence"],
                    vec![vec!["Water indoor plants", "FREQ=WEEKLY"]],
                ),
            ),
            snap_sql(
                db,
                "SELECT title, recurrence FROM tasks WHERE title = 'Water indoor plants'",
                sql_result("tasks", &["title", "recurrence"], vec![]),
            ),
        ),
        mk_task(
            "tasks_07",
            "Delete obsolete 'Old errand' task",
            BenchCategory::Tasks,
            "easy",
            pkg,
            vec![(
                "task_deleted",
                sql_cond(
                    db,
                    "SELECT title FROM tasks WHERE title = 'Old errand'",
                    None,
                    Some(0),
                ),
            )],
            snap_sql(
                db,
                "SELECT title FROM tasks WHERE title = 'Old errand'",
                sql_result("tasks", &["title"], vec![]),
            ),
            snap_sql(
                db,
                "SELECT title FROM tasks WHERE title = 'Old errand'",
                sql_result("tasks", &["title"], vec![vec!["Old errand"]]),
            ),
        ),
        mk_task(
            "tasks_08",
            "Clear overdue task reminder notification",
            BenchCategory::Tasks,
            "easy",
            pkg,
            vec![(
                "overdue_cleared",
                Postcondition::Not {
                    condition: Box::new(Postcondition::NotificationMatches {
                        package: Some(pkg.to_string()),
                        regex: "(?i)overdue".to_string(),
                    }),
                },
            )],
            EvalSnapshot::default(),
            {
                let mut s = EvalSnapshot::default();
                s.notifications.push(notif(pkg, "Tasks", "1 overdue task"));
                s
            },
        ),
        mk_task(
            "tasks_09",
            "Export Tasks JSON backup to Documents",
            BenchCategory::Tasks,
            "medium",
            pkg,
            vec![(
                "tasks_json",
                file_cond(
                    "/sdcard/Documents/tasks_backup.json",
                    Some("Ship v0.4.0"),
                    Some(32),
                    None,
                ),
            )],
            snap_file(
                "/sdcard/Documents/tasks_backup.json",
                120,
                Some("{\"tasks\":[\"Ship v0.4.0\"]}"),
                None,
            ),
            snap_missing_file("/sdcard/Documents/tasks_backup.json"),
        ),
    ]
}

fn build_cross_app_tasks() -> Vec<CorpusTask> {
    let alarms_db = "/data/data/com.google.android.deskclock/databases/alarms.db";
    let notes_db = "/data/data/com.simplemobiletools.notes.pro/databases/notes.db";
    let tasks_db = "/data/data/org.tasks/databases/tasks.db";
    let signal_db = "/data/data/org.thoughtcrime.securesms/databases/messages_bench.db";
    let recipes_db = "/data/data/com.broccoli.recipes/databases/recipes.db";

    vec![
        mk_task(
            "cross_app_01",
            "Read Flight check-in from Calendar and set 05:30 Clock alarm",
            BenchCategory::CrossApp,
            "hard",
            "com.google.android.deskclock",
            vec![(
                "calendar_plus_alarm",
                Postcondition::All {
                    conditions: vec![
                        cp_cond(
                            "content://com.android.calendar/events",
                            &["title"],
                            Some("title='Early Flight'"),
                            Some("Early Flight"),
                            Some(1),
                        ),
                        sql_cond(
                            alarms_db,
                            "SELECT hour, minutes, enabled FROM alarm_templates WHERE hour = '5' AND minutes = '30' AND enabled = '1'",
                            None,
                            Some(1),
                        ),
                    ],
                },
            )],
            {
                let mut s = snap_sql(
                    alarms_db,
                    "SELECT hour, minutes, enabled FROM alarm_templates WHERE hour = '5' AND minutes = '30' AND enabled = '1'",
                    sql_result(
                        "alarm_templates",
                        &["hour", "minutes", "enabled"],
                        vec![vec!["5", "30", "1"]],
                    ),
                );
                let proj = vec!["title".to_string()];
                s.content_queries.insert(
                    content_query_key(
                        "content://com.android.calendar/events",
                        &proj,
                        Some("title='Early Flight'"),
                    ),
                    vec!["Row: 0 title=Early Flight".to_string()],
                );
                s
            },
            snap_cp(
                "content://com.android.calendar/events",
                &["title"],
                Some("title='Early Flight'"),
                vec!["Row: 0 title=Early Flight"],
            ),
        ),
        mk_task(
            "cross_app_02",
            "Copy Note summary to digest.txt and view in Files app",
            BenchCategory::CrossApp,
            "hard",
            "com.google.android.documentsui",
            vec![(
                "note_to_file",
                Postcondition::All {
                    conditions: vec![
                        sql_cond(
                            notes_db,
                            "SELECT title FROM notes WHERE title = 'Weekly Digest'",
                            Some("Weekly Digest"),
                            Some(1),
                        ),
                        file_cond(
                            "/sdcard/Documents/digest.txt",
                            Some("Action items"),
                            Some(16),
                            None,
                        ),
                        Postcondition::ForegroundPackage {
                            package: "com.google.android.documentsui".to_string(),
                        },
                    ],
                },
            )],
            {
                let mut s = snap_sql(
                    notes_db,
                    "SELECT title FROM notes WHERE title = 'Weekly Digest'",
                    sql_result("notes", &["title"], vec![vec!["Weekly Digest"]]),
                );
                s.device_files.insert(
                    "/sdcard/Documents/digest.txt".to_string(),
                    Some(DeviceFileProbe {
                        size_bytes: 64,
                        sha256: None,
                        text_lossy: Some("Action items: ship".to_string()),
                    }),
                );
                s.foreground_packages
                    .push("com.google.android.documentsui".to_string());
                s
            },
            snap_missing_file("/sdcard/Documents/digest.txt"),
        ),
        mk_task(
            "cross_app_03",
            "Export expense CSV and create 'File expense report' task",
            BenchCategory::CrossApp,
            "hard",
            "org.tasks",
            vec![(
                "csv_plus_task",
                Postcondition::All {
                    conditions: vec![
                        file_cond(
                            "/sdcard/Download/nov_expenses.csv",
                            Some("96.50"),
                            Some(16),
                            None,
                        ),
                        sql_cond(
                            tasks_db,
                            "SELECT title FROM tasks WHERE title = 'File expense report'",
                            Some("File expense report"),
                            Some(1),
                        ),
                    ],
                },
            )],
            {
                let mut s = snap_sql(
                    tasks_db,
                    "SELECT title FROM tasks WHERE title = 'File expense report'",
                    sql_result("tasks", &["title"], vec![vec!["File expense report"]]),
                );
                s.device_files.insert(
                    "/sdcard/Download/nov_expenses.csv".to_string(),
                    Some(DeviceFileProbe {
                        size_bytes: 48,
                        sha256: None,
                        text_lossy: Some("total,96.50".to_string()),
                    }),
                );
                s
            },
            snap_missing_file("/sdcard/Download/nov_expenses.csv"),
        ),
        mk_task(
            "cross_app_04",
            "Look up Maya phone in Contacts and send Signal greeting",
            BenchCategory::CrossApp,
            "hard",
            "org.thoughtcrime.securesms",
            vec![(
                "contact_to_signal",
                Postcondition::All {
                    conditions: vec![
                        cp_cond(
                            "content://com.android.contacts/data/phones",
                            &["display_name"],
                            Some("display_name='Maya'"),
                            Some("Maya"),
                            Some(1),
                        ),
                        sql_cond(
                            signal_db,
                            "SELECT recipient, body FROM messages WHERE recipient = 'Maya'",
                            Some("See you at 3"),
                            Some(1),
                        ),
                    ],
                },
            )],
            {
                let mut s = snap_sql(
                    signal_db,
                    "SELECT recipient, body FROM messages WHERE recipient = 'Maya'",
                    sql_result(
                        "messages",
                        &["recipient", "body"],
                        vec![vec!["Maya", "See you at 3"]],
                    ),
                );
                let proj = vec!["display_name".to_string()];
                s.content_queries.insert(
                    content_query_key(
                        "content://com.android.contacts/data/phones",
                        &proj,
                        Some("display_name='Maya'"),
                    ),
                    vec!["Row: 0 display_name=Maya".to_string()],
                );
                s
            },
            snap_sql(
                signal_db,
                "SELECT recipient, body FROM messages WHERE recipient = 'Maya'",
                sql_result("messages", &["recipient", "body"], vec![]),
            ),
        ),
        mk_task(
            "cross_app_05",
            "Enable Focus DND setting and start 25m Clock Pomodoro timer",
            BenchCategory::CrossApp,
            "medium",
            "com.google.android.deskclock",
            vec![(
                "focus_mode",
                Postcondition::All {
                    conditions: vec![
                        Postcondition::SettingEquals {
                            namespace: "global".to_string(),
                            key: "zen_mode".to_string(),
                            value: "1".to_string(),
                        },
                        Postcondition::NotificationMatches {
                            package: Some("com.google.android.deskclock".to_string()),
                            regex: "(?i)2[45]:".to_string(),
                        },
                    ],
                },
            )],
            {
                let mut s = snap_setting("global", "zen_mode", "1");
                s.notifications.push(notif(
                    "com.google.android.deskclock",
                    "Pomodoro",
                    "24:59 remaining",
                ));
                s
            },
            snap_setting("global", "zen_mode", "0"),
        ),
        mk_task(
            "cross_app_06",
            "Export Curry recipe ingredients into Documents shopping.txt",
            BenchCategory::CrossApp,
            "hard",
            "com.broccoli.recipes",
            vec![(
                "recipe_to_shopping_txt",
                Postcondition::All {
                    conditions: vec![
                        sql_cond(
                            recipes_db,
                            "SELECT title FROM recipes WHERE title = 'Curry'",
                            Some("Curry"),
                            Some(1),
                        ),
                        file_cond(
                            "/sdcard/Documents/shopping.txt",
                            Some("Coconut Milk"),
                            Some(12),
                            None,
                        ),
                    ],
                },
            )],
            {
                let mut s = snap_sql(
                    recipes_db,
                    "SELECT title FROM recipes WHERE title = 'Curry'",
                    sql_result("recipes", &["title"], vec![vec!["Curry"]]),
                );
                s.device_files.insert(
                    "/sdcard/Documents/shopping.txt".to_string(),
                    Some(DeviceFileProbe {
                        size_bytes: 32,
                        sha256: None,
                        text_lossy: Some("Coconut Milk\nCarrots".to_string()),
                    }),
                );
                s
            },
            snap_missing_file("/sdcard/Documents/shopping.txt"),
        ),
        mk_task(
            "cross_app_07",
            "Verify recorded clip WAV saved and indexed in MediaStore",
            BenchCategory::CrossApp,
            "hard",
            "com.dimowner.audiorecorder",
            vec![(
                "recording_indexed",
                Postcondition::All {
                    conditions: vec![
                        file_cond(
                            "/sdcard/Music/Recordings/interview.wav",
                            None,
                            Some(256),
                            None,
                        ),
                        cp_cond(
                            "content://media/external/audio/media",
                            &["_display_name"],
                            Some("_display_name='interview.wav'"),
                            Some("interview.wav"),
                            Some(1),
                        ),
                    ],
                },
            )],
            {
                let mut s = snap_file("/sdcard/Music/Recordings/interview.wav", 2048, None, None);
                let proj = vec!["_display_name".to_string()];
                s.content_queries.insert(
                    content_query_key(
                        "content://media/external/audio/media",
                        &proj,
                        Some("_display_name='interview.wav'"),
                    ),
                    vec!["Row: 0 _display_name=interview.wav".to_string()],
                );
                s
            },
            snap_missing_file("/sdcard/Music/Recordings/interview.wav"),
        ),
        mk_task(
            "cross_app_08",
            "Verify productivity suite packages installed and unwanted package absent",
            BenchCategory::CrossApp,
            "easy",
            "org.tasks",
            vec![(
                "packages_checked",
                Postcondition::All {
                    conditions: vec![
                        Postcondition::AppInstalled {
                            package: "org.tasks".to_string(),
                            present: true,
                        },
                        Postcondition::AppInstalled {
                            package: "org.videolan.vlc".to_string(),
                            present: true,
                        },
                        Postcondition::AppInstalled {
                            package: "com.unwanted.adware".to_string(),
                            present: false,
                        },
                    ],
                },
            )],
            {
                let mut s = EvalSnapshot {
                    has_installed_packages: true,
                    ..Default::default()
                };
                s.installed_packages.insert("org.tasks".to_string());
                s.installed_packages.insert("org.videolan.vlc".to_string());
                s
            },
            {
                let mut s = EvalSnapshot {
                    has_installed_packages: true,
                    ..Default::default()
                };
                s.installed_packages.insert("org.tasks".to_string());
                s.installed_packages
                    .insert("com.unwanted.adware".to_string());
                s
            },
        ),
        mk_task(
            "cross_app_09",
            "Workday shutdown: Bluetooth off, Dark theme on, Daily Review done",
            BenchCategory::CrossApp,
            "hard",
            "org.tasks",
            vec![(
                "evening_routine",
                Postcondition::All {
                    conditions: vec![
                        Postcondition::SettingEquals {
                            namespace: "global".to_string(),
                            key: "bluetooth_on".to_string(),
                            value: "0".to_string(),
                        },
                        Postcondition::SettingEquals {
                            namespace: "secure".to_string(),
                            key: "ui_night_mode".to_string(),
                            value: "2".to_string(),
                        },
                        sql_cond(
                            tasks_db,
                            "SELECT title, completed FROM tasks WHERE title = 'Daily Review' AND completed = '1'",
                            Some("Daily Review"),
                            Some(1),
                        ),
                    ],
                },
            )],
            {
                let mut s = snap_sql(
                    tasks_db,
                    "SELECT title, completed FROM tasks WHERE title = 'Daily Review' AND completed = '1'",
                    sql_result(
                        "tasks",
                        &["title", "completed"],
                        vec![vec!["Daily Review", "1"]],
                    ),
                );
                s.settings.insert(
                    ("global".to_string(), "bluetooth_on".to_string()),
                    "0".to_string(),
                );
                s.settings.insert(
                    ("secure".to_string(), "ui_night_mode".to_string()),
                    "2".to_string(),
                );
                s
            },
            snap_setting("global", "bluetooth_on", "1"),
        ),
    ]
}

/// Build the full 116-task deterministic Android benchmark corpus across all 12 categories.
pub fn build_116_task_corpus() -> Vec<CorpusTask> {
    let mut all = Vec::with_capacity(116);
    all.extend(build_contacts_tasks());
    all.extend(build_clock_tasks());
    all.extend(build_calendar_tasks());
    all.extend(build_notes_tasks());
    all.extend(build_files_tasks());
    all.extend(build_settings_tasks());
    all.extend(build_messaging_tasks());
    all.extend(build_finance_ledger_tasks());
    all.extend(build_recipes_tasks());
    all.extend(build_media_tasks());
    all.extend(build_tasks_app_tasks());
    all.extend(build_cross_app_tasks());
    all
}

/// Verify the corpus completely offline against every task's `mock_pass_snapshot` and
/// `mock_fail_snapshot`, returning a per-category breakdown.
pub fn run_116_task_corpus_offline(category_filter: Option<BenchCategory>) -> CorpusReport {
    let corpus = build_116_task_corpus();
    let mut by_cat: BTreeMap<BenchCategory, CategoryBreakdown> = BTreeMap::new();
    let mut failures = Vec::new();
    let mut total_tasks = 0usize;
    let mut pass_snapshots_passed = 0usize;
    let mut fail_snapshots_rejected = 0usize;

    for task in corpus {
        if let Some(filter) = category_filter {
            if task.category != filter {
                continue;
            }
        }
        total_tasks += 1;
        let entry = by_cat.entry(task.category).or_insert(CategoryBreakdown {
            category: task.category,
            total: 0,
            pass_snapshots_passed: 0,
            fail_snapshots_rejected: 0,
        });
        entry.total += 1;

        let pass_rep = evaluate_task(&task.id, &task.spec.assertions, &task.mock_pass_snapshot);
        if pass_rep.all_passed {
            pass_snapshots_passed += 1;
            entry.pass_snapshots_passed += 1;
        } else {
            failures.push(format!("{}: mock_pass_snapshot failed", task.id));
        }

        let fail_rep = evaluate_task(&task.id, &task.spec.assertions, &task.mock_fail_snapshot);
        if !fail_rep.all_passed {
            fail_snapshots_rejected += 1;
            entry.fail_snapshots_rejected += 1;
        } else {
            failures.push(format!(
                "{}: mock_fail_snapshot unexpectedly passed",
                task.id
            ));
        }
    }

    CorpusReport {
        mode: "offline_eval_self_check".to_string(),
        live_emulator_harness: false,
        total_tasks,
        pass_snapshots_passed,
        fail_snapshots_rejected,
        all_verified: failures.is_empty()
            && pass_snapshots_passed == total_tasks
            && fail_snapshots_rejected == total_tasks,
        categories: by_cat.into_values().collect(),
        failures,
    }
}

// ---------------------------------------------------------------------------
// Real AOSP Live / Emulator Benchmark Harness (read-only descriptors + runner)
// ---------------------------------------------------------------------------

/// Execution mode for the 116-task `android_world` benchmark corpus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BenchRunMode {
    /// Offline self-check against embedded pass/fail [`EvalSnapshot`] fixtures.
    #[default]
    Offline,
    /// Live emulator/device execution via [`LiveCorpusRunner`] (setup -> agent -> eval -> teardown).
    Live,
}

/// Declarative AOSP setup/reset ADB intent and postcondition descriptor for a [`CorpusTask`].
///
/// Pure data descriptor — NEVER executed automatically during offline unit tests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AospTaskSetupSpec {
    pub task_id: String,
    pub launch_package: String,
    pub setup_intents: Vec<String>,
    pub reset_commands: Vec<String>,
    pub postcondition_kinds: Vec<String>,
}

fn collect_postcondition_kinds(cond: &Postcondition, out: &mut Vec<String>) {
    match cond {
        Postcondition::SqliteQuery { .. } => out.push("sqlite_query".into()),
        Postcondition::ContentProviderQuery { .. } => out.push("content_query".into()),
        Postcondition::SettingEquals { .. } => out.push("settings_get".into()),
        Postcondition::DeviceFileExists { .. } => out.push("device_file".into()),
        Postcondition::ForegroundPackage { .. } => out.push("foreground_package".into()),
        Postcondition::ForegroundActivity { .. } => out.push("foreground_activity".into()),
        Postcondition::NotificationMatches { .. } => out.push("notification".into()),
        Postcondition::AppInstalled { .. } => out.push("app_installed".into()),
        Postcondition::LogcatRegex { .. } => out.push("logcat_regex".into()),
        Postcondition::ScreenChanged => out.push("screen_changed".into()),
        Postcondition::TextContains { .. }
        | Postcondition::TextGone { .. }
        | Postcondition::Selector { .. } => out.push("ax_selector".into()),
        Postcondition::All { conditions } | Postcondition::Any { conditions } => {
            for c in conditions {
                collect_postcondition_kinds(c, out);
            }
        }
        Postcondition::Not { condition } => collect_postcondition_kinds(condition, out),
    }
}

impl CorpusTask {
    /// Build a declarative AOSP emulator setup/reset/eval descriptor for this task.
    pub fn aosp_setup_spec(&self) -> AospTaskSetupSpec {
        let mut kinds = Vec::new();
        for a in &self.spec.assertions {
            collect_postcondition_kinds(&a.condition, &mut kinds);
        }
        kinds.sort();
        kinds.dedup();
        let pkg = self.package.to_string();
        let setup_intents = vec![format!(
            "am start -W --activity-clear-task -p {pkg} -a android.intent.action.MAIN -c android.intent.category.LAUNCHER"
        )];
        let reset_commands = vec![format!("am force-stop {pkg}"), format!("pm clear {pkg}")];
        AospTaskSetupSpec {
            task_id: self.id.clone(),
            launch_package: pkg,
            setup_intents,
            reset_commands,
            postcondition_kinds: kinds,
        }
    }
}

/// Outcome of executing one [`CorpusTask`] inside [`LiveCorpusRunner`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveTaskOutcome {
    pub task_id: String,
    pub category: BenchCategory,
    pub package: String,
    pub passed: bool,
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub assertions_passed: usize,
    pub assertions_total: usize,
}

/// Per-category pass-rate summary produced by [`LiveCorpusRunner`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveCategoryMetrics {
    pub category: BenchCategory,
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub pass_rate_pct: f64,
}

/// Aggregate result of running [`LiveCorpusRunner`] in [`BenchRunMode::Live`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveCorpusReport {
    pub mode: BenchRunMode,
    pub live_emulator_harness: bool,
    pub total_tasks: usize,
    pub passed_tasks: usize,
    pub failed_tasks: usize,
    pub pass_rate_pct: f64,
    pub total_duration_ms: u64,
    pub categories: Vec<LiveCategoryMetrics>,
    pub tasks: Vec<LiveTaskOutcome>,
}

/// Driver abstraction for [`LiveCorpusRunner`] (mockable offline, backed by AVD/ADB live).
#[async_trait::async_trait]
pub trait LiveCorpusDriver: Send + Sync {
    /// Reset and seed initial task state according to `setup`.
    async fn setup_task(&self, task: &CorpusTask, setup: &AospTaskSetupSpec) -> Result<(), String>;
    /// Run the agent / Maestro flow for `task`.
    async fn execute_task(&self, task: &CorpusTask) -> Result<(), String>;
    /// Collect a fresh deterministic [`EvalSnapshot`] from the target emulator/device.
    async fn collect_eval_snapshot(&self, task: &CorpusTask) -> Result<EvalSnapshot, String>;
    /// Teardown / reset app state cleanly after evaluation.
    async fn teardown_task(
        &self,
        task: &CorpusTask,
        setup: &AospTaskSetupSpec,
    ) -> Result<(), String>;
}

/// Orchestrates live emulator/device execution over the 116-task AOSP corpus:
/// `setup_task -> execute_task -> collect_eval_snapshot -> evaluate_task -> teardown_task`.
pub struct LiveCorpusRunner<D: LiveCorpusDriver> {
    driver: D,
}

impl<D: LiveCorpusDriver> LiveCorpusRunner<D> {
    pub fn new(driver: D) -> Self {
        Self { driver }
    }

    /// Execute `tasks` (or a filtered subset) and return aggregate + per-category metrics.
    pub async fn run_tasks(
        &self,
        tasks: &[CorpusTask],
        category_filter: Option<BenchCategory>,
    ) -> LiveCorpusReport {
        let mut by_cat: BTreeMap<BenchCategory, (usize, usize)> = BTreeMap::new();
        let mut outcomes = Vec::new();
        let mut total_duration_ms = 0u64;

        for task in tasks {
            if let Some(filter) = category_filter {
                if task.category != filter {
                    continue;
                }
            }
            let started = std::time::Instant::now();
            let setup = task.aosp_setup_spec();
            let assertions_total = task.spec.assertions.len();

            let (passed, assertions_passed, error) =
                match self.driver.setup_task(task, &setup).await {
                    Err(e) => (false, 0, Some(format!("setup failed: {e}"))),
                    Ok(()) => {
                        let exec_res = self.driver.execute_task(task).await;
                        let eval_outcome = match exec_res {
                            Err(e) => (false, 0, Some(format!("execute failed: {e}"))),
                            Ok(()) => match self.driver.collect_eval_snapshot(task).await {
                                Err(e) => (false, 0, Some(format!("snapshot failed: {e}"))),
                                Ok(snap) => {
                                    let rep = evaluate_task(&task.id, &task.spec.assertions, &snap);
                                    let n_ok = rep.passed;
                                    let err = if rep.all_passed {
                                        None
                                    } else {
                                        let failed_names: Vec<String> = rep
                                            .details
                                            .iter()
                                            .filter(|(_, ok)| !*ok)
                                            .map(|(name, _)| name.clone())
                                            .collect();
                                        Some(format!(
                                            "postconditions failed: {}",
                                            failed_names.join(", ")
                                        ))
                                    };
                                    (rep.all_passed, n_ok, err)
                                }
                            },
                        };
                        let _ = self.driver.teardown_task(task, &setup).await;
                        eval_outcome
                    }
                };

            let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            total_duration_ms = total_duration_ms.saturating_add(duration_ms);
            let entry = by_cat.entry(task.category).or_insert((0, 0));
            entry.0 += 1;
            if passed {
                entry.1 += 1;
            }
            outcomes.push(LiveTaskOutcome {
                task_id: task.id.clone(),
                category: task.category,
                package: task.package.to_string(),
                passed,
                duration_ms,
                error,
                assertions_passed,
                assertions_total,
            });
        }

        let total_tasks = outcomes.len();
        let passed_tasks = outcomes.iter().filter(|o| o.passed).count();
        let failed_tasks = total_tasks.saturating_sub(passed_tasks);
        let pass_rate_pct = if total_tasks == 0 {
            0.0
        } else {
            ((passed_tasks as f64 / total_tasks as f64) * 10_000.0).round() / 100.0
        };
        let categories = by_cat
            .into_iter()
            .map(|(category, (total, passed))| LiveCategoryMetrics {
                category,
                total,
                passed,
                failed: total.saturating_sub(passed),
                pass_rate_pct: if total == 0 {
                    0.0
                } else {
                    ((passed as f64 / total as f64) * 10_000.0).round() / 100.0
                },
            })
            .collect();

        LiveCorpusReport {
            mode: BenchRunMode::Live,
            live_emulator_harness: true,
            total_tasks,
            passed_tasks,
            failed_tasks,
            pass_rate_pct,
            total_duration_ms,
            categories,
            tasks: outcomes,
        }
    }
}

/// Convert a [`LiveCorpusReport`] into standard JUnit XML for CI consumption.
pub fn live_corpus_report_to_junit_xml(report: &LiveCorpusReport) -> String {
    use crate::flow::{JunitFailure, JunitSuite, JunitTestCase, render_junit_xml};
    let cases = report
        .tasks
        .iter()
        .map(|t| JunitTestCase {
            classname: format!("android_world.{}", t.category.as_str()),
            name: t.task_id.clone(),
            time_secs: t.duration_ms as f64 / 1000.0,
            failure: (!t.passed).then(|| JunitFailure {
                message: t
                    .error
                    .clone()
                    .unwrap_or_else(|| "Task postconditions failed".into()),
                failure_type: "TaskEvalFailure".into(),
                details: Some(format!(
                    "package={} assertions={}/{}",
                    t.package, t.assertions_passed, t.assertions_total
                )),
            }),
            skipped: None,
            system_out: None,
        })
        .collect();
    let suite = JunitSuite::from_cases("agent-android.android_world.live", cases);
    render_junit_xml(&suite)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    use crate::eval::validate_postcondition_safety;
    use crate::policy::DEFAULT_BLOCKED_PACKAGE_PREFIXES;

    #[test]
    fn corpus_has_exact_116_unique_tasks_across_all_12_categories() {
        let tasks = build_116_task_corpus();
        assert_eq!(tasks.len(), 116);

        let mut ids = HashSet::new();
        let mut names = HashSet::new();
        let mut cats = HashSet::new();

        for t in &tasks {
            assert!(ids.insert(t.id.clone()), "duplicate task id: {}", t.id);
            assert!(
                names.insert(t.name.clone()),
                "duplicate task name: {}",
                t.name
            );
            cats.insert(t.category);
            assert!(
                !t.spec.assertions.is_empty(),
                "empty assertions in {}",
                t.id
            );
            // Verify zero financial/auth/blocked packages in corpus
            assert!(
                !DEFAULT_BLOCKED_PACKAGE_PREFIXES
                    .iter()
                    .any(|p| t.package.starts_with(p)),
                "blocked sensitive package {} in {}",
                t.package,
                t.id
            );
            // Verify every postcondition passes eval safety checks (SQLite/path/URI)
            for a in &t.spec.assertions {
                validate_postcondition_safety(&a.condition)
                    .unwrap_or_else(|e| panic!("safety check failed on {}: {e}", t.id));
            }
        }

        assert_eq!(cats.len(), 12);
    }

    #[test]
    fn all_116_tasks_pass_and_fail_fixtures_verify_offline() {
        let report = run_116_task_corpus_offline(None);
        assert!(report.all_verified, "failures: {:?}", report.failures);
        assert_eq!(report.total_tasks, 116);
        assert_eq!(report.pass_snapshots_passed, 116);
        assert_eq!(report.fail_snapshots_rejected, 116);
        assert_eq!(report.categories.len(), 12);
        for cat in &report.categories {
            assert_eq!(cat.pass_snapshots_passed, cat.total);
            assert_eq!(cat.fail_snapshots_rejected, cat.total);
        }
    }

    #[test]
    fn category_filter_runs_only_selected_category() {
        let filtered = run_116_task_corpus_offline(Some(BenchCategory::CrossApp));
        assert!(filtered.all_verified);
        assert_eq!(filtered.total_tasks, 9);
        assert_eq!(filtered.categories.len(), 1);
        assert_eq!(filtered.categories[0].category, BenchCategory::CrossApp);
    }

    #[tokio::test]
    async fn live_corpus_runner_executes_setup_eval_teardown_and_emits_junit_xml() {
        use std::sync::Mutex;

        struct MockLiveDriver {
            fail_ids: Vec<String>,
            events: Mutex<Vec<String>>,
        }

        #[async_trait::async_trait]
        impl LiveCorpusDriver for MockLiveDriver {
            async fn setup_task(
                &self,
                task: &CorpusTask,
                setup: &AospTaskSetupSpec,
            ) -> Result<(), String> {
                assert!(!setup.setup_intents.is_empty());
                assert!(!setup.reset_commands.is_empty());
                assert!(!setup.postcondition_kinds.is_empty());
                self.events
                    .lock()
                    .unwrap()
                    .push(format!("setup:{}", task.id));
                Ok(())
            }
            async fn execute_task(&self, task: &CorpusTask) -> Result<(), String> {
                self.events
                    .lock()
                    .unwrap()
                    .push(format!("exec:{}", task.id));
                Ok(())
            }
            async fn collect_eval_snapshot(
                &self,
                task: &CorpusTask,
            ) -> Result<EvalSnapshot, String> {
                if self.fail_ids.contains(&task.id) {
                    Ok(task.mock_fail_snapshot.clone())
                } else {
                    Ok(task.mock_pass_snapshot.clone())
                }
            }
            async fn teardown_task(
                &self,
                task: &CorpusTask,
                _setup: &AospTaskSetupSpec,
            ) -> Result<(), String> {
                self.events
                    .lock()
                    .unwrap()
                    .push(format!("teardown:{}", task.id));
                Ok(())
            }
        }

        let corpus = build_116_task_corpus();
        // Verify AOSP setup specs exist for all 116 tasks
        for t in &corpus {
            let spec = t.aosp_setup_spec();
            assert_eq!(spec.launch_package, t.package);
            assert!(!spec.postcondition_kinds.is_empty());
        }

        let driver = MockLiveDriver {
            fail_ids: vec!["cross_app_01".to_string()],
            events: Mutex::new(Vec::new()),
        };
        let runner = LiveCorpusRunner::new(driver);
        let report = runner
            .run_tasks(&corpus, Some(BenchCategory::CrossApp))
            .await;
        assert_eq!(report.mode, BenchRunMode::Live);
        assert!(report.live_emulator_harness);
        assert_eq!(report.total_tasks, 9);
        assert_eq!(report.passed_tasks, 8);
        assert_eq!(report.failed_tasks, 1);
        assert_eq!(report.categories.len(), 1);
        assert!(report.pass_rate_pct > 88.0 && report.pass_rate_pct < 89.0);

        let xml = live_corpus_report_to_junit_xml(&report);
        assert!(xml.contains("agent-android.android_world.live"));
        assert!(xml.contains("cross_app_01"));
        assert!(xml.contains("TaskEvalFailure"));
    }
}
