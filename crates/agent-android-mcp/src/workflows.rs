//! Dynamic MCP workflow groups (`WorkflowGroup`), thread-safe [`WorkflowRegistry`],
//! and `android_manage_workflows` tool support (`notifications/tools/list_changed`).

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Logical groups of MCP tools that can be enabled or disabled at runtime via
/// `android_manage_workflows`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowGroup {
    Core,
    Input,
    Vision,
    Safety,
    Diagnostics,
    FlowEval,
}

impl WorkflowGroup {
    pub const ALL: [WorkflowGroup; 6] = [
        Self::Core,
        Self::Input,
        Self::Vision,
        Self::Safety,
        Self::Diagnostics,
        Self::FlowEval,
    ];

    /// Parse a workflow group name (case-insensitive, `-` / `_` agnostic).
    pub fn parse(raw: &str) -> Option<Self> {
        let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
        match norm.as_str() {
            "core" => Some(Self::Core),
            "input" => Some(Self::Input),
            "vision" => Some(Self::Vision),
            "safety" => Some(Self::Safety),
            "diagnostics" | "diag" => Some(Self::Diagnostics),
            "flow_eval" | "floweval" | "flow" | "eval" => Some(Self::FlowEval),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Input => "input",
            Self::Vision => "vision",
            Self::Safety => "safety",
            Self::Diagnostics => "diagnostics",
            Self::FlowEval => "flow_eval",
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::Core => {
                "Core read-only device discovery, status, AX read, screen observe, pull, connect, and workflow management."
            }
            Self::Input => {
                "Mutating device actions, batches, file push, DND, recording, and QuickJS scripts."
            }
            Self::Vision => {
                "Visual target matching, opt-in VLM visual assertions, and audio capture/transcription."
            }
            Self::Safety => {
                "Exclusive control locks, human pause/handoff, readiness waits, and zero-touch secret injection."
            }
            Self::Diagnostics => {
                "Host/device doctor checks, logcat ring buffer, and redacted diagnostic/OTEL exports."
            }
            Self::FlowEval => {
                "Read-only device QA harness and deterministic TaskEval postcondition evaluation."
            }
        }
    }

    /// Tool suffixes (without `android_` / `phone_` prefix) belonging to this group.
    pub const fn tool_suffixes(self) -> &'static [&'static str] {
        match self {
            Self::Core => &[
                "devices",
                "capabilities",
                "status",
                "apps",
                "icons",
                "ax",
                "read",
                "observe",
                "pull",
                "connect",
                "cameras",
                "vdisplay",
                "manage_workflows",
            ],
            Self::Input => &["act", "batch", "push", "dnd", "record", "script", "otg"],
            Self::Vision => &[
                "find",
                "vision_dag",
                "visual_assert",
                "visual_query",
                "audio_listen",
            ],
            Self::Safety => &[
                "control_lock",
                "pause",
                "estop",
                "steering",
                "wait",
                "wait_auth",
                "wait_ready",
                "fill_secret",
                "ilux_purchase_gate",
                "mux_simulate",
                "mux_lease",
                "screen_diff",
                "screen_guard",
                "action_guard",
                "purchase_preflight",
            ],
            Self::Diagnostics => &["doctor", "logcat", "diagnose"],
            Self::FlowEval => &["qa", "eval", "flow", "bench"],
        }
    }

    /// Map a tool suffix (without prefix) to its owning [`WorkflowGroup`].
    pub fn for_tool_suffix(suffix: &str) -> Self {
        for group in Self::ALL {
            if group.tool_suffixes().contains(&suffix) {
                return group;
            }
        }
        Self::Core
    }
}
/// Tools that stay on whatever groups are disabled. The groups are shared by every session of a
/// server: without `pause` and `estop` nobody could stop the device over MCP, and without
/// `manage_workflows` nobody could turn a group back on.
pub const ALWAYS_ENABLED_TOOL_SUFFIXES: &[&str] = &["manage_workflows", "pause", "estop"];

/// Error returned by [`WorkflowRegistry`] when its internal lock is poisoned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkflowError {
    Poisoned,
}

impl WorkflowError {
    pub fn message(self) -> &'static str {
        "Workflow registry is unavailable"
    }
}

impl std::fmt::Display for WorkflowError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for WorkflowError {}

/// Thread-safe registry controlling which [`WorkflowGroup`]s are currently exposed
/// in `tools/list` and callable via `tools/call`.
#[derive(Debug)]
pub struct WorkflowRegistry {
    enabled: Mutex<BTreeSet<WorkflowGroup>>,
    revision: AtomicU64,
}

impl Default for WorkflowRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkflowRegistry {
    /// Create a registry with all 6 [`WorkflowGroup`]s enabled.
    pub fn new() -> Self {
        let enabled: BTreeSet<WorkflowGroup> = WorkflowGroup::ALL.into_iter().collect();
        Self {
            enabled: Mutex::new(enabled),
            revision: AtomicU64::new(1),
        }
    }

    /// Create a registry with only the specified initial [`WorkflowGroup`]s enabled.
    pub fn with_enabled(groups: impl IntoIterator<Item = WorkflowGroup>) -> Self {
        let enabled: BTreeSet<WorkflowGroup> = groups.into_iter().collect();
        Self {
            enabled: Mutex::new(enabled),
            revision: AtomicU64::new(1),
        }
    }

    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    pub fn is_enabled(&self, group: WorkflowGroup) -> bool {
        match self.enabled.lock() {
            Ok(g) => g.contains(&group),
            Err(_) => false,
        }
    }

    /// `true` when the tool `suffix` is currently active (always for
    /// [`ALWAYS_ENABLED_TOOL_SUFFIXES`]).
    pub fn is_tool_enabled(&self, suffix: &str) -> bool {
        if ALWAYS_ENABLED_TOOL_SUFFIXES.contains(&suffix) {
            return true;
        }
        let group = WorkflowGroup::for_tool_suffix(suffix);
        self.is_enabled(group)
    }

    pub fn enabled_groups(&self) -> Vec<WorkflowGroup> {
        match self.enabled.lock() {
            Ok(g) => g.iter().copied().collect(),
            Err(_) => Vec::new(),
        }
    }

    pub fn disabled_groups(&self) -> Vec<WorkflowGroup> {
        let guard = match self.enabled.lock() {
            Ok(g) => g,
            Err(_) => return WorkflowGroup::ALL.to_vec(),
        };
        WorkflowGroup::ALL
            .into_iter()
            .filter(|g| !guard.contains(g))
            .collect()
    }

    /// Enable `group`. Returns `true` if the enabled set changed.
    pub fn enable(&self, group: WorkflowGroup) -> Result<bool, WorkflowError> {
        let mut guard = self.enabled.lock().map_err(|_| WorkflowError::Poisoned)?;
        if guard.insert(group) {
            self.revision.fetch_add(1, Ordering::AcqRel);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Disable `group`. Returns `true` if the enabled set changed.
    pub fn disable(&self, group: WorkflowGroup) -> Result<bool, WorkflowError> {
        let mut guard = self.enabled.lock().map_err(|_| WorkflowError::Poisoned)?;
        if guard.remove(&group) {
            self.revision.fetch_add(1, Ordering::AcqRel);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Enable multiple groups. Returns `true` if any change occurred.
    pub fn enable_many(&self, groups: &[WorkflowGroup]) -> Result<bool, WorkflowError> {
        let mut guard = self.enabled.lock().map_err(|_| WorkflowError::Poisoned)?;
        let mut changed = false;
        for &g in groups {
            if guard.insert(g) {
                changed = true;
            }
        }
        if changed {
            self.revision.fetch_add(1, Ordering::AcqRel);
        }
        Ok(changed)
    }

    /// Disable multiple groups. Returns `true` if any change occurred.
    pub fn disable_many(&self, groups: &[WorkflowGroup]) -> Result<bool, WorkflowError> {
        let mut guard = self.enabled.lock().map_err(|_| WorkflowError::Poisoned)?;
        let mut changed = false;
        for &g in groups {
            if guard.remove(&g) {
                changed = true;
            }
        }
        if changed {
            self.revision.fetch_add(1, Ordering::AcqRel);
        }
        Ok(changed)
    }

    /// Reset to all 6 workflow groups enabled. Returns `true` if the enabled set changed.
    pub fn reset(&self) -> Result<bool, WorkflowError> {
        let mut guard = self.enabled.lock().map_err(|_| WorkflowError::Poisoned)?;
        let full: BTreeSet<WorkflowGroup> = WorkflowGroup::ALL.into_iter().collect();
        if *guard != full {
            *guard = full;
            self.revision.fetch_add(1, Ordering::AcqRel);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Snapshot current workflow group state as a structured JSON payload.
    pub fn status_json(&self, prefix: &str, changed: bool) -> Result<Value, WorkflowError> {
        let guard = self.enabled.lock().map_err(|_| WorkflowError::Poisoned)?;
        let groups: Vec<Value> = WorkflowGroup::ALL
            .into_iter()
            .map(|g| {
                let tools: Vec<String> = g
                    .tool_suffixes()
                    .iter()
                    .map(|s| format!("{prefix}{s}"))
                    .collect();
                json!({
                    "group": g.as_str(),
                    "enabled": guard.contains(&g),
                    "description": g.description(),
                    "tools": tools,
                })
            })
            .collect();
        Ok(json!({
            "ok": true,
            "outcome": "done",
            "changed": changed,
            "list_changed_notified": changed,
            "revision": self.revision(),
            "enabled_groups": guard.iter().map(|g| g.as_str()).collect::<Vec<_>>(),
            "always_enabled_tools": ALWAYS_ENABLED_TOOL_SUFFIXES
                .iter()
                .map(|s| format!("{prefix}{s}"))
                .collect::<Vec<_>>(),
            "groups": groups,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema_compat::SchemaProfile;
    use crate::schemas::build_tool_definitions_for_profile;

    #[test]
    fn every_catalog_tool_maps_explicitly_to_a_workflow_group() {
        let catalog = build_tool_definitions_for_profile("android_", true, SchemaProfile::Gemini);
        let mapped: BTreeSet<&str> = WorkflowGroup::ALL
            .into_iter()
            .flat_map(|g| g.tool_suffixes().iter().copied())
            .collect();
        assert_eq!(mapped.len(), catalog.len());
        for def in &catalog {
            let suffix = def.name.strip_prefix("android_").unwrap();
            assert!(
                mapped.contains(suffix),
                "tool {suffix} is missing from WorkflowGroup::tool_suffixes"
            );
        }
    }

    #[test]
    fn workflow_registry_enable_disable_reset_and_manage_workflows_always_on() {
        let reg = WorkflowRegistry::new();
        assert_eq!(reg.revision(), 1);
        assert_eq!(reg.enabled_groups().len(), 6);
        assert!(reg.disabled_groups().is_empty());

        assert!(reg.disable(WorkflowGroup::Vision).unwrap());
        assert!(!reg.disable(WorkflowGroup::Vision).unwrap());
        assert_eq!(reg.revision(), 2);
        assert!(!reg.is_tool_enabled("visual_assert"));
        assert!(!reg.is_tool_enabled("find"));
        assert!(reg.is_tool_enabled("manage_workflows"));

        assert!(reg.disable(WorkflowGroup::Core).unwrap());
        // Even with Core disabled, manage_workflows remains callable.
        assert!(reg.is_tool_enabled("manage_workflows"));
        assert!(!reg.is_tool_enabled("status"));

        assert!(reg.enable(WorkflowGroup::Vision).unwrap());
        assert!(reg.is_tool_enabled("visual_assert"));

        assert!(reg.reset().unwrap());
        assert!(!reg.reset().unwrap());
        assert_eq!(reg.enabled_groups().len(), 6);
        assert!(reg.is_tool_enabled("status"));
    }

    #[test]
    fn workflow_group_parse_variants() {
        assert_eq!(WorkflowGroup::parse("core"), Some(WorkflowGroup::Core));
        assert_eq!(WorkflowGroup::parse("INPUT"), Some(WorkflowGroup::Input));
        assert_eq!(WorkflowGroup::parse("vision"), Some(WorkflowGroup::Vision));
        assert_eq!(WorkflowGroup::parse("safety"), Some(WorkflowGroup::Safety));
        assert_eq!(
            WorkflowGroup::parse("diagnostics"),
            Some(WorkflowGroup::Diagnostics)
        );
        assert_eq!(
            WorkflowGroup::parse("flow-eval"),
            Some(WorkflowGroup::FlowEval)
        );
        assert_eq!(
            WorkflowGroup::parse("flow_eval"),
            Some(WorkflowGroup::FlowEval)
        );
        assert_eq!(WorkflowGroup::parse("unknown"), None);
    }
    // ----- hardening: edge / boundary / poison -----

    fn poison_workflows(reg: &WorkflowRegistry) {
        std::thread::scope(|scope| {
            let enabled = &reg.enabled;
            let h = scope.spawn(move || {
                let _g = enabled.lock().unwrap();
                panic!("intentional poison");
            });
            let _ = h.join();
        });
    }

    #[test]
    fn workflow_group_parse_edge_table() {
        assert_eq!(WorkflowGroup::parse(""), None);
        assert_eq!(WorkflowGroup::parse("   "), None);
        assert_eq!(
            WorkflowGroup::parse(" flow_eval "),
            Some(WorkflowGroup::FlowEval)
        );
        assert_eq!(
            WorkflowGroup::parse("FLOW-EVAL"),
            Some(WorkflowGroup::FlowEval)
        );
        assert_eq!(
            WorkflowGroup::parse("floweval"),
            Some(WorkflowGroup::FlowEval)
        );
        assert_eq!(WorkflowGroup::parse("flow"), Some(WorkflowGroup::FlowEval));
        assert_eq!(WorkflowGroup::parse("eval"), Some(WorkflowGroup::FlowEval));
        assert_eq!(
            WorkflowGroup::parse("diag"),
            Some(WorkflowGroup::Diagnostics)
        );
        assert_eq!(WorkflowGroup::parse("--core--"), None);
        assert_eq!(WorkflowGroup::parse("core_"), None);
        assert_eq!(WorkflowGroup::parse("\u{1f600}"), None);
        assert_eq!(WorkflowGroup::parse("cor\u{00e9}"), None);
        // Unknown suffix defaults to Core (documented).
        assert_eq!(WorkflowGroup::for_tool_suffix(""), WorkflowGroup::Core);
        assert_eq!(
            WorkflowGroup::for_tool_suffix("no_such_tool"),
            WorkflowGroup::Core
        );
        assert_eq!(
            WorkflowGroup::for_tool_suffix("manage_workflows"),
            WorkflowGroup::Core
        );
        assert_eq!(
            WorkflowGroup::for_tool_suffix("visual_assert"),
            WorkflowGroup::Vision
        );
    }

    #[test]
    fn workflow_registry_empty_and_duplicate_mutations_do_not_bump_revision() {
        let reg = WorkflowRegistry::new();
        let rev = reg.revision();
        assert!(!reg.enable_many(&[]).unwrap());
        assert!(!reg.disable_many(&[]).unwrap());
        assert!(!reg.enable(WorkflowGroup::Core).unwrap()); // already enabled
        assert_eq!(reg.revision(), rev);
        // Duplicates in one call count once.
        assert!(reg.disable(WorkflowGroup::Vision).unwrap());
        let rev2 = reg.revision();
        assert!(reg
            .enable_many(&[WorkflowGroup::Vision, WorkflowGroup::Vision])
            .unwrap());
        assert_eq!(reg.revision(), rev2 + 1);
        // with_enabled dedups and starts at revision 1.
        let reg2 = WorkflowRegistry::with_enabled([
            WorkflowGroup::Core,
            WorkflowGroup::Core,
            WorkflowGroup::Vision,
        ]);
        assert_eq!(reg2.revision(), 1);
        assert_eq!(reg2.enabled_groups().len(), 2);
        assert_eq!(reg2.disabled_groups().len(), 4);
        assert!(reg2.is_tool_enabled("manage_workflows"));
        assert!(!reg2.is_tool_enabled("doctor"));
        assert!(reg2.is_tool_enabled("status"));
    }

    #[test]
    fn poisoned_workflows_fail_closed_without_panicking() {
        let reg = WorkflowRegistry::new();
        poison_workflows(&reg);
        assert_eq!(
            reg.enable(WorkflowGroup::Vision),
            Err(WorkflowError::Poisoned)
        );
        assert_eq!(
            reg.disable(WorkflowGroup::Vision),
            Err(WorkflowError::Poisoned)
        );
        assert_eq!(
            reg.enable_many(&[WorkflowGroup::Vision]),
            Err(WorkflowError::Poisoned)
        );
        assert_eq!(
            reg.disable_many(&[WorkflowGroup::Vision]),
            Err(WorkflowError::Poisoned)
        );
        assert_eq!(reg.reset(), Err(WorkflowError::Poisoned));
        assert_eq!(
            reg.status_json("android_", false),
            Err(WorkflowError::Poisoned)
        );
        // Read paths fail closed: nothing enabled except the always-on tool.
        assert!(!reg.is_enabled(WorkflowGroup::Core));
        assert!(reg.enabled_groups().is_empty());
        assert_eq!(reg.disabled_groups().len(), 6);
        assert!(reg.is_tool_enabled("manage_workflows"));
        assert!(!reg.is_tool_enabled("status"));
        assert_eq!(
            WorkflowError::Poisoned.message(),
            "Workflow registry is unavailable"
        );
        assert_eq!(
            WorkflowError::Poisoned.to_string(),
            "Workflow registry is unavailable"
        );
    }

    #[test]
    fn stopping_the_device_stays_possible_in_every_registry_state() {
        let none = WorkflowRegistry::with_enabled([]);
        let disabled = WorkflowRegistry::new();
        assert!(disabled.disable_many(&WorkflowGroup::ALL).unwrap());
        let poisoned = WorkflowRegistry::new();
        poison_workflows(&poisoned);
        for reg in [&none, &disabled, &poisoned] {
            for suffix in ["pause", "estop", "manage_workflows"] {
                assert!(reg.is_tool_enabled(suffix), "{suffix}");
            }
            assert!(!reg.is_tool_enabled("control_lock"));
        }
        assert_eq!(
            disabled.status_json("android_", true).unwrap()["always_enabled_tools"],
            json!(["android_manage_workflows", "android_pause", "android_estop"])
        );
    }

    #[test]
    fn workflow_status_json_shape_and_prefix_edges() {
        let reg = WorkflowRegistry::new();
        let v = reg.status_json("android_", true).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["changed"], true);
        assert_eq!(v["groups"].as_array().unwrap().len(), 6);
        assert_eq!(v["enabled_groups"].as_array().unwrap().len(), 6);
        // Empty / unicode prefixes are echoed verbatim into tool names, never panic.
        let empty = reg.status_json("", false).unwrap();
        assert_eq!(
            empty["groups"][0]["tools"][0],
            reg.status_json("", false).unwrap()["groups"][0]["tools"][0]
        );
        let uni = reg.status_json("\u{1f600}_", false).unwrap();
        assert!(uni["groups"][0]["tools"][0]
            .as_str()
            .unwrap()
            .starts_with('\u{1f600}'));
    }
}
