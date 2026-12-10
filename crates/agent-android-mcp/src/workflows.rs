//! Dynamic MCP workflow groups (`WorkflowGroup`), thread-safe [`WorkflowRegistry`],
//! and `android_manage_workflows` tool support (`notifications/tools/list_changed`).

use std::collections::BTreeSet;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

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
        self.enabled.lock().unwrap().contains(&group)
    }

    /// `true` when the tool `suffix` is currently active.
    ///
    /// `manage_workflows` is always active so a client can never lock itself out of
    /// re-enabling workflow groups.
    pub fn is_tool_enabled(&self, suffix: &str) -> bool {
        if suffix == "manage_workflows" {
            return true;
        }
        let group = WorkflowGroup::for_tool_suffix(suffix);
        self.is_enabled(group)
    }

    pub fn enabled_groups(&self) -> Vec<WorkflowGroup> {
        self.enabled.lock().unwrap().iter().copied().collect()
    }

    pub fn disabled_groups(&self) -> Vec<WorkflowGroup> {
        let guard = self.enabled.lock().unwrap();
        WorkflowGroup::ALL
            .into_iter()
            .filter(|g| !guard.contains(g))
            .collect()
    }

    /// Enable `group`. Returns `true` if the enabled set changed.
    pub fn enable(&self, group: WorkflowGroup) -> bool {
        let mut guard = self.enabled.lock().unwrap();
        if guard.insert(group) {
            self.revision.fetch_add(1, Ordering::AcqRel);
            true
        } else {
            false
        }
    }

    /// Disable `group`. Returns `true` if the enabled set changed.
    pub fn disable(&self, group: WorkflowGroup) -> bool {
        let mut guard = self.enabled.lock().unwrap();
        if guard.remove(&group) {
            self.revision.fetch_add(1, Ordering::AcqRel);
            true
        } else {
            false
        }
    }

    /// Enable multiple groups. Returns `true` if any change occurred.
    pub fn enable_many(&self, groups: &[WorkflowGroup]) -> bool {
        let mut guard = self.enabled.lock().unwrap();
        let mut changed = false;
        for &g in groups {
            if guard.insert(g) {
                changed = true;
            }
        }
        if changed {
            self.revision.fetch_add(1, Ordering::AcqRel);
        }
        changed
    }

    /// Disable multiple groups. Returns `true` if any change occurred.
    pub fn disable_many(&self, groups: &[WorkflowGroup]) -> bool {
        let mut guard = self.enabled.lock().unwrap();
        let mut changed = false;
        for &g in groups {
            if guard.remove(&g) {
                changed = true;
            }
        }
        if changed {
            self.revision.fetch_add(1, Ordering::AcqRel);
        }
        changed
    }

    /// Reset to all 6 workflow groups enabled. Returns `true` if the enabled set changed.
    pub fn reset(&self) -> bool {
        let mut guard = self.enabled.lock().unwrap();
        let full: BTreeSet<WorkflowGroup> = WorkflowGroup::ALL.into_iter().collect();
        if *guard != full {
            *guard = full;
            self.revision.fetch_add(1, Ordering::AcqRel);
            true
        } else {
            false
        }
    }

    /// Snapshot current workflow group state as a structured JSON payload.
    pub fn status_json(&self, prefix: &str, changed: bool) -> Value {
        let guard = self.enabled.lock().unwrap();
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
        json!({
            "ok": true,
            "outcome": "done",
            "changed": changed,
            "list_changed_notified": changed,
            "revision": self.revision(),
            "enabled_groups": guard.iter().map(|g| g.as_str()).collect::<Vec<_>>(),
            "groups": groups,
        })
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

        assert!(reg.disable(WorkflowGroup::Vision));
        assert!(!reg.disable(WorkflowGroup::Vision));
        assert_eq!(reg.revision(), 2);
        assert!(!reg.is_tool_enabled("visual_assert"));
        assert!(!reg.is_tool_enabled("find"));
        assert!(reg.is_tool_enabled("manage_workflows"));

        assert!(reg.disable(WorkflowGroup::Core));
        // Even with Core disabled, manage_workflows remains callable.
        assert!(reg.is_tool_enabled("manage_workflows"));
        assert!(!reg.is_tool_enabled("status"));

        assert!(reg.enable(WorkflowGroup::Vision));
        assert!(reg.is_tool_enabled("visual_assert"));

        assert!(reg.reset());
        assert!(!reg.reset());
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
}
