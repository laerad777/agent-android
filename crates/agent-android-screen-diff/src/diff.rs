//! Deterministic Accessibility (AX) tree hashing and path-based screen diff.
//!
//! Each node receives a stable sibling path derived from its semantic discriminator
//! (resource id, or role/class fallback) plus occurrence index among identically keyed
//! siblings. Node digests are SHA-256 over length-prefixed path + field values, so the
//! same tree always produces the same digest independent of hash-map iteration order.
//! Diffs report only added, removed, or actually-changed nodes (unchanged subtrees are
//! pruned by digest), keeping LLM/Vision token cost proportional to the delta.

use crate::sha256::Sha256;

/// Textual and state facts of one Android accessibility node.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NodeData {
    pub package: String,
    pub class_name: String,
    pub role: String,
    pub text: String,
    pub content_desc: String,
    pub label: String,
    pub resource_id: String,
    pub bounds: (i32, i32, i32, i32),
    pub clickable: bool,
    pub enabled: bool,
    pub focused: bool,
    pub selected: bool,
    pub checked: bool,
    pub scrollable: bool,
    pub password: bool,
}

impl NodeData {
    /// Construct node data with the given text; remaining fields default.
    pub fn new(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            enabled: true,
            ..Self::default()
        }
    }

    /// Convenience builder for a resource id.
    pub fn with_resource_id(mut self, resource_id: impl Into<String>) -> Self {
        self.resource_id = resource_id.into();
        self
    }

    /// Convenience builder for a role.
    pub fn with_role(mut self, role: impl Into<String>) -> Self {
        self.role = role.into();
        self
    }

    /// Convenience builder for bounds `(x, y, width, height)`.
    pub fn with_bounds(mut self, bounds: (i32, i32, i32, i32)) -> Self {
        self.bounds = bounds;
        self
    }
}

/// One accessibility node with ordered children.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AxTreeNode {
    pub data: NodeData,
    pub children: Vec<AxTreeNode>,
}

impl AxTreeNode {
    pub fn new(data: NodeData) -> Self {
        Self {
            data,
            children: Vec::new(),
        }
    }

    pub fn with_children(mut self, children: Vec<Self>) -> Self {
        self.children = children;
        self
    }

    pub fn push(&mut self, child: AxTreeNode) {
        self.children.push(child);
    }
}

impl Drop for AxTreeNode {
    /// Iterative deallocation: a recursive default drop would overflow the stack on
    /// deeply nested trees (depth thousands), so children are drained onto a heap stack.
    fn drop(&mut self) {
        if self.children.is_empty() {
            return;
        }
        let mut stack = std::mem::take(&mut self.children);
        while let Some(mut node) = stack.pop() {
            stack.append(&mut node.children);
            // `node` now has no children; its own drop call hits the empty fast path.
        }
    }
}

/// A flattened node entry with deterministic path and digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashedNode {
    /// Human-readable escaped path, e.g. `/root[0]/com.app:id/list[0]/item[2]`.
    pub path: String,
    /// Discriminator key of the node's own segment (for grouping).
    pub discriminator: String,
    /// Index among same-discriminator siblings.
    pub sibling_index: usize,
    /// Hash of path + this node's own fields (children excluded).
    pub self_hash: String,
    /// Hash of self hash + children subtree hashes in order.
    pub subtree_hash: String,
    /// Direct child count.
    pub child_count: usize,
    /// The node's own facts.
    pub data: NodeData,
}

/// Deterministically hashed snapshot of an AX tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenTree {
    pub root_hash: String,
    pub nodes: Vec<HashedNode>,
}

fn escape_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 4);
    for ch in raw.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '/' => out.push_str("%2F"),
            '[' => out.push_str("%5B"),
            ']' => out.push_str("%5D"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn discriminator(data: &NodeData) -> String {
    if !data.resource_id.is_empty() {
        format!("id:{}", escape_segment(&data.resource_id))
    } else if !data.role.is_empty() {
        format!("role:{}", escape_segment(&data.role))
    } else if !data.class_name.is_empty() {
        format!("class:{}", escape_segment(&data.class_name))
    } else if !data.label.is_empty() {
        format!("label:{}", escape_segment(&data.label))
    } else {
        "node".to_string()
    }
}

fn hash_self(path: &str, data: &NodeData) -> String {
    let mut h = Sha256::new();
    h.update_field(b"v1", b"agent-android-screen-diff/node");
    h.update_field(b"path", path.as_bytes());
    h.update_field(b"package", data.package.as_bytes());
    h.update_field(b"class", data.class_name.as_bytes());
    h.update_field(b"role", data.role.as_bytes());
    h.update_field(b"text", data.text.as_bytes());
    h.update_field(b"content_desc", data.content_desc.as_bytes());
    h.update_field(b"label", data.label.as_bytes());
    h.update_field(b"resource_id", data.resource_id.as_bytes());
    h.update_field(b"bounds", &bounds_bytes(data.bounds));
    h.update_field(b"flags", &flag_bytes(data));
    h.finalize_hex()
}

fn bounds_bytes(bounds: (i32, i32, i32, i32)) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&bounds.0.to_be_bytes());
    out[4..8].copy_from_slice(&bounds.1.to_be_bytes());
    out[8..12].copy_from_slice(&bounds.2.to_be_bytes());
    out[12..16].copy_from_slice(&bounds.3.to_be_bytes());
    out
}

fn flag_bytes(data: &NodeData) -> [u8; 7] {
    [
        u8::from(data.clickable),
        u8::from(data.enabled),
        u8::from(data.focused),
        u8::from(data.selected),
        u8::from(data.checked),
        u8::from(data.scrollable),
        u8::from(data.password),
    ]
}

fn hash_subtree(self_hash: &str, child_hashes: &[&str]) -> String {
    let mut h = Sha256::new();
    h.update_field(b"v1", b"agent-android-screen-diff/subtree");
    h.update_field(b"self", self_hash.as_bytes());
    h.update_field(b"children", &(child_hashes.len() as u64).to_be_bytes());
    for child in child_hashes {
        h.update_field(b"child", child.as_bytes());
    }
    h.finalize_hex()
}

/// Collect paths and hashes for the whole tree in preorder.
///
/// `nodes` is ordered deterministically: each parent precedes its children, and siblings
/// keep tree order.
pub fn hash_tree(root: &AxTreeNode) -> ScreenTree {
    let mut nodes = Vec::new();
    let root_path = "/".to_string();
    let root_disc = discriminator(&root.data);
    let root_self_hash = hash_self(&root_path, &root.data);
    let root_child_layout = child_paths(&root.children);
    let root_position = nodes.len();
    nodes.push(HashedNode {
        path: root_path.clone(),
        discriminator: root_disc.clone(),
        sibling_index: 0,
        self_hash: root_self_hash.clone(),
        subtree_hash: String::new(),
        child_count: root.children.len(),
        data: root.data.clone(),
    });
    let root_hash = visit_iter(
        root,
        root_path,
        root_self_hash,
        root_position,
        root_child_layout,
        &mut nodes,
    );
    ScreenTree { root_hash, nodes }
}

fn child_paths(children: &[AxTreeNode]) -> Vec<(String, usize)> {
    // Count occurrences per discriminator in order so paths stay deterministic.
    let mut seen: Vec<(String, usize)> = Vec::new();
    let mut out = Vec::with_capacity(children.len());
    for child in children {
        let disc = discriminator(&child.data);
        let index = match seen.iter_mut().find(|(d, _)| *d == disc) {
            Some((_, count)) => {
                let idx = *count;
                *count += 1;
                idx
            }
            None => {
                seen.push((disc.clone(), 1));
                0
            }
        };
        out.push((disc, index));
    }
    out
}

struct VisitFrame<'a> {
    node: &'a AxTreeNode,
    path: String,
    self_hash: String,
    position: usize,
    child_layout: Vec<(String, usize)>,
    next_child: usize,
    child_hashes: Vec<String>,
}

/// Iterative preorder hashing over an explicit heap stack; identical output to a recursive
/// visit, but immune to stack overflow at arbitrary tree depth.
fn visit_iter<'a>(
    root: &'a AxTreeNode,
    root_path: String,
    root_self_hash: String,
    root_position: usize,
    root_child_layout: Vec<(String, usize)>,
    out: &mut Vec<HashedNode>,
) -> String {
    let mut stack: Vec<VisitFrame<'a>> = vec![VisitFrame {
        node: root,
        path: root_path,
        self_hash: root_self_hash,
        position: root_position,
        child_layout: root_child_layout,
        next_child: 0,
        child_hashes: Vec::new(),
    }];
    while !stack.is_empty() {
        let ready = {
            let frame = stack.last_mut().expect("non-empty stack");
            frame.next_child >= frame.node.children.len()
        };
        if !ready {
            let frame = stack.last_mut().expect("non-empty stack");
            let child_idx = frame.next_child;
            frame.next_child += 1;
            let node = frame.node;
            let child = &node.children[child_idx];
            let (child_disc, child_index) = &frame.child_layout[child_idx];
            // `discriminator` output is already escaped, so segment assembly must not re-escape.
            let segment = format!("{child_disc}[{child_index}]");
            let child_path = if frame.path == "/" {
                format!("/{segment}")
            } else {
                format!("{}/{segment}", frame.path)
            };
            let self_hash = hash_self(&child_path, &child.data);
            let child_layout = child_paths(&child.children);
            let position = out.len();
            out.push(HashedNode {
                path: child_path.clone(),
                discriminator: child_disc.clone(),
                sibling_index: *child_index,
                self_hash: self_hash.clone(),
                subtree_hash: String::new(),
                child_count: child.children.len(),
                data: child.data.clone(),
            });
            stack.push(VisitFrame {
                node: child,
                path: child_path,
                self_hash,
                position,
                child_layout,
                next_child: 0,
                child_hashes: Vec::with_capacity(child.children.len()),
            });
            continue;
        }
        let frame = stack.pop().expect("non-empty stack");
        let child_refs: Vec<&str> = frame.child_hashes.iter().map(String::as_str).collect();
        let subtree_hash = hash_subtree(&frame.self_hash, &child_refs);
        out[frame.position].subtree_hash = subtree_hash.clone();
        match stack.last_mut() {
            Some(parent) => parent.child_hashes.push(subtree_hash),
            None => return subtree_hash,
        }
    }
    unreachable!("root frame always terminates by returning its subtree hash")
}

/// One field-level change on a node that exists at the same path in both trees.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldChange {
    pub field: &'static str,
    pub before: String,
    pub after: String,
}

/// A node present only in the after tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddedNode {
    pub path: String,
    pub self_hash: String,
    pub subtree_hash: String,
    pub data: NodeData,
}

/// A node present only in the before tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovedNode {
    pub path: String,
    pub self_hash: String,
    pub subtree_hash: String,
    pub data: NodeData,
}

/// A node at the same path whose own fields changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangedNode {
    pub path: String,
    pub before_hash: String,
    pub after_hash: String,
    pub data: NodeData,
    pub changes: Vec<FieldChange>,
}

/// Deterministic delta between two AX trees.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScreenDiff {
    pub root_changed: bool,
    pub before_root_hash: String,
    pub after_root_hash: String,
    pub added: Vec<AddedNode>,
    pub removed: Vec<RemovedNode>,
    pub changed: Vec<ChangedNode>,
    pub unchanged_nodes: usize,
}

impl ScreenDiff {
    /// True when both trees are structurally and content-identical.
    pub fn is_empty(&self) -> bool {
        !self.root_changed
            && self.added.is_empty()
            && self.removed.is_empty()
            && self.changed.is_empty()
    }

    /// Total nodes that differ (added + removed + changed).
    pub fn changed_count(&self) -> usize {
        self.added.len() + self.removed.len() + self.changed.len()
    }

    /// Compact deterministic one-line-per-node textual rendering of only changed nodes.
    pub fn render_compact(&self) -> String {
        let mut out = String::new();
        for added in &self.added {
            out.push_str(&format!("+ {}\n", added.path));
        }
        for removed in &self.removed {
            out.push_str(&format!("- {}\n", removed.path));
        }
        for changed in &self.changed {
            let fields: Vec<&str> = changed.changes.iter().map(|c| c.field).collect();
            out.push_str(&format!("~ {} [{}]\n", changed.path, fields.join(",")));
        }
        out
    }
}

fn field_changes(before: &NodeData, after: &NodeData) -> Vec<FieldChange> {
    let mut changes = Vec::new();
    let mut push_str = |field: &'static str, b: &str, a: &str| {
        if b != a {
            changes.push(FieldChange {
                field,
                before: b.to_string(),
                after: a.to_string(),
            });
        }
    };
    push_str("package", &before.package, &after.package);
    push_str("class_name", &before.class_name, &after.class_name);
    push_str("role", &before.role, &after.role);
    push_str("text", &before.text, &after.text);
    push_str("content_desc", &before.content_desc, &after.content_desc);
    push_str("label", &before.label, &after.label);
    push_str("resource_id", &before.resource_id, &after.resource_id);
    if before.bounds != after.bounds {
        changes.push(FieldChange {
            field: "bounds",
            before: format!("{:?}", before.bounds),
            after: format!("{:?}", after.bounds),
        });
    }
    let mut push_bool = |field: &'static str, b: bool, a: bool| {
        if b != a {
            changes.push(FieldChange {
                field,
                before: b.to_string(),
                after: a.to_string(),
            });
        }
    };
    push_bool("clickable", before.clickable, after.clickable);
    push_bool("enabled", before.enabled, after.enabled);
    push_bool("focused", before.focused, after.focused);
    push_bool("selected", before.selected, after.selected);
    push_bool("checked", before.checked, after.checked);
    push_bool("scrollable", before.scrollable, after.scrollable);
    push_bool("password", before.password, after.password);
    changes
}

/// Compute the deterministic delta between two AX trees.
///
/// Matching is by path: a node keeps the same path as long as its ancestor path and its
/// discriminator + sibling occurrence index are unchanged. Nodes absent on one side are
/// reported whole instead of descending into their children, so only the topmost added or
/// removed node is emitted.
pub fn diff_trees(before: &AxTreeNode, after: &AxTreeNode) -> ScreenDiff {
    let before_tree = hash_tree(before);
    let after_tree = hash_tree(after);
    diff_screens(&before_tree, &after_tree)
}

/// Compute the delta between two pre-hashed trees.
pub fn diff_screens(before: &ScreenTree, after: &ScreenTree) -> ScreenDiff {
    use std::collections::HashMap;

    let mut out = ScreenDiff {
        root_changed: before.root_hash != after.root_hash,
        before_root_hash: before.root_hash.clone(),
        after_root_hash: after.root_hash.clone(),
        ..ScreenDiff::default()
    };
    if !out.root_changed {
        out.unchanged_nodes = before.nodes.len();
        return out;
    }

    // Paths whose ancestor was already reported as added/removed, to avoid duplicate
    // descendant rows.
    let mut suppressed: Vec<String> = Vec::new();
    let is_suppressed = |path: &str, suppressed: &[String]| -> bool {
        suppressed.iter().any(|prefix| {
            path.len() > prefix.len()
                && path.starts_with(prefix.as_str())
                && path.as_bytes()[prefix.len()] == b'/'
        })
    };

    let before_by_path: HashMap<&str, &HashedNode> =
        before.nodes.iter().map(|n| (n.path.as_str(), n)).collect();
    let after_by_path: HashMap<&str, &HashedNode> =
        after.nodes.iter().map(|n| (n.path.as_str(), n)).collect();

    for node in &after.nodes {
        if is_suppressed(&node.path, &suppressed) {
            continue;
        }
        match before_by_path.get(node.path.as_str()) {
            None => {
                out.added.push(AddedNode {
                    path: node.path.clone(),
                    self_hash: node.self_hash.clone(),
                    subtree_hash: node.subtree_hash.clone(),
                    data: node.data.clone(),
                });
                suppressed.push(node.path.clone());
            }
            Some(prev) => {
                if prev.self_hash != node.self_hash {
                    let changes = field_changes(&prev.data, &node.data);
                    // Defensive: self hashes differ only if a hashed field differs.
                    debug_assert!(!changes.is_empty());
                    out.changed.push(ChangedNode {
                        path: node.path.clone(),
                        before_hash: prev.self_hash.clone(),
                        after_hash: node.self_hash.clone(),
                        data: node.data.clone(),
                        changes,
                    });
                } else {
                    out.unchanged_nodes += 1;
                }
            }
        }
    }

    for node in &before.nodes {
        if is_suppressed(&node.path, &suppressed) {
            continue;
        }
        if !after_by_path.contains_key(node.path.as_str()) {
            out.removed.push(RemovedNode {
                path: node.path.clone(),
                self_hash: node.self_hash.clone(),
                subtree_hash: node.subtree_hash.clone(),
                data: node.data.clone(),
            });
            suppressed.push(node.path.clone());
        }
    }

    out
}

/// Convenience wrapper around tree hashing and diffing.
#[derive(Debug, Clone, Copy, Default)]
pub struct ScreenTreeDiff;

impl ScreenTreeDiff {
    pub fn hash(root: &AxTreeNode) -> ScreenTree {
        hash_tree(root)
    }

    pub fn diff(before: &AxTreeNode, after: &AxTreeNode) -> ScreenDiff {
        diff_trees(before, after)
    }

    /// Diff two pre-hashed screens.
    pub fn diff_hashed(before: &ScreenTree, after: &ScreenTree) -> ScreenDiff {
        diff_screens(before, after)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(resource_id: &str, text: &str) -> AxTreeNode {
        AxTreeNode::new(NodeData::new(text).with_resource_id(resource_id))
    }

    fn basic_tree() -> AxTreeNode {
        AxTreeNode::new(NodeData::new("root").with_resource_id("root")).with_children(vec![
            node("title", "설정"),
            node("list", "").with_children(vec![node("row", "Wi-Fi"), node("row", "Bluetooth")]),
            node("button", "확인"),
        ])
    }

    #[test]
    fn hash_is_deterministic_and_identical_for_equal_trees() {
        let a = hash_tree(&basic_tree());
        let b = hash_tree(&basic_tree());
        assert_eq!(a, b);
        assert_eq!(a.root_hash.len(), 64);
        assert_eq!(a.nodes.len(), 6);
    }

    #[test]
    fn identical_siblings_receive_stable_indexed_paths() {
        let tree = hash_tree(&basic_tree());
        let paths: Vec<&str> = tree.nodes.iter().map(|n| n.path.as_str()).collect();
        assert_eq!(
            paths,
            vec![
                "/",
                "/id:title[0]",
                "/id:list[0]",
                "/id:list[0]/id:row[0]",
                "/id:list[0]/id:row[1]",
                "/id:button[0]",
            ]
        );
        let row1 = tree
            .nodes
            .iter()
            .find(|n| n.path == "/id:list[0]/id:row[1]")
            .expect("second row");
        assert_eq!(row1.sibling_index, 1);
    }

    #[test]
    fn changed_text_only_emits_changed_node() {
        let before = basic_tree();
        let mut after = basic_tree();
        after.children[0].data.text = "설정 화면".to_string();
        let diff = diff_trees(&before, &after);
        assert!(diff.root_changed);
        assert_eq!(diff.changed.len(), 1);
        assert_eq!(diff.changed[0].path, "/id:title[0]");
        assert_eq!(diff.changed[0].changes.len(), 1);
        assert_eq!(diff.changed[0].changes[0].field, "text");
        assert_eq!(diff.changed[0].changes[0].before, "설정");
        assert_eq!(diff.changed[0].changes[0].after, "설정 화면");
        assert!(diff.added.is_empty());
        assert!(diff.removed.is_empty());
        assert_eq!(diff.unchanged_nodes, 5);
    }

    #[test]
    fn unchanged_subtrees_are_pruned_and_not_emitted() {
        let before = basic_tree();
        let mut after = basic_tree();
        after.children[2].data.clickable = true;
        let diff = diff_trees(&before, &after);
        assert_eq!(diff.changed_count(), 1);
        assert_eq!(diff.changed[0].path, "/id:button[0]");
        assert_eq!(diff.changed[0].changes[0].field, "clickable");
        assert_eq!(diff.changed[0].changes[0].before, "false");
        assert_eq!(diff.changed[0].changes[0].after, "true");
        assert!(diff.nodes_clean());
    }

    trait DiffCleanExt {
        fn nodes_clean(&self) -> bool;
    }

    impl DiffCleanExt for ScreenDiff {
        fn nodes_clean(&self) -> bool {
            self.added.is_empty() && self.removed.is_empty()
        }
    }

    #[test]
    fn added_leaf_reports_only_leaf() {
        let before = basic_tree();
        let mut after = basic_tree();
        after.children[1].children.push(node("row", "GPS"));
        let diff = diff_trees(&before, &after);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].path, "/id:list[0]/id:row[2]");
        assert_eq!(diff.added[0].data.text, "GPS");
        assert!(diff.changed.is_empty());
    }

    #[test]
    fn swapped_identical_discriminator_siblings_report_field_changes() {
        let before = AxTreeNode::new(NodeData::new("root"))
            .with_children(vec![node("row", "A"), node("row", "B")]);
        let after = AxTreeNode::new(NodeData::new("root"))
            .with_children(vec![node("row", "B"), node("row", "A")]);
        // Order is part of path identity: swapped rows re-bind values at each path.
        let diff = diff_trees(&before, &after);
        assert_eq!(diff.changed.len(), 2);
        assert!(diff.added.is_empty() && diff.removed.is_empty());
    }

    #[test]
    fn added_subtree_suppresses_descendant_duplicates() {
        let before = AxTreeNode::new(NodeData::new("root")).with_children(vec![node("a", "A")]);
        let after = AxTreeNode::new(NodeData::new("root")).with_children(vec![
            node("a", "A"),
            node("panel", "P").with_children(vec![node("child", "C")]),
        ]);
        let diff = diff_trees(&before, &after);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].path, "/id:panel[0]");
        assert!(diff.changed.is_empty());
    }

    #[test]
    fn removed_subtree_suppresses_descendant_duplicates() {
        let before = AxTreeNode::new(NodeData::new("root")).with_children(vec![
            node("a", "A"),
            node("panel", "P").with_children(vec![node("child", "C")]),
        ]);
        let after = AxTreeNode::new(NodeData::new("root")).with_children(vec![node("a", "A")]);
        let diff = diff_trees(&before, &after);
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.removed[0].path, "/id:panel[0]");
    }

    #[test]
    fn bounds_and_state_flags_are_part_of_hash_and_field_changes() {
        let before = AxTreeNode::new(NodeData::new("x").with_bounds((0, 0, 10, 10)));
        let after = AxTreeNode::new(
            NodeData::new("x")
                .with_bounds((10, 0, 10, 10))
                .with_role("button"),
        );
        let mut after = after;
        after.data.focused = true;
        after.data.password = true;
        let diff = diff_trees(&before, &after);
        assert_eq!(diff.changed.len(), 1);
        let fields: Vec<&str> = diff.changed[0].changes.iter().map(|c| c.field).collect();
        assert_eq!(fields, vec!["role", "bounds", "focused", "password"]);
        assert_eq!(diff.changed[0].changes[1].before, "(0, 0, 10, 10)");
        assert_eq!(diff.changed[0].changes[1].after, "(10, 0, 10, 10)");
    }

    #[test]
    fn empty_to_empty_tree_has_no_changes() {
        let tree = AxTreeNode::new(NodeData::default());
        let diff = diff_trees(&tree, &tree);
        assert!(diff.is_empty());
        assert_eq!(diff.unchanged_nodes, 1);
    }

    #[test]
    fn path_segments_escape_slashes_and_brackets() {
        let tree = hash_tree(&AxTreeNode::new(
            NodeData::new("x").with_resource_id("a/b[c]"),
        ));
        // Root path is "/" and its discriminator segment is escaped once.
        assert_eq!(tree.nodes[0].discriminator, "id:a%2Fb%5Bc%5D");
        let child = AxTreeNode::new(NodeData::new("root")).with_children(vec![node("a/b", "v")]);
        let child_tree = hash_tree(&child);
        assert_eq!(child_tree.nodes[1].path, "/id:a%2Fb[0]");
    }

    #[test]
    fn render_compact_lists_only_changed_nodes() {
        let before = basic_tree();
        let mut after = basic_tree();
        after.children[0].data.text = "다른 제목".to_string();
        after.children.push(node("new", "새 버튼"));
        let diff = diff_trees(&before, &after);
        let rendered = diff.render_compact();
        assert!(rendered.contains("~ /id:title[0] [text]"));
        assert!(rendered.contains("+ /id:new[0]"));
        assert!(!rendered.contains("id:button"));
    }

    #[test]
    fn diff_hashed_matches_diff_trees() {
        let before = basic_tree();
        let mut after = basic_tree();
        after.children[0].data.text = "바뀜".to_string();
        let hashed = ScreenTreeDiff::diff_hashed(
            &ScreenTreeDiff::hash(&before),
            &ScreenTreeDiff::hash(&after),
        );
        assert_eq!(hashed, ScreenTreeDiff::diff(&before, &after));
    }

    #[test]
    fn deep_nested_tree_hash_diff_and_drop_do_not_overflow_stack() {
        fn chain(depth: usize, leaf_text: &str) -> AxTreeNode {
            let mut node = AxTreeNode::new(NodeData::new(leaf_text).with_resource_id("leaf"));
            for _ in 0..depth {
                node = AxTreeNode::new(NodeData::new("n").with_resource_id("n"))
                    .with_children(vec![node]);
            }
            node
        }
        let depth = 5_000;
        let before = chain(depth, "old");
        let after = chain(depth, "new");
        let hashed = hash_tree(&before);
        assert_eq!(hashed.nodes.len(), depth + 1);
        assert_eq!(hashed.nodes[0].path, "/");
        assert!(
            hashed
                .nodes
                .last()
                .expect("leaf")
                .path
                .ends_with("/id:leaf[0]")
        );
        let diff = diff_trees(&before, &after);
        assert_eq!(diff.changed.len(), 1);
        assert_eq!(diff.changed[0].changes[0].field, "text");
        // Explicit deallocation must be iterative as well.
        drop(hashed);
        drop(before);
        drop(after);
    }

    #[test]
    fn full_replacement_reports_single_added_and_removed_root_child() {
        let before =
            AxTreeNode::new(NodeData::new("root")).with_children(vec![node("login", "로그인")]);
        let after = AxTreeNode::new(NodeData::new("root")).with_children(vec![node("home", "홈")]);
        let diff = diff_trees(&before, &after);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.added[0].path, "/id:home[0]");
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.removed[0].path, "/id:login[0]");
    }
}
