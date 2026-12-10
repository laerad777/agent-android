//! Provider-specific MCP JSON Schema normalization and catalog-wide validator.
//!
//! Ensures every `android_*` tool schema satisfies strict JSON Schema subsets required by
//! `strict_mcp`, `gemini` (`FunctionDeclaration`), `openai`, and `openapi` with 0 violations.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::schemas::McpToolDefinition;

/// Target LLM / gateway JSON Schema dialect.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SchemaProfile {
    StrictMcp,
    #[default]
    Gemini,
    OpenAi,
    OpenApi,
}

impl SchemaProfile {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "strict" | "strict_mcp" | "mcp" => Ok(Self::StrictMcp),
            "gemini" => Ok(Self::Gemini),
            "openai" => Ok(Self::OpenAi),
            "openapi" => Ok(Self::OpenApi),
            other => Err(format!(
                "unsupported schema profile '{other}' (expected strict_mcp, gemini, openai, or openapi)"
            )),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrictMcp => "strict_mcp",
            Self::Gemini => "gemini",
            Self::OpenAi => "openai",
            Self::OpenApi => "openapi",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SchemaViolation {
    pub tool_name: String,
    pub json_path: String,
    pub code: String,
    pub detail: String,
}

/// Normalize a canonical JSON Schema for `profile`.
pub fn normalize_schema_for_profile(schema: &Value, profile: SchemaProfile) -> Value {
    let defs = collect_definitions(schema);
    let mut normalized = transform_node(schema, &defs, profile, 0);
    if profile != SchemaProfile::StrictMcp {
        if let Value::Object(ref mut obj) = normalized {
            obj.remove("$schema");
            obj.remove("$defs");
            obj.remove("definitions");
            obj.remove("title");
        }
    }
    normalized
}

fn collect_definitions(root: &Value) -> BTreeMap<String, Value> {
    let mut defs = BTreeMap::new();
    if let Value::Object(map) = root {
        for container in ["$defs", "definitions"] {
            if let Some(Value::Object(entries)) = map.get(container) {
                for (k, v) in entries {
                    defs.insert(k.clone(), v.clone());
                }
            }
        }
    }
    defs
}

fn transform_node(
    node: &Value,
    defs: &BTreeMap<String, Value>,
    profile: SchemaProfile,
    depth: usize,
) -> Value {
    if depth > 32 {
        return json!({ "type": "object" });
    }
    match node {
        Value::Bool(_) => json!({ "type": "object" }),
        Value::Object(map) => {
            if profile != SchemaProfile::StrictMcp {
                if let Some(Value::String(ref_str)) = map.get("$ref") {
                    if let Some(key) = ref_str
                        .strip_prefix("#/$defs/")
                        .or_else(|| ref_str.strip_prefix("#/definitions/"))
                    {
                        if let Some(target) = defs.get(key) {
                            return transform_node(target, defs, profile, depth + 1);
                        }
                    }
                }
            }

            if matches!(profile, SchemaProfile::Gemini | SchemaProfile::OpenApi) {
                for combiner in ["oneOf", "anyOf", "allOf"] {
                    if let Some(Value::Array(variants)) = map.get(combiner) {
                        let non_null: Vec<&Value> =
                            variants.iter().filter(|v| !is_null_schema(v)).collect();
                        let had_null = non_null.len() < variants.len();
                        let mut chosen = if let Some(first) = non_null.first() {
                            transform_node(first, defs, profile, depth + 1)
                        } else {
                            json!({ "type": "string" })
                        };
                        if let Value::Object(ref mut out) = chosen {
                            if let Some(desc) = map.get("description") {
                                out.entry("description".to_owned())
                                    .or_insert_with(|| desc.clone());
                            }
                            if had_null && profile == SchemaProfile::OpenApi {
                                out.insert("nullable".to_owned(), Value::Bool(true));
                            }
                        }
                        return chosen;
                    }
                }
            }

            let mut out = Map::new();
            for (k, v) in map {
                match k.as_str() {
                    "$schema" | "$defs" | "definitions" | "title"
                        if profile != SchemaProfile::StrictMcp =>
                    {
                        continue;
                    }
                    "additionalProperties" => {
                        if matches!(profile, SchemaProfile::Gemini | SchemaProfile::OpenApi) {
                            continue;
                        }
                        out.insert(k.clone(), v.clone());
                    }
                    "format" | "minimum" | "maximum" | "minLength" | "maxLength" | "minItems"
                    | "maxItems" => {
                        if profile == SchemaProfile::Gemini {
                            continue;
                        }
                        out.insert(k.clone(), v.clone());
                    }
                    "type" => {
                        if let Value::Array(types) = v {
                            if profile != SchemaProfile::StrictMcp {
                                let non_null: Vec<&str> = types
                                    .iter()
                                    .filter_map(Value::as_str)
                                    .filter(|t| *t != "null")
                                    .collect();
                                let single = non_null.first().copied().unwrap_or("string");
                                out.insert("type".to_owned(), Value::String(single.to_owned()));
                                if non_null.len() < types.len() && profile == SchemaProfile::OpenApi
                                {
                                    out.insert("nullable".to_owned(), Value::Bool(true));
                                }
                            } else {
                                out.insert("type".to_owned(), v.clone());
                            }
                        } else {
                            out.insert("type".to_owned(), v.clone());
                        }
                    }
                    "properties" => {
                        if let Value::Object(props) = v {
                            let mut new_props = Map::new();
                            for (pk, pv) in props {
                                new_props.insert(
                                    pk.clone(),
                                    transform_node(pv, defs, profile, depth + 1),
                                );
                            }
                            out.insert("properties".to_owned(), Value::Object(new_props));
                        }
                    }
                    "items" => {
                        let transformed = match v {
                            Value::Bool(_) => json!({ "type": "object" }),
                            Value::Array(arr) => arr
                                .first()
                                .map(|first| transform_node(first, defs, profile, depth + 1))
                                .unwrap_or_else(|| json!({ "type": "object" })),
                            other => transform_node(other, defs, profile, depth + 1),
                        };
                        out.insert("items".to_owned(), transformed);
                    }
                    _ => {
                        out.insert(k.clone(), v.clone());
                    }
                }
            }

            if out.get("type").and_then(Value::as_str) == Some("array") {
                match out.get("items") {
                    Some(Value::Object(item_obj)) if item_obj.contains_key("type") => {}
                    _ => {
                        out.insert("items".to_owned(), json!({ "type": "object" }));
                    }
                }
            }

            if profile == SchemaProfile::OpenAi
                && out.get("type").and_then(Value::as_str) == Some("object")
                && out.contains_key("properties")
            {
                out.entry("additionalProperties".to_owned())
                    .or_insert(Value::Bool(false));
            }

            Value::Object(out)
        }
        other => other.clone(),
    }
}

fn is_null_schema(v: &Value) -> bool {
    v.as_object()
        .and_then(|o| o.get("type"))
        .and_then(Value::as_str)
        == Some("null")
}

/// Recursively validate `schema` against `profile`, returning all violations.
pub fn validate_schema_for_profile(
    tool_name: &str,
    schema: &Value,
    profile: SchemaProfile,
) -> Vec<SchemaViolation> {
    let mut violations = Vec::new();
    validate_node(tool_name, "$", schema, profile, 0, &mut violations);
    violations
}

fn validate_node(
    tool_name: &str,
    path: &str,
    node: &Value,
    profile: SchemaProfile,
    depth: usize,
    out: &mut Vec<SchemaViolation>,
) {
    if depth > 32 {
        out.push(SchemaViolation {
            tool_name: tool_name.to_owned(),
            json_path: path.to_owned(),
            code: "max_depth_exceeded".to_owned(),
            detail: "schema nesting exceeds the maximum supported depth of 32".to_owned(),
        });
        return;
    }
    match node {
        Value::Bool(b) => {
            out.push(SchemaViolation {
                tool_name: tool_name.to_owned(),
                json_path: path.to_owned(),
                code: "boolean_schema".to_owned(),
                detail: format!("boolean JSON schema '{b}' is rejected by strict providers"),
            });
        }
        Value::Object(map) => {
            if profile != SchemaProfile::StrictMcp {
                if map.contains_key("$ref") {
                    out.push(SchemaViolation {
                        tool_name: tool_name.to_owned(),
                        json_path: format!("{path}.$ref"),
                        code: "unresolved_ref".to_owned(),
                        detail: "$ref must be inlined for provider compatibility".to_owned(),
                    });
                }
                if matches!(profile, SchemaProfile::Gemini | SchemaProfile::OpenApi) {
                    for bad in ["oneOf", "anyOf", "allOf"] {
                        if map.contains_key(bad) {
                            out.push(SchemaViolation {
                                tool_name: tool_name.to_owned(),
                                json_path: format!("{path}.{bad}"),
                                code: "unsupported_combiner".to_owned(),
                                detail: format!(
                                    "'{bad}' combiner is rejected by {}",
                                    profile.as_str()
                                ),
                            });
                        }
                    }
                    if matches!(map.get("additionalProperties"), Some(Value::Bool(_))) {
                        out.push(SchemaViolation {
                            tool_name: tool_name.to_owned(),
                            json_path: format!("{path}.additionalProperties"),
                            code: "boolean_additional_properties".to_owned(),
                            detail: format!(
                                "boolean additionalProperties is rejected by {}",
                                profile.as_str()
                            ),
                        });
                    }
                }
                if profile == SchemaProfile::Gemini && map.contains_key("format") {
                    out.push(SchemaViolation {
                        tool_name: tool_name.to_owned(),
                        json_path: format!("{path}.format"),
                        code: "unsupported_format".to_owned(),
                        detail: "format keyword is rejected by Gemini FunctionDeclaration"
                            .to_owned(),
                    });
                }
                if let Some(Value::Array(_)) = map.get("type") {
                    out.push(SchemaViolation {
                        tool_name: tool_name.to_owned(),
                        json_path: format!("{path}.type"),
                        code: "type_array".to_owned(),
                        detail: "nullable type arrays must be collapsed to a single scalar type"
                            .to_owned(),
                    });
                }
            }

            if map.get("type").and_then(Value::as_str) == Some("array") {
                match map.get("items") {
                    Some(Value::Object(item_obj)) => {
                        if !item_obj.contains_key("type") && !item_obj.contains_key("properties") {
                            out.push(SchemaViolation {
                                tool_name: tool_name.to_owned(),
                                json_path: format!("{path}.items"),
                                code: "untyped_array_items".to_owned(),
                                detail: "array items object must declare a concrete type"
                                    .to_owned(),
                            });
                        }
                        validate_node(
                            tool_name,
                            &format!("{path}.items"),
                            &Value::Object(item_obj.clone()),
                            profile,
                            depth + 1,
                            out,
                        );
                    }
                    Some(Value::Bool(b)) => {
                        out.push(SchemaViolation {
                            tool_name: tool_name.to_owned(),
                            json_path: format!("{path}.items"),
                            code: "boolean_array_items".to_owned(),
                            detail: format!("array items is boolean '{b}'"),
                        });
                    }
                    _ => {
                        out.push(SchemaViolation {
                            tool_name: tool_name.to_owned(),
                            json_path: format!("{path}.items"),
                            code: "missing_array_items".to_owned(),
                            detail: "array schema is missing an object 'items' field".to_owned(),
                        });
                    }
                }
            }

            if let Some(Value::Object(props)) = map.get("properties") {
                for (prop_name, prop_val) in props {
                    validate_node(
                        tool_name,
                        &format!("{path}.properties.{prop_name}"),
                        prop_val,
                        profile,
                        depth + 1,
                        out,
                    );
                }
            }
        }
        _ => {}
    }
}

pub fn validate_catalog(
    catalog: &[McpToolDefinition],
    profile: SchemaProfile,
) -> Vec<SchemaViolation> {
    let mut all = Vec::new();
    for tool in catalog {
        all.extend(validate_schema_for_profile(
            &tool.name,
            &tool.input_schema,
            profile,
        ));
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schemas::{
        ToolProfile, build_tool_definitions_for_profile, filter_tools_for_profile,
    };

    #[test]
    fn all_40_tools_validate_cleanly_across_all_four_schema_profiles() {
        for profile in [
            SchemaProfile::StrictMcp,
            SchemaProfile::Gemini,
            SchemaProfile::OpenAi,
            SchemaProfile::OpenApi,
        ] {
            let catalog = build_tool_definitions_for_profile("android_", true, profile);
            assert_eq!(catalog.len(), 40);
            assert!(!catalog.iter().any(|t| t.name.ends_with("resume")));
            assert!(!catalog.iter().any(|t| t.name.ends_with("estop_clear")));
            assert!(!catalog.iter().any(|t| t.name.ends_with("quarantine_clear")));
            let violations = validate_catalog(&catalog, profile);
            assert!(
                violations.is_empty(),
                "profile {profile:?} reported schema violations: {violations:?}",
            );
            let compact = filter_tools_for_profile(catalog, "android_", ToolProfile::Compact);
            assert_eq!(compact.len(), 5);
            let compact_violations = validate_catalog(&compact, profile);
            assert!(
                compact_violations.is_empty(),
                "compact profile {profile:?} reported schema violations: {compact_violations:?}",
            );
        }
    }
    // ----- hardening: edge / boundary -----

    fn deeply_nested_schema(depth: usize) -> Value {
        let mut v = json!({"type": "string"});
        for _ in 0..depth {
            v = json!({"type": "object", "properties": {"a": v}});
        }
        v
    }

    #[test]
    fn validate_deeply_nested_schema_reports_depth_instead_of_overflowing() {
        for profile in [SchemaProfile::Gemini, SchemaProfile::StrictMcp] {
            let violations = validate_schema_for_profile("t", &deeply_nested_schema(100), profile);
            assert!(
                violations.iter().any(|v| v.code == "max_depth_exceeded"),
                "profile {profile:?} must cap depth, got {violations:?}"
            );
        }
        // Shallow nesting still validates cleanly.
        assert!(validate_schema_for_profile("t", &deeply_nested_schema(5), SchemaProfile::Gemini).is_empty());
    }

    #[test]
    fn normalize_deeply_nested_schema_terminates() {
        let normalized = normalize_schema_for_profile(&deeply_nested_schema(100), SchemaProfile::Gemini);
        assert!(normalized.is_object());
        let strict = normalize_schema_for_profile(&deeply_nested_schema(100), SchemaProfile::StrictMcp);
        assert!(strict.is_object());
    }

    #[test]
    fn validate_rejects_boolean_type_arrays_and_bad_combiners() {
        assert_eq!(
            validate_schema_for_profile("t", &json!(true), SchemaProfile::Gemini)[0].code,
            "boolean_schema"
        );
        let types = validate_schema_for_profile("t", &json!({"type": ["string", "null"]}), SchemaProfile::Gemini);
        assert!(types.iter().any(|v| v.code == "type_array"));
        // StrictMcp tolerates $ref/combiners (only provider profiles reject them).
        assert!(validate_schema_for_profile(
            "t",
            &json!({"$ref": "#/$defs/X"}),
            SchemaProfile::StrictMcp
        )
        .is_empty());
        let refs = validate_schema_for_profile("t", &json!({"$ref": "#/$defs/X"}), SchemaProfile::OpenAi);
        assert!(refs.iter().any(|v| v.code == "unresolved_ref"));
        let combiner = validate_schema_for_profile(
            "t",
            &json!({"oneOf": [{"type": "string"}]}),
            SchemaProfile::OpenApi,
        );
        assert!(combiner.iter().any(|v| v.code == "unsupported_combiner"));
        let fmt = validate_schema_for_profile(
            "t",
            &json!({"type": "string", "format": "date-time"}),
            SchemaProfile::Gemini,
        );
        assert!(fmt.iter().any(|v| v.code == "unsupported_format"));
        // OpenAI (not Gemini) allows format.
        assert!(!validate_schema_for_profile(
            "t",
            &json!({"type": "string", "format": "date-time"}),
            SchemaProfile::OpenAi
        )
        .iter()
        .any(|v| v.code == "unsupported_format"));
        // Untyped / missing array items.
        let missing = validate_schema_for_profile("t", &json!({"type": "array"}), SchemaProfile::Gemini);
        assert!(missing.iter().any(|v| v.code == "missing_array_items"));
        let bool_items = validate_schema_for_profile(
            "t",
            &json!({"type": "array", "items": true}),
            SchemaProfile::Gemini,
        );
        assert!(bool_items.iter().any(|v| v.code == "boolean_array_items"));
    }

    #[test]
    fn profile_parse_edge_table() {
        assert_eq!(SchemaProfile::parse("gemini"), Ok(SchemaProfile::Gemini));
        assert_eq!(SchemaProfile::parse(" GEMINI "), Ok(SchemaProfile::Gemini));
        assert_eq!(SchemaProfile::parse("strict"), Ok(SchemaProfile::StrictMcp));
        assert_eq!(SchemaProfile::parse("mcp"), Ok(SchemaProfile::StrictMcp));
        assert_eq!(SchemaProfile::parse("openai"), Ok(SchemaProfile::OpenAi));
        assert_eq!(SchemaProfile::parse("openapi"), Ok(SchemaProfile::OpenApi));
        assert!(SchemaProfile::parse("").is_err());
        assert!(SchemaProfile::parse("bogus").is_err());
        assert!(SchemaProfile::parse("gemini\u{00e9}").is_err());
    }

    #[test]
    fn normalize_strips_provider_forbidden_keys_only_for_non_strict() {
        let schema = json!({
            "$schema": "http://json-schema.org/draft-07/schema#",
            "title": "T",
            "type": "object",
            "properties": {"a": {"$ref": "#/$defs/A"}},
            "$defs": {"A": {"type": "string"}}
        });
        let gemini = normalize_schema_for_profile(&schema, SchemaProfile::Gemini);
        assert!(gemini.get("$schema").is_none());
        assert!(gemini.get("$defs").is_none());
        assert_eq!(gemini["properties"]["a"]["type"], "string");
        let strict = normalize_schema_for_profile(&schema, SchemaProfile::StrictMcp);
        assert_eq!(strict["$schema"], "http://json-schema.org/draft-07/schema#");
    }

}
