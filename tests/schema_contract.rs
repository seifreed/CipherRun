//! The published JSON schema must match the generator and document every
//! field CipherRun emits.

use cipherrun::output::schema::CipherRunSchema;
use cipherrun::scanner::ScanResults;
use serde_json::Value;

const LIVE_FIXTURE: &str = include_str!("../fixtures/scan-results/1.1-live-full.json");

fn read_json(path: &str) -> Value {
    let full = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
    serde_json::from_str(&std::fs::read_to_string(&full).expect("schema file should exist"))
        .expect("schema file should be valid JSON")
}

#[test]
fn checked_in_schemas_match_the_generator() {
    let generated = CipherRunSchema::get_schema();
    for path in [
        "schemas/cipherrun-scan-1.1.schema.json",
        "docs/scan-results.schema.json",
    ] {
        assert!(
            read_json(path) == generated,
            "{path} is stale: regenerate it with `cargo run --example export_schema` and copy it to docs/scan-results.schema.json"
        );
    }
}

fn type_matches(value: &Value, expected: &str) -> bool {
    match expected {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        "integer" => value.is_i64() || value.is_u64(),
        "number" => value.is_number(),
        _ => false,
    }
}

/// Whether `value` passes `schema`'s own `type` and `enum` keywords.
fn shallow_matches(value: &Value, schema: &Value) -> bool {
    let type_ok = match schema.get("type") {
        Some(Value::String(expected)) => type_matches(value, expected),
        Some(Value::Array(expected)) => expected
            .iter()
            .filter_map(Value::as_str)
            .any(|expected| type_matches(value, expected)),
        _ => true,
    };
    let enum_ok = schema
        .get("enum")
        .and_then(Value::as_array)
        .is_none_or(|allowed| allowed.contains(value));
    type_ok && enum_ok
}

/// Walks `value` against `schema` and records every field the schema does
/// not declare and every type or enum mismatch. An object schema without
/// `properties` is opaque and not descended into.
fn check(value: &Value, schema: &Value, root: &Value, path: &str, errors: &mut Vec<String>) {
    if schema.get("$ref").and_then(Value::as_str) == Some("#") {
        return check(value, root, root, path, errors);
    }
    if let Some(branches) = schema.get("oneOf").and_then(Value::as_array) {
        match branches
            .iter()
            .find(|branch| shallow_matches(value, branch))
        {
            Some(branch) => return check(value, branch, root, path, errors),
            None => return errors.push(format!("{path}: no oneOf branch matches {value}")),
        }
    }
    if !shallow_matches(value, schema) {
        return errors.push(format!("{path}: {value} does not match {schema}"));
    }
    match value {
        Value::Object(fields) => {
            let properties = schema.get("properties").and_then(Value::as_object);
            let open = schema
                .get("patternProperties")
                .and_then(Value::as_object)
                .and_then(|patterns| patterns.values().next())
                .or_else(|| schema.get("additionalProperties").filter(|v| v.is_object()));
            for (key, field) in fields {
                let child = format!("{path}/{key}");
                match (properties.and_then(|p| p.get(key)), open) {
                    (Some(field_schema), _) | (None, Some(field_schema)) => {
                        check(field, field_schema, root, &child, errors)
                    }
                    (None, None) if properties.is_some() => {
                        errors.push(format!("{child}: not declared in the schema"))
                    }
                    (None, None) => {}
                }
            }
            if let Some(required) = schema.get("required").and_then(Value::as_array) {
                for name in required.iter().filter_map(Value::as_str) {
                    if !fields.contains_key(name) {
                        errors.push(format!("{path}: required field {name} is missing"));
                    }
                }
            }
        }
        Value::Array(items) => match schema.get("items") {
            Some(Value::Array(tuple)) => {
                for (index, (item, item_schema)) in items.iter().zip(tuple).enumerate() {
                    check(item, item_schema, root, &format!("{path}/{index}"), errors);
                }
            }
            Some(item_schema) => {
                for (index, item) in items.iter().enumerate() {
                    check(item, item_schema, root, &format!("{path}/{index}"), errors);
                }
            }
            None => {}
        },
        _ => {}
    }
}

#[test]
fn schema_documents_every_field_of_a_live_scan_result() {
    // Round-trip the live fixture through the Rust types so fields added to
    // the output structs since the fixture was captured are emitted too.
    let results: ScanResults =
        serde_json::from_str(LIVE_FIXTURE).expect("fixture should deserialize");
    let emitted = serde_json::to_value(&results).expect("results should serialize");
    let schema = CipherRunSchema::get_schema();

    let mut errors = Vec::new();
    check(&emitted, &schema, &schema, "", &mut errors);

    assert!(
        errors.is_empty(),
        "schema mismatches:\n{}",
        errors.join("\n")
    );
}

#[test]
fn schema_walker_reports_undeclared_fields_and_wrong_types() {
    let schema = CipherRunSchema::get_schema();
    let mut emitted: Value = serde_json::from_str(LIVE_FIXTURE).expect("fixture should parse");
    emitted["undocumented_field"] = Value::Bool(true);
    emitted["scan_time_ms"] = Value::String("slow".to_string());
    emitted["sni_generation_method"] = Value::Bool(false);
    emitted["scanned_ips"][0]["results"]["probe_status"]["error_type"] =
        Value::String("NotAnErrorType".to_string());

    let mut errors = Vec::new();
    check(&emitted, &schema, &schema, "", &mut errors);

    for expected in [
        "/undocumented_field: not declared in the schema",
        "/scan_time_ms: \"slow\" does not match",
        "/sni_generation_method: no oneOf branch matches false",
        "/scanned_ips/0/results/probe_status/error_type: \"NotAnErrorType\" does not match",
    ] {
        assert!(
            errors.iter().any(|error| error.starts_with(expected)),
            "missing {expected:?} in {errors:#?}"
        );
    }
}
