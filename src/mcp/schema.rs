// SPDX-License-Identifier: MIT OR Apache-2.0
// SPDX-FileCopyrightText: The sipnab contributors

//! Making advertised tool schemas portable across MCP clients.
//!
//! `schemars` renders `Option<T>` as `"type": ["T", "null"]`. That is legal
//! JSON Schema and it is what every draft since 2019-09 says a nullable value
//! looks like. It is also a spelling several MCP clients cannot read: they
//! take `type` as a single string and either drop the constraint or refuse the
//! whole tool. A refused tool is not a degraded tool — the agent simply does
//! not have it.
//!
//! The MCP Inspector's `--strict` lint reported 172 findings across 47 tools
//! on 0.5.160, and 169 of them are this one shape. So the schemas are
//! normalized once, where the router is assembled, rather than by annotating
//! several hundred fields.
//!
//! **What the rewrite costs, said plainly.** `["string","null"]` accepts an
//! explicit `null`; `"string"` does not. Collapsing therefore advertises a
//! schema slightly NARROWER than the tool accepts — sipnab's serde
//! deserialization still takes `null` for an `Option<T>`, and a caller that
//! omits the key entirely was always the ordinary path. Nothing that
//! validated before stops working; what changes is that a client can no longer
//! be told, by the schema, that `{"filter": null}` is valid.
//!
//! **A REQUIRED nullable is left alone**, because there the union is the only
//! thing that says how to send the key empty. Collapsing it would advertise a
//! schema forbidding a value the tool must accept, which is a worse defect
//! than the one being fixed.

use std::any::{Any, TypeId};
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, LazyLock};

use parking_lot::Mutex;
use rmcp::model::JsonObject;
use rmcp::schemars::generate::SchemaSettings;
use rmcp::schemars::{JsonSchema, Schema, SchemaGenerator};
use serde_json::Value;

/// The schema of a `T` as a tool's `inputSchema`: what `T`'s `Deserialize`
/// accepts, as JSON Schema 2020-12, without the root `title` and
/// `description` (the wrapper type's name and doc).
///
/// Every `#[tool]` names this function, and [`schema_for_output`], itself.
/// Without the attribute the macro calls `rmcp`'s function of the same name,
/// which gives the same schema but compiles its whole body (three caches, the
/// serialization, the strip) again for each type. Here only
/// [`SchemaGenerator::into_root_schema_for`] is compiled per type.
///
/// # Returns
///
/// The schema, built on the first call for `T` and shared after it.
#[must_use]
pub fn schema_for_input<T: JsonSchema + Any>() -> Arc<JsonObject> {
    root_schema(
        (TypeId::of::<T>(), Direction::Input),
        SchemaGenerator::into_root_schema_for::<T>,
    )
}

/// The schema of a `T` as a tool's `outputSchema`: what `T`'s `Serialize`
/// writes. Otherwise as [`schema_for_input`].
#[must_use]
pub fn schema_for_output<T: JsonSchema + Any>() -> Arc<JsonObject> {
    root_schema(
        (TypeId::of::<T>(), Direction::Output),
        SchemaGenerator::into_root_schema_for::<T>,
    )
}

/// Which side of a call a schema describes. One type can serve both, and the
/// two schemas differ: an `Option` a caller may omit is a key an answer
/// always carries.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Direction {
    /// What a caller sends.
    Input,
    /// What sipnab answers.
    Output,
}

/// What a built schema is kept under: its type, and the side it describes.
type SchemaKey = (TypeId, Direction);

/// The part of both functions above that does not depend on the type.
fn root_schema(key: SchemaKey, generate: fn(SchemaGenerator) -> Schema) -> Arc<JsonObject> {
    static BUILT: LazyLock<Mutex<HashMap<SchemaKey, Arc<JsonObject>>>> =
        LazyLock::new(Mutex::default);
    if let Some(schema) = BUILT.lock().get(&key) {
        return schema.clone();
    }
    let settings = SchemaSettings::draft2020_12();
    let settings = match key.1 {
        Direction::Input => settings,
        Direction::Output => settings.for_serialize(),
    };
    let mut schema = generate(settings.into_generator());
    let mut object = std::mem::take(schema.ensure_object());
    object.remove("title");
    object.remove("description");
    let schema = Arc::new(object);
    BUILT.lock().insert(key, schema.clone());
    schema
}

/// Apply [`make_portable`] to every tool's INPUT schema.
///
/// The single choke point. The alternative is annotating several hundred
/// fields, which is the same rule written several hundred times and then
/// forgotten on the next one.
///
/// # Why input schemas only
///
/// An input schema describes what a caller may SEND, and a caller that has
/// nothing to send omits the key. An output schema describes what sipnab
/// itself sends, and sipnab writes an explicit `null` for an absent optional
/// field — so collapsing there would advertise a schema its own responses
/// violate. `every_declared_output_schema_matches_the_payload_it_describes`
/// proved exactly that within a minute of the first draft, which is the
/// difference between a portability fix and a lie about the wire.
///
/// The input side is also where the cost of the unusual spelling falls: a
/// client validates arguments before calling, and one that refuses the tool
/// refuses it there.
///
/// # Arguments
///
/// * `router` — the assembled router, consumed and returned so the call site
///   reads as one step of the composition rather than as a mutation somebody
///   can forget to perform.
///
/// # Returns
///
/// The same router, with every input schema rewritten and every output schema
/// untouched.
#[must_use]
pub fn portable_router<S>(
    mut router: rmcp::handler::server::router::tool::ToolRouter<S>,
) -> rmcp::handler::server::router::tool::ToolRouter<S> {
    for route in router.map.values_mut() {
        let mut input = serde_json::Value::Object((*route.attr.input_schema).clone());
        let changed = make_portable(&mut input) + strip_foreign_formats(&mut input);
        if changed > 0
            && let serde_json::Value::Object(obj) = input
        {
            route.attr.input_schema = std::sync::Arc::new(obj);
        }
        // Output schemas keep their nullable unions (see above), but a
        // foreign `format` is only an annotation on either side, so removing
        // it changes nothing any response is validated against.
        if let Some(output) = route.attr.output_schema.as_ref() {
            let mut output = serde_json::Value::Object((**output).clone());
            if strip_foreign_formats(&mut output) > 0
                && let serde_json::Value::Object(obj) = output
            {
                route.attr.output_schema = Some(std::sync::Arc::new(obj));
            }
        }
    }
    router
}

/// The `format` values JSON Schema 2020-12 defines (section 7.3).
const JSON_SCHEMA_FORMATS: &[&str] = &[
    "date-time",
    "date",
    "time",
    "duration",
    "email",
    "idn-email",
    "hostname",
    "idn-hostname",
    "ipv4",
    "ipv6",
    "uri",
    "uri-reference",
    "iri",
    "iri-reference",
    "uuid",
    "uri-template",
    "json-pointer",
    "relative-json-pointer",
    "regex",
];

/// Remove every `format` JSON Schema does not define, returning how many.
///
/// `schemars` names the Rust number type: `uint32`, `uint64`, `int64`,
/// `double` and so on. JSON Schema defines none of them, so a validator
/// treats each as an unknown annotation; the MCP TypeScript SDK's warns
/// `unknown format "uint"` for every one, and a strict one refuses the schema
/// (EX4c). The keywords that carry the meaning are left: `schemars` writes
/// `minimum: 0` beside every unsigned format, and that is what a validator
/// enforces. A format JSON Schema does define is kept.
pub fn strip_foreign_formats(schema: &mut Value) -> usize {
    match schema {
        Value::Object(map) => {
            let mut removed = 0;
            if let Some(Value::String(f)) = map.get("format")
                && !JSON_SCHEMA_FORMATS.contains(&f.as_str())
            {
                map.remove("format");
                removed += 1;
            }
            for v in map.values_mut() {
                removed += strip_foreign_formats(v);
            }
            removed
        }
        Value::Array(items) => items.iter_mut().map(strip_foreign_formats).sum(),
        _ => 0,
    }
}

/// Rewrite `["T","null"]` into `"T"` wherever the property is optional.
///
/// # Arguments
///
/// * `schema` — a whole tool input or output schema, rewritten in place.
///
/// # Returns
///
/// How many type unions were collapsed. A caller that expects the pass to do
/// something can assert on it rather than trusting that it ran.
pub fn make_portable(schema: &mut Value) -> usize {
    let mut changed = 0;
    walk(schema, false, &mut changed, true);
    changed
}

/// How many unions [`make_portable`] WOULD collapse, without touching them.
///
/// The gate's half. A test can ask a live server "is anything left" without
/// mutating the schema it is asking about.
#[must_use]
pub fn portable_count(schema: &Value) -> usize {
    let mut probe = schema.clone();
    make_portable(&mut probe)
}

/// The single type behind a nullable union, when there is exactly one.
///
/// `None` for anything else: a union without `"null"` is a real union, and one
/// with three members has no single type to collapse to — picking one would
/// silently drop the others.
fn nullable_single_type(ty: &Value) -> Option<String> {
    let items = ty.as_array()?;
    if items.len() != 2 {
        return None;
    }
    let mut concrete = None;
    let mut saw_null = false;
    for item in items {
        match item.as_str()? {
            "null" => saw_null = true,
            other => concrete = Some(other.to_string()),
        }
    }
    if saw_null { concrete } else { None }
}

/// Walk one schema node.
///
/// # Arguments
///
/// * `node` — the schema being visited.
/// * `optional` — whether the node describes a property its parent object
///   leaves out of `required`. Only an optional property may be collapsed.
/// * `changed` — running count of collapses.
/// * `_root` — retained so the entry point reads as a walk rather than a
///   special case; the rule does not differ at the root.
fn walk(node: &mut Value, optional: bool, changed: &mut usize, _root: bool) {
    let Some(obj) = node.as_object_mut() else {
        return;
    };

    if optional && let Some(single) = obj.get("type").and_then(nullable_single_type) {
        obj.insert("type".into(), Value::String(single));
        *changed += 1;
    }

    // The `required` list belongs to THIS object and decides its own
    // properties, so it is read before descending rather than threaded down.
    let required: BTreeSet<String> = obj
        .get("required")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    if let Some(props) = obj.get_mut("properties").and_then(Value::as_object_mut) {
        for (name, child) in props.iter_mut() {
            walk(child, !required.contains(name), changed, false);
        }
    }

    // Everything else is a schema position rather than a named property, so
    // nothing there is "optional" in the sense this rewrite depends on — a
    // union found inside is walked for ITS properties, not collapsed itself.
    for key in [
        "$defs",
        "definitions",
        "patternProperties",
        "dependentSchemas",
    ] {
        if let Some(map) = obj.get_mut(key).and_then(Value::as_object_mut) {
            for child in map.values_mut() {
                walk(child, false, changed, false);
            }
        }
    }
    for key in ["oneOf", "anyOf", "allOf", "prefixItems"] {
        if let Some(list) = obj.get_mut(key).and_then(Value::as_array_mut) {
            for child in list.iter_mut() {
                walk(child, false, changed, false);
            }
        }
    }
    for key in ["items", "additionalProperties", "not", "if", "then", "else"] {
        // `additionalProperties: false` is a boolean, not a schema. `walk`
        // returns immediately on a non-object, so this needs no guard of its
        // own -- but the case is worth naming, because walking into it is the
        // obvious thing to write and finds nothing forever.
        if let Some(child) = obj.get_mut(key) {
            walk(child, false, changed, false);
        }
    }
}

/// An output schema whose rows under `rows_key` may carry only some of their
/// keys.
///
/// `list_dialogs` and `find_problems` take `fields`, which keeps `call_id` and
/// the named keys in every row and drops the rest. A row schema that required
/// every key would be violated by every projected page, so the row type's
/// `required` list is cut down to `kept`. The page envelope is untouched: it
/// is never projected.
///
/// # Arguments
///
/// * `schema` — the page's output schema, as `schema_for_output` built it.
/// * `rows_key` — the page property holding the array of rows.
/// * `kept` — the row keys a projection never removes.
///
/// # Returns
///
/// The schema with the row type's `required` narrowed; unchanged when the
/// rows are not an array of a `$ref`'d or inline object type.
#[must_use]
pub fn projectable_rows(
    schema: std::sync::Arc<rmcp::model::JsonObject>,
    rows_key: &str,
    kept: &[&str],
) -> std::sync::Arc<rmcp::model::JsonObject> {
    let mut root = Value::Object((*schema).clone());
    let items = root
        .pointer(&format!("/properties/{rows_key}/items"))
        .cloned()
        .unwrap_or(Value::Null);
    let row_pointer = match items.get("$ref").and_then(Value::as_str) {
        Some(target) => target.strip_prefix('#').unwrap_or_default().to_string(),
        None => format!("/properties/{rows_key}/items"),
    };
    if let Some(Value::Object(row)) = root.pointer_mut(&row_pointer)
        && let Some(Value::Array(required)) = row.get_mut("required")
    {
        required.retain(|k| k.as_str().is_some_and(|k| kept.contains(&k)));
    }
    match root {
        Value::Object(obj) => std::sync::Arc::new(obj),
        _ => schema,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        make_portable, portable_count, projectable_rows, schema_for_input, schema_for_output,
        strip_foreign_formats,
    };
    use serde_json::json;

    /// A type whose two schemas differ, with a nested type, a default, an
    /// optional field and a doc of its own.
    #[derive(serde::Serialize, serde::Deserialize, rmcp::schemars::JsonSchema)]
    #[schemars(crate = "rmcp::schemars")]
    struct Outer {
        /// Always written, may be omitted.
        note: Option<String>,
        /// Has a default.
        #[serde(default)]
        rows: Vec<Inner>,
    }

    /// The nested type, which becomes a definition.
    #[derive(serde::Serialize, serde::Deserialize, rmcp::schemars::JsonSchema)]
    #[schemars(crate = "rmcp::schemars")]
    struct Inner {
        /// A number.
        count: u32,
    }

    /// Both functions give, for one type, exactly the schema `rmcp`'s own do,
    /// on the first call and from the cache, and never one for the other.
    #[test]
    fn the_schemas_are_the_ones_rmcp_builds() -> Result<(), Box<dyn std::error::Error>> {
        use rmcp::handler::server::common;
        for _ in 0..2 {
            assert_eq!(
                schema_for_input::<Outer>(),
                common::schema_for_input::<Outer>()?,
                "the input schema is not the one rmcp's macro would advertise"
            );
            assert_eq!(
                schema_for_output::<Outer>(),
                common::schema_for_output::<Outer>(),
                "the output schema is not the one rmcp's macro would advertise"
            );
        }
        assert_ne!(
            schema_for_input::<Outer>(),
            schema_for_output::<Outer>(),
            "one side's cached schema was served for the other"
        );
        Ok(())
    }

    /// A projected row may drop every key but the kept ones, through a `$ref`
    /// and inline; the envelope's `required` is left alone.
    #[test]
    fn projectable_rows_requires_only_the_kept_keys() -> Result<(), Box<dyn std::error::Error>> {
        for (rows, defs) in [
            (
                json!({"$ref": "#/$defs/Row"}),
                json!({"Row": {"type": "object",
                "required": ["call_id", "state", "method"]}}),
            ),
            (
                json!({"type": "object", "required": ["call_id", "state"]}),
                json!({}),
            ),
        ] {
            let schema = json!({
                "type": "object",
                "required": ["rows", "returned"],
                "properties": {"rows": {"type": "array", "items": rows}},
                "$defs": defs
            });
            let serde_json::Value::Object(obj) = schema else {
                return Err("an object".into());
            };
            let out = serde_json::Value::Object(
                (*projectable_rows(std::sync::Arc::new(obj), "rows", &["call_id"])).clone(),
            );
            let row_required = out
                .pointer("/$defs/Row/required")
                .or_else(|| out.pointer("/properties/rows/items/required"))
                .ok_or("a row required list")?;
            assert_eq!(*row_required, json!(["call_id"]), "{out}");
            assert_eq!(out["required"], json!(["rows", "returned"]), "{out}");
        }
        Ok(())
    }

    /// The common case, and 169 of the 172 findings: `Option<T>` becomes
    /// `["T","null"]`, and the property is already optional because it is not
    /// in `required`.
    #[test]
    fn an_optional_nullable_property_collapses_to_its_single_type() {
        let mut s = json!({
            "type": "object",
            "properties": { "filter": { "type": ["string", "null"] } }
        });
        assert_eq!(make_portable(&mut s), 1);
        assert_eq!(s["properties"]["filter"]["type"], json!("string"));
    }

    /// A REQUIRED nullable property must keep its union.
    ///
    /// The caller has to send the key, and `null` is the only way to send it
    /// empty. Collapsing here would advertise a schema that forbids a value
    /// the tool accepts, which is a different defect from the one being fixed.
    #[test]
    fn a_required_nullable_property_keeps_its_union() {
        let mut s = json!({
            "type": "object",
            "required": ["filter"],
            "properties": { "filter": { "type": ["string", "null"] } }
        });
        assert_eq!(make_portable(&mut s), 0);
        assert_eq!(s["properties"]["filter"]["type"], json!(["string", "null"]));
    }

    /// A union that is not about nullability is a real union and stays one.
    #[test]
    fn a_union_without_null_is_left_alone() {
        let mut s = json!({
            "type": "object",
            "properties": { "n": { "type": ["string", "integer"] } }
        });
        assert_eq!(make_portable(&mut s), 0);
        assert_eq!(s["properties"]["n"]["type"], json!(["string", "integer"]));
    }

    /// Three-way with null: there is no single type to collapse to, and
    /// picking one would silently drop the other.
    #[test]
    fn a_three_way_union_is_left_alone() {
        let mut s = json!({
            "type": "object",
            "properties": { "n": { "type": ["string", "integer", "null"] } }
        });
        assert_eq!(make_portable(&mut s), 0);
    }

    /// The walk reaches every place schemars puts a property.
    ///
    /// One fixture with all five shapes the strict run actually reported:
    /// top-level properties, a `$defs` type's properties, a `oneOf` branch's
    /// properties, an array's `items`, and `additionalProperties`.
    #[test]
    fn the_walk_reaches_defs_branches_items_and_additional_properties() {
        let mut s = json!({
            "type": "object",
            "properties": { "top": { "type": ["string", "null"] } },
            "$defs": {
                "Inner": {
                    "type": "object",
                    "properties": { "deep": { "type": ["integer", "null"] } },
                    "oneOf": [
                        {
                            "type": "object",
                            "properties": { "branch": { "type": ["string", "null"] } }
                        }
                    ]
                }
            },
            "items": {
                "type": "object",
                "properties": { "each": { "type": ["number", "null"] } }
            },
            "additionalProperties": {
                "type": "object",
                "properties": { "extra": { "type": ["boolean", "null"] } }
            }
        });
        assert_eq!(make_portable(&mut s), 5);
        assert_eq!(s["properties"]["top"]["type"], json!("string"));
        assert_eq!(
            s["$defs"]["Inner"]["properties"]["deep"]["type"],
            json!("integer")
        );
        assert_eq!(
            s["$defs"]["Inner"]["oneOf"][0]["properties"]["branch"]["type"],
            json!("string")
        );
        assert_eq!(s["items"]["properties"]["each"]["type"], json!("number"));
        assert_eq!(
            s["additionalProperties"]["properties"]["extra"]["type"],
            json!("boolean")
        );
    }

    /// A schema with nothing to fix is returned byte-identical.
    /// A number format JSON Schema does not define goes; its bound stays.
    #[test]
    fn a_foreign_number_format_is_removed_and_its_bound_kept() {
        let mut s = json!({
            "type": "object",
            "properties": { "n": { "type": "integer", "format": "uint64", "minimum": 0 } },
            "$defs": { "D": { "type": "number", "format": "double" } }
        });
        assert_eq!(strip_foreign_formats(&mut s), 2);
        assert_eq!(
            s["properties"]["n"],
            json!({ "type": "integer", "minimum": 0 })
        );
        assert_eq!(s["$defs"]["D"], json!({ "type": "number" }));
    }

    /// A format JSON Schema defines is left where it is.
    #[test]
    fn a_format_json_schema_defines_is_kept() {
        let mut s = json!({
            "type": "object",
            "properties": {
                "at": { "type": "string", "format": "date-time" },
                "id": { "type": "string", "format": "uuid" },
                "ip": { "type": "string", "format": "ipv4" }
            }
        });
        let before = s.clone();
        assert_eq!(strip_foreign_formats(&mut s), 0);
        assert_eq!(s, before);
    }

    #[test]
    fn a_schema_with_nothing_to_fix_is_unchanged() {
        let before = json!({
            "type": "object",
            "required": ["a"],
            "properties": { "a": { "type": "string" }, "b": { "type": "integer" } }
        });
        let mut after = before.clone();
        assert_eq!(make_portable(&mut after), 0);
        assert_eq!(before, after);
    }

    /// `additionalProperties: false` is a boolean, not a schema, and walking
    /// into it would be walking into nothing.
    #[test]
    fn a_boolean_additional_properties_is_not_walked_into() {
        let mut s = json!({
            "type": "object",
            "additionalProperties": false,
            "properties": { "a": { "type": ["string", "null"] } }
        });
        assert_eq!(make_portable(&mut s), 1);
        assert_eq!(s["additionalProperties"], json!(false));
    }

    /// The counter counts without changing anything, so a gate can ask "how
    /// many would this fix" separately from fixing them.
    #[test]
    fn counting_does_not_modify() {
        let before = json!({
            "type": "object",
            "properties": { "a": { "type": ["string", "null"] } }
        });
        let mut probe = before.clone();
        assert_eq!(portable_count(&probe), 1);
        assert_eq!(probe, before, "counting must not rewrite");
        assert_eq!(make_portable(&mut probe), 1);
        assert_eq!(
            portable_count(&probe),
            0,
            "and a rewritten schema has none left"
        );
    }
}
