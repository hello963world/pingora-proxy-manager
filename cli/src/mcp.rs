//! Hand-rolled MCP server (`ppm mcp`) over stdio.
//!
//! The transport is newline-delimited JSON-RPC 2.0. Only protocol
//! messages are written to stdout; any diagnostics go to stderr so an
//! MCP client can safely own the stdout stream. The server implements
//! `initialize`, `ping`, `tools/list`, and `tools/call`.
//!
//! Tools are thin adapters over the panel REST API: a handler receives
//! the shared authenticated [`Client`] and the JSON arguments supplied
//! by the MCP client, and returns the API response as JSON. API and
//! argument errors are returned to the MCP client as tool results with
//! `isError: true`, rather than as transport-level JSON-RPC errors.

use anyhow::{anyhow, Context, Result};
use serde_json::{json, Map, Value};
use std::io::{BufRead, BufReader, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};

use crate::client::Client;

/// One MCP tool exposed by this server.
pub struct ToolDef {
    pub name: &'static str,
    pub description: &'static str,
    pub schema: Value,
    pub handler: fn(&Client, &Value) -> Result<Value>,
}

/// The complete registry: core tools first, followed by the resource
/// and Cloudflare tool modules. Destructive tools get a required
/// `confirm: true` argument injected into their schema here, so every
/// registry module is covered uniformly.
pub fn all_tools() -> Vec<ToolDef> {
    let mut tools = core_tools();
    tools.extend(crate::mcp_resources::tools());
    tools.extend(crate::mcp_cloudflare::tools());
    tools.extend(crate::mcp_extras::tools());
    for tool in &mut tools {
        if requires_confirm(tool.name) {
            add_confirm_argument(&mut tool.schema);
        }
    }
    tools
}

/* ================= tool classification / safety ================= */

/// Tools that only read panel state (no mutation, no secret disclosure).
/// `ppm_certificates_validate`/`test_http` and `ppm_security_checks`
/// probe/inspect but change nothing. Everything not listed here and not
/// destructive is a plain mutation (create/update/toggle/...).
pub fn is_read_only(name: &str) -> bool {
    matches!(
        name,
        "ppm_dashboard"
            | "ppm_system"
            | "ppm_system_history"
            | "ppm_settings_get"
            | "ppm_panel_domain_get"
            | "ppm_whoami"
            | "ppm_health"
            | "ppm_proxy_hosts_list"
            | "ppm_proxy_hosts_get"
            | "ppm_redirection_hosts_list"
            | "ppm_redirection_hosts_get"
            | "ppm_dead_hosts_list"
            | "ppm_dead_hosts_get"
            | "ppm_streams_list"
            | "ppm_streams_get"
            | "ppm_access_lists_list"
            | "ppm_access_lists_get"
            | "ppm_users_list"
            | "ppm_users_get"
            | "ppm_certificates_list"
            | "ppm_certificates_get"
            | "ppm_certificates_validate"
            | "ppm_certificates_test_http"
            | "ppm_certificates_acme_status"
            | "ppm_audit_log"
            | "ppm_request_logs"
            | "ppm_request_log_stats"
            | "ppm_text_logs"
            | "ppm_cloudflare_status"
            | "ppm_cloudflare_zones"
            | "ppm_cloudflare_dns_list"
            | "ppm_cloudflare_settings_get"
            | "ppm_cloudflare_cache_get"
            | "ppm_cloudflare_origin_certs_list"
            | "ppm_ddos_status"
            | "ppm_geoip_status"
            | "ppm_checklists_list"
            | "ppm_checklists_evaluate"
            | "ppm_perf_runs"
            | "ppm_security_checks"
            | "ppm_bot_status"
            | "ppm_ai_providers"
            | "ppm_ai_conversations"
            | "ppm_profile_2fa_status"
    )
}

/// Destructive / sensitive tools: deletion, private-key disclosure,
/// credential connect/disconnect, cache purge, first-admin setup, user
/// administration, and the named operational mutations. These require
/// an explicit `confirm: true` argument and carry
/// `destructiveHint: true`.
pub fn requires_confirm(name: &str) -> bool {
    if name.ends_with("_delete") {
        return true;
    }
    matches!(
        name,
        "ppm_certificates_download"
            | "ppm_cloudflare_connect"
            | "ppm_cloudflare_disconnect"
            | "ppm_cloudflare_purge"
            | "ppm_cloudflare_origin_certs_create"
            | "ppm_cloudflare_origin_certs_revoke"
            | "ppm_setup"
            | "ppm_users_create"
            | "ppm_users_update"
            | "ppm_users_toggle"
            | "ppm_settings_set"
            | "ppm_panel_domain_remove"
            | "ppm_cache_clear"
            | "ppm_ddos_unban"
            | "ppm_checklists_apply"
    )
}

/// MCP tool annotations (spec 2025-03-26): read-only tools advertise
/// `readOnlyHint`, destructive tools `destructiveHint`; nothing here is
/// idempotent in general (toggles/creates), and panel tools interact
/// with external systems (Cloudflare/ACME/upstreams), so
/// `openWorldHint` stays true.
fn annotations(name: &str) -> Value {
    json!({
        "readOnlyHint": is_read_only(name),
        "destructiveHint": requires_confirm(name),
        "idempotentHint": false,
        "openWorldHint": true
    })
}

fn add_confirm_argument(schema: &mut Value) {
    if let Some(props) = schema
        .get_mut("properties")
        .and_then(Value::as_object_mut)
    {
        props.insert(
            "confirm".to_string(),
            json!({
                "type": "boolean",
                "const": true,
                "description": "Must be true: explicit confirmation of this destructive/sensitive operation."
            }),
        );
    }
    if let Some(required) = schema.get_mut("required").and_then(Value::as_array_mut) {
        if !required.iter().any(|v| v.as_str() == Some("confirm")) {
            required.push(json!("confirm"));
        }
    } else if let Some(obj) = schema.as_object_mut() {
        obj.insert("required".to_string(), json!(["confirm"]));
    }
}

/// Whether first-admin setup over MCP is explicitly enabled by the
/// operator (`PPM_MCP_ALLOW_SETUP=1`). Off by default: an MCP client
/// must not be able to claim a fresh panel unless the operator opted in.
pub fn setup_allowed() -> bool {
    std::env::var("PPM_MCP_ALLOW_SETUP").is_ok_and(|v| v == "1")
}

/// Recursively redact credential values from a tool result before it
/// reaches the MCP client. `token_masked` (already masked) is kept.
/// Private-key fields are NOT redacted here: key download/origin-cert
/// creation are confirm-gated tools whose whole purpose is returning
/// the key to the operator.
pub fn redact_secrets(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, val) in map.iter_mut() {
                if matches!(
                    key.as_str(),
                    "token"
                        | "setup_token"
                        | "cf_api_token"
                        | "api_token"
                        | "password"
                        | "challenge"
                ) && val.is_string()
                {
                    *val = json!("[redacted]");
                } else {
                    redact_secrets(val);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_secrets(item);
            }
        }
        _ => {}
    }
}

/* ================= JSON-RPC / MCP plumbing ================= */

fn rpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn rpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into()
        }
    })
}

fn tool_result(value: &Value, is_error: bool) -> Value {
    let text = if is_error {
        value.as_str().map(str::to_string).unwrap_or_else(|| {
            serde_json::to_string_pretty(value)
                .unwrap_or_else(|_| "unknown tool error".to_string())
        })
    } else {
        serde_json::to_string_pretty(value).unwrap_or_else(|_| "null".to_string())
    };
    json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "isError": is_error
    })
}

fn tool_error(message: String) -> Value {
    tool_result(&Value::String(message), true)
}

fn handle_tools_call(
    client: &Client,
    tools: &[ToolDef],
    params: &Value,
    read_only: bool,
) -> Value {
    let Some(params) = params.as_object() else {
        return tool_error("tools/call params must be a JSON object".to_string());
    };
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return tool_error("tools/call params must include a tool name".to_string());
    };
    let Some(tool) = tools.iter().find(|tool| tool.name == name) else {
        return tool_error(format!("unknown tool: {name}"));
    };
    if read_only && !is_read_only(name) {
        return tool_error(format!(
            "tool {name} is not available: the MCP server was started with --read-only"
        ));
    }
    if name == "ppm_setup" && !setup_allowed() {
        return tool_error(
            "ppm_setup is disabled: set PPM_MCP_ALLOW_SETUP=1 in the MCP server              environment to allow first-admin setup over MCP"
                .to_string(),
        );
    }

    let arguments = params.get("arguments").cloned().unwrap_or(Value::Null);
    // Schemas declare additionalProperties: false — enforce it here for
    // every tool, not just the core ones that check themselves.
    if let Some(args) = arguments.as_object() {
        if let Some(props) = tool.schema.get("properties").and_then(Value::as_object) {
            for key in args.keys() {
                if !props.contains_key(key) {
                    return tool_error(format!("unexpected argument: {key}"));
                }
            }
        }
    } else if !arguments.is_null() {
        return tool_error("tool arguments must be a JSON object".to_string());
    }
    if requires_confirm(name)
        && arguments.get("confirm").and_then(Value::as_bool) != Some(true)
    {
        return tool_error(format!(
            "tool {name} is destructive/sensitive and requires \"confirm\": true"
        ));
    }
    let result = catch_unwind(AssertUnwindSafe(|| (tool.handler)(client, &arguments)));
    match result {
        Ok(Ok(mut value)) => {
            redact_secrets(&mut value);
            tool_result(&value, false)
        }
        Ok(Err(err)) => tool_error(format!("{err:#}")),
        Err(payload) => {
            let message = if let Some(message) = payload.downcast_ref::<&str>() {
                (*message).to_string()
            } else if let Some(message) = payload.downcast_ref::<String>() {
                message.clone()
            } else {
                "tool handler panicked".to_string()
            };
            tool_error(message)
        }
    }
}

fn handle_request(
    client: &Client,
    tools: &[ToolDef],
    request: Value,
    read_only: bool,
) -> Option<Value> {
    let object = request.as_object()?;
    let method = object.get("method").and_then(Value::as_str);
    let has_id = object.contains_key("id");
    let id = object.get("id").cloned().unwrap_or(Value::Null);

    // Notifications never receive a response, including the standard
    // post-initialization notification.
    if !has_id || method.is_some_and(|m| m.starts_with("notifications/")) {
        return None;
    }

    let Some(method) = method else {
        return Some(rpc_error(id, -32600, "invalid request: missing method"));
    };
    if let Some(version) = object.get("jsonrpc") {
        if version.as_str() != Some("2.0") {
            return Some(rpc_error(id, -32600, "invalid request: jsonrpc must be \"2.0\""));
        }
    }

    let params = object.get("params").cloned().unwrap_or(Value::Null);
    let result = match method {
        "initialize" => rpc_result(
            id,
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "ppm",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        ),
        "ping" => rpc_result(id, json!({})),
        "tools/list" => {
            let listed: Vec<Value> = tools
                .iter()
                .filter(|tool| !read_only || is_read_only(tool.name))
                .filter(|tool| tool.name != "ppm_setup" || setup_allowed())
                .map(|tool| {
                    json!({
                        "name": tool.name,
                        "description": tool.description,
                        "inputSchema": tool.schema,
                        "annotations": annotations(tool.name)
                    })
                })
                .collect();
            rpc_result(id, json!({ "tools": listed }))
        }
        "tools/call" => rpc_result(id, handle_tools_call(client, tools, &params, read_only)),
        _ => rpc_error(id, -32601, format!("method not found: {method}")),
    };
    Some(result)
}

/// Serve MCP requests until stdin reaches EOF. With `read_only`, only
/// read-only tools are listed and callable.
pub fn serve(client: &Client, read_only: bool) -> Result<()> {
    let tools = all_tools();
    let stdin = std::io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let stdout = std::io::stdout();
    let mut writer = stdout.lock();
    let mut line = String::new();

    eprintln!(
        "ppm MCP server listening on stdio{}",
        if read_only { " (read-only)" } else { "" }
    );

    loop {
        line.clear();
        let read = reader
            .read_line(&mut line)
            .context("failed to read MCP request from stdin")?;
        if read == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        match serde_json::from_str::<Value>(trimmed) {
            Ok(request) => {
                if !request.is_object() {
                    let response = rpc_error(Value::Null, -32600, "invalid request: expected an object");
                    serde_json::to_writer(&mut writer, &response)?;
                    writer.write_all(b"\n")?;
                    writer.flush()?;
                    continue;
                }
                if let Some(response) = handle_request(client, &tools, request, read_only) {
                    serde_json::to_writer(&mut writer, &response)?;
                    writer.write_all(b"\n")?;
                    writer.flush()?;
                }
            }
            Err(err) => {
                eprintln!("ignoring malformed MCP input: {err}");
                let response = rpc_error(Value::Null, -32700, format!("parse error: {err}"));
                serde_json::to_writer(&mut writer, &response)?;
                writer.write_all(b"\n")?;
                writer.flush()?;
            }
        }
    }

    Ok(())
}

/* ================= core tool argument helpers ================= */

fn arguments(args: &Value) -> Result<Map<String, Value>> {
    if args.is_null() {
        return Ok(Map::new());
    }
    args.as_object()
        .cloned()
        .ok_or_else(|| anyhow!("tool arguments must be a JSON object"))
}

fn ensure_no_unexpected(args: &Map<String, Value>, allowed: &[&str]) -> Result<()> {
    for key in args.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(anyhow!("unexpected argument: {key}"));
        }
    }
    Ok(())
}

fn required_string<'a>(args: &'a Map<String, Value>, key: &str) -> Result<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| anyhow!("missing or invalid required string argument: {key}"))
}

/* ================= core tool handlers ================= */

fn dashboard(client: &Client, args: &Value) -> Result<Value> {
    let args = arguments(args)?;
    ensure_no_unexpected(&args, &[])?;
    client.get("/api/dashboard")
}

fn system(client: &Client, args: &Value) -> Result<Value> {
    let args = arguments(args)?;
    ensure_no_unexpected(&args, &[])?;
    client.get("/api/system")
}

fn system_history(client: &Client, args: &Value) -> Result<Value> {
    let args = arguments(args)?;
    ensure_no_unexpected(&args, &["minutes"])?;
    match args.get("minutes") {
        None => client.get("/api/system/history"),
        Some(minutes) => {
            let minutes = minutes
                .as_u64()
                .filter(|minutes| (1..=10080).contains(minutes))
                .ok_or_else(|| anyhow!("minutes must be an integer between 1 and 10080"))?;
            client.get(&format!("/api/system/history?minutes={minutes}"))
        }
    }
}

fn settings_get(client: &Client, args: &Value) -> Result<Value> {
    let args = arguments(args)?;
    ensure_no_unexpected(&args, &[])?;
    client.get("/api/settings")
}

fn settings_set(client: &Client, args: &Value) -> Result<Value> {
    let args = arguments(args)?;
    ensure_no_unexpected(&args, &["key", "value", "confirm"])?;
    let key = required_string(&args, "key")?;
    crate::client::check_settings_key(key)?;
    if !args.contains_key("value") {
        return Err(anyhow!("missing required argument: value"));
    }
    let value = args["value"].clone();

    let mut document = client.get("/api/settings")?;
    let Some(document) = document.as_object_mut() else {
        return Err(anyhow!("settings document is not a JSON object"));
    };
    document.insert(key.to_string(), value);
    client.put("/api/settings", Value::Object(document.clone()))
}

fn panel_domain_get(client: &Client, args: &Value) -> Result<Value> {
    let args = arguments(args)?;
    ensure_no_unexpected(&args, &[])?;
    client.get("/api/panel-domain")
}

fn panel_domain_set(client: &Client, args: &Value) -> Result<Value> {
    let args = arguments(args)?;
    ensure_no_unexpected(&args, &["domain"])?;
    let domain = required_string(&args, "domain")?;
    client.put("/api/panel-domain", json!({ "domain": domain }))
}

fn panel_domain_remove(client: &Client, args: &Value) -> Result<Value> {
    let args = arguments(args)?;
    ensure_no_unexpected(&args, &["confirm"])?;
    client.delete("/api/panel-domain")
}

fn whoami(client: &Client, args: &Value) -> Result<Value> {
    let args = arguments(args)?;
    ensure_no_unexpected(&args, &[])?;
    client.get("/api/auth/me")
}

fn health(client: &Client, args: &Value) -> Result<Value> {
    let args = arguments(args)?;
    ensure_no_unexpected(&args, &[])?;
    client.get("/api/health")
}

/* ================= core tool registry ================= */

fn empty_schema() -> Value {
    json!({
        "type": "object",
        "properties": {},
        "required": [],
        "additionalProperties": false
    })
}

fn object_schema(properties: Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false
    })
}

fn core_tools() -> Vec<ToolDef> {
    vec![
        ToolDef {
            name: "ppm_dashboard",
            description: "Get the panel dashboard summary, including resource counts and the server version.",
            schema: empty_schema(),
            handler: dashboard,
        },
        ToolDef {
            name: "ppm_system",
            description: "Get current host and container resource usage reported by the panel.",
            schema: empty_schema(),
            handler: system,
        },
        ToolDef {
            name: "ppm_system_history",
            description: "Get sampled host and container resource history, including network throughput.",
            schema: object_schema(
                json!({
                    "minutes": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 10080,
                        "default": 30,
                        "description": "History window in minutes."
                    }
                }),
                &[],
            ),
            handler: system_history,
        },
        ToolDef {
            name: "ppm_settings_get",
            description: "Get the panel settings document. Sensitive values that the panel API does not expose are not returned.",
            schema: empty_schema(),
            handler: settings_get,
        },
        ToolDef {
            name: "ppm_settings_set",
            description: "Set one key in the panel settings document and save the complete updated document.",
            schema: object_schema(
                json!({
                    "key": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Name of the settings key to set."
                    },
                    "value": {
                        "description": "New JSON value for the settings key.",
                        "anyOf": [
                            { "type": "null" },
                            { "type": "boolean" },
                            { "type": "number" },
                            { "type": "string" },
                            { "type": "array" },
                            { "type": "object" }
                        ]
                    }
                }),
                &["key", "value"],
            ),
            handler: settings_set,
        },
        ToolDef {
            name: "ppm_panel_domain_get",
            description: "Get the panel domain configuration and provisioning status.",
            schema: empty_schema(),
            handler: panel_domain_get,
        },
        ToolDef {
            name: "ppm_panel_domain_set",
            description: "Set or replace the domain used by the panel itself.",
            schema: object_schema(
                json!({
                    "domain": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Fully qualified domain name for the panel."
                    }
                }),
                &["domain"],
            ),
            handler: panel_domain_set,
        },
        ToolDef {
            name: "ppm_panel_domain_remove",
            description: "Remove the panel domain configuration and its managed panel host and certificate.",
            schema: empty_schema(),
            handler: panel_domain_remove,
        },
        ToolDef {
            name: "ppm_whoami",
            description: "Get the account associated with the configured panel session token.",
            schema: empty_schema(),
            handler: whoami,
        },
        ToolDef {
            name: "ppm_health",
            description: "Get the panel health status, including its version and ACME status.",
            schema: empty_schema(),
            handler: health,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destructive_tools_require_confirm_in_schema() {
        let tools = all_tools();
        assert_eq!(tools.len(), 94);
        for name in [
            "ppm_proxy_hosts_delete",
            "ppm_users_create",
            "ppm_users_update",
            "ppm_users_toggle",
            "ppm_users_delete",
            "ppm_certificates_download",
            "ppm_cloudflare_connect",
            "ppm_cloudflare_disconnect",
            "ppm_cloudflare_purge",
            "ppm_cloudflare_dns_delete",
            "ppm_cloudflare_origin_certs_revoke",
            "ppm_setup",
            "ppm_settings_set",
            "ppm_panel_domain_remove",
            "ppm_cache_clear",
            "ppm_ddos_unban",
            "ppm_checklists_apply",
        ] {
            let tool = tools.iter().find(|t| t.name == name).expect(name);
            assert!(requires_confirm(name), "{name}");
            assert!(
                tool.schema["properties"].get("confirm").is_some(),
                "{name} schema lacks confirm"
            );
            assert!(
                tool.schema["required"]
                    .as_array()
                    .is_some_and(|r| r.iter().any(|v| v.as_str() == Some("confirm"))),
                "{name} confirm not required"
            );
            assert_eq!(annotations(name)["destructiveHint"], json!(true));
            assert_eq!(annotations(name)["readOnlyHint"], json!(false));
        }
    }

    #[test]
    fn read_only_tools_are_not_destructive() {
        for tool in all_tools() {
            if is_read_only(tool.name) {
                assert!(!requires_confirm(tool.name), "{}", tool.name);
                assert_eq!(annotations(tool.name)["readOnlyHint"], json!(true));
            }
        }
        assert!(is_read_only("ppm_dashboard"));
        assert!(!is_read_only("ppm_proxy_hosts_create"));
        assert!(!is_read_only("ppm_setup"));
    }

    #[test]
    fn secrets_are_redacted_but_masked_token_and_keys_survive() {
        let mut v = json!({
            "token": "secret-session",
            "token_masked": "****1234",
            "user": {"password": "hunter2"},
            "certificate_key": "-----BEGIN PRIVATE KEY-----"
        });
        redact_secrets(&mut v);
        assert_eq!(v["token"], json!("[redacted]"));
        assert_eq!(v["token_masked"], json!("****1234"));
        assert_eq!(v["user"]["password"], json!("[redacted]"));
        assert_eq!(v["certificate_key"], json!("-----BEGIN PRIVATE KEY-----"));
    }
}
