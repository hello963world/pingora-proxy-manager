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
/// and Cloudflare tool modules.
pub fn all_tools() -> Vec<ToolDef> {
    let mut tools = core_tools();
    tools.extend(crate::mcp_resources::tools());
    tools.extend(crate::mcp_cloudflare::tools());
    tools.extend(crate::mcp_extras::tools());
    tools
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

fn handle_tools_call(client: &Client, tools: &[ToolDef], params: &Value) -> Value {
    let Some(params) = params.as_object() else {
        return tool_error("tools/call params must be a JSON object".to_string());
    };
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return tool_error("tools/call params must include a tool name".to_string());
    };
    let Some(tool) = tools.iter().find(|tool| tool.name == name) else {
        return tool_error(format!("unknown tool: {name}"));
    };

    let arguments = params.get("arguments").cloned().unwrap_or(Value::Null);
    let result = catch_unwind(AssertUnwindSafe(|| (tool.handler)(client, &arguments)));
    match result {
        Ok(Ok(value)) => tool_result(&value, false),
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

fn handle_request(client: &Client, tools: &[ToolDef], request: Value) -> Option<Value> {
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
                .map(|tool| {
                    json!({
                        "name": tool.name,
                        "description": tool.description,
                        "inputSchema": tool.schema
                    })
                })
                .collect();
            rpc_result(id, json!({ "tools": listed }))
        }
        "tools/call" => rpc_result(id, handle_tools_call(client, tools, &params)),
        _ => rpc_error(id, -32601, format!("method not found: {method}")),
    };
    Some(result)
}

/// Serve MCP requests until stdin reaches EOF.
pub fn serve(client: &Client) -> Result<()> {
    let tools = all_tools();
    let stdin = std::io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let stdout = std::io::stdout();
    let mut writer = stdout.lock();
    let mut line = String::new();

    eprintln!("ppm MCP server listening on stdio");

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
                if let Some(response) = handle_request(client, &tools, request) {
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
    ensure_no_unexpected(&args, &["key", "value"])?;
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
    ensure_no_unexpected(&args, &[])?;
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
