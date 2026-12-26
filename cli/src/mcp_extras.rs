//! MCP tools for the operational surfaces (mirror of extras.rs plus
//! profile/setup): DDoS, GeoIP, checklists, performance tests,
//! security checks, bot protection, cache clearing, AI
//! providers/conversations, profile update, 2FA status and the
//! first-admin setup. Thin adapters over the panel REST API.

use crate::client::Client;
use crate::mcp::ToolDef;
use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};

/* ================= argument helpers ================= */

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| anyhow!("missing or invalid required string argument: {key}"))
}

fn opt_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(Value::as_str).filter(|s| !s.is_empty())
}

/// Percent-encode one query-string value (same encoder as extras.rs).
fn enc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn object_schema(properties: Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false
    })
}

fn empty_schema() -> Value {
    object_schema(json!({}), &[])
}

fn tool(
    name: &'static str,
    description: &'static str,
    schema: Value,
    handler: fn(&Client, &Value) -> Result<Value>,
) -> ToolDef {
    ToolDef {
        name,
        description,
        schema,
        handler,
    }
}

/* ================= handlers ================= */

fn ddos_status(c: &Client, _args: &Value) -> Result<Value> {
    c.get("/api/ddos/status")
}

fn ddos_unban(c: &Client, args: &Value) -> Result<Value> {
    let ip = req_str(args, "ip")?;
    c.post("/api/ddos/unban", json!({ "ip": ip }))
}

fn geoip_status(c: &Client, _args: &Value) -> Result<Value> {
    c.get("/api/geoip/status")
}

fn geoip_update(c: &Client, _args: &Value) -> Result<Value> {
    c.post_slow("/api/geoip/update", json!({}))
}

fn checklists_list(c: &Client, _args: &Value) -> Result<Value> {
    c.get("/api/checklists")
}

fn checklists_evaluate(c: &Client, args: &Value) -> Result<Value> {
    let category = req_str(args, "category")?;
    let mut path = format!("/api/checklists/{}", enc(category));
    if let Some(domain) = opt_str(args, "domain") {
        path.push_str(&format!("?domain={}", enc(domain)));
    }
    c.get(&path)
}

fn checklists_apply(c: &Client, args: &Value) -> Result<Value> {
    let category = req_str(args, "category")?;
    let items = args
        .get("items")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty() && a.iter().all(Value::is_string))
        .ok_or_else(|| anyhow!("'items' must be a non-empty array of item id strings"))?;
    let mut body = json!({ "items": items });
    if let Some(domain) = opt_str(args, "domain") {
        body["domain"] = json!(domain);
    }
    c.post(&format!("/api/checklists/{}/apply", enc(category)), body)
}

fn perf_test(c: &Client, args: &Value) -> Result<Value> {
    let target = match (args.get("host_id").and_then(Value::as_i64), opt_str(args, "url")) {
        (Some(id), None) => json!({ "kind": "host", "host_id": id }),
        (None, Some(url)) => json!({ "kind": "url", "url": url }),
        _ => bail!("perf test needs exactly one of 'host_id' or 'url'"),
    };
    let mut body = json!({ "target": target });
    for key in ["requests", "concurrency"] {
        if let Some(n) = args.get(key) {
            if !n.is_u64() {
                bail!("'{key}' must be a positive integer");
            }
            body[key] = n.clone();
        }
    }
    c.post_slow("/api/perf/test", body)
}

fn perf_runs(c: &Client, args: &Value) -> Result<Value> {
    match args.get("limit") {
        None => c.get("/api/perf/runs"),
        Some(n) => {
            let n = n
                .as_u64()
                .filter(|n| (1..=100).contains(n))
                .ok_or_else(|| anyhow!("limit must be an integer between 1 and 100"))?;
            c.get(&format!("/api/perf/runs?limit={n}"))
        }
    }
}

fn security_checks(c: &Client, _args: &Value) -> Result<Value> {
    c.get("/api/security/checks")
}

fn bot_status(c: &Client, _args: &Value) -> Result<Value> {
    c.get("/api/bot/status")
}

fn bot_update(c: &Client, _args: &Value) -> Result<Value> {
    c.post_slow("/api/bot/update", json!({}))
}

fn cache_clear(c: &Client, _args: &Value) -> Result<Value> {
    c.post("/api/cache/clear", json!({}))
}

fn ai_providers(c: &Client, _args: &Value) -> Result<Value> {
    c.get("/api/ai/providers")
}

fn ai_conversations(c: &Client, _args: &Value) -> Result<Value> {
    c.get("/api/ai/conversations")
}

fn profile_update(c: &Client, args: &Value) -> Result<Value> {
    if opt_str(args, "name").is_none() && opt_str(args, "email").is_none() {
        bail!("pass at least one of 'name' or 'email'");
    }
    // PUT replaces name+email; start from current values.
    let me = c.get("/api/auth/me")?;
    let name = opt_str(args, "name").unwrap_or_else(|| me["name"].as_str().unwrap_or(""));
    let email = opt_str(args, "email").unwrap_or_else(|| me["email"].as_str().unwrap_or(""));
    c.put("/api/auth/profile", json!({ "name": name, "email": email }))
}

fn profile_2fa_status(c: &Client, _args: &Value) -> Result<Value> {
    let me = c.get("/api/auth/me")?;
    let step = c.get("/api/auth/step-up")?;
    Ok(json!({
        "totp_enabled": me["totp_enabled"],
        "step_up_required": step["required"],
        "step_up_active_until": step["active_until"],
    }))
}

fn setup(c: &Client, args: &Value) -> Result<Value> {
    if !crate::mcp::setup_allowed() {
        bail!(
            "ppm_setup is disabled: set PPM_MCP_ALLOW_SETUP=1 in the MCP server \
             environment to allow first-admin setup over MCP"
        );
    }
    let mut body = json!({
        "name": req_str(args, "name")?,
        "email": req_str(args, "email")?,
        "password": req_str(args, "password")?,
    });
    if let Some(t) = opt_str(args, "setup_token") {
        body["setup_token"] = json!(t);
    }
    let mut resp = c.post_no_auth("/api/setup", body)?;
    // Never hand the fresh session token to the MCP client; the
    // operator logs in through the panel/CLI instead.
    crate::mcp::redact_secrets(&mut resp);
    Ok(resp)
}

/* ================= registry ================= */

pub fn tools() -> Vec<ToolDef> {
    vec![
        tool(
            "ppm_ddos_status",
            "DDoS protection status: settings, active bans, recent events and hourly counters.",
            empty_schema(),
            ddos_status,
        ),
        tool(
            "ppm_ddos_unban",
            "Lift a DDoS ban for one IP address.",
            object_schema(
                json!({"ip": {"type": "string", "description": "Banned IP address to unban."}}),
                &["ip"],
            ),
            ddos_unban,
        ),
        tool(
            "ppm_geoip_status",
            "GeoIP country database status (loaded, source, updated_at).",
            empty_schema(),
            geoip_status,
        ),
        tool(
            "ppm_geoip_update",
            "Download the latest GeoIP country database and return its status.",
            empty_schema(),
            geoip_update,
        ),
        tool(
            "ppm_checklists_list",
            "List checklist categories with domain scope and item counts.",
            empty_schema(),
            checklists_list,
        ),
        tool(
            "ppm_checklists_evaluate",
            "Evaluate one checklist category against live state; domain is required for domain-scoped categories. Items report status (pass/warn/fail/info), detail and whether they are auto-fixable.",
            object_schema(
                json!({
                    "category": {"type": "string", "description": "Category id from ppm_checklists_list."},
                    "domain": {"type": "string", "description": "Domain to evaluate (domain-scoped categories)."}
                }),
                &["category"],
            ),
            checklists_evaluate,
        ),
        tool(
            "ppm_checklists_apply",
            "Apply fixable checklist items by id (evaluate first to see which items are fixable). Returns per-item results.",
            object_schema(
                json!({
                    "category": {"type": "string", "description": "Category id from ppm_checklists_list."},
                    "domain": {"type": "string", "description": "Domain the fixes apply to (domain-scoped categories)."},
                    "items": {"type": "array", "items": {"type": "string"}, "description": "Item ids to fix."}
                }),
                &["category", "items"],
            ),
            checklists_apply,
        ),
        tool(
            "ppm_perf_test",
            "Run a performance test against a proxy host (host_id, tested at its public domain) or a URL (SSRF-guarded). requests 1..200 (default 20), concurrency 1..20 (default 5).",
            object_schema(
                json!({
                    "host_id": {"type": "integer", "description": "Proxy host id to test."},
                    "url": {"type": "string", "description": "URL to test instead of a proxy host."},
                    "requests": {"type": "integer", "minimum": 1, "maximum": 200},
                    "concurrency": {"type": "integer", "minimum": 1, "maximum": 20}
                }),
                &[],
            ),
            perf_test,
        ),
        tool(
            "ppm_perf_runs",
            "List past performance test runs, newest first.",
            object_schema(
                json!({"limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20}}),
                &[],
            ),
            perf_runs,
        ),
        tool(
            "ppm_security_checks",
            "Run the panel's live security checks; returns summary counts and every check with status, detail and remediation.",
            empty_schema(),
            security_checks,
        ),
        tool(
            "ppm_bot_status",
            "Bot-protection status: enabled, difficulty, secret-path state, ASN database and good-bot ranges, 24h counters.",
            empty_schema(),
            bot_status,
        ),
        tool(
            "ppm_bot_update",
            "Refresh the ASN database and good-bot IP ranges; returns the bot status.",
            empty_schema(),
            bot_update,
        ),
        tool(
            "ppm_cache_clear",
            "Clear the panel's in-memory caches (Cloudflare zones, proxied hostnames, upstream DNS).",
            empty_schema(),
            cache_clear,
        ),
        tool(
            "ppm_ai_providers",
            "List AI assistant providers (API keys are never returned; has_key shows whether one is stored).",
            empty_schema(),
            ai_providers,
        ),
        tool(
            "ppm_ai_conversations",
            "List AI assistant conversations (titles and timestamps; message bodies are not returned).",
            empty_schema(),
            ai_conversations,
        ),
        tool(
            "ppm_profile_update",
            "Update the current account's name and/or email.",
            object_schema(
                json!({
                    "name": {"type": "string", "description": "New display name."},
                    "email": {"type": "string", "description": "New email address."}
                }),
                &[],
            ),
            profile_update,
        ),
        tool(
            "ppm_profile_2fa_status",
            "Two-factor status of the current account: TOTP enabled, whether sensitive operations require step-up, and the active step-up window.",
            empty_schema(),
            profile_2fa_status,
        ),
        tool(
            "ppm_setup",
            "Create the first admin on a fresh panel (scripted install). Only available when the operator started the MCP server with PPM_MCP_ALLOW_SETUP=1. Refused once any user exists. The session token is redacted from the result; log in via the panel or `ppm login`.",
            object_schema(
                json!({
                    "name": {"type": "string", "description": "Admin display name."},
                    "email": {"type": "string", "description": "Admin email."},
                    "password": {"type": "string", "description": "Admin password (at least 10 characters)."},
                    "setup_token": {"type": "string", "description": "Setup token, when the deployment requires one."}
                }),
                &["name", "email", "password"],
            ),
            setup,
        ),
    ]
}
