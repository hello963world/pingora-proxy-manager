//! MCP tools for the panel's REST resources — the MCP mirror of
//! `cli/src/resources.rs`: proxy hosts, redirection hosts, dead
//! hosts, streams, access lists, users and certificates get the
//! list / get / create / update / delete set (plus toggle where the
//! resource has an enabled flag — access lists and certificates do
//! not, so they expose no toggle tool), certificates get their
//! action endpoints (renew, validate, test-http, download, ACME
//! status), and the audit log, request log and text logs are
//! readable.
//!
//! Semantics mirror the CLI exactly (see resources.rs):
//! - The generic resources share one server-side CRUD router whose
//!   PUT is a FULL replace, so `*_update` first GETs the stored
//!   document, merges the caller's `data` fields over it, then PUTs
//!   the merged document. Access-list auth passwords come back from
//!   GET masked as "********" and the server round-trips that mask,
//!   so the merge never clobbers stored hashes.
//! - Users are the exception: their PUT merges server-side, so
//!   `ppm_users_update` sends only the fields present in `data`.
//! - Create payloads need no id/timestamps: the server defaults them.

use crate::client::Client;
use crate::mcp::ToolDef;
use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};

/* ================= argument helpers ================= */

fn req_id(args: &Value) -> Result<i64> {
    args["id"]
        .as_i64()
        .ok_or_else(|| anyhow!("missing or invalid 'id' argument"))
}

/// The free-form `data` object of a create/update call; must be a
/// JSON object (field-level precision lives in each tool's schema
/// description of `data`).
fn req_data(args: &Value) -> Result<Value> {
    let data = &args["data"];
    if !data.is_object() {
        bail!("'data' argument must be a JSON object");
    }
    Ok(data.clone())
}

/// Percent-encode one query-string value (unreserved bytes pass).
/// Same encoder as resources.rs.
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

/* ================= shared call implementations ================= */

fn get_at(c: &Client, path: &str, args: &Value) -> Result<Value> {
    let id = req_id(args)?;
    c.get(&format!("{path}/{id}"))
}

fn create_at(c: &Client, path: &str, args: &Value) -> Result<Value> {
    c.post(path, req_data(args)?)
}

/// Generic update: GET the stored document, shallow-merge `data`
/// over it, PUT the result back (the server PUT is a full replace).
fn update_merge(c: &Client, path: &str, args: &Value) -> Result<Value> {
    let id = req_id(args)?;
    let data = req_data(args)?;
    let mut current = c.get(&format!("{path}/{id}"))?;
    let doc = current
        .as_object_mut()
        .ok_or_else(|| anyhow!("server returned a non-object document for {path}/{id}"))?;
    for (k, v) in data.as_object().expect("req_data checked object") {
        doc.insert(k.clone(), v.clone());
    }
    c.put(&format!("{path}/{id}"), current)
}

/// Users update: the server merges PUT bodies itself, so only the
/// given fields are sent.
fn update_partial(c: &Client, path: &str, args: &Value) -> Result<Value> {
    let id = req_id(args)?;
    let data = req_data(args)?;
    if data.as_object().map(|o| o.is_empty()).unwrap_or(true) {
        bail!("'data' must contain at least one field to update");
    }
    c.put(&format!("{path}/{id}"), data)
}

fn delete_at(c: &Client, path: &str, args: &Value) -> Result<Value> {
    let id = req_id(args)?;
    c.delete(&format!("{path}/{id}"))
}

fn toggle_at(c: &Client, path: &str, args: &Value) -> Result<Value> {
    let id = req_id(args)?;
    c.post(&format!("{path}/{id}/toggle"), json!({}))
}

/// POST one of the per-id certificate actions (renew / validate /
/// test-http), which take an empty JSON body.
fn post_action(c: &Client, path: &str, args: &Value, action: &str) -> Result<Value> {
    let id = req_id(args)?;
    c.post(&format!("{path}/{id}/{action}"), json!({}))
}

/* ================= handler generation ================= */

/// The five handlers every resource shares; the update handler is
/// generated separately because users merge differently.
macro_rules! crud_handlers {
    ($list:ident, $get:ident, $create:ident, $delete:ident, $toggle:ident, $path:expr) => {
        fn $list(c: &Client, _args: &Value) -> Result<Value> {
            c.get($path)
        }
        fn $get(c: &Client, args: &Value) -> Result<Value> {
            get_at(c, $path, args)
        }
        fn $create(c: &Client, args: &Value) -> Result<Value> {
            create_at(c, $path, args)
        }
        fn $delete(c: &Client, args: &Value) -> Result<Value> {
            delete_at(c, $path, args)
        }
        fn $toggle(c: &Client, args: &Value) -> Result<Value> {
            toggle_at(c, $path, args)
        }
    };
}

/// The shared handlers for resources without an enabled flag
/// (access lists, certificates): no toggle handler is generated.
macro_rules! crud_handlers_no_toggle {
    ($list:ident, $get:ident, $create:ident, $delete:ident, $path:expr) => {
        fn $list(c: &Client, _args: &Value) -> Result<Value> {
            c.get($path)
        }
        fn $get(c: &Client, args: &Value) -> Result<Value> {
            get_at(c, $path, args)
        }
        fn $create(c: &Client, args: &Value) -> Result<Value> {
            create_at(c, $path, args)
        }
        fn $delete(c: &Client, args: &Value) -> Result<Value> {
            delete_at(c, $path, args)
        }
    };
}

macro_rules! merge_update_handler {
    ($name:ident, $path:expr) => {
        fn $name(c: &Client, args: &Value) -> Result<Value> {
            update_merge(c, $path, args)
        }
    };
}

macro_rules! partial_update_handler {
    ($name:ident, $path:expr) => {
        fn $name(c: &Client, args: &Value) -> Result<Value> {
            update_partial(c, $path, args)
        }
    };
}

crud_handlers!(proxy_hosts_list, proxy_hosts_get, proxy_hosts_create, proxy_hosts_delete, proxy_hosts_toggle, "/api/proxy-hosts");
merge_update_handler!(proxy_hosts_update, "/api/proxy-hosts");

crud_handlers!(redirection_hosts_list, redirection_hosts_get, redirection_hosts_create, redirection_hosts_delete, redirection_hosts_toggle, "/api/redirection-hosts");
merge_update_handler!(redirection_hosts_update, "/api/redirection-hosts");

crud_handlers!(dead_hosts_list, dead_hosts_get, dead_hosts_create, dead_hosts_delete, dead_hosts_toggle, "/api/dead-hosts");
merge_update_handler!(dead_hosts_update, "/api/dead-hosts");

crud_handlers!(streams_list, streams_get, streams_create, streams_delete, streams_toggle, "/api/streams");
merge_update_handler!(streams_update, "/api/streams");

crud_handlers_no_toggle!(access_lists_list, access_lists_get, access_lists_create, access_lists_delete, "/api/access-lists");
merge_update_handler!(access_lists_update, "/api/access-lists");

crud_handlers!(users_list, users_get, users_create, users_delete, users_toggle, "/api/users");
partial_update_handler!(users_update, "/api/users");

crud_handlers_no_toggle!(certificates_list, certificates_get, certificates_create, certificates_delete, "/api/certificates");
merge_update_handler!(certificates_update, "/api/certificates");

/* ---------- certificate actions ---------- */

fn proxy_hosts_ssl(c: &Client, args: &Value) -> Result<Value> {
    let id = req_id(args)?;
    let force_ssl = args["force_ssl"].as_bool().unwrap_or(true);
    c.post(
        &format!("/api/proxy-hosts/{id}/ssl"),
        json!({ "force_ssl": force_ssl }),
    )
}

fn certificates_renew(c: &Client, args: &Value) -> Result<Value> {
    post_action(c, "/api/certificates", args, "renew")
}

fn certificates_validate(c: &Client, args: &Value) -> Result<Value> {
    post_action(c, "/api/certificates", args, "validate")
}

fn certificates_test_http(c: &Client, args: &Value) -> Result<Value> {
    post_action(c, "/api/certificates", args, "test-http")
}

fn certificates_download(c: &Client, args: &Value) -> Result<Value> {
    let id = req_id(args)?;
    c.get(&format!("/api/certificates/{id}/download"))
}

fn certificates_acme_status(c: &Client, args: &Value) -> Result<Value> {
    let id = req_id(args)?;
    c.get(&format!("/api/certificates/{id}/acme"))
}

/* ---------- logs / audit ---------- */

fn audit_log(c: &Client, args: &Value) -> Result<Value> {
    match args["limit"].as_i64() {
        Some(n) => c.get(&format!("/api/audit-log?limit={n}")),
        None => c.get("/api/audit-log"),
    }
}

fn request_logs(c: &Client, args: &Value) -> Result<Value> {
    let mut params: Vec<String> = Vec::new();
    if let Some(n) = args["page"].as_i64() {
        params.push(format!("page={n}"));
    }
    if let Some(n) = args["page_size"].as_i64() {
        params.push(format!("page_size={n}"));
    }
    for key in ["host", "status", "method", "q"] {
        if let Some(v) = args[key].as_str() {
            params.push(format!("{key}={}", enc(v)));
        }
    }
    if params.is_empty() {
        c.get("/api/request-logs")
    } else {
        c.get(&format!("/api/request-logs?{}", params.join("&")))
    }
}

fn request_log_stats(c: &Client, _args: &Value) -> Result<Value> {
    c.get("/api/request-logs/stats")
}

fn text_logs(c: &Client, args: &Value) -> Result<Value> {
    let mut params: Vec<String> = Vec::new();
    if let Some(v) = args["source"].as_str() {
        params.push(format!("source={}", enc(v)));
    }
    if let Some(n) = args["limit"].as_i64() {
        params.push(format!("limit={n}"));
    }
    if params.is_empty() {
        c.get("/api/logs")
    } else {
        c.get(&format!("/api/logs?{}", params.join("&")))
    }
}

/* ================= schemas ================= */

/// Object schema with `additionalProperties: false` (the free-form
/// `data` payloads opt back in per-property).
fn schema(properties: Value, required: &[&str]) -> Value {
    let mut s = json!({
        "type": "object",
        "properties": properties,
        "additionalProperties": false,
    });
    if !required.is_empty() {
        s["required"] = json!(required);
    }
    s
}

fn no_args_schema() -> Value {
    schema(json!({}), &[])
}

fn id_schema() -> Value {
    schema(
        json!({"id": {"type": "integer", "description": "Id of the resource."}}),
        &["id"],
    )
}

fn data_schema(data_description: &'static str) -> Value {
    schema(
        json!({"data": {
            "type": "object",
            "additionalProperties": true,
            "description": data_description,
        }}),
        &["data"],
    )
}

fn id_data_schema(data_description: &'static str) -> Value {
    schema(
        json!({
            "id": {"type": "integer", "description": "Id of the resource."},
            "data": {
                "type": "object",
                "additionalProperties": true,
                "description": data_description,
            },
        }),
        &["id", "data"],
    )
}

/* ================= `data` field descriptions (from server/src/model.rs) ================= */

const PROXY_HOSTS_DATA: &str = "Proxy host fields: domain_names (string array, required on create), forward_scheme ('http' or 'https'), forward_host, forward_port, certificate_id (integer or null), ssl_forced, http2_support, hsts_enabled, block_exploits, websocket_support, access_list_id (integer or null), locations (array of {path, forward_scheme, forward_host, forward_port}), error_pages (default true), upstreams (load-balancer pool: array of {host, port, weight, drain}; drain=true takes no new requests; empty = single forward target), lb_algorithm ('round_robin', 'least_connections', 'weighted', 'ip_hash' or 'ketama'), health_check ({enabled, path, interval_seconds, expected_status, timeout_seconds, healthy_threshold, unhealthy_threshold, port (0 = member port), expected_body, verify_tls}), lb_sticky_cookie (default false), lb_passive_max_fails (default 1), geo_rules (array of {countries: [ISO alpha-2], host, port}), ddos_protection (default true), ddos_rate_per_minute (integer or null), bot_protection, compression_enabled (default true), cache_headers_enabled (default true), exploit_block_strict (default false; *.php*/*.asp*/*.cgi*/wp-* probes get 403), branding_enabled (default false), branding_title_from, branding_title_to, upstream_mtls_enabled (default false; requires https forward_scheme), upstream_client_cert_id (integer or null), client_cert_verify_enabled (default false), client_cert_ca_id (integer or null), max_request_body_bytes (integer, 0 = unlimited, over-cap 413), max_request_header_bytes (integer, 0 = unlimited, over-cap 431), enabled.";

const REDIRECTION_HOSTS_DATA: &str = "Redirection host fields: domain_names (string array, required on create), forward_scheme ('http' or 'https'), forward_domain, status_code (301, 302, 307 or 308), preserve_path, certificate_id (integer or null), ssl_forced, enabled.";

const DEAD_HOSTS_DATA: &str = "Dead host fields: domain_names (string array, required on create), certificate_id (integer or null), ssl_forced, enabled.";

const STREAMS_DATA: &str = "Stream fields: incoming_port (required on create), protocol ('tcp'; udp is refused by the data plane), forward_host, forward_port, certificate_id (integer or null), ssl_enabled, enabled.";

const ACCESS_LISTS_DATA: &str = "Access list fields: name (required on create), satisfy_any, pass_auth, clients (array of {address, directive: 'allow' or 'deny'}), auth_items (array of {username, password} — passwords are sent in plaintext and bcrypt-hashed server-side; GET responses mask them as '********', and that mask round-trips safely on update).";

const USERS_CREATE_DATA: &str = "User fields: email and password are required on create; name; roles (array drawn from 'admin', 'user', 'viewer'; defaults to ['user'] server-side).";

const USERS_UPDATE_DATA: &str = "User fields to change: name, email, password (sets a new password), roles (array drawn from 'admin', 'user', 'viewer'). Only the fields present are sent; the server merges them.";

const CERTIFICATES_DATA: &str = "Certificate fields: domain_names (string array, required on create), provider ('letsencrypt' or 'custom'; defaults to 'custom' when cert_pem is given, else 'letsencrypt'), cert_pem and key_pem (PEM strings, required for provider 'custom', upload-only and never returned by GET), auto_renew.";

/* ================= tool registration ================= */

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

/// Push the six CRUD tools of one resource. `$update_desc` is a full
/// literal because the merge wording differs (users merge partially).
macro_rules! resource_toolset {
    ($v:expr, $seg:literal, $plural:literal, $singular:literal, $data_desc:expr, $update_desc:literal,
     $list:ident, $get:ident, $create:ident, $update:ident, $delete:ident, $toggle:ident) => {{
        $v.push(tool(
            concat!("ppm_", $seg, "_list"),
            concat!("List all ", $plural, "."),
            no_args_schema(),
            $list,
        ));
        $v.push(tool(
            concat!("ppm_", $seg, "_get"),
            concat!("Get one ", $singular, " by its id."),
            id_schema(),
            $get,
        ));
        $v.push(tool(
            concat!("ppm_", $seg, "_create"),
            concat!("Create a new ", $singular, " from the fields in `data`."),
            data_schema($data_desc),
            $create,
        ));
        $v.push(tool(concat!("ppm_", $seg, "_update"), $update_desc, id_data_schema($data_desc), $update));
        $v.push(tool(
            concat!("ppm_", $seg, "_delete"),
            concat!("Delete one ", $singular, " by its id."),
            id_schema(),
            $delete,
        ));
        $v.push(tool(
            concat!("ppm_", $seg, "_toggle"),
            concat!("Toggle one ", $singular, " between enabled and disabled."),
            id_schema(),
            $toggle,
        ));
    }};
}

/// Push the five CRUD tools of a resource that has no enabled flag
/// (access lists, certificates): the `resource_toolset` set minus
/// the toggle tool.
macro_rules! resource_toolset_no_toggle {
    ($v:expr, $seg:literal, $plural:literal, $singular:literal, $data_desc:expr, $update_desc:literal,
     $list:ident, $get:ident, $create:ident, $update:ident, $delete:ident) => {{
        $v.push(tool(
            concat!("ppm_", $seg, "_list"),
            concat!("List all ", $plural, "."),
            no_args_schema(),
            $list,
        ));
        $v.push(tool(
            concat!("ppm_", $seg, "_get"),
            concat!("Get one ", $singular, " by its id."),
            id_schema(),
            $get,
        ));
        $v.push(tool(
            concat!("ppm_", $seg, "_create"),
            concat!("Create a new ", $singular, " from the fields in `data`."),
            data_schema($data_desc),
            $create,
        ));
        $v.push(tool(concat!("ppm_", $seg, "_update"), $update_desc, id_data_schema($data_desc), $update));
        $v.push(tool(
            concat!("ppm_", $seg, "_delete"),
            concat!("Delete one ", $singular, " by its id."),
            id_schema(),
            $delete,
        ));
    }};
}

pub fn tools() -> Vec<ToolDef> {
    let mut v: Vec<ToolDef> = Vec::new();

    resource_toolset!(
        v, "proxy_hosts", "proxy hosts", "proxy host", PROXY_HOSTS_DATA,
        "Update one proxy host: the fields in `data` are merged over the stored document, which is then saved in full.",
        proxy_hosts_list, proxy_hosts_get, proxy_hosts_create, proxy_hosts_update, proxy_hosts_delete, proxy_hosts_toggle
    );
    v.push(tool(
        "ppm_proxy_hosts_ssl",
        "One-click SSL for a proxy host: find or create a Let's Encrypt certificate for its domains and queue issuance. The certificate attaches and Force SSL applies only after successful issuance; an already-valid certificate attaches immediately without queueing a renewal. Returns the real state (active/queued/already-queued).",
        schema(
            json!({
                "id": {"type": "integer", "description": "Proxy host id."},
                "force_ssl": {"type": "boolean", "description": "Force HTTPS redirect once the certificate is active (default true)."}
            }),
            &["id"],
        ),
        proxy_hosts_ssl,
    ));
    resource_toolset!(
        v, "redirection_hosts", "redirection hosts", "redirection host", REDIRECTION_HOSTS_DATA,
        "Update one redirection host: the fields in `data` are merged over the stored document, which is then saved in full.",
        redirection_hosts_list, redirection_hosts_get, redirection_hosts_create, redirection_hosts_update, redirection_hosts_delete, redirection_hosts_toggle
    );
    resource_toolset!(
        v, "dead_hosts", "dead hosts", "dead host", DEAD_HOSTS_DATA,
        "Update one dead host: the fields in `data` are merged over the stored document, which is then saved in full.",
        dead_hosts_list, dead_hosts_get, dead_hosts_create, dead_hosts_update, dead_hosts_delete, dead_hosts_toggle
    );
    resource_toolset!(
        v, "streams", "streams", "stream", STREAMS_DATA,
        "Update one stream: the fields in `data` are merged over the stored document, which is then saved in full.",
        streams_list, streams_get, streams_create, streams_update, streams_delete, streams_toggle
    );
    resource_toolset_no_toggle!(
        v, "access_lists", "access lists", "access list", ACCESS_LISTS_DATA,
        "Update one access list: the fields in `data` are merged over the stored document, which is then saved in full.",
        access_lists_list, access_lists_get, access_lists_create, access_lists_update, access_lists_delete
    );
    resource_toolset!(
        v, "users", "users", "user", USERS_CREATE_DATA,
        "Update one user: only the fields present in `data` are sent; the server merges them.",
        users_list, users_get, users_create, users_update, users_delete, users_toggle
    );
    // Users update carries its own `data` description (partial merge).
    if let Some(t) = v.iter_mut().find(|t| t.name == "ppm_users_update") {
        t.schema = id_data_schema(USERS_UPDATE_DATA);
    }

    resource_toolset_no_toggle!(
        v, "certificates", "certificates", "certificate", CERTIFICATES_DATA,
        "Update one certificate: the fields in `data` are merged over the stored document, which is then saved in full; omitted PEM fields keep the stored files.",
        certificates_list, certificates_get, certificates_create, certificates_update, certificates_delete
    );
    v.push(tool(
        "ppm_certificates_renew",
        "Queue an ACME renewal for one Let's Encrypt certificate.",
        id_schema(),
        certificates_renew,
    ));
    v.push(tool(
        "ppm_certificates_validate",
        "Inspect the stored certificate file of one certificate and report its parsed details.",
        id_schema(),
        certificates_validate,
    ));
    v.push(tool(
        "ppm_certificates_test_http",
        "Probe every domain of one certificate over plain HTTP and report reachability.",
        id_schema(),
        certificates_test_http,
    ));
    v.push(tool(
        "ppm_certificates_download",
        "Download one certificate (admin only); returns JSON with the PEM certificate and private key fields.",
        id_schema(),
        certificates_download,
    ));
    v.push(tool(
        "ppm_certificates_acme_status",
        "Show the latest ACME request and queue status for one certificate.",
        id_schema(),
        certificates_acme_status,
    ));

    v.push(tool(
        "ppm_audit_log",
        "List audit-log entries (who changed what), newest first; `limit` caps how many are returned (server default 96, maximum 900).",
        schema(
            json!({"limit": {"type": "integer", "minimum": 1, "description": "Maximum number of entries to return."}}),
            &[],
        ),
        audit_log,
    ));
    v.push(tool(
        "ppm_request_logs",
        "Search the request log with optional host, status, method and free-text filters, paginated.",
        schema(
            json!({
                "page": {"type": "integer", "minimum": 1, "description": "Page number (default 1)."},
                "page_size": {"type": "integer", "minimum": 1, "description": "Entries per page (default 20, maximum 200)."},
                "host": {"type": "string", "description": "Exact host filter."},
                "status": {"type": "string", "description": "Status filter: an exact code ('200') or a class ('2xx', '4xx', '5xx')."},
                "method": {"type": "string", "description": "HTTP method filter."},
                "q": {"type": "string", "description": "Free text matched against path and host."},
            }),
            &[],
        ),
        request_logs,
    ));
    v.push(tool(
        "ppm_request_log_stats",
        "Return request-log totals: overall count, today's count, per-status-class counts and average latency.",
        no_args_schema(),
        request_log_stats,
    ));
    v.push(tool(
        "ppm_text_logs",
        "Return data-plane text log lines; `source` is 'global' (the default) or a proxy host id.",
        schema(
            json!({
                "source": {"type": "string", "description": "'global' or a proxy host id."},
                "limit": {"type": "integer", "minimum": 1, "description": "Number of lines to return (server default 300, maximum 1000)."},
            }),
            &[],
        ),
        text_logs,
    ));

    v
}
