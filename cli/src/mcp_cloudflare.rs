//! MCP tools for the Cloudflare integration: connection (API token),
//! zones, DNS records, zone settings and cache (purge + tiered cache /
//! cache reserve).
//!
//! Every tool goes through the panel's admin API under /api/cloudflare
//! via the shared panel `Client`; nothing here talks to
//! api.cloudflare.com directly. Paths and request bodies mirror
//! `cloudflare_cmd.rs` exactly.

use crate::client::Client;
use crate::mcp::ToolDef;
use anyhow::{Result, anyhow, bail};
use serde_json::{Value, json};

const STATUS_PATH: &str = "/api/cloudflare/status";
const TOKEN_PATH: &str = "/api/cloudflare/token";
const ZONES_PATH: &str = "/api/cloudflare/zones";

/* ================= argument helpers ================= */

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("missing or invalid required string argument: {key}"))
}

fn zone_id(args: &Value) -> Result<String> {
    crate::client::cf_segment("zone_id", req_str(args, "zone_id")?)
}

fn segment(args: &Value, key: &str) -> Result<String> {
    crate::client::cf_segment(key, req_str(args, key)?)
}

/// Copy the listed optional fields from `args` into a request body,
/// skipping absent and null values. Returns how many were copied.
fn copy_optional(args: &Value, keys: &[&str], body: &mut serde_json::Map<String, Value>) -> usize {
    let mut copied = 0;
    for key in keys {
        if let Some(v) = args.get(key) {
            if !v.is_null() {
                body.insert((*key).to_string(), v.clone());
                copied += 1;
            }
        }
    }
    copied
}

/* ================= schema helpers ================= */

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

fn zone_schema() -> Value {
    object_schema(
        json!({
            "zone_id": {
                "type": "string",
                "description": "Cloudflare zone id, as returned by ppm_cloudflare_zones."
            }
        }),
        &["zone_id"],
    )
}

const DNS_TYPES: [&str; 9] = ["A", "AAAA", "CNAME", "MX", "TXT", "SRV", "CAA", "NS", "PTR"];

const SETTING_KEYS: [&str; 17] = [
    "ssl",
    "always_use_https",
    "automatic_https_rewrites",
    "min_tls_version",
    "tls_1_3",
    "opportunistic_encryption",
    "security_level",
    "challenge_ttl",
    "browser_check",
    "hotlink_protection",
    "cache_level",
    "browser_cache_ttl",
    "development_mode",
    "always_online",
    "websockets",
    "http3",
    "rocket_loader",
];

fn dns_record_properties() -> serde_json::Map<String, Value> {
    let mut props = serde_json::Map::new();
    props.insert(
        "type".to_string(),
        json!({
            "type": "string",
            "enum": DNS_TYPES,
            "description": "DNS record type."
        }),
    );
    props.insert(
        "name".to_string(),
        json!({
            "type": "string",
            "description": "Record name, e.g. www.example.com or @ for the zone apex."
        }),
    );
    props.insert(
        "content".to_string(),
        json!({
            "type": "string",
            "description": "Record content: an IP address, a target host, or text, depending on the type."
        }),
    );
    props.insert(
        "ttl".to_string(),
        json!({
            "type": "integer",
            "minimum": 1,
            "description": "Time to live in seconds; 1 means automatic."
        }),
    );
    props.insert(
        "proxied".to_string(),
        json!({
            "type": "boolean",
            "description": "Whether traffic for this record is proxied through Cloudflare (orange cloud)."
        }),
    );
    props.insert(
        "priority".to_string(),
        json!({
            "type": "integer",
            "minimum": 0,
            "description": "Priority, used by MX and SRV records."
        }),
    );
    props
}

/* ================= handlers ================= */

fn status(client: &Client, _args: &Value) -> Result<Value> {
    client.get(STATUS_PATH)
}

fn connect(client: &Client, args: &Value) -> Result<Value> {
    let token = req_str(args, "token")?;
    client.put(TOKEN_PATH, json!({ "token": token }))?;
    let mut status = client.get(STATUS_PATH)?;
    // The submitted token must never be echoed back to the MCP client;
    // only the masked form (token_masked) may appear.
    crate::mcp::redact_secrets(&mut status);
    Ok(status)
}

fn disconnect(client: &Client, _args: &Value) -> Result<Value> {
    client.delete(TOKEN_PATH)
}

fn zones(client: &Client, _args: &Value) -> Result<Value> {
    client.get(ZONES_PATH)
}

fn dns_list(client: &Client, args: &Value) -> Result<Value> {
    let zid = zone_id(args)?;
    client.get(&format!("{ZONES_PATH}/{zid}/dns"))
}

fn dns_create(client: &Client, args: &Value) -> Result<Value> {
    let zid = zone_id(args)?;
    let mut body = serde_json::Map::new();
    body.insert("type".to_string(), json!(req_str(args, "type")?));
    body.insert("name".to_string(), json!(req_str(args, "name")?));
    body.insert("content".to_string(), json!(req_str(args, "content")?));
    copy_optional(args, &["ttl", "proxied", "priority"], &mut body);
    client.post(&format!("{ZONES_PATH}/{zid}/dns"), Value::Object(body))
}

fn dns_update(client: &Client, args: &Value) -> Result<Value> {
    let zid = zone_id(args)?;
    let rid = segment(args, "record_id")?;
    let mut body = serde_json::Map::new();
    let copied = copy_optional(
        args,
        &["type", "name", "content", "ttl", "proxied", "priority"],
        &mut body,
    );
    if copied == 0 {
        bail!("nothing to update: pass at least one of type, name, content, ttl, proxied, priority");
    }
    client.put(
        &format!("{ZONES_PATH}/{zid}/dns/{rid}"),
        Value::Object(body),
    )
}

fn dns_delete(client: &Client, args: &Value) -> Result<Value> {
    let zid = zone_id(args)?;
    let rid = segment(args, "record_id")?;
    client.delete(&format!("{ZONES_PATH}/{zid}/dns/{rid}"))
}

fn settings_get(client: &Client, args: &Value) -> Result<Value> {
    let zid = zone_id(args)?;
    client.get(&format!("{ZONES_PATH}/{zid}/settings"))
}

fn settings_set(client: &Client, args: &Value) -> Result<Value> {
    let zid = zone_id(args)?;
    let key = segment(args, "key")?;
    let value = args
        .get("value")
        .filter(|v| !v.is_null())
        .ok_or_else(|| anyhow!("missing required argument: value"))?;
    client.patch(
        &format!("{ZONES_PATH}/{zid}/settings/{key}"),
        json!({ "value": value }),
    )
}

fn purge(client: &Client, args: &Value) -> Result<Value> {
    let zid = zone_id(args)?;
    let everything = args
        .get("everything")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let files: Vec<Value> = args
        .get("files")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let body = match (everything, files.is_empty()) {
        (true, true) => json!({ "everything": true }),
        (false, false) => json!({ "files": files }),
        (true, false) => {
            bail!("pass either everything=true or a files array, not both")
        }
        (false, true) => {
            bail!("purge needs everything=true or a non-empty files array")
        }
    };
    client.post(&format!("{ZONES_PATH}/{zid}/purge"), body)
}

fn cache_get(client: &Client, args: &Value) -> Result<Value> {
    let zid = zone_id(args)?;
    client.get(&format!("{ZONES_PATH}/{zid}/cache-settings"))
}

fn cache_set(client: &Client, args: &Value) -> Result<Value> {
    let zid = zone_id(args)?;
    let mut body = serde_json::Map::new();
    let copied = copy_optional(args, &["tiered_cache", "cache_reserve"], &mut body);
    if copied == 0 {
        bail!("nothing to set: pass tiered_cache and/or cache_reserve");
    }
    client.patch(
        &format!("{ZONES_PATH}/{zid}/cache-settings"),
        Value::Object(body),
    )
}


fn origin_certs_list(client: &Client, args: &Value) -> Result<Value> {
    let zid = zone_id(args)?;
    client.get(&format!("{ZONES_PATH}/{zid}/origin-certificates"))
}

fn origin_certs_create(client: &Client, args: &Value) -> Result<Value> {
    let zid = zone_id(args)?;
    let hostnames = args
        .get("hostnames")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty() && a.iter().all(Value::is_string))
        .ok_or_else(|| anyhow!("'hostnames' must be a non-empty array of strings"))?;
    let mut body = json!({ "hostnames": hostnames });
    copy_optional(args, &["validity_days", "key_type", "install"], body.as_object_mut().expect("object"));
    client.post(&format!("{ZONES_PATH}/{zid}/origin-certificates"), body)
}

fn origin_certs_revoke(client: &Client, args: &Value) -> Result<Value> {
    let id = segment(args, "certificate_id")?;
    client.delete(&format!("/api/cloudflare/origin-certificates/{id}"))
}

/* ================= tool registry ================= */

pub fn tools() -> Vec<ToolDef> {
    let mut dns_create_props = dns_record_properties();
    dns_create_props.insert(
        "zone_id".to_string(),
        json!({
            "type": "string",
            "description": "Cloudflare zone id, as returned by ppm_cloudflare_zones."
        }),
    );
    let mut dns_update_props = dns_record_properties();
    dns_update_props.insert(
        "zone_id".to_string(),
        json!({
            "type": "string",
            "description": "Cloudflare zone id, as returned by ppm_cloudflare_zones."
        }),
    );
    dns_update_props.insert(
        "record_id".to_string(),
        json!({
            "type": "string",
            "description": "Id of the DNS record to update, as returned by ppm_cloudflare_dns_list."
        }),
    );

    vec![
        ToolDef {
            name: "ppm_cloudflare_status",
            description: "Show whether a Cloudflare account is connected to the panel, with the masked API token and account email.",
            schema: empty_schema(),
            handler: status,
        },
        ToolDef {
            name: "ppm_cloudflare_connect",
            description: "Connect a Cloudflare API token to the panel (it is verified live before being stored) and return the resulting connection status.",
            schema: object_schema(
                json!({
                    "token": {
                        "type": "string",
                        "description": "Cloudflare API token to verify and store."
                    }
                }),
                &["token"],
            ),
            handler: connect,
        },
        ToolDef {
            name: "ppm_cloudflare_disconnect",
            description: "Remove the stored Cloudflare API token and disconnect the account from the panel.",
            schema: empty_schema(),
            handler: disconnect,
        },
        ToolDef {
            name: "ppm_cloudflare_zones",
            description: "List the zones (domains) available on the connected Cloudflare account, with status and plan.",
            schema: empty_schema(),
            handler: zones,
        },
        ToolDef {
            name: "ppm_cloudflare_dns_list",
            description: "List all DNS records of one Cloudflare zone.",
            schema: zone_schema(),
            handler: dns_list,
        },
        ToolDef {
            name: "ppm_cloudflare_dns_create",
            description: "Create a DNS record in a Cloudflare zone and return the created record.",
            schema: object_schema(
                Value::Object(dns_create_props),
                &["zone_id", "type", "name", "content"],
            ),
            handler: dns_create,
        },
        ToolDef {
            name: "ppm_cloudflare_dns_update",
            description: "Update a DNS record in a Cloudflare zone, changing only the fields that are provided, and return the updated record.",
            schema: object_schema(
                Value::Object(dns_update_props),
                &["zone_id", "record_id"],
            ),
            handler: dns_update,
        },
        ToolDef {
            name: "ppm_cloudflare_dns_delete",
            description: "Delete a DNS record from a Cloudflare zone.",
            schema: object_schema(
                json!({
                    "zone_id": {
                        "type": "string",
                        "description": "Cloudflare zone id, as returned by ppm_cloudflare_zones."
                    },
                    "record_id": {
                        "type": "string",
                        "description": "Id of the DNS record to delete, as returned by ppm_cloudflare_dns_list."
                    }
                }),
                &["zone_id", "record_id"],
            ),
            handler: dns_delete,
        },
        ToolDef {
            name: "ppm_cloudflare_settings_get",
            description: "Get the curated zone settings (SSL/TLS, security, speed and cache) of a Cloudflare zone.",
            schema: zone_schema(),
            handler: settings_get,
        },
        ToolDef {
            name: "ppm_cloudflare_settings_set",
            description: "Change one curated setting of a Cloudflare zone and return the applied key and value.",
            schema: object_schema(
                json!({
                    "zone_id": {
                        "type": "string",
                        "description": "Cloudflare zone id, as returned by ppm_cloudflare_zones."
                    },
                    "key": {
                        "type": "string",
                        "enum": SETTING_KEYS,
                        "description": "The curated zone setting to change."
                    },
                    "value": {
                        "description": "New value for the setting: a boolean for on/off settings, a number for TTL settings, or a string for enumerated settings (e.g. ssl mode, TLS version, security level)."
                    }
                }),
                &["zone_id", "key", "value"],
            ),
            handler: settings_set,
        },
        ToolDef {
            name: "ppm_cloudflare_purge",
            description: "Purge the cache of a Cloudflare zone, either everything or a specific list of URLs.",
            schema: object_schema(
                json!({
                    "zone_id": {
                        "type": "string",
                        "description": "Cloudflare zone id, as returned by ppm_cloudflare_zones."
                    },
                    "everything": {
                        "type": "boolean",
                        "description": "Purge the entire zone cache; mutually exclusive with files."
                    },
                    "files": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "URLs to purge from the cache; mutually exclusive with everything."
                    }
                }),
                &["zone_id"],
            ),
            handler: purge,
        },
        ToolDef {
            name: "ppm_cloudflare_cache_get",
            description: "Get the Tiered Cache and Cache Reserve settings of a Cloudflare zone (values are null when the plan does not include the feature).",
            schema: zone_schema(),
            handler: cache_get,
        },
        ToolDef {
            name: "ppm_cloudflare_cache_set",
            description: "Change the Tiered Cache and/or Cache Reserve setting of a Cloudflare zone and return the resulting cache settings.",
            schema: object_schema(
                json!({
                    "zone_id": {
                        "type": "string",
                        "description": "Cloudflare zone id, as returned by ppm_cloudflare_zones."
                    },
                    "tiered_cache": {
                        "type": "string",
                        "enum": ["on", "off"],
                        "description": "Tiered Cache state."
                    },
                    "cache_reserve": {
                        "type": "string",
                        "enum": ["on", "off"],
                        "description": "Cache Reserve state."
                    }
                }),
                &["zone_id"],
            ),
            handler: cache_set,
        },
        ToolDef {
            name: "ppm_cloudflare_origin_certs_list",
            description: "List Cloudflare Origin CA certificates for a zone (valid only behind the Cloudflare proxy).",
            schema: zone_schema(),
            handler: origin_certs_list,
        },
        ToolDef {
            name: "ppm_cloudflare_origin_certs_create",
            description: "Create a Cloudflare Origin CA certificate; the panel generates the keypair and CSR. With install=true it is stored as a panel custom certificate; otherwise the certificate and private key are returned once in the response and must be saved immediately.",
            schema: object_schema(
                json!({
                    "zone_id": {
                        "type": "string",
                        "description": "Cloudflare zone id, as returned by ppm_cloudflare_zones."
                    },
                    "hostnames": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Hostnames to cover."
                    },
                    "validity_days": {
                        "type": "integer",
                        "enum": [7, 30, 90, 365, 730, 1095, 5475],
                        "description": "Certificate validity in days (default 5475)."
                    },
                    "key_type": {
                        "type": "string",
                        "enum": ["rsa", "ecc"],
                        "description": "Key type (default rsa)."
                    },
                    "install": {
                        "type": "boolean",
                        "description": "Install into the panel as a custom certificate."
                    }
                }),
                &["zone_id", "hostnames"],
            ),
            handler: origin_certs_create,
        },
        ToolDef {
            name: "ppm_cloudflare_origin_certs_revoke",
            description: "Revoke a Cloudflare Origin CA certificate by id.",
            schema: object_schema(
                json!({
                    "certificate_id": {
                        "type": "string",
                        "description": "Origin CA certificate id, as returned by ppm_cloudflare_origin_certs_list."
                    }
                }),
                &["certificate_id"],
            ),
            handler: origin_certs_revoke,
        },
    ]
}
