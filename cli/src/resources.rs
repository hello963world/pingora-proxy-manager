//! `ppm <resource> ...` — CRUD and inspection commands for the panel's
//! REST resources: proxy hosts, redirection hosts, dead hosts, streams,
//! certificates, access lists and users, plus the audit log and the
//! request/text log viewers.
//!
//! Everything goes through the admin API under /api (see
//! server/src/api.rs for the route table and server/src/model.rs for
//! the contractual field names — this module mirrors both exactly).
//!
//! Semantics worth knowing:
//! - The generic resources (proxy-hosts, redirection-hosts, dead-hosts,
//!   streams, certificates, access-lists) share one server-side CRUD
//!   router with list / get / create / update / delete / toggle.
//!   Access lists and certificates are the exception: they have no
//!   enabled flag, so neither offers a toggle subcommand.
//! - Server-side PUT is a FULL replace (the body is deserialized on its
//!   own), so `update` here first GETs the current document, applies
//!   the flag overrides and the --data merge on top of it, then PUTs
//!   the merged document — the same round-trip the panel performs.
//!   Access-list auth passwords come back from GET masked as
//!   "********", and the server explicitly round-trips that mask, so
//!   the merge is safe. Users are the exception: their PUT merges
//!   server-side, so `users update` sends only the fields given.
//! - Create payloads need no id/timestamps: the server defaults them.

use crate::{Ctx, output};
use anyhow::{Context, Result, bail};
use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{Value, json};

/* ================= small helpers ================= */

/// Percent-encode one query-string value (unreserved bytes pass).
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

/// Render one field for a detail (kv) view: timestamps become dates,
/// string arrays join with ", ", anything structured renders as
/// one-line readable JSON via `output::compact`.
fn detail_value(field: &str, v: &Value) -> String {
    match field {
        "created_at" | "updated_at" => v
            .as_i64()
            .map(output::fmt_ts)
            .unwrap_or_else(|| output::s(v)),
        _ => match v {
            Value::Array(items) => {
                if items.iter().all(|i| !i.is_object() && !i.is_array()) {
                    items
                        .iter()
                        .map(output::s)
                        .collect::<Vec<_>>()
                        .join(", ")
                } else {
                    output::compact(v)
                }
            }
            Value::Object(_) => output::compact(v),
            _ => output::s(v),
        },
    }
}

/// Detail view over a fixed, ordered field list.
fn detail(v: &Value, fields: &[&str]) {
    output::kv(
        fields
            .iter()
            .map(|f| (*f, detail_value(f, &v[f])))
            .collect(),
    );
}

/// Detail view over every top-level entry of an object (used for
/// report-shaped responses whose field set is not fixed: certificate
/// validate / acme status).
fn kv_dynamic(v: &Value) {
    match v.as_object() {
        Some(map) => {
            let pairs: Vec<(&str, String)> = map
                .iter()
                .map(|(k, val)| (k.as_str(), detail_value(k, val)))
                .collect();
            output::kv(pairs);
        }
        None => output::print_json(v),
    }
}

/// The `domain_names` array of an entity as one ", "-joined cell.
fn domains(v: &Value) -> String {
    detail_value("domain_names", &v["domain_names"])
}

/// Length of a JSON array field (0 when absent/not an array).
fn arr_len(v: &Value, field: &str) -> String {
    v[field]
        .as_array()
        .map(|a| a.len().to_string())
        .unwrap_or_else(|| "0".to_string())
}

/* ================= argument builders ================= */

fn id_arg() -> Arg {
    Arg::new("id")
        .value_name("ID")
        .required(true)
        .value_parser(clap::value_parser!(i64))
        .help("Resource id")
}

fn data_arg() -> Arg {
    Arg::new("data")
        .long("data")
        .value_name("JSON")
        .help("Raw JSON object merged over the flag values (wins on conflicts)")
}

fn a_str(id: &'static str, long: &'static str, name: &'static str, help: &'static str) -> Arg {
    Arg::new(id).long(long).value_name(name).help(help)
}

fn a_u16(id: &'static str, long: &'static str, name: &'static str, help: &'static str) -> Arg {
    Arg::new(id)
        .long(long)
        .value_name(name)
        .value_parser(clap::value_parser!(u16))
        .help(help)
}

fn a_i64(id: &'static str, long: &'static str, name: &'static str, help: &'static str) -> Arg {
    Arg::new(id)
        .long(long)
        .value_name(name)
        .value_parser(clap::value_parser!(i64))
        .help(help)
}

fn a_append(
    id: &'static str,
    long: &'static str,
    name: &'static str,
    help: &'static str,
) -> Arg {
    Arg::new(id)
        .long(long)
        .value_name(name)
        .action(ArgAction::Append)
        .help(help)
}

/// A `--flag` / `--no-flag` boolean pair (set-true / set-false).
/// Both ids are always registered together so `flag_bool` can read
/// them unconditionally on create/update matches.
fn a_bool_pair(
    pos_id: &'static str,
    pos_long: &'static str,
    neg_id: &'static str,
    neg_long: &'static str,
    help: &'static str,
) -> Vec<Arg> {
    vec![
        Arg::new(pos_id)
            .long(pos_long)
            .action(ArgAction::SetTrue)
            .conflicts_with(neg_id)
            .help(help),
        Arg::new(neg_id)
            .long(neg_long)
            .action(ArgAction::SetTrue)
            .conflicts_with(pos_id)
            .help("Unset the field above"),
    ]
}

/* ================= flag readers ================= */

fn get_str<'a>(m: &'a ArgMatches, id: &str) -> Option<&'a String> {
    m.get_one::<String>(id)
}

fn get_u16(m: &ArgMatches, id: &str) -> Option<u16> {
    m.get_one::<u16>(id).copied()
}

fn get_i64(m: &ArgMatches, id: &str) -> Option<i64> {
    m.get_one::<i64>(id).copied()
}

fn get_many(m: &ArgMatches, id: &str) -> Vec<String> {
    m.get_many::<String>(id)
        .map(|vs| vs.cloned().collect())
        .unwrap_or_default()
}

/// Some(true) when the positive flag was passed, Some(false) for the
/// negative one, None when neither was passed.
fn flag_bool(m: &ArgMatches, pos_id: &str, neg_id: &str) -> Option<bool> {
    if m.get_flag(pos_id) {
        Some(true)
    } else if m.get_flag(neg_id) {
        Some(false)
    } else {
        None
    }
}

fn set_str(m: &ArgMatches, obj: &mut Value, arg: &str, field: &str) {
    if let Some(v) = get_str(m, arg) {
        obj[field] = json!(v);
    }
}

fn set_u16(m: &ArgMatches, obj: &mut Value, arg: &str, field: &str) {
    if let Some(v) = get_u16(m, arg) {
        obj[field] = json!(v);
    }
}

fn set_i64(m: &ArgMatches, obj: &mut Value, arg: &str, field: &str) {
    if let Some(v) = get_i64(m, arg) {
        obj[field] = json!(v);
    }
}

fn set_bool(m: &ArgMatches, obj: &mut Value, pos: &str, neg: &str, field: &str) {
    if let Some(v) = flag_bool(m, pos, neg) {
        obj[field] = json!(v);
    }
}

/// Parse --data (must be a JSON object) and shallow-merge it over
/// `obj`. --data is applied last everywhere, so it wins over flags.
fn apply_data(m: &ArgMatches, obj: &mut Value) -> Result<()> {
    let Some(raw) = get_str(m, "data") else {
        return Ok(());
    };
    let over: Value =
        serde_json::from_str(raw).with_context(|| "--data is not valid JSON".to_string())?;
    let Some(over) = over.as_object() else {
        bail!("--data must be a JSON object");
    };
    let Some(base) = obj.as_object_mut() else {
        bail!("internal error: payload is not an object");
    };
    for (k, v) in over {
        base.insert(k.clone(), v.clone());
    }
    Ok(())
}

fn sub_id(m: &ArgMatches) -> i64 {
    *m.get_one::<i64>("id").expect("id is a required argument")
}

/* ================= shared command implementations ================= */

fn print_entity(ctx: &Ctx, resp: &Value, fields: &[&str]) {
    if ctx.json {
        output::print_json(resp);
    } else {
        detail(resp, fields);
    }
}

fn list_table(
    ctx: &Ctx,
    path: &str,
    headers: &[&str],
    row: fn(&Value) -> Vec<String>,
) -> Result<()> {
    let resp = ctx.client.get(path)?;
    if ctx.json {
        output::print_json(&resp);
        return Ok(());
    }
    let items = resp.as_array().cloned().unwrap_or_default();
    let rows: Vec<Vec<String>> = items.iter().map(row).collect();
    output::table(headers, rows);
    Ok(())
}

fn get_detail(ctx: &Ctx, path: &str, id: i64, fields: &[&str]) -> Result<()> {
    let resp = ctx.client.get(&format!("{path}/{id}"))?;
    print_entity(ctx, &resp, fields);
    Ok(())
}

fn delete_cmd(ctx: &Ctx, path: &str, id: i64, singular: &str, yes: bool) -> Result<()> {
    crate::core::confirm_destructive(&format!("Delete {singular} {id}"), yes)?;
    let resp = ctx.client.delete(&format!("{path}/{id}"))?;
    if ctx.json {
        output::print_json(&resp);
    } else {
        println!("{singular} {id} deleted");
    }
    Ok(())
}

fn toggle_cmd(ctx: &Ctx, path: &str, id: i64) -> Result<()> {
    let resp = ctx.client.post(&format!("{path}/{id}/toggle"), json!({}))?;
    if ctx.json {
        output::print_json(&resp);
    } else {
        output::kv(vec![
            ("id", output::s(&resp["id"])),
            ("enabled", output::s(&resp["enabled"])),
        ]);
    }
    Ok(())
}

/* ================= generic resource engine ================= */

struct Spec {
    cmd: &'static str,
    path: &'static str,
    singular: &'static str,
    about: &'static str,
    headers: &'static [&'static str],
    row: fn(&Value) -> Vec<String>,
    detail: &'static [&'static str],
    field_args: fn() -> Vec<Arg>,
    apply: fn(&ArgMatches, &mut Value) -> Result<()>,
    /// Users only: the server merges PUT bodies itself, so update
    /// sends just the given fields instead of a GET-merge round-trip.
    partial_update: bool,
    /// Extra client-side validation of the merged create payload.
    create_hook: Option<fn(&Value) -> Result<()>>,
    /// Whether the resource supports enable/disable via
    /// `POST /{id}/toggle`. Access lists have no enabled flag, so
    /// they (and certificates, which are hand-rolled below) do not
    /// offer a toggle subcommand at all.
    toggle: bool,
}

fn resource_cmd(spec: &Spec) -> Command {
    let mut create = Command::new("create").about("Create a new entry");
    for a in (spec.field_args)() {
        create = create.arg(a);
    }
    let mut update = Command::new("update").about("Update an existing entry").arg(id_arg());
    for a in (spec.field_args)() {
        update = update.arg(a);
    }
    let cmd = Command::new(spec.cmd)
        .about(spec.about)
        .subcommand(Command::new("list").about("List all entries"))
        .subcommand(
            Command::new("get")
                .about("Show one entry")
                .arg(id_arg()),
        )
        .subcommand(create.arg(data_arg()))
        .subcommand(update.arg(data_arg()))
        .subcommand(
            Command::new("delete")
                .about("Delete an entry")
                .arg(id_arg())
                .arg(crate::core::yes_arg()),
        );
    if spec.toggle {
        cmd.subcommand(
            Command::new("toggle")
                .about("Enable/disable an entry")
                .arg(id_arg()),
        )
    } else {
        cmd
    }
}

fn spec_dispatch(ctx: &Ctx, spec: &Spec, m: &ArgMatches) -> Result<()> {
    match m.subcommand() {
        Some(("get", sm)) => get_detail(ctx, spec.path, sub_id(sm), spec.detail),
        Some(("create", sm)) => {
            let mut obj = json!({});
            (spec.apply)(sm, &mut obj)?;
            apply_data(sm, &mut obj)?;
            if let Some(hook) = spec.create_hook {
                hook(&obj)?;
            }
            let resp = ctx.client.post(spec.path, obj)?;
            print_entity(ctx, &resp, spec.detail);
            Ok(())
        }
        Some(("update", sm)) => {
            let id = sub_id(sm);
            let mut obj = if spec.partial_update {
                json!({})
            } else {
                // Full-replace PUT: start from the stored document so
                // fields the caller did not mention keep their values.
                ctx.client.get(&format!("{}/{}", spec.path, id))?
            };
            (spec.apply)(sm, &mut obj)?;
            apply_data(sm, &mut obj)?;
            if spec.partial_update
                && obj.as_object().map(|o| o.is_empty()).unwrap_or(true)
            {
                bail!("nothing to update: pass at least one field flag or --data");
            }
            let resp = ctx.client.put(&format!("{}/{}", spec.path, id), obj)?;
            print_entity(ctx, &resp, spec.detail);
            Ok(())
        }
        Some(("ssl", sm)) if spec.cmd == "proxy-hosts" => {
            // One-click SSL: the certificate attaches (and Force
            // SSL applies) only after successful issuance; the
            // response reports the real state (active/queued).
            let id = sub_id(sm);
            let force_ssl = flag_bool(sm, "force-ssl", "no-force-ssl").unwrap_or(true);
            let resp = ctx.client.post(
                &format!("/api/proxy-hosts/{id}/ssl"),
                json!({ "force_ssl": force_ssl }),
            )?;
            if ctx.json {
                output::print_json(&resp);
            } else {
                kv_dynamic(&resp);
            }
            Ok(())
        }
        Some(("delete", sm)) => delete_cmd(ctx, spec.path, sub_id(sm), spec.singular, sm.get_flag("yes")),
        Some(("toggle", sm)) => {
            if spec.toggle {
                toggle_cmd(ctx, spec.path, sub_id(sm))
            } else {
                bail!("toggle is not supported for {}", spec.cmd)
            }
        }
        // Bare `ppm <resource>` (and explicit `list`) lists.
        _ => list_table(ctx, spec.path, spec.headers, spec.row),
    }
}

/// Create hook shared by the three host kinds: at least one domain.
fn require_domains(obj: &Value) -> Result<()> {
    match obj["domain_names"].as_array() {
        Some(a) if !a.is_empty() => Ok(()),
        _ => bail!("at least one --domain is required (or pass domain_names via --data)"),
    }
}

/* ---------- proxy-hosts ---------- */

fn proxy_row(v: &Value) -> Vec<String> {
    vec![
        output::s(&v["id"]),
        domains(v),
        format!(
            "{}://{}:{}",
            output::s(&v["forward_scheme"]),
            output::s(&v["forward_host"]),
            output::s(&v["forward_port"])
        ),
        output::s(&v["certificate_id"]),
        output::s(&v["ssl_forced"]),
        output::s(&v["enabled"]),
    ]
}

fn proxy_args() -> Vec<Arg> {
    let mut args = vec![
        a_append("domain", "domain", "DOMAIN", "Domain name (repeatable)"),
        a_str("scheme", "scheme", "SCHEME", "Forward scheme: http or https"),
        a_str("host", "host", "HOST", "Forward host (IP or hostname)"),
        a_u16("port", "port", "PORT", "Forward port"),
        a_i64("certificate-id", "certificate-id", "ID", "Certificate id"),
        a_i64("access-list-id", "access-list-id", "ID", "Access list id"),
    ];
    args.extend(a_bool_pair(
        "ssl-forced", "ssl-forced", "no-ssl-forced", "no-ssl-forced",
        "Force SSL (redirect HTTP to HTTPS)",
    ));
    args.extend(a_bool_pair(
        "http2", "http2", "no-http2", "no-http2", "HTTP/2 support",
    ));
    args.extend(a_bool_pair(
        "hsts", "hsts", "no-hsts", "no-hsts", "HSTS",
    ));
    args.extend(a_bool_pair(
        "block-exploits", "block-exploits", "no-block-exploits", "no-block-exploits",
        "Block common exploit patterns",
    ));
    args.extend(a_bool_pair(
        "websocket", "websocket", "no-websocket", "no-websocket",
        "WebSocket support",
    ));
    args.extend(a_bool_pair(
        "error-pages", "error-pages", "no-error-pages", "no-error-pages",
        "Branded error pages (default on)",
    ));
    args.extend(a_bool_pair(
        "ddos-protection", "ddos-protection", "no-ddos-protection", "no-ddos-protection",
        "Per-host DDoS protection (default on)",
    ));
    args.extend(a_bool_pair(
        "bot-protection", "bot-protection", "no-bot-protection", "no-bot-protection",
        "Bot challenge for datacenter/automation visitors",
    ));
    args.extend(a_bool_pair(
        "compression", "compression", "no-compression", "no-compression",
        "Compress upstream responses with Brotli/gzip (default on)",
    ));
    args.extend(a_bool_pair(
        "cache-headers", "cache-headers", "no-cache-headers", "no-cache-headers",
        "Inject immutable/no-cache headers when upstream sends none (default on)",
    ));
    args.extend(a_bool_pair(
        "exploit-block-strict", "exploit-block-strict",
        "no-exploit-block-strict", "no-exploit-block-strict",
        "Strict scanner block: *.php*/*.asp*/*.cgi*/wp-* probes get 403 (default off)",
    ));
    args.extend(a_bool_pair(
        "branding", "branding", "no-branding", "no-branding",
        "Per-host branding: static files from <data>/branding/<host-id>/ + HTML rewrite (default off)",
    ));
    args.push(a_str(
        "branding-title-from", "branding-title-from", "TEXT",
        "HTML title text to replace when branding is on",
    ));
    args.push(a_str(
        "branding-title-to", "branding-title-to", "TEXT",
        "Replacement HTML title text when branding is on",
    ));
    args.push(a_append(
        "upstream", "upstream", "HOST:PORT[:WEIGHT]",
        "Load-balancer upstream HOST:PORT[:WEIGHT][:drain] (repeatable; replaces single forward target)",
    ));
    args.push(
        Arg::new("lb-algorithm")
            .long("lb-algorithm")
            .value_name("ALGO")
            .value_parser(["round_robin", "least_connections", "weighted", "ip_hash", "ketama"])
            .help("Load-balancing algorithm"),
    );
    args.push(a_append(
        "geo-rule", "geo-rule", "CC[,CC]=HOST:PORT",
        "GeoIP routing rule, e.g. IR,DE=10.0.0.5:8080 (repeatable)",
    ));
    args.extend(a_bool_pair(
        "health-check", "health-check", "no-health-check", "no-health-check",
        "Active health checks for the upstream pool",
    ));
    args.push(a_str("health-path", "health-path", "PATH", "Health-check probe path (default /)"));
    args.push(
        Arg::new("health-interval")
            .long("health-interval")
            .value_name("SECONDS")
            .value_parser(clap::value_parser!(u64))
            .help("Health-check interval in seconds (5..600)"),
    );
    args.push(a_u16(
        "health-expected-status", "health-expected-status", "CODE",
        "Expected probe status (0 = any below 500)",
    ));
    for (name, help) in [
        ("health-timeout", "Probe timeout in seconds (1..60, default 3)"),
        ("health-healthy-threshold", "Consecutive probe successes to mark up (default 1)"),
        ("health-unhealthy-threshold", "Consecutive probe failures to mark down (default 2)"),
        ("lb-passive-max-fails", "Consecutive passive failures (connect/5xx/read timeout) before ejection (default 1)"),
    ] {
        args.push(
            Arg::new(name)
                .long(name)
                .value_name("N")
                .value_parser(clap::value_parser!(u64))
                .help(help),
        );
    }
    args.push(a_u16(
        "health-port", "health-port", "PORT",
        "Probe port override (0 = member port)",
    ));
    args.push(a_str(
        "health-expected-body", "health-expected-body", "TEXT",
        "Response body substring a probe must see",
    ));
    args.extend(a_bool_pair(
        "health-verify-tls", "health-verify-tls", "no-health-verify-tls", "no-health-verify-tls",
        "Verify the upstream TLS certificate on https health probes (default on)",
    ));
    args.extend(a_bool_pair(
        "lb-sticky-cookie", "lb-sticky-cookie", "no-lb-sticky-cookie", "no-lb-sticky-cookie",
        "Sticky sessions via the PPM_STICKY cookie (default off)",
    ));
    args.extend(a_bool_pair(
        "upstream-mtls", "upstream-mtls", "no-upstream-mtls", "no-upstream-mtls",
        "Upstream mTLS: present a client certificate to the https origin (default off)",
    ));
    args.push(a_i64(
        "upstream-client-cert-id", "upstream-client-cert-id", "ID",
        "Client certificate id for upstream mTLS",
    ));
    args.extend(a_bool_pair(
        "client-cert-verify", "client-cert-verify",
        "no-client-cert-verify", "no-client-cert-verify",
        "Require a CA-signed client certificate from TLS clients (default off)",
    ));
    args.push(a_i64(
        "client-cert-ca-id", "client-cert-ca-id", "ID",
        "CA certificate id for client certificate verification",
    ));
    args.push(
        Arg::new("max-request-body-bytes")
            .long("max-request-body-bytes")
            .value_name("BYTES")
            .value_parser(clap::value_parser!(u64))
            .help("Per-host request body cap in bytes (0 = unlimited, over-cap gets 413)"),
    );
    args.push(
        Arg::new("max-request-header-bytes")
            .long("max-request-header-bytes")
            .value_name("BYTES")
            .value_parser(clap::value_parser!(u64))
            .help("Per-host request header cap in bytes (0 = unlimited, over-cap gets 431)"),
    );
    args.push(
        Arg::new("ddos-rate")
            .long("ddos-rate")
            .value_name("PER_MINUTE")
            .value_parser(clap::value_parser!(u64))
            .help("Per-host DDoS rate override in requests/minute (0 = global)"),
    );
    args
}

/// Parse `host:port` (port last, so IPv6 hosts keep their colons
/// when bracketed or bare) for --upstream / --geo-rule values.
fn parse_host_port(raw: &str) -> Result<(String, u16)> {
    let (host, port) = raw
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("expected HOST:PORT, got '{raw}'"))?;
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        bail!("empty host in '{raw}'");
    }
    let port: u16 = port
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid port in '{raw}'"))?;
    Ok((host.to_string(), port))
}

fn proxy_apply(m: &ArgMatches, obj: &mut Value) -> Result<()> {
    let ds = get_many(m, "domain");
    if !ds.is_empty() {
        obj["domain_names"] = json!(ds);
    }
    set_str(m, obj, "scheme", "forward_scheme");
    set_str(m, obj, "host", "forward_host");
    set_u16(m, obj, "port", "forward_port");
    set_i64(m, obj, "certificate-id", "certificate_id");
    set_i64(m, obj, "access-list-id", "access_list_id");
    set_bool(m, obj, "ssl-forced", "no-ssl-forced", "ssl_forced");
    set_bool(m, obj, "http2", "no-http2", "http2_support");
    set_bool(m, obj, "hsts", "no-hsts", "hsts_enabled");
    set_bool(m, obj, "block-exploits", "no-block-exploits", "block_exploits");
    set_bool(m, obj, "websocket", "no-websocket", "websocket_support");
    set_bool(m, obj, "error-pages", "no-error-pages", "error_pages");
    set_bool(m, obj, "ddos-protection", "no-ddos-protection", "ddos_protection");
    set_bool(m, obj, "bot-protection", "no-bot-protection", "bot_protection");
    set_bool(m, obj, "compression", "no-compression", "compression_enabled");
    set_bool(m, obj, "cache-headers", "no-cache-headers", "cache_headers_enabled");
    set_bool(m, obj, "exploit-block-strict", "no-exploit-block-strict", "exploit_block_strict");
    set_bool(m, obj, "branding", "no-branding", "branding_enabled");
    set_str(m, obj, "branding-title-from", "branding_title_from");
    set_str(m, obj, "branding-title-to", "branding_title_to");
    let upstreams = get_many(m, "upstream");
    if !upstreams.is_empty() {
        let mut pool = Vec::new();
        for raw in &upstreams {
            // HOST:PORT[:WEIGHT][:drain] (weight only when the
            // segment parses and a port segment remains).
            let (raw, drain) = match raw.strip_suffix(":drain") {
                Some(r) => (r.to_string(), true),
                None => (raw.clone(), false),
            };
            let raw = &raw;
            let parts: Vec<&str> = raw.rsplitn(3, ':').collect();
            let (host_port, weight) = if parts.len() == 3 {
                match parts[0].trim().parse::<u64>() {
                    Ok(w) => (format!("{}:{}", parts[2], parts[1]), w),
                    Err(_) => (raw.clone(), 1),
                }
            } else {
                (raw.clone(), 1)
            };
            let (host, port) = parse_host_port(&host_port)?;
            pool.push(json!({ "host": host, "port": port, "weight": weight, "drain": drain }));
        }
        obj["upstreams"] = json!(pool);
    }
    set_str(m, obj, "lb-algorithm", "lb_algorithm");
    let geo = get_many(m, "geo-rule");
    if !geo.is_empty() {
        let mut rules = Vec::new();
        for raw in &geo {
            let (countries, target) = raw
                .split_once('=')
                .ok_or_else(|| anyhow::anyhow!("expected CC[,CC]=HOST:PORT, got '{raw}'"))?;
            let countries: Vec<String> = countries
                .split(',')
                .map(|c| c.trim().to_ascii_uppercase())
                .filter(|c| !c.is_empty())
                .collect();
            if countries.is_empty() || countries.iter().any(|c| c.len() != 2) {
                bail!("geo-rule countries must be ISO alpha-2 codes: '{raw}'");
            }
            let (host, port) = parse_host_port(target)?;
            rules.push(json!({ "countries": countries, "host": host, "port": port }));
        }
        obj["geo_rules"] = json!(rules);
    }
    // Health check is a nested object: merge over whatever the
    // stored document already has (update path) or defaults.
    let hc_touched = flag_bool(m, "health-check", "no-health-check").is_some()
        || get_str(m, "health-path").is_some()
        || m.get_one::<u64>("health-interval").is_some()
        || get_u16(m, "health-expected-status").is_some()
        || m.get_one::<u64>("health-timeout").is_some()
        || m.get_one::<u64>("health-healthy-threshold").is_some()
        || m.get_one::<u64>("health-unhealthy-threshold").is_some()
        || get_u16(m, "health-port").is_some()
        || get_str(m, "health-expected-body").is_some()
        || flag_bool(m, "health-verify-tls", "no-health-verify-tls").is_some();
    if hc_touched {
        if !obj["health_check"].is_object() {
            obj["health_check"] = json!({});
        }
        if let Some(v) = flag_bool(m, "health-check", "no-health-check") {
            obj["health_check"]["enabled"] = json!(v);
        }
        if let Some(v) = get_str(m, "health-path") {
            obj["health_check"]["path"] = json!(v);
        }
        if let Some(v) = m.get_one::<u64>("health-interval") {
            obj["health_check"]["interval_seconds"] = json!(v);
        }
        if let Some(v) = get_u16(m, "health-expected-status") {
            obj["health_check"]["expected_status"] = json!(v);
        }
        if let Some(v) = m.get_one::<u64>("health-timeout") {
            obj["health_check"]["timeout_seconds"] = json!(v);
        }
        if let Some(v) = m.get_one::<u64>("health-healthy-threshold") {
            obj["health_check"]["healthy_threshold"] = json!(v);
        }
        if let Some(v) = m.get_one::<u64>("health-unhealthy-threshold") {
            obj["health_check"]["unhealthy_threshold"] = json!(v);
        }
        if let Some(v) = get_u16(m, "health-port") {
            obj["health_check"]["port"] = json!(v);
        }
        if let Some(v) = get_str(m, "health-expected-body") {
            obj["health_check"]["expected_body"] = json!(v);
        }
        if let Some(v) = flag_bool(m, "health-verify-tls", "no-health-verify-tls") {
            obj["health_check"]["verify_tls"] = json!(v);
        }
    }
    set_bool(m, obj, "lb-sticky-cookie", "no-lb-sticky-cookie", "lb_sticky_cookie");
    if let Some(v) = m.get_one::<u64>("lb-passive-max-fails") {
        obj["lb_passive_max_fails"] = json!(v);
    }
    set_bool(m, obj, "upstream-mtls", "no-upstream-mtls", "upstream_mtls_enabled");
    set_i64(m, obj, "upstream-client-cert-id", "upstream_client_cert_id");
    set_bool(m, obj, "client-cert-verify", "no-client-cert-verify", "client_cert_verify_enabled");
    set_i64(m, obj, "client-cert-ca-id", "client_cert_ca_id");
    if let Some(v) = m.get_one::<u64>("max-request-body-bytes") {
        obj["max_request_body_bytes"] = json!(v);
    }
    if let Some(v) = m.get_one::<u64>("max-request-header-bytes") {
        obj["max_request_header_bytes"] = json!(v);
    }
    if let Some(v) = m.get_one::<u64>("ddos-rate") {
        obj["ddos_rate_per_minute"] = json!(v);
    }
    Ok(())
}

const PROXY_SPEC: Spec = Spec {
    cmd: "proxy-hosts",
    path: "/api/proxy-hosts",
    singular: "proxy host",
    about: "Proxy hosts (domain -> upstream forwarding)",
    headers: &["ID", "DOMAINS", "FORWARD", "CERT", "SSL FORCED", "ENABLED"],
    row: proxy_row,
    detail: &[
        "id", "domain_names", "forward_scheme", "forward_host", "forward_port",
        "certificate_id", "ssl_forced", "http2_support", "hsts_enabled",
        "block_exploits", "websocket_support", "access_list_id", "locations",
        "error_pages", "upstreams", "lb_algorithm", "health_check", "geo_rules",
        "lb_sticky_cookie", "lb_passive_max_fails",
        "ddos_protection", "ddos_rate_per_minute", "bot_protection",
        "compression_enabled", "cache_headers_enabled",
        "exploit_block_strict", "branding_enabled",
        "upstream_mtls_enabled", "upstream_client_cert_id",
        "client_cert_verify_enabled", "client_cert_ca_id",
        "max_request_body_bytes", "max_request_header_bytes",
        "branding_title_from", "branding_title_to",
        "pending_certificate_id", "pending_ssl_forced",
        "enabled", "created_at", "updated_at",
    ],
    field_args: proxy_args,
    apply: proxy_apply,
    partial_update: false,
    create_hook: Some(require_domains),
    toggle: true,
};

/* ---------- redirection-hosts ---------- */

fn redirection_row(v: &Value) -> Vec<String> {
    vec![
        output::s(&v["id"]),
        domains(v),
        format!(
            "{}://{}",
            output::s(&v["forward_scheme"]),
            output::s(&v["forward_domain"])
        ),
        output::s(&v["status_code"]),
        output::s(&v["preserve_path"]),
        output::s(&v["enabled"]),
    ]
}

fn redirection_args() -> Vec<Arg> {
    let mut args = vec![
        a_append("domain", "domain", "DOMAIN", "Domain name (repeatable)"),
        a_str("scheme", "scheme", "SCHEME", "Redirect scheme: http or https"),
        a_str("target", "target", "DOMAIN", "Target domain (forward_domain)"),
        a_u16("http-code", "http-code", "CODE", "HTTP status code: 301, 302, 307 or 308"),
        a_i64("certificate-id", "certificate-id", "ID", "Certificate id"),
    ];
    args.extend(a_bool_pair(
        "preserve-path", "preserve-path", "no-preserve-path", "no-preserve-path",
        "Preserve the request path on redirect",
    ));
    args.extend(a_bool_pair(
        "ssl-forced", "ssl-forced", "no-ssl-forced", "no-ssl-forced",
        "Force SSL (redirect HTTP to HTTPS)",
    ));
    args
}

fn redirection_apply(m: &ArgMatches, obj: &mut Value) -> Result<()> {
    let ds = get_many(m, "domain");
    if !ds.is_empty() {
        obj["domain_names"] = json!(ds);
    }
    set_str(m, obj, "scheme", "forward_scheme");
    set_str(m, obj, "target", "forward_domain");
    set_u16(m, obj, "http-code", "status_code");
    set_i64(m, obj, "certificate-id", "certificate_id");
    set_bool(m, obj, "preserve-path", "no-preserve-path", "preserve_path");
    set_bool(m, obj, "ssl-forced", "no-ssl-forced", "ssl_forced");
    Ok(())
}

const REDIRECTION_SPEC: Spec = Spec {
    cmd: "redirection-hosts",
    path: "/api/redirection-hosts",
    singular: "redirection host",
    about: "Redirection hosts (domain -> domain redirects)",
    headers: &["ID", "DOMAINS", "TARGET", "CODE", "PRESERVE PATH", "ENABLED"],
    row: redirection_row,
    detail: &[
        "id", "domain_names", "forward_scheme", "forward_domain", "status_code",
        "preserve_path", "certificate_id", "ssl_forced", "enabled",
        "created_at", "updated_at",
    ],
    field_args: redirection_args,
    apply: redirection_apply,
    partial_update: false,
    create_hook: Some(require_domains),
    toggle: true,
};

/* ---------- dead-hosts ---------- */

fn dead_row(v: &Value) -> Vec<String> {
    vec![
        output::s(&v["id"]),
        domains(v),
        output::s(&v["certificate_id"]),
        output::s(&v["ssl_forced"]),
        output::s(&v["enabled"]),
    ]
}

fn dead_args() -> Vec<Arg> {
    let mut args = vec![
        a_append("domain", "domain", "DOMAIN", "Domain name (repeatable)"),
        a_i64("certificate-id", "certificate-id", "ID", "Certificate id"),
    ];
    args.extend(a_bool_pair(
        "ssl-forced", "ssl-forced", "no-ssl-forced", "no-ssl-forced",
        "Force SSL (redirect HTTP to HTTPS)",
    ));
    args
}

fn dead_apply(m: &ArgMatches, obj: &mut Value) -> Result<()> {
    let ds = get_many(m, "domain");
    if !ds.is_empty() {
        obj["domain_names"] = json!(ds);
    }
    set_i64(m, obj, "certificate-id", "certificate_id");
    set_bool(m, obj, "ssl-forced", "no-ssl-forced", "ssl_forced");
    Ok(())
}

const DEAD_SPEC: Spec = Spec {
    cmd: "dead-hosts",
    path: "/api/dead-hosts",
    singular: "dead host",
    about: "Dead hosts (domains answered with 404)",
    headers: &["ID", "DOMAINS", "CERT", "SSL FORCED", "ENABLED"],
    row: dead_row,
    detail: &[
        "id", "domain_names", "certificate_id", "ssl_forced", "enabled",
        "created_at", "updated_at",
    ],
    field_args: dead_args,
    apply: dead_apply,
    partial_update: false,
    create_hook: Some(require_domains),
    toggle: true,
};

/* ---------- streams ---------- */

fn stream_row(v: &Value) -> Vec<String> {
    vec![
        output::s(&v["id"]),
        output::s(&v["incoming_port"]),
        output::s(&v["protocol"]),
        format!(
            "{}:{}",
            output::s(&v["forward_host"]),
            output::s(&v["forward_port"])
        ),
        output::s(&v["ssl_enabled"]),
        output::s(&v["enabled"]),
    ]
}

fn stream_args() -> Vec<Arg> {
    let mut args = vec![
        a_u16("listen-port", "listen-port", "PORT", "Incoming (listen) port"),
        a_str("protocol", "protocol", "PROTO", "Protocol: tcp (udp is refused by the data plane)"),
        a_str("host", "host", "HOST", "Forward host (IP or hostname)"),
        a_u16("port", "port", "PORT", "Forward port"),
        a_i64("certificate-id", "certificate-id", "ID", "Certificate id (TLS termination)"),
    ];
    args.extend(a_bool_pair(
        "ssl", "ssl", "no-ssl", "no-ssl", "Terminate TLS on the incoming port",
    ));
    args
}

fn stream_apply(m: &ArgMatches, obj: &mut Value) -> Result<()> {
    set_u16(m, obj, "listen-port", "incoming_port");
    set_str(m, obj, "protocol", "protocol");
    set_str(m, obj, "host", "forward_host");
    set_u16(m, obj, "port", "forward_port");
    set_i64(m, obj, "certificate-id", "certificate_id");
    set_bool(m, obj, "ssl", "no-ssl", "ssl_enabled");
    Ok(())
}

fn require_stream_target(obj: &Value) -> Result<()> {
    if obj["incoming_port"].as_u64().unwrap_or(0) == 0
        || obj["forward_host"].as_str().unwrap_or("").is_empty()
        || obj["forward_port"].as_u64().unwrap_or(0) == 0
    {
        bail!("--listen-port, --host and --port are required (or pass them via --data)");
    }
    Ok(())
}

const STREAM_SPEC: Spec = Spec {
    cmd: "streams",
    path: "/api/streams",
    singular: "stream",
    about: "Streams (TCP port forwarding)",
    headers: &["ID", "LISTEN", "PROTOCOL", "FORWARD", "SSL", "ENABLED"],
    row: stream_row,
    detail: &[
        "id", "incoming_port", "protocol", "forward_host", "forward_port",
        "certificate_id", "ssl_enabled", "enabled", "created_at", "updated_at",
    ],
    field_args: stream_args,
    apply: stream_apply,
    partial_update: false,
    create_hook: Some(require_stream_target),
    toggle: true,
};

/* ---------- access-lists ---------- */

fn access_row(v: &Value) -> Vec<String> {
    vec![
        output::s(&v["id"]),
        output::s(&v["name"]),
        output::s(&v["satisfy_any"]),
        output::s(&v["pass_auth"]),
        arr_len(v, "clients"),
        arr_len(v, "auth_items"),
    ]
}

fn access_args() -> Vec<Arg> {
    let mut args = vec![a_str(
        "name",
        "name",
        "NAME",
        "List name (clients / auth items are managed via --data)",
    )];
    args.extend(a_bool_pair(
        "satisfy-any", "satisfy-any", "no-satisfy-any", "no-satisfy-any",
        "Satisfy any: one matching rule is enough",
    ));
    args.extend(a_bool_pair(
        "pass-auth", "pass-auth", "no-pass-auth", "no-pass-auth",
        "Pass the Authorization header to the upstream",
    ));
    args
}

fn access_apply(m: &ArgMatches, obj: &mut Value) -> Result<()> {
    set_str(m, obj, "name", "name");
    set_bool(m, obj, "satisfy-any", "no-satisfy-any", "satisfy_any");
    set_bool(m, obj, "pass-auth", "no-pass-auth", "pass_auth");
    Ok(())
}

fn require_name(obj: &Value) -> Result<()> {
    if obj["name"].as_str().unwrap_or("").trim().is_empty() {
        bail!("--name is required (or pass name via --data)");
    }
    Ok(())
}

const ACCESS_SPEC: Spec = Spec {
    cmd: "access-lists",
    path: "/api/access-lists",
    singular: "access list",
    about: "Access lists (IP allow/deny + basic auth)",
    headers: &["ID", "NAME", "SATISFY ANY", "PASS AUTH", "CLIENTS", "AUTH USERS"],
    row: access_row,
    detail: &[
        "id", "name", "satisfy_any", "pass_auth", "clients", "auth_items",
        "created_at", "updated_at",
    ],
    field_args: access_args,
    apply: access_apply,
    partial_update: false,
    create_hook: Some(require_name),
    toggle: false,
};

/* ---------- users ---------- */

fn user_row(v: &Value) -> Vec<String> {
    vec![
        output::s(&v["id"]),
        output::s(&v["email"]),
        output::s(&v["name"]),
        detail_value("roles", &v["roles"]),
        output::s(&v["enabled"]),
        output::s(&v["totp_enabled"]),
    ]
}

fn user_args() -> Vec<Arg> {
    vec![
        a_str("name", "name", "NAME", "Display name"),
        a_str("email", "email", "EMAIL", "Login email"),
        a_str(
            "password",
            "password",
            "PASSWORD",
            "Password (create: required; update: set a new one)",
        ),
        a_append(
            "roles",
            "roles",
            "ROLE",
            "Role: admin, user or viewer (repeatable or comma-separated)",
        ),
    ]
}

fn user_apply(m: &ArgMatches, obj: &mut Value) -> Result<()> {
    set_str(m, obj, "name", "name");
    set_str(m, obj, "email", "email");
    set_str(m, obj, "password", "password");
    let raw = get_many(m, "roles");
    if !raw.is_empty() {
        let roles: Vec<String> = raw
            .iter()
            .flat_map(|r| r.split(','))
            .map(|r| r.trim().to_string())
            .filter(|r| !r.is_empty())
            .collect();
        if !roles.is_empty() {
            obj["roles"] = json!(roles);
        }
    }
    Ok(())
}

fn require_user_create(obj: &Value) -> Result<()> {
    // Mirrors user_create_h in server/src/api.rs: email and password
    // are validated server-side; roles default to ["user"] there.
    if obj["email"].as_str().unwrap_or("").is_empty()
        || obj["password"].as_str().unwrap_or("").is_empty()
    {
        bail!("--email and --password are required to create a user");
    }
    Ok(())
}

const USER_SPEC: Spec = Spec {
    cmd: "users",
    path: "/api/users",
    singular: "user",
    about: "Panel users (admin only)",
    headers: &["ID", "EMAIL", "NAME", "ROLES", "ENABLED", "2FA"],
    row: user_row,
    detail: &[
        "id", "email", "name", "roles", "enabled", "totp_enabled",
        "created_at", "updated_at",
    ],
    field_args: user_args,
    apply: user_apply,
    partial_update: true,
    create_hook: Some(require_user_create),
    toggle: true,
};

/* ================= certificates ================= */

const CERT_PATH: &str = "/api/certificates";
const CERT_DETAIL: &[&str] = &[
    "id", "domain_names", "provider", "expires_at", "auto_renew", "enabled",
    "created_at", "updated_at",
];

fn cert_row(v: &Value) -> Vec<String> {
    vec![
        output::s(&v["id"]),
        domains(v),
        output::s(&v["provider"]),
        output::s(&v["expires_at"]),
        output::s(&v["auto_renew"]),
        output::s(&v["enabled"]),
    ]
}

fn cert_args() -> Vec<Arg> {
    let mut args = vec![
        a_append("domain", "domain", "DOMAIN", "Domain name (repeatable)"),
        a_str(
            "provider",
            "provider",
            "PROVIDER",
            "letsencrypt or custom (default: custom when --cert-file is given, else letsencrypt)",
        ),
        a_str("cert-file", "cert-file", "FILE", "PEM certificate file (custom provider)"),
        a_str("key-file", "key-file", "FILE", "PEM private key file (custom provider)"),
    ];
    args.extend(a_bool_pair(
        "auto-renew", "auto-renew", "no-auto-renew", "no-auto-renew",
        "Auto-renew (letsencrypt)",
    ));
    args
}

fn cert_apply(m: &ArgMatches, obj: &mut Value) -> Result<()> {
    let ds = get_many(m, "domain");
    if !ds.is_empty() {
        obj["domain_names"] = json!(ds);
    }
    if let Some(p) = get_str(m, "provider") {
        obj["provider"] = json!(p);
    }
    if let Some(f) = get_str(m, "cert-file") {
        let pem = std::fs::read_to_string(f)
            .with_context(|| format!("cannot read certificate file {f}"))?;
        obj["cert_pem"] = json!(pem);
    }
    if let Some(f) = get_str(m, "key-file") {
        let pem = std::fs::read_to_string(f)
            .with_context(|| format!("cannot read key file {f}"))?;
        obj["key_pem"] = json!(pem);
    }
    set_bool(m, obj, "auto-renew", "no-auto-renew", "auto_renew");
    Ok(())
}

fn cert_cmd() -> Command {
    let mut create = Command::new("create").about("Create a certificate");
    for a in cert_args() {
        create = create.arg(a);
    }
    let mut update = Command::new("update")
        .about("Update a certificate (omitted PEM files keep the stored ones)")
        .arg(id_arg());
    for a in cert_args() {
        update = update.arg(a);
    }
    let action = |name: &'static str, about: &'static str| {
        Command::new(name).about(about).arg(id_arg())
    };
    Command::new("certificates")
        .about("Certificates (Let's Encrypt and custom uploads)")
        .subcommand(Command::new("list").about("List all certificates"))
        .subcommand(Command::new("get").about("Show one certificate").arg(id_arg()))
        .subcommand(create.arg(data_arg()))
        .subcommand(update.arg(data_arg()))
        .subcommand(
            Command::new("delete")
                .about("Delete a certificate")
                .arg(id_arg())
                .arg(crate::core::yes_arg()),
        )
        .subcommand(action("renew", "Queue an ACME renewal (letsencrypt only)"))
        .subcommand(action("validate", "Inspect the stored certificate file"))
        .subcommand(action("test-http", "Probe every domain of the certificate over plain HTTP"))
        .subcommand(action("acme", "Show the latest ACME request and queue status"))
        .subcommand(
            Command::new("download")
                .about("Download certificate + private key (admin only)")
                .arg(id_arg())
                .arg(
                    Arg::new("out")
                        .long("out")
                        .value_name("FILE")
                        .help("Write the certificate to FILE and the key to FILE.key (default: print to stdout)"),
                )
                .arg(
                    Arg::new("force")
                        .long("force")
                        .action(ArgAction::SetTrue)
                        .help("Overwrite FILE / FILE.key if they already exist"),
                ),
        )
}

fn cert_create(ctx: &Ctx, sm: &ArgMatches) -> Result<()> {
    let mut obj = json!({});
    cert_apply(sm, &mut obj)?;
    apply_data(sm, &mut obj)?;
    if obj.get("provider").is_none() {
        // Mirror the panel default: an upload is a custom certificate,
        // anything else goes through ACME.
        obj["provider"] = if obj.get("cert_pem").is_some() {
            json!("custom")
        } else {
            json!("letsencrypt")
        };
    }
    require_domains(&obj)?;
    if obj["provider"].as_str() == Some("custom")
        && (obj["cert_pem"].as_str().unwrap_or("").is_empty()
            || obj["key_pem"].as_str().unwrap_or("").is_empty())
    {
        bail!("custom certificates require --cert-file and --key-file");
    }
    let resp = ctx.client.post(CERT_PATH, obj)?;
    print_entity(ctx, &resp, CERT_DETAIL);
    Ok(())
}

fn cert_update(ctx: &Ctx, sm: &ArgMatches) -> Result<()> {
    let id = sub_id(sm);
    // Full-replace PUT, same GET-merge round-trip as the other
    // resources; write_cert_files on the server keeps the stored PEM
    // files when the update carries none.
    let mut obj = ctx.client.get(&format!("{CERT_PATH}/{id}"))?;
    cert_apply(sm, &mut obj)?;
    apply_data(sm, &mut obj)?;
    let resp = ctx.client.put(&format!("{CERT_PATH}/{id}"), obj)?;
    print_entity(ctx, &resp, CERT_DETAIL);
    Ok(())
}

fn cert_action(ctx: &Ctx, sm: &ArgMatches, action: &str) -> Result<()> {
    let id = sub_id(sm);
    let resp = ctx
        .client
        .post(&format!("{CERT_PATH}/{id}/{action}"), json!({}))?;
    if ctx.json {
        output::print_json(&resp);
    } else if action == "renew" {
        detail(&resp, &["id", "status", "acme_request_id", "detail"]);
    } else {
        kv_dynamic(&resp);
    }
    Ok(())
}

/// Write a downloaded certificate/key file. Without `force` the file
/// must not already exist (`create_new`), so a download can never
/// silently clobber an existing key; the private key is always
/// written mode 0600 (and tightened to 0600 when force-overwriting).
fn write_download_file(path: &str, contents: &str, private: bool, force: bool) -> Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true);
    if force {
        opts.create(true).truncate(true);
    } else {
        opts.create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(if private { 0o600 } else { 0o644 });
    }
    let mut f = opts.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            anyhow::anyhow!("{path} already exists; pass --force to overwrite it")
        } else {
            anyhow::Error::new(e).context(format!("cannot write {path}"))
        }
    })?;
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("cannot restrict permissions on {path}"))?;
    }
    f.write_all(contents.as_bytes())
        .with_context(|| format!("cannot write {path}"))?;
    Ok(())
}

fn cert_download(ctx: &Ctx, sm: &ArgMatches) -> Result<()> {
    let id = sub_id(sm);
    let force = sm.get_flag("force");
    // Refuse to clobber before even fetching the key material.
    if let Some(out) = get_str(sm, "out") {
        if !force {
            for candidate in [out.clone(), format!("{out}.key")] {
                if std::path::Path::new(&candidate).exists() {
                    bail!("{candidate} already exists; pass --force to overwrite it");
                }
            }
        }
    }
    let resp = ctx.client.get(&format!("{CERT_PATH}/{id}/download"))?;
    let cert = resp["certificate"].as_str().unwrap_or("");
    let key = resp["certificate_key"].as_str();
    match get_str(sm, "out") {
        Some(out) => {
            write_download_file(out, cert, false, force)?;
            let key_file = match key {
                Some(k) if !k.is_empty() => {
                    let kf = format!("{out}.key");
                    write_download_file(&kf, k, true, force)?;
                    Some(kf)
                }
                _ => None,
            };
            if ctx.json {
                output::print_json(&json!({
                    "certificate_file": out,
                    "key_file": key_file,
                }));
            } else {
                println!("certificate written to {out}");
                match &key_file {
                    Some(kf) => println!("private key written to {kf}"),
                    None => println!("no private key stored for this certificate"),
                }
            }
        }
        None => {
            if ctx.json {
                output::print_json(&resp);
            } else {
                print!("{cert}");
                if !cert.ends_with('\n') {
                    println!();
                }
                if let Some(k) = key {
                    if !k.is_empty() {
                        print!("{k}");
                        if !k.ends_with('\n') {
                            println!();
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn cert_dispatch(ctx: &Ctx, m: &ArgMatches) -> Result<()> {
    match m.subcommand() {
        Some(("get", sm)) => get_detail(ctx, CERT_PATH, sub_id(sm), CERT_DETAIL),
        Some(("create", sm)) => cert_create(ctx, sm),
        Some(("update", sm)) => cert_update(ctx, sm),
        Some(("delete", sm)) => delete_cmd(ctx, CERT_PATH, sub_id(sm), "certificate", sm.get_flag("yes")),
        Some(("toggle", _)) => bail!("toggle is not supported for certificates"),
        Some(("renew", sm)) => cert_action(ctx, sm, "renew"),
        Some(("validate", sm)) => cert_action(ctx, sm, "validate"),
        Some(("test-http", sm)) => cert_action(ctx, sm, "test-http"),
        Some(("acme", sm)) => {
            let id = sub_id(sm);
            let resp = ctx.client.get(&format!("{CERT_PATH}/{id}/acme"))?;
            if ctx.json {
                output::print_json(&resp);
            } else {
                kv_dynamic(&resp);
            }
            Ok(())
        }
        Some(("download", sm)) => cert_download(ctx, sm),
        _ => list_table(
            ctx,
            CERT_PATH,
            &["ID", "DOMAINS", "PROVIDER", "EXPIRES", "AUTO-RENEW", "ENABLED"],
            cert_row,
        ),
    }
}

/* ================= audit log ================= */

/// The panel paginates the audit view client-side too: the API takes
/// only `limit` (newest first), so a page is a slice of a wide fetch.
const AUDIT_PAGE_SIZE: i64 = 25;

fn audit_cmd() -> Command {
    Command::new("audit-log")
        .about("Audit log (who changed what)")
        .subcommand(
            Command::new("list")
                .about("List audit entries, newest first")
                .arg(
                    Arg::new("page")
                        .long("page")
                        .value_name("N")
                        .value_parser(clap::value_parser!(u64))
                        .help("Page number (25 entries per page, default 1)"),
                )
                .arg(
                    Arg::new("limit")
                        .long("limit")
                        .value_name("N")
                        .value_parser(clap::value_parser!(u64))
                        .help("Fetch at most N entries and show them all (overrides --page)"),
                ),
        )
}

fn audit_list(ctx: &Ctx, sm: Option<&ArgMatches>) -> Result<()> {
    // `sm` is None for a bare `ppm audit-log`, whose matches carry no
    // page/limit args at all — read them only when present.
    let limit_arg = sm.and_then(|m| m.get_one::<u64>("limit").copied());
    let page = sm
        .and_then(|m| m.get_one::<u64>("page").copied())
        .unwrap_or(1)
        .max(1) as i64;
    let fetch = match limit_arg {
        Some(n) => (n as i64).clamp(1, 900),
        None => (page * AUDIT_PAGE_SIZE).clamp(1, 900),
    };
    let resp = ctx.client.get(&format!("/api/audit-log?limit={fetch}"))?;
    if ctx.json {
        output::print_json(&resp);
        return Ok(());
    }
    let items = resp.as_array().cloned().unwrap_or_default();
    let page_items: Vec<&Value> = match limit_arg {
        Some(_) => items.iter().collect(),
        None => items
            .iter()
            .skip(((page - 1) * AUDIT_PAGE_SIZE) as usize)
            .take(AUDIT_PAGE_SIZE as usize)
            .collect(),
    };
    let rows: Vec<Vec<String>> = page_items
        .iter()
        .map(|e| {
            vec![
                e["created_at"]
                    .as_i64()
                    .map(output::fmt_ts)
                    .unwrap_or_else(|| output::s(&e["created_at"])),
                output::s(&e["user_id"]),
                output::s(&e["action"]),
                output::s(&e["resource"]),
                output::s(&e["resource_id"]),
            ]
        })
        .collect();
    output::table(&["TIME", "USER", "ACTION", "RESOURCE", "ID"], rows);
    if limit_arg.is_none() {
        println!("page {page} · {} entries fetched", items.len());
    }
    Ok(())
}

/* ================= logs ================= */

fn logs_cmd() -> Command {
    Command::new("logs")
        .about("Request log monitor and data-plane text logs")
        .subcommand(
            Command::new("requests")
                .about("Search the request log")
                .arg(
                    Arg::new("page")
                        .long("page")
                        .value_name("N")
                        .value_parser(clap::value_parser!(u64))
                        .help("Page number (default 1)"),
                )
                .arg(
                    Arg::new("page-size")
                        .long("page-size")
                        .value_name("N")
                        .value_parser(clap::value_parser!(u64))
                        .help("Entries per page (default 20, max 200)"),
                )
                .arg(a_str("host", "host", "HOST", "Exact host filter"))
                .arg(a_str(
                    "status",
                    "status",
                    "STATUS",
                    "Status filter: exact code (200) or class (2xx, 4xx, 5xx)",
                ))
                .arg(a_str("method", "method", "METHOD", "HTTP method filter"))
                .arg(a_str("q", "q", "TEXT", "Free text matched against path and host")),
        )
        .subcommand(Command::new("stats").about("Request log totals"))
        .subcommand(
            Command::new("text")
                .about("Tail the data-plane access log")
                .arg(a_str(
                    "source",
                    "source",
                    "SOURCE",
                    "global (default) or a proxy host id",
                ))
                .arg(
                    Arg::new("limit")
                        .long("limit")
                        .value_name("N")
                        .value_parser(clap::value_parser!(u64))
                        .help("Number of lines (default 300, max 1000)"),
                ),
        )
}

fn logs_requests(ctx: &Ctx, sm: &ArgMatches) -> Result<()> {
    let mut params: Vec<String> = Vec::new();
    let page = sm.get_one::<u64>("page").copied().unwrap_or(1).max(1);
    params.push(format!("page={page}"));
    if let Some(n) = sm.get_one::<u64>("page-size") {
        params.push(format!("page_size={n}"));
    }
    for (arg, key) in [
        ("host", "host"),
        ("status", "status"),
        ("method", "method"),
        ("q", "q"),
    ] {
        if let Some(v) = get_str(sm, arg) {
            params.push(format!("{key}={}", enc(v)));
        }
    }
    let resp = ctx
        .client
        .get(&format!("/api/request-logs?{}", params.join("&")))?;
    if ctx.json {
        output::print_json(&resp);
        return Ok(());
    }
    let items = resp["items"].as_array().cloned().unwrap_or_default();
    let rows: Vec<Vec<String>> = items
        .iter()
        .map(|r| {
            vec![
                r["created_at"]
                    .as_i64()
                    .map(output::fmt_ts)
                    .unwrap_or_else(|| output::s(&r["created_at"])),
                output::s(&r["method"]),
                output::s(&r["host"]),
                output::s(&r["path"]),
                output::s(&r["status"]),
                format!("{} ms", output::s(&r["latency_ms"])),
                output::bytes(r["response_bytes"].as_u64().unwrap_or(0)),
                output::s(&r["client_ip"]),
                output::s(&r["upstream"]),
            ]
        })
        .collect();
    output::table(
        &[
            "TIME", "METHOD", "HOST", "PATH", "STATUS", "LATENCY", "SIZE",
            "CLIENT", "UPSTREAM",
        ],
        rows,
    );
    let total = resp["total"].as_i64().unwrap_or(0);
    let size = resp["page_size"].as_i64().unwrap_or(20).max(1);
    let pages = (total + size - 1) / size;
    println!("page {} of {} · {} requests", resp["page"], pages, total);
    Ok(())
}

fn logs_stats(ctx: &Ctx) -> Result<()> {
    let resp = ctx.client.get("/api/request-logs/stats")?;
    if ctx.json {
        output::print_json(&resp);
        return Ok(());
    }
    output::kv(vec![
        ("total", output::s(&resp["total"])),
        ("today", output::s(&resp["today"])),
        ("2xx", output::s(&resp["s2xx"])),
        ("3xx", output::s(&resp["s3xx"])),
        ("4xx", output::s(&resp["s4xx"])),
        ("5xx", output::s(&resp["s5xx"])),
        (
            "avg latency",
            format!("{} ms", output::f1(output::f(&resp["avg_latency_ms"]))),
        ),
    ]);
    Ok(())
}

fn logs_text(ctx: &Ctx, sm: &ArgMatches) -> Result<()> {
    let source = get_str(sm, "source").map(|s| s.as_str()).unwrap_or("global");
    let limit = sm.get_one::<u64>("limit").copied().unwrap_or(300);
    let resp = ctx.client.get(&format!(
        "/api/logs?source={}&limit={limit}",
        enc(source)
    ))?;
    if ctx.json {
        output::print_json(&resp);
        return Ok(());
    }
    if let Some(lines) = resp["lines"].as_array() {
        for line in lines {
            println!("{}", output::s(line));
        }
    }
    Ok(())
}

fn logs_dispatch(ctx: &Ctx, m: &ArgMatches) -> Result<()> {
    match m.subcommand() {
        Some(("requests", sm)) => logs_requests(ctx, sm),
        Some(("stats", _)) => logs_stats(ctx),
        Some(("text", sm)) => logs_text(ctx, sm),
        _ => bail!("usage: ppm logs <requests|stats|text>"),
    }
}

/* ================= registration / dispatch ================= */

pub fn register(app: Command) -> Command {
    app.subcommand(
        resource_cmd(&PROXY_SPEC).subcommand(
            Command::new("ssl")
                .about("One-click SSL: request a Let's Encrypt certificate for this host (attaches after successful issuance)")
                .arg(id_arg())
                .args(a_bool_pair(
                    "force-ssl", "force-ssl", "no-force-ssl", "no-force-ssl",
                    "Force SSL once the certificate is active (default)",
                )),
        ),
    )
        .subcommand(resource_cmd(&REDIRECTION_SPEC))
        .subcommand(resource_cmd(&DEAD_SPEC))
        .subcommand(resource_cmd(&STREAM_SPEC))
        .subcommand(cert_cmd())
        .subcommand(resource_cmd(&ACCESS_SPEC))
        .subcommand(resource_cmd(&USER_SPEC))
        .subcommand(audit_cmd())
        .subcommand(logs_cmd())
}

pub fn dispatch(ctx: &Ctx, name: &str, m: &ArgMatches) -> Option<Result<()>> {
    match name {
        "proxy-hosts" => Some(spec_dispatch(ctx, &PROXY_SPEC, m)),
        "redirection-hosts" => Some(spec_dispatch(ctx, &REDIRECTION_SPEC, m)),
        "dead-hosts" => Some(spec_dispatch(ctx, &DEAD_SPEC, m)),
        "streams" => Some(spec_dispatch(ctx, &STREAM_SPEC, m)),
        "certificates" => Some(cert_dispatch(ctx, m)),
        "access-lists" => Some(spec_dispatch(ctx, &ACCESS_SPEC, m)),
        "users" => Some(spec_dispatch(ctx, &USER_SPEC, m)),
        "audit-log" => Some(match m.subcommand() {
            Some(("list", sm)) => audit_list(ctx, Some(sm)),
            _ => audit_list(ctx, None),
        }),
        "logs" => Some(logs_dispatch(ctx, m)),
        _ => None,
    }
}

#[cfg(test)]
mod download_tests {
    use super::write_download_file;

    #[test]
    fn key_file_is_0600_and_refuses_overwrite_without_force() {
        let dir = std::env::temp_dir().join(format!("ppm-dl-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("cert.pem.key");
        let key = key.to_str().unwrap();
        write_download_file(key, "KEY1", true, false).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(key).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // Second write without --force must refuse and keep the old key.
        assert!(write_download_file(key, "KEY2", true, false).is_err());
        assert_eq!(std::fs::read_to_string(key).unwrap(), "KEY1");
        write_download_file(key, "KEY2", true, true).unwrap();
        assert_eq!(std::fs::read_to_string(key).unwrap(), "KEY2");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(key).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}
