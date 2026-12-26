//! `ppm cloudflare ...` — manage the Cloudflare account connected to the
//! panel: connection (API token), zones, DNS records, zone settings and
//! cache (purge + tiered cache / cache reserve).
//!
//! Everything goes through the panel's admin API under /api/cloudflare;
//! the CLI never talks to api.cloudflare.com directly.

use crate::{Ctx, output};
use anyhow::{Result, bail};
use clap::{Arg, ArgAction, Command};
use serde_json::{Value, json};

const STATUS_PATH: &str = "/api/cloudflare/status";
const TOKEN_PATH: &str = "/api/cloudflare/token";
const ZONES_PATH: &str = "/api/cloudflare/zones";

/* ================= registration ================= */

fn zone_arg() -> Arg {
    Arg::new("zone")
        .long("zone")
        .value_name("ZONE_ID")
        .help("Cloudflare zone id (or set PPM_CF_ZONE)")
}

fn record_flags() -> Vec<Arg> {
    vec![
        Arg::new("type")
            .long("type")
            .value_name("TYPE")
            .help("Record type: A, AAAA, CNAME, MX, TXT, SRV, CAA, NS, PTR"),
        Arg::new("name")
            .long("name")
            .value_name("NAME")
            .help("Record name (e.g. www.example.com or @)"),
        Arg::new("content")
            .long("content")
            .value_name("CONTENT")
            .help("Record content (IP, target host, text, ...)"),
        Arg::new("ttl")
            .long("ttl")
            .value_name("SECONDS")
            .value_parser(clap::value_parser!(u64))
            .help("TTL in seconds (1 = automatic)"),
        Arg::new("proxied")
            .long("proxied")
            .action(ArgAction::SetTrue)
            .help("Proxy through Cloudflare (orange cloud)"),
        Arg::new("no-proxied")
            .long("no-proxied")
            .action(ArgAction::SetTrue)
            .conflicts_with("proxied")
            .help("Disable Cloudflare proxying for this record"),
        Arg::new("priority")
            .long("priority")
            .value_name("N")
            .value_parser(clap::value_parser!(u64))
            .help("Priority (MX / SRV records)"),
    ]
}

pub fn register(app: Command) -> Command {
    let dns = Command::new("dns")
        .about("Manage DNS records of a zone")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            Command::new("list")
                .about("List DNS records")
                .arg(zone_arg()),
        )
        .subcommand(
            Command::new("create")
                .about("Create a DNS record")
                .arg(zone_arg())
                .args(record_flags()),
        )
        .subcommand(
            Command::new("update")
                .about("Update a DNS record (only the given fields change)")
                .arg(zone_arg())
                .arg(Arg::new("id").value_name("RECORD_ID").required(true))
                .args(record_flags()),
        )
        .subcommand(
            Command::new("delete")
                .about("Delete a DNS record")
                .arg(zone_arg())
                .arg(Arg::new("id").value_name("RECORD_ID").required(true))
                .arg(crate::core::yes_arg()),
        );

    let settings = Command::new("settings")
        .about("Read and change zone settings")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            Command::new("get")
                .about("Show all zone settings")
                .arg(zone_arg()),
        )
        .subcommand(
            Command::new("set")
                .about("Change one zone setting (true/false -> bool, integer -> number, else string)")
                .arg(zone_arg())
                .arg(Arg::new("key").value_name("KEY").required(true))
                .arg(Arg::new("value").value_name("VALUE").required(true)),
        );

    let cache = Command::new("cache")
        .about("Tiered Cache and Cache Reserve settings")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            Command::new("get")
                .about("Show cache feature settings")
                .arg(zone_arg()),
        )
        .subcommand(
            Command::new("set")
                .about("Change cache feature settings")
                .arg(zone_arg())
                .arg(
                    Arg::new("tiered")
                        .long("tiered")
                        .value_name("on|off")
                        .value_parser(["on", "off"])
                        .help("Tiered Cache"),
                )
                .arg(
                    Arg::new("reserve")
                        .long("reserve")
                        .value_name("on|off")
                        .value_parser(["on", "off"])
                        .help("Cache Reserve"),
                ),
        );

    let origin_certs = Command::new("origin-certificates")
        .alias("origin-certs")
        .about("Cloudflare Origin CA certificates (valid only behind the Cloudflare proxy)")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(
            Command::new("list")
                .about("List Origin CA certificates for a zone")
                .arg(zone_arg()),
        )
        .subcommand(
            Command::new("create")
                .about("Create an Origin CA certificate (keypair + CSR generated by the panel)")
                .arg(zone_arg())
                .arg(
                    Arg::new("hostname")
                        .long("hostname")
                        .value_name("HOSTNAME")
                        .action(ArgAction::Append)
                        .required(true)
                        .help("Hostname to cover (repeatable)"),
                )
                .arg(
                    Arg::new("validity-days")
                        .long("validity-days")
                        .value_name("DAYS")
                        .value_parser(clap::value_parser!(i64))
                        .help("Validity: 7, 30, 90, 365, 730, 1095 or 5475 (default 5475)"),
                )
                .arg(
                    Arg::new("key-type")
                        .long("key-type")
                        .value_name("rsa|ecc")
                        .value_parser(["rsa", "ecc"])
                        .default_value("rsa")
                        .help("Key type"),
                )
                .arg(
                    Arg::new("install")
                        .long("install")
                        .action(ArgAction::SetTrue)
                        .help("Install into the panel as a custom certificate (otherwise cert+key print once)"),
                ),
        )
        .subcommand(
            Command::new("revoke")
                .about("Revoke an Origin CA certificate")
                .arg(Arg::new("id").value_name("CERT_ID").required(true))
                .arg(crate::core::yes_arg()),
        );

    app.subcommand(
        Command::new("cloudflare")
            .about("Manage the connected Cloudflare account (zones, DNS, settings, cache)")
            .subcommand_required(true)
            .arg_required_else_help(true)
            .subcommand(Command::new("status").about("Show Cloudflare connection status"))
            .subcommand(
                Command::new("connect")
                    .about("Connect a Cloudflare API token (verified live before it is stored)")
                    .arg(
                        Arg::new("token")
                            .long("token")
                            .value_name("TOKEN")
                            .help("API token (prompted for when omitted)"),
                    ),
            )
            .subcommand(
                Command::new("disconnect")
                    .about("Remove the stored Cloudflare API token")
                    .arg(crate::core::yes_arg()),
            )
            .subcommand(Command::new("zones").about("List zones on the connected account"))
            .subcommand(dns)
            .subcommand(settings)
            .subcommand(
                Command::new("purge")
                    .about("Purge the zone cache (everything, or specific URLs)")
                    .arg(zone_arg())
                    .arg(
                        Arg::new("all")
                            .long("all")
                            .action(ArgAction::SetTrue)
                            .conflicts_with("url")
                            .help("Purge everything"),
                    )
                    .arg(
                        Arg::new("url")
                            .long("url")
                            .value_name("URL")
                            .action(ArgAction::Append)
                            .help("URL to purge (repeatable)"),
                    ),
            )
            .subcommand(cache)
            .subcommand(origin_certs),
    )
}

/* ================= helpers ================= */

fn zone(m: &clap::ArgMatches) -> Result<String> {
    let raw = if let Some(z) = m.get_one::<String>("zone") {
        z.clone()
    } else if let Ok(z) = std::env::var("PPM_CF_ZONE") {
        if z.trim().is_empty() {
            bail!("--zone is required (or set PPM_CF_ZONE)");
        }
        z
    } else {
        bail!("--zone is required (or set PPM_CF_ZONE)");
    };
    crate::client::cf_segment("zone id", &raw)
}

/// Validate/encode a positional Cloudflare id (record / certificate)
/// or setting key before it is spliced into an API path.
fn segment(kind: &str, raw: &str) -> Result<String> {
    crate::client::cf_segment(kind, raw)
}

fn field(v: &Value, key: &str) -> String {
    match v.get(key) {
        None | Some(Value::Null) => "-".to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => n.to_string(),
        Some(other) => other.to_string(),
    }
}

fn render_status(ctx: &Ctx, v: &Value) -> Result<()> {
    if ctx.json {
        output::print_json(v);
        return Ok(());
    }
    output::kv(vec![
        ("connected".to_string(), field(v, "connected")),
        ("token_masked".to_string(), field(v, "token_masked")),
        ("account_email".to_string(), field(v, "account_email")),
    ]);
    Ok(())
}

fn render_record(ctx: &Ctx, v: &Value) -> Result<()> {
    if ctx.json {
        output::print_json(v);
        return Ok(());
    }
    output::kv(vec![
        ("id".to_string(), field(v, "id")),
        ("type".to_string(), field(v, "type")),
        ("name".to_string(), field(v, "name")),
        ("content".to_string(), field(v, "content")),
        ("ttl".to_string(), field(v, "ttl")),
        ("proxied".to_string(), field(v, "proxied")),
        ("priority".to_string(), field(v, "priority")),
    ]);
    Ok(())
}

fn record_body(m: &clap::ArgMatches, partial: bool) -> Result<Value> {
    let mut body = serde_json::Map::new();
    for key in ["type", "name", "content"] {
        if let Some(s) = m.get_one::<String>(key) {
            body.insert(key.to_string(), json!(s));
        } else if !partial {
            bail!("--{key} is required");
        }
    }
    if let Some(ttl) = m.get_one::<u64>("ttl") {
        body.insert("ttl".to_string(), json!(ttl));
    }
    if m.get_flag("proxied") {
        body.insert("proxied".to_string(), json!(true));
    } else if m.get_flag("no-proxied") {
        body.insert("proxied".to_string(), json!(false));
    }
    if let Some(p) = m.get_one::<u64>("priority") {
        body.insert("priority".to_string(), json!(p));
    }
    if partial && body.is_empty() {
        bail!("nothing to update: pass at least one field flag");
    }
    Ok(Value::Object(body))
}

fn parse_setting_value(raw: &str) -> Value {
    match raw {
        "true" => json!(true),
        "false" => json!(false),
        _ => match raw.parse::<i64>() {
            Ok(n) => json!(n),
            Err(_) => json!(raw),
        },
    }
}

fn prompt_token() -> Result<String> {
    // No-echo on a TTY: the token must not appear on screen.
    let token = crate::core::prompt_secret("Cloudflare API token: ")?;
    if token.is_empty() {
        bail!("no token given");
    }
    Ok(token)
}

/* ================= dispatch ================= */

pub fn dispatch(ctx: &Ctx, name: &str, m: &clap::ArgMatches) -> Option<Result<()>> {
    if name != "cloudflare" {
        return None;
    }
    Some(run(ctx, m))
}

fn run(ctx: &Ctx, m: &clap::ArgMatches) -> Result<()> {
    let client = &ctx.client;
    match m.subcommand() {
        Some(("status", _)) => {
            let v = client.get(STATUS_PATH)?;
            render_status(ctx, &v)
        }
        Some(("connect", sm)) => {
            let token = match sm.get_one::<String>("token") {
                Some(t) => t.clone(),
                None => prompt_token()?,
            };
            client.put(TOKEN_PATH, json!({ "token": token }))?;
            let v = client.get(STATUS_PATH)?;
            render_status(ctx, &v)
        }
        Some(("disconnect", sm)) => {
            crate::core::confirm_destructive(
                "Disconnect Cloudflare (remove the stored API token)",
                sm.get_flag("yes"),
            )?;
            let v = client.delete(TOKEN_PATH)?;
            if ctx.json {
                output::print_json(&v);
            } else {
                println!("disconnected");
            }
            Ok(())
        }
        Some(("zones", _)) => {
            let v = client.get(ZONES_PATH)?;
            if ctx.json {
                output::print_json(&v);
                return Ok(());
            }
            let rows = v
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|z| {
                            vec![
                                field(z, "id"),
                                field(z, "name"),
                                field(z, "status"),
                                field(z, "plan"),
                            ]
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            output::table(&["id", "name", "status", "plan"], rows);
            Ok(())
        }
        Some(("dns", sm)) => run_dns(ctx, sm),
        Some(("settings", sm)) => run_settings(ctx, sm),
        Some(("purge", sm)) => {
            let zid = zone(sm)?;
            let path = format!("{ZONES_PATH}/{zid}/purge");
            let body = if sm.get_flag("all") {
                json!({ "everything": true })
            } else if let Some(urls) = sm.get_many::<String>("url") {
                json!({ "files": urls.cloned().collect::<Vec<_>>() })
            } else {
                bail!("purge needs --all or at least one --url");
            };
            let v = client.post(&path, body)?;
            if ctx.json {
                output::print_json(&v);
            } else {
                println!("cache purged");
            }
            Ok(())
        }
        Some(("cache", sm)) => run_cache(ctx, sm),
        Some(("origin-certificates", sm)) => run_origin_certs(ctx, sm),
        _ => bail!("unknown cloudflare subcommand"),
    }
}

fn run_dns(ctx: &Ctx, m: &clap::ArgMatches) -> Result<()> {
    let client = &ctx.client;
    match m.subcommand() {
        Some(("list", sm)) => {
            let zid = zone(sm)?;
            let v = client.get(&format!("{ZONES_PATH}/{zid}/dns"))?;
            if ctx.json {
                output::print_json(&v);
                return Ok(());
            }
            let rows = v
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|r| {
                            vec![
                                field(r, "id"),
                                field(r, "type"),
                                field(r, "name"),
                                field(r, "content"),
                                field(r, "ttl"),
                                field(r, "proxied"),
                                field(r, "priority"),
                            ]
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            output::table(
                &["id", "type", "name", "content", "ttl", "proxied", "priority"],
                rows,
            );
            Ok(())
        }
        Some(("create", sm)) => {
            let zid = zone(sm)?;
            let body = record_body(sm, false)?;
            let v = client.post(&format!("{ZONES_PATH}/{zid}/dns"), body)?;
            render_record(ctx, &v)
        }
        Some(("update", sm)) => {
            let zid = zone(sm)?;
            let id = segment("record id", sm.get_one::<String>("id").expect("required by clap"))?;
            let body = record_body(sm, true)?;
            let v = client.put(&format!("{ZONES_PATH}/{zid}/dns/{id}"), body)?;
            render_record(ctx, &v)
        }
        Some(("delete", sm)) => {
            let zid = zone(sm)?;
            let id = segment("record id", sm.get_one::<String>("id").expect("required by clap"))?;
            crate::core::confirm_destructive(
                &format!("Delete DNS record {id}"),
                sm.get_flag("yes"),
            )?;
            let v = client.delete(&format!("{ZONES_PATH}/{zid}/dns/{id}"))?;
            if ctx.json {
                output::print_json(&v);
            } else {
                println!("deleted {id}");
            }
            Ok(())
        }
        _ => bail!("unknown dns subcommand"),
    }
}

fn run_settings(ctx: &Ctx, m: &clap::ArgMatches) -> Result<()> {
    let client = &ctx.client;
    match m.subcommand() {
        Some(("get", sm)) => {
            let zid = zone(sm)?;
            let v = client.get(&format!("{ZONES_PATH}/{zid}/settings"))?;
            if ctx.json {
                output::print_json(&v);
                return Ok(());
            }
            let mut pairs: Vec<(String, String)> = match v.as_object() {
                Some(obj) => obj.keys().map(|k| (k.clone(), field(&v, k))).collect(),
                None => Vec::new(),
            };
            pairs.sort_by(|a, b| a.0.cmp(&b.0));
            output::kv(pairs);
            Ok(())
        }
        Some(("set", sm)) => {
            let zid = zone(sm)?;
            let key = segment("setting key", sm.get_one::<String>("key").expect("required by clap"))?;
            let raw = sm.get_one::<String>("value").expect("required by clap");
            let value = parse_setting_value(raw);
            let v = client.patch(
                &format!("{ZONES_PATH}/{zid}/settings/{key}"),
                json!({ "value": value }),
            )?;
            if ctx.json {
                output::print_json(&v);
                return Ok(());
            }
            output::kv(vec![
                ("key".to_string(), field(&v, "key")),
                ("value".to_string(), field(&v, "value")),
            ]);
            Ok(())
        }
        _ => bail!("unknown settings subcommand"),
    }
}

fn run_cache(ctx: &Ctx, m: &clap::ArgMatches) -> Result<()> {
    let client = &ctx.client;
    match m.subcommand() {
        Some(("get", sm)) => {
            let zid = zone(sm)?;
            let v = client.get(&format!("{ZONES_PATH}/{zid}/cache-settings"))?;
            if ctx.json {
                output::print_json(&v);
                return Ok(());
            }
            output::kv(vec![
                ("tiered_cache".to_string(), field(&v, "tiered_cache")),
                ("cache_reserve".to_string(), field(&v, "cache_reserve")),
            ]);
            Ok(())
        }
        Some(("set", sm)) => {
            let zid = zone(sm)?;
            let mut body = serde_json::Map::new();
            if let Some(t) = sm.get_one::<String>("tiered") {
                body.insert("tiered_cache".to_string(), json!(t));
            }
            if let Some(r) = sm.get_one::<String>("reserve") {
                body.insert("cache_reserve".to_string(), json!(r));
            }
            if body.is_empty() {
                bail!("nothing to set: pass --tiered and/or --reserve");
            }
            let v = client.patch(
                &format!("{ZONES_PATH}/{zid}/cache-settings"),
                Value::Object(body),
            )?;
            if ctx.json {
                output::print_json(&v);
                return Ok(());
            }
            output::kv(vec![
                ("tiered_cache".to_string(), field(&v, "tiered_cache")),
                ("cache_reserve".to_string(), field(&v, "cache_reserve")),
            ]);
            Ok(())
        }
        _ => bail!("unknown cache subcommand"),
    }
}

fn run_origin_certs(ctx: &Ctx, m: &clap::ArgMatches) -> Result<()> {
    let client = &ctx.client;
    match m.subcommand() {
        Some(("list", sm)) => {
            let zid = zone(sm)?;
            let v = client.get(&format!("{ZONES_PATH}/{zid}/origin-certificates"))?;
            if ctx.json {
                output::print_json(&v);
                return Ok(());
            }
            let rows = v
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .map(|c| {
                            vec![
                                field(c, "id"),
                                field(c, "hostnames"),
                                field(c, "expires_on"),
                                field(c, "request_type"),
                            ]
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            output::table(&["id", "hostnames", "expires_on", "request_type"], rows);
            Ok(())
        }
        Some(("create", sm)) => {
            let zid = zone(sm)?;
            let hostnames: Vec<String> = sm
                .get_many::<String>("hostname")
                .map(|vs| vs.cloned().collect())
                .unwrap_or_default();
            let mut body = json!({
                "hostnames": hostnames,
                "key_type": sm.get_one::<String>("key-type").map(String::as_str).unwrap_or("rsa"),
                "install": sm.get_flag("install"),
            });
            if let Some(days) = sm.get_one::<i64>("validity-days") {
                body["validity_days"] = json!(days);
            }
            let v = client.post(&format!("{ZONES_PATH}/{zid}/origin-certificates"), body)?;
            if ctx.json {
                output::print_json(&v);
                return Ok(());
            }
            output::kv(vec![
                ("id".to_string(), field(&v, "id")),
                ("hostnames".to_string(), field(&v, "hostnames")),
                ("expires_on".to_string(), field(&v, "expires_on")),
                ("installed".to_string(), field(&v, "installed")),
            ]);
            if let Some(err) = v["install_error"].as_str() {
                eprintln!("warning: install failed ({err}); save the key below now");
            }
            // Without --install the private key exists only in this
            // response; print it once, exactly like the panel dialog.
            if v["installed"].as_bool() != Some(true) {
                if let Some(cert) = v["certificate"].as_str() {
                    println!("{cert}");
                }
                if let Some(key) = v["key_pem"].as_str() {
                    println!("{key}");
                }
            }
            Ok(())
        }
        Some(("revoke", sm)) => {
            let id = segment("certificate id", sm.get_one::<String>("id").expect("required by clap"))?;
            crate::core::confirm_destructive(
                &format!("Revoke Origin CA certificate {id}"),
                sm.get_flag("yes"),
            )?;
            let v = client.delete(&format!("/api/cloudflare/origin-certificates/{id}"))?;
            if ctx.json {
                output::print_json(&v);
            } else {
                println!("revoked {id}");
            }
            Ok(())
        }
        _ => bail!("unknown origin-certificates subcommand"),
    }
}
