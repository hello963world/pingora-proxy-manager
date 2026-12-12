//! `ppm ddos|geoip|checklists|perf|security|bot|cache|ai ...` — the
//! operational surfaces added after the original CRUD set (Waves
//! F–L): DDoS status/unban, GeoIP database, the checklist framework,
//! performance tests, security checks, bot-protection data, cache
//! clearing and the AI assistant's providers/conversations.
//!
//! Everything goes through the admin API; human output is tables/kv
//! via output.rs, `--json` prints the raw response.

use crate::{output, Ctx};
use anyhow::{bail, Result};
use clap::{Arg, ArgAction, ArgMatches, Command};
use serde_json::{json, Value};

/* ================= small helpers ================= */

/// Percent-encode one query-string value (same encoder as resources.rs).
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

/// kv view over every top-level entry of an object (status-shaped
/// responses whose field set evolves server-side).
fn kv_dynamic(v: &Value) {
    match v.as_object() {
        Some(map) => {
            let pairs: Vec<(&str, String)> = map
                .iter()
                .map(|(k, val)| (k.as_str(), output::s(val)))
                .collect();
            output::kv(pairs);
        }
        None => output::print_json(v),
    }
}

fn render(ctx: &Ctx, v: &Value) -> Result<()> {
    if ctx.json {
        output::print_json(v);
    } else {
        kv_dynamic(v);
    }
    Ok(())
}

fn rows_of(v: &Value) -> Vec<Value> {
    v.as_array().cloned().unwrap_or_default()
}

/* ================= ddos ================= */

fn ddos(ctx: &Ctx, m: &ArgMatches) -> Result<()> {
    match m.subcommand() {
        Some(("status", _)) => {
            let v = ctx.client.get("/api/ddos/status")?;
            if ctx.json {
                output::print_json(&v);
                return Ok(());
            }
            output::kv(vec![
                ("enabled", output::s(&v["enabled"])),
                ("settings", output::s(&v["settings"])),
                ("counters", output::s(&v["counters"])),
            ]);
            let bans = rows_of(&v["active_bans"]);
            if !bans.is_empty() {
                println!("Active bans");
                output::table(
                    &["IP", "UNTIL", "REASON"],
                    bans.iter()
                        .map(|b| {
                            vec![
                                output::s(&b["ip"]),
                                b["until"]
                                    .as_i64()
                                    .map(output::fmt_ts)
                                    .unwrap_or_else(|| output::s(&b["until"])),
                                output::s(&b["reason"]),
                            ]
                        })
                        .collect(),
                );
            }
            let events = rows_of(&v["events"]);
            if !events.is_empty() {
                println!("Recent events");
                output::table(
                    &["TIME", "KIND", "IP", "HOST", "COUNT"],
                    events
                        .iter()
                        .map(|e| {
                            vec![
                                e["at"]
                                    .as_i64()
                                    .map(output::fmt_ts)
                                    .unwrap_or_else(|| output::s(&e["at"])),
                                output::s(&e["kind"]),
                                output::s(&e["ip"]),
                                output::s(&e["host"]),
                                output::s(&e["count"]),
                            ]
                        })
                        .collect(),
                );
            }
            Ok(())
        }
        Some(("unban", sm)) => {
            let ip = sm.get_one::<String>("ip").expect("required by clap");
            let v = ctx.client.post("/api/ddos/unban", json!({ "ip": ip }))?;
            if ctx.json {
                output::print_json(&v);
            } else if v["unbanned"].as_bool() == Some(true) {
                println!("Unbanned {ip}.");
            } else {
                println!("{ip} was not banned.");
            }
            Ok(())
        }
        _ => bail!("usage: ppm ddos status|unban <ip>"),
    }
}

/* ================= geoip / bot ================= */

fn geoip(ctx: &Ctx, m: &ArgMatches) -> Result<()> {
    match m.subcommand() {
        Some(("status", _)) => render(ctx, &ctx.client.get("/api/geoip/status")?),
        Some(("update", _)) => {
            let v = ctx.client.post_slow("/api/geoip/update", json!({}))?;
            if !ctx.json {
                println!("GeoIP database updated.");
            }
            render(ctx, &v)
        }
        _ => bail!("usage: ppm geoip status|update"),
    }
}

fn bot(ctx: &Ctx, m: &ArgMatches) -> Result<()> {
    match m.subcommand() {
        Some(("status", _)) => render(ctx, &ctx.client.get("/api/bot/status")?),
        Some(("update", _)) => {
            let v = ctx.client.post_slow("/api/bot/update", json!({}))?;
            if !ctx.json {
                println!("Bot-protection data updated (ASN database + good-bot ranges).");
            }
            render(ctx, &v)
        }
        _ => bail!("usage: ppm bot status|update"),
    }
}

/* ================= checklists ================= */

fn checklists(ctx: &Ctx, m: &ArgMatches) -> Result<()> {
    match m.subcommand() {
        Some(("list", _)) => {
            let v = ctx.client.get("/api/checklists")?;
            if ctx.json {
                output::print_json(&v);
                return Ok(());
            }
            let cats = rows_of(&v["categories"]);
            output::table(
                &["CATEGORY", "DOMAIN-SCOPED", "ITEMS"],
                cats.iter()
                    .map(|c| {
                        vec![
                            output::s(&c["id"]),
                            output::s(&c["domain_scoped"]),
                            output::s(&c["item_count"]),
                        ]
                    })
                    .collect(),
            );
            Ok(())
        }
        Some(("evaluate", sm)) => {
            let category = sm.get_one::<String>("category").expect("required by clap");
            let mut path = format!("/api/checklists/{}", enc(category));
            if let Some(domain) = sm.get_one::<String>("domain") {
                path.push_str(&format!("?domain={}", enc(domain)));
            }
            let v = ctx.client.get(&path)?;
            if ctx.json {
                output::print_json(&v);
                return Ok(());
            }
            println!(
                "{} {} — pass {} · warn {} · fail {} · info {}",
                output::s(&v["category"]),
                output::s(&v["domain"]),
                output::s(&v["summary"]["pass"]),
                output::s(&v["summary"]["warn"]),
                output::s(&v["summary"]["fail"]),
                output::s(&v["summary"]["info"]),
            );
            let items = rows_of(&v["items"]);
            output::table(
                &["STATUS", "ITEM", "FIXABLE", "DETAIL"],
                items
                    .iter()
                    .map(|i| {
                        vec![
                            output::s(&i["status"]),
                            output::s(&i["id"]),
                            if i["fixable"].as_bool() == Some(true) {
                                "yes".to_string()
                            } else {
                                "-".to_string()
                            },
                            output::s(&i["detail"]),
                        ]
                    })
                    .collect(),
            );
            Ok(())
        }
        Some(("apply", sm)) => {
            let category = sm.get_one::<String>("category").expect("required by clap");
            let items: Vec<String> = sm
                .get_many::<String>("item")
                .map(|vs| vs.cloned().collect())
                .unwrap_or_default();
            if items.is_empty() {
                bail!("pass at least one --item <id> (see `ppm checklists evaluate`)");
            }
            let mut body = json!({ "items": items });
            if let Some(domain) = sm.get_one::<String>("domain") {
                body["domain"] = json!(domain);
            }
            let v = ctx
                .client
                .post(&format!("/api/checklists/{}/apply", enc(category)), body)?;
            if ctx.json {
                output::print_json(&v);
                return Ok(());
            }
            let results = rows_of(&v["results"]);
            output::table(
                &["ITEM", "OK", "DETAIL"],
                results
                    .iter()
                    .map(|r| {
                        vec![
                            output::s(&r["id"]),
                            output::s(&r["ok"]),
                            output::s(&r["detail"]),
                        ]
                    })
                    .collect(),
            );
            if results.iter().any(|r| r["ok"].as_bool() != Some(true)) {
                bail!("some checklist fixes did not apply (see table above)");
            }
            Ok(())
        }
        _ => bail!("usage: ppm checklists list|evaluate <category>|apply <category> --item <id>"),
    }
}

/* ================= perf ================= */

fn perf(ctx: &Ctx, m: &ArgMatches) -> Result<()> {
    match m.subcommand() {
        Some(("test", sm)) => {
            let target = match (sm.get_one::<i64>("host-id"), sm.get_one::<String>("target-url")) {
                (Some(id), None) => json!({ "kind": "host", "host_id": id }),
                (None, Some(url)) => json!({ "kind": "url", "url": url }),
                _ => bail!("perf test needs exactly one of --host-id or --target-url"),
            };
            let mut body = json!({ "target": target });
            if let Some(n) = sm.get_one::<u64>("requests") {
                body["requests"] = json!(n);
            }
            if let Some(n) = sm.get_one::<u64>("concurrency") {
                body["concurrency"] = json!(n);
            }
            let v = ctx.client.post_slow("/api/perf/test", body)?;
            if ctx.json {
                output::print_json(&v);
                return Ok(());
            }
            let lat = &v["latency_ms"];
            output::kv(vec![
                ("target", output::s(&v["target_label"])),
                (
                    "requests",
                    format!(
                        "{} ({} ok, {} failed)",
                        output::s(&v["requests"]),
                        output::s(&v["success"]),
                        output::s(&v["failed"])
                    ),
                ),
                ("duration", format!("{} ms", output::s(&v["duration_ms"]))),
                (
                    "latency avg/p50/p95/p99",
                    format!(
                        "{}/{}/{}/{} ms",
                        output::f1(output::f(&lat["avg"])),
                        output::f1(output::f(&lat["p50"])),
                        output::f1(output::f(&lat["p95"])),
                        output::f1(output::f(&lat["p99"]))
                    ),
                ),
                ("bytes", output::bytes(v["bytes_total"].as_u64().unwrap_or(0))),
                ("status_counts", output::s(&v["status_counts"])),
            ]);
            Ok(())
        }
        Some(("runs", sm)) => {
            let limit = sm.get_one::<u64>("limit").copied().unwrap_or(20);
            let v = ctx.client.get(&format!("/api/perf/runs?limit={limit}"))?;
            if ctx.json {
                output::print_json(&v);
                return Ok(());
            }
            let runs = rows_of(&v);
            output::table(
                &["ID", "TIME", "TARGET", "REQ", "OK", "AVG MS", "P95 MS"],
                runs.iter()
                    .map(|r| {
                        vec![
                            output::s(&r["id"]),
                            r["started_at"]
                                .as_i64()
                                .map(output::fmt_ts)
                                .unwrap_or_else(|| output::s(&r["started_at"])),
                            output::s(&r["target_label"]),
                            output::s(&r["requests"]),
                            output::s(&r["success"]),
                            output::f1(output::f(&r["latency_ms"]["avg"])),
                            output::f1(output::f(&r["latency_ms"]["p95"])),
                        ]
                    })
                    .collect(),
            );
            Ok(())
        }
        _ => bail!("usage: ppm perf test|runs"),
    }
}

/* ================= security / cache / ai ================= */

fn security(ctx: &Ctx, m: &ArgMatches) -> Result<()> {
    match m.subcommand() {
        Some(("checks", sm)) => {
            let v = ctx.client.get("/api/security/checks")?;
            if ctx.json {
                output::print_json(&v);
                return Ok(());
            }
            let s = &v["summary"];
            println!(
                "pass {} · warn {} · fail {} · info {}",
                output::s(&s["pass"]),
                output::s(&s["warn"]),
                output::s(&s["fail"]),
                output::s(&s["info"])
            );
            let problems_only = sm.get_flag("problems");
            let checks = rows_of(&v["checks"]);
            output::table(
                &["STATUS", "CHECK", "DETAIL"],
                checks
                    .iter()
                    .filter(|c| {
                        !problems_only
                            || matches!(c["status"].as_str(), Some("warn") | Some("fail"))
                    })
                    .map(|c| {
                        vec![
                            output::s(&c["status"]),
                            output::s(&c["id"]),
                            output::s(&c["detail"]),
                        ]
                    })
                    .collect(),
            );
            Ok(())
        }
        _ => bail!("usage: ppm security checks"),
    }
}

fn cache(ctx: &Ctx, m: &ArgMatches) -> Result<()> {
    match m.subcommand() {
        Some(("clear", _)) => {
            let v = ctx.client.post("/api/cache/clear", json!({}))?;
            if ctx.json {
                output::print_json(&v);
            } else {
                println!("Caches cleared: {}", output::s(&v["cleared"]));
            }
            Ok(())
        }
        _ => bail!("usage: ppm cache clear"),
    }
}

fn ai(ctx: &Ctx, m: &ArgMatches) -> Result<()> {
    match m.subcommand() {
        Some(("providers", _)) => {
            let v = ctx.client.get("/api/ai/providers")?;
            if ctx.json {
                output::print_json(&v);
                return Ok(());
            }
            let rows = rows_of(&v);
            output::table(
                &["ID", "NAME", "KIND", "MODEL", "ENABLED", "HAS KEY", "DEFAULT"],
                rows.iter()
                    .map(|p| {
                        vec![
                            output::s(&p["id"]),
                            output::s(&p["name"]),
                            output::s(&p["kind"]),
                            output::s(&p["model"]),
                            output::s(&p["enabled"]),
                            output::s(&p["has_key"]),
                            output::s(&p["is_default"]),
                        ]
                    })
                    .collect(),
            );
            Ok(())
        }
        Some(("conversations", _)) => {
            let v = ctx.client.get("/api/ai/conversations")?;
            if ctx.json {
                output::print_json(&v);
                return Ok(());
            }
            let rows = rows_of(&v);
            output::table(
                &["ID", "TITLE", "PROVIDER", "UPDATED"],
                rows.iter()
                    .map(|c| {
                        vec![
                            output::s(&c["id"]),
                            output::s(&c["title"]),
                            output::s(&c["provider_name"]),
                            c["updated_at"]
                                .as_i64()
                                .map(output::fmt_ts)
                                .unwrap_or_else(|| output::s(&c["updated_at"])),
                        ]
                    })
                    .collect(),
            );
            Ok(())
        }
        _ => bail!("usage: ppm ai providers|conversations"),
    }
}

/* ================= registration / dispatch ================= */

fn domain_arg() -> Arg {
    Arg::new("domain")
        .long("domain")
        .value_name("DOMAIN")
        .help("Domain to evaluate (required for domain-scoped categories)")
}

pub fn register(app: Command) -> Command {
    app.subcommand(
        Command::new("ddos")
            .about("DDoS protection status and bans")
            .subcommand_required(true)
            .arg_required_else_help(true)
            .subcommand(Command::new("status").about("Show DDoS status, active bans and recent events"))
            .subcommand(
                Command::new("unban")
                    .about("Lift a DDoS ban")
                    .arg(Arg::new("ip").value_name("IP").required(true)),
            ),
    )
    .subcommand(
        Command::new("geoip")
            .about("GeoIP country database")
            .subcommand_required(true)
            .arg_required_else_help(true)
            .subcommand(Command::new("status").about("Show GeoIP database status"))
            .subcommand(Command::new("update").about("Download the latest GeoIP database")),
    )
    .subcommand(
        Command::new("checklists")
            .about("Checklist framework: evaluate and apply fixes")
            .subcommand_required(true)
            .arg_required_else_help(true)
            .subcommand(Command::new("list").about("List checklist categories"))
            .subcommand(
                Command::new("evaluate")
                    .about("Evaluate one category against live state")
                    .arg(Arg::new("category").value_name("CATEGORY").required(true))
                    .arg(domain_arg()),
            )
            .subcommand(
                Command::new("apply")
                    .about("Apply fixable checklist items")
                    .arg(Arg::new("category").value_name("CATEGORY").required(true))
                    .arg(domain_arg())
                    .arg(
                        Arg::new("item")
                            .long("item")
                            .value_name("ITEM_ID")
                            .action(ArgAction::Append)
                            .help("Item id to fix (repeatable)"),
                    ),
            ),
    )
    .subcommand(
        Command::new("perf")
            .about("Performance tests")
            .subcommand_required(true)
            .arg_required_else_help(true)
            .subcommand(
                Command::new("test")
                    .about("Run a performance test against a proxy host or URL")
                    .arg(
                        Arg::new("host-id")
                            .long("host-id")
                            .value_name("ID")
                            .value_parser(clap::value_parser!(i64))
                            .help("Proxy host id to test at its public domain"),
                    )
                    .arg(
                        // Not --url: that is the global panel-URL flag.
                        Arg::new("target-url")
                            .long("target-url")
                            .value_name("URL")
                            .help("URL to test (SSRF-guarded)"),
                    )
                    .arg(
                        Arg::new("requests")
                            .long("requests")
                            .value_name("N")
                            .value_parser(clap::value_parser!(u64))
                            .help("Number of requests (1..200, default 20)"),
                    )
                    .arg(
                        Arg::new("concurrency")
                            .long("concurrency")
                            .value_name("N")
                            .value_parser(clap::value_parser!(u64))
                            .help("Parallel requests (1..20, default 5)"),
                    ),
            )
            .subcommand(
                Command::new("runs")
                    .about("List past performance test runs")
                    .arg(
                        Arg::new("limit")
                            .long("limit")
                            .value_name("N")
                            .value_parser(clap::value_parser!(u64))
                            .default_value("20")
                            .help("Maximum runs to show (1..100)"),
                    ),
            ),
    )
    .subcommand(
        Command::new("security")
            .about("Security posture")
            .subcommand_required(true)
            .arg_required_else_help(true)
            .subcommand(
                Command::new("checks")
                    .about("Run the live security checks")
                    .arg(
                        Arg::new("problems")
                            .long("problems")
                            .action(ArgAction::SetTrue)
                            .help("Show only warn/fail checks"),
                    ),
            ),
    )
    .subcommand(
        Command::new("bot")
            .about("Bot protection (datacenter challenge, good-bot ranges)")
            .subcommand_required(true)
            .arg_required_else_help(true)
            .subcommand(Command::new("status").about("Show bot-protection status and counters"))
            .subcommand(
                Command::new("update")
                    .about("Refresh the ASN database and good-bot ranges"),
            ),
    )
    .subcommand(
        Command::new("cache")
            .about("Panel caches")
            .subcommand_required(true)
            .arg_required_else_help(true)
            .subcommand(Command::new("clear").about("Clear panel in-memory caches")),
    )
    .subcommand(
        Command::new("ai")
            .about("AI assistant providers and conversations")
            .subcommand_required(true)
            .arg_required_else_help(true)
            .subcommand(Command::new("providers").about("List AI providers (keys never shown)"))
            .subcommand(Command::new("conversations").about("List assistant conversations")),
    )
}

pub fn dispatch(ctx: &Ctx, name: &str, m: &ArgMatches) -> Option<Result<()>> {
    let r = match name {
        "ddos" => ddos(ctx, m),
        "geoip" => geoip(ctx, m),
        "checklists" => checklists(ctx, m),
        "perf" => perf(ctx, m),
        "security" => security(ctx, m),
        "bot" => bot(ctx, m),
        "cache" => cache(ctx, m),
        "ai" => ai(ctx, m),
        _ => return None,
    };
    Some(r)
}
