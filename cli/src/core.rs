//! Core commands: authentication, dashboard, system, settings,
//! panel-domain, profile and version — everything that is not a CRUD
//! resource (resources.rs) or Cloudflare (cloudflare_cmd.rs).

use anyhow::{anyhow, Context, Result};
use clap::{Arg, Command};
use serde_json::{json, Value};

use crate::client::Client;
use crate::config;
use crate::output as out;
use crate::Ctx;

/// Read one line from stdin after printing `label` to stderr (used for
/// password / 2FA prompts when the value was not passed as a flag).
/// On a TTY the terminal echo is disabled while typing, so passwords
/// and one-time codes never appear on screen (or in terminal logs);
/// piped stdin is read as-is for scripted use.
pub(crate) fn prompt_secret(label: &str) -> Result<String> {
    use std::io::Write;
    eprint!("{label}");
    std::io::stderr().flush().ok();
    #[cfg(unix)]
    let echo_guard = EchoGuard::disable();
    let mut line = String::new();
    let read = std::io::stdin()
        .read_line(&mut line)
        .context("failed to read from stdin");
    #[cfg(unix)]
    drop(echo_guard);
    // ECHONL already echoed the Enter newline on a TTY.
    read?;
    Ok(line.trim().to_string())
}

/// Restores the original terminal settings on drop (even on panic).
#[cfg(unix)]
struct EchoGuard(Option<libc::termios>);

#[cfg(unix)]
impl EchoGuard {
    fn disable() -> Self {
        use std::os::unix::io::AsRawFd;
        let fd = std::io::stdin().as_raw_fd();
        // SAFETY: tcgetattr/tcsetattr on stdin's fd with a valid
        // termios buffer; failure (non-TTY) leaves echo untouched.
        unsafe {
            let mut orig: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut orig) != 0 {
                return EchoGuard(None);
            }
            let mut noecho = orig;
            noecho.c_lflag &= !libc::ECHO;
            // Keep the newline visible so the cursor advances.
            noecho.c_lflag |= libc::ECHONL;
            if libc::tcsetattr(fd, libc::TCSANOW, &noecho) != 0 {
                return EchoGuard(None);
            }
            EchoGuard(Some(orig))
        }
    }
}

#[cfg(unix)]
impl Drop for EchoGuard {
    fn drop(&mut self) {
        if let Some(orig) = self.0 {
            use std::os::unix::io::AsRawFd;
            let fd = std::io::stdin().as_raw_fd();
            // SAFETY: restoring the termios captured in `disable`.
            unsafe {
                libc::tcsetattr(fd, libc::TCSANOW, &orig);
            }
        }
    }
}

/// `--yes` flag shared by destructive commands.
pub(crate) fn yes_arg() -> Arg {
    Arg::new("yes")
        .long("yes")
        .action(clap::ArgAction::SetTrue)
        .help("Skip the interactive confirmation prompt")
}

/// Gate a destructive CLI action: `--yes` proceeds; on a TTY the
/// operator must type `y`/`yes`; non-TTY stdin without `--yes` is
/// refused so scripts cannot delete by accident.
pub(crate) fn confirm_destructive(what: &str, yes: bool) -> Result<()> {
    use std::io::{IsTerminal, Write};
    if yes {
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        return Err(anyhow!(
            "refusing to {what} without confirmation: stdin is not a TTY, pass --yes to proceed"
        ));
    }
    eprint!("{what}? [y/N] ");
    std::io::stderr().flush().ok();
    let mut line = String::new();
    std::io::stdin()
        .read_line(&mut line)
        .context("failed to read confirmation from stdin")?;
    match line.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => Ok(()),
        _ => Err(anyhow!("aborted")),
    }
}

/// The URL a command should talk to: `--url` (global) wins, then the
/// stored config / environment.
fn effective_url(m: &clap::ArgMatches) -> String {
    if let Some(u) = m.get_one::<String>("url") {
        return u.clone();
    }
    config::load().url
}

fn user_kv(user: &Value) -> Vec<(&'static str, String)> {
    let roles = user["roles"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|r| r.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        })
        .unwrap_or_default();
    vec![
        ("id", out::s(&user["id"])),
        ("email", out::s(&user["email"])),
        ("name", out::s(&user["name"])),
        ("roles", roles),
        ("enabled", out::s(&user["enabled"])),
        ("totp_enabled", out::s(&user["totp_enabled"])),
        (
            "created_at",
            user["created_at"]
                .as_i64()
                .map(out::fmt_ts)
                .unwrap_or_else(|| out::s(&user["created_at"])),
        ),
    ]
}

// ---------- setup / login / logout / whoami ----------
/// `ppm setup --name N --email E [--password P] [--setup-token T]` —
/// create the first admin on a fresh panel (scripted install). The
/// returned session token is stored like `login` does. The server
/// refuses once any user exists (HTTP 409). `--setup-token` is
/// forwarded when the deployment requires one.
fn setup(ctx: &Ctx, m: &clap::ArgMatches) -> Result<()> {
    let url = effective_url(m);
    let name = m.get_one::<String>("name").expect("required by clap");
    let email = m.get_one::<String>("email").expect("required by clap");
    let password = match m.get_one::<String>("password") {
        Some(p) => p.clone(),
        None => prompt_secret("Admin password: ")?,
    };
    let mut body = json!({ "name": name, "email": email, "password": password });
    if let Some(t) = m.get_one::<String>("setup-token") {
        body["setup_token"] = json!(t);
    }
    let client = Client::new(url.clone(), None);
    let resp = client.post_no_auth("/api/setup", body)?;
    if let Some(token) = resp["token"].as_str() {
        let mut cfg = config::load();
        cfg.url = url.clone();
        cfg.token = Some(token.to_string());
        config::save(&cfg)?;
    }
    if ctx.json {
        out::print_json(&resp);
    } else {
        println!("First admin created; logged in to {}", url);
        out::kv(user_kv(&resp["user"]));
        println!("Config saved to {}", config::config_path().display());
    }
    Ok(())
}


fn login(ctx: &Ctx, m: &clap::ArgMatches) -> Result<()> {
    let url = effective_url(m);
    let email = m.get_one::<String>("email").expect("required by clap");
    let password = match m.get_one::<String>("password") {
        Some(p) => p.clone(),
        None => prompt_secret("Password: ")?,
    };
    let client = Client::new(url.clone(), None);
    let mut resp = client.post_no_auth(
        "/api/auth/login",
        json!({ "email": email, "password": password }),
    )?;
    if resp["requires_2fa"].as_bool() == Some(true) {
        let challenge = resp["challenge"]
            .as_str()
            .ok_or_else(|| anyhow!("server sent a 2FA challenge without a token"))?
            .to_string();
        let code = prompt_secret("2FA code: ")?;
        resp = client.post_no_auth(
            "/api/auth/login/2fa",
            json!({ "challenge": challenge, "code": code }),
        )?;
    }
    let token = resp["token"]
        .as_str()
        .ok_or_else(|| anyhow!("server response did not include a token"))?
        .to_string();
    let mut cfg = config::load();
    cfg.url = url.clone();
    cfg.token = Some(token);
    config::save(&cfg)?;
    if ctx.json {
        out::print_json(&resp);
    } else {
        println!("Logged in to {}", cfg.url);
        out::kv(user_kv(&resp["user"]));
        println!("Config saved to {}", config::config_path().display());
    }
    Ok(())
}

/// `ppm step-up [--code CODE]` — prove the second factor to unlock
/// sensitive operations for five minutes (server-side window).
fn step_up(ctx: &Ctx, m: &clap::ArgMatches) -> Result<()> {
    let code = match m.get_one::<String>("code") {
        Some(c) => c.clone(),
        None => prompt_secret("2FA code: ")?,
    };
    let v = ctx
        .client
        .post("/api/auth/step-up", json!({ "code": code }))?;
    if ctx.json {
        out::print_json(&v);
    } else {
        println!(
            "Step-up active until {} (sensitive operations unlocked for 5 minutes).",
            v["active_until"]
                .as_i64()
                .map(out::fmt_ts)
                .unwrap_or_else(|| out::s(&v["active_until"]))
        );
    }
    Ok(())
}

fn logout(ctx: &Ctx, _m: &clap::ArgMatches) -> Result<()> {
    config::clear_token()?;
    if ctx.json {
        out::print_json(&json!({ "ok": true }));
    } else {
        println!("Logged out (stored token cleared).");
    }
    Ok(())
}

fn whoami(ctx: &Ctx, _m: &clap::ArgMatches) -> Result<()> {
    let me = ctx.client.get("/api/auth/me")?;
    if ctx.json {
        out::print_json(&me);
    } else {
        out::kv(user_kv(&me));
    }
    Ok(())
}

// ---------- dashboard ----------

fn dashboard(ctx: &Ctx, _m: &clap::ArgMatches) -> Result<()> {
    let d = ctx.client.get("/api/dashboard")?;
    if ctx.json {
        out::print_json(&d);
        return Ok(());
    }
    out::kv(vec![
        ("proxy_hosts", out::s(&d["proxy_hosts"])),
        ("redirection_hosts", out::s(&d["redirection_hosts"])),
        ("dead_hosts", out::s(&d["dead_hosts"])),
        ("streams", out::s(&d["streams"])),
        ("certificates", out::s(&d["certificates"])),
        (
            "certificates_expiring_soon",
            out::s(&d["certificates_expiring_soon"]),
        ),
        ("access_lists", out::s(&d["access_lists"])),
        ("users", out::s(&d["users"])),
        ("version", out::s(&d["version"])),
    ]);
    Ok(())
}

// ---------- system ----------

fn system_current(ctx: &Ctx) -> Result<()> {
    let v = ctx.client.get("/api/system")?;
    if ctx.json {
        out::print_json(&v);
        return Ok(());
    }
    let h = &v["host"];
    let mem = format!(
        "{} / {} ({}%)",
        out::bytes(h["mem_used_bytes"].as_u64().unwrap_or(0)),
        out::bytes(h["mem_total_bytes"].as_u64().unwrap_or(0)),
        out::f1(out::f(&h["mem_percent"]))
    );
    let disk = format!(
        "{} / {} ({}%)",
        out::bytes(h["disk_used_bytes"].as_u64().unwrap_or(0)),
        out::bytes(h["disk_total_bytes"].as_u64().unwrap_or(0)),
        out::f1(out::f(&h["disk_percent"]))
    );
    let load = h["load"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|x| format!("{:.2}", out::f(x)))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();
    println!("Host");
    out::kv(vec![
        ("cpu", format!("{}%", out::f1(out::f(&h["cpu_percent"])))),
        ("cores", out::s(&h["cores"])),
        ("memory", mem),
        (
            "swap",
            format!(
                "{} / {}",
                out::bytes(h["swap_used_bytes"].as_u64().unwrap_or(0)),
                out::bytes(h["swap_total_bytes"].as_u64().unwrap_or(0))
            ),
        ),
        ("disk", disk),
        ("load", load),
        (
            "uptime",
            format!("{}s", out::s(&h["uptime_seconds"])),
        ),
    ]);
    let c = &v["container"];
    println!("Container");
    out::kv(vec![
        ("cpu", format!("{}%", out::f1(out::f(&c["cpu_percent"])))),
        (
            "memory_rss",
            out::bytes(c["mem_rss_bytes"].as_u64().unwrap_or(0)),
        ),
        (
            "memory_limit",
            match c["mem_limit_bytes"].as_u64() {
                Some(n) => out::bytes(n),
                None => "—".to_string(),
            },
        ),
        (
            "memory",
            match c["mem_percent"].as_f64() {
                Some(p) => format!("{}%", out::f1(p)),
                None => "—".to_string(),
            },
        ),
        (
            "uptime",
            format!("{}s", out::s(&c["uptime_seconds"])),
        ),
    ]);
    println!("version  {}", out::s(&v["version"]));
    Ok(())
}

fn system_history(ctx: &Ctx, m: &clap::ArgMatches) -> Result<()> {
    let minutes = m.get_one::<u32>("minutes").copied().unwrap_or(30);
    let v = ctx
        .client
        .get(&format!("/api/system/history?minutes={minutes}"))?;
    if ctx.json {
        out::print_json(&v);
        return Ok(());
    }
    let empty: Vec<Value> = Vec::new();
    let samples = v["samples"].as_array().unwrap_or(&empty);
    let rows: Vec<Vec<String>> = samples
        .iter()
        .map(|sm| {
            vec![
                out::ts_hms(sm["ts"].as_i64().unwrap_or(0)),
                out::f1(out::f(&sm["host_cpu"])),
                out::f1(out::f(&sm["host_mem_pct"])),
                out::f1(out::f(&sm["disk_pct"])),
                format!("{:.2}", out::f(&sm["load1"])),
                out::f1(out::f(&sm["cont_cpu"])),
                out::f1(out::f(&sm["cont_rss_mb"])),
                match sm["cont_mem_pct"].as_f64() {
                    Some(p) => out::f1(p),
                    None => "—".to_string(),
                },
                out::bps(out::f(&sm["net_in_bps"])),
                out::bps(out::f(&sm["net_out_bps"])),
            ]
        })
        .collect();
    out::table(
        &[
            "time", "host cpu %", "host mem %", "disk %", "load1", "cont cpu %", "cont rss MB",
            "cont mem %", "net in", "net out",
        ],
        rows,
    );
    Ok(())
}

fn system(ctx: &Ctx, m: &clap::ArgMatches) -> Result<()> {
    match m.subcommand() {
        Some(("history", sm)) => system_history(ctx, sm),
        _ => system_current(ctx),
    }
}

// ---------- settings ----------

fn settings(ctx: &Ctx, m: &clap::ArgMatches) -> Result<()> {
    match m.subcommand() {
        Some(("get", _)) => {
            let doc = ctx.client.get("/api/settings")?;
            out::print_json(&doc);
            Ok(())
        }
        Some(("set", sm)) => {
            let key = sm.get_one::<String>("key").expect("required by clap");
            crate::client::check_settings_key(key)?;
            let raw = sm.get_one::<String>("value").expect("required by clap");
            let value: Value = serde_json::from_str(raw)
                .unwrap_or_else(|_| Value::String(raw.clone()));
            let mut doc = ctx.client.get("/api/settings")?;
            if !doc.is_object() {
                return Err(anyhow!("settings document is not a JSON object"));
            }
            doc[key] = value;
            let saved = ctx.client.put("/api/settings", doc)?;
            if ctx.json {
                out::print_json(&saved);
            } else {
                println!("{key} updated.");
            }
            Ok(())
        }
        _ => Err(anyhow!("usage: ppm settings get|set <key> <json-value>")),
    }
}

// ---------- panel-domain ----------

fn panel_domain(ctx: &Ctx, m: &clap::ArgMatches) -> Result<()> {
    match m.subcommand() {
        Some(("get", _)) => {
            let v = ctx.client.get("/api/panel-domain")?;
            if ctx.json {
                out::print_json(&v);
            } else {
                out::kv(vec![
                    ("domain", out::s(&v["domain"])),
                    ("status", out::s(&v["status"])),
                    ("proxy_host_id", out::s(&v["proxy_host_id"])),
                    ("certificate_id", out::s(&v["certificate_id"])),
                    ("expires_at", out::s(&v["expires_at"])),
                    ("error", out::s(&v["error"])),
                ]);
            }
            Ok(())
        }
        Some(("set", sm)) => {
            let domain = sm.get_one::<String>("domain").expect("required by clap");
            let v = ctx
                .client
                .put("/api/panel-domain", json!({ "domain": domain }))?;
            if ctx.json {
                out::print_json(&v);
            } else {
                println!("Panel domain set: {} ({})", out::s(&v["domain"]), out::s(&v["status"]));
            }
            Ok(())
        }
        Some(("remove", sm)) => {
            confirm_destructive("Remove the panel domain", sm.get_flag("yes"))?;
            let v = ctx.client.delete("/api/panel-domain")?;
            if ctx.json {
                out::print_json(&v);
            } else {
                println!("Panel domain removed.");
            }
            Ok(())
        }
        _ => Err(anyhow!("usage: ppm panel-domain get|set <domain>|remove")),
    }
}

// ---------- profile ----------

fn profile(ctx: &Ctx, m: &clap::ArgMatches) -> Result<()> {
    match m.subcommand() {
        Some(("update", sm)) => {
            // PUT /api/auth/profile replaces name+email; start from
            // the current values so a single flag changes one field.
            let me = ctx.client.get("/api/auth/me")?;
            let name = sm
                .get_one::<String>("name")
                .cloned()
                .unwrap_or_else(|| me["name"].as_str().unwrap_or("").to_string());
            let email = sm
                .get_one::<String>("email")
                .cloned()
                .unwrap_or_else(|| me["email"].as_str().unwrap_or("").to_string());
            if sm.get_one::<String>("name").is_none() && sm.get_one::<String>("email").is_none() {
                return Err(anyhow!("nothing to update: pass --name and/or --email"));
            }
            let v = ctx
                .client
                .put("/api/auth/profile", json!({ "name": name, "email": email }))?;
            if ctx.json {
                out::print_json(&v);
            } else {
                println!("Profile updated.");
                out::kv(user_kv(&v));
            }
            Ok(())
        }
        Some(("2fa", sm)) => match sm.subcommand() {
            Some(("status", _)) | None => {
                let me = ctx.client.get("/api/auth/me")?;
                let step = ctx.client.get("/api/auth/step-up")?;
                let v = json!({
                    "totp_enabled": me["totp_enabled"],
                    "step_up_required": step["required"],
                    "step_up_active_until": step["active_until"],
                });
                if ctx.json {
                    out::print_json(&v);
                } else {
                    out::kv(vec![
                        ("totp_enabled", out::s(&v["totp_enabled"])),
                        ("step_up_required", out::s(&v["step_up_required"])),
                        (
                            "step_up_active_until",
                            v["step_up_active_until"]
                                .as_i64()
                                .map(out::fmt_ts)
                                .unwrap_or_else(|| out::s(&v["step_up_active_until"])),
                        ),
                    ]);
                }
                Ok(())
            }
            _ => Err(anyhow!("usage: ppm profile 2fa status")),
        },
        Some(("password", _)) => {
            let current = prompt_secret("Current password: ")?;
            let new = prompt_secret("New password: ")?;
            let v = ctx.client.put(
                "/api/auth/password",
                json!({ "current_password": current, "new_password": new }),
            )?;
            // Password change revokes all sessions; the server
            // returns a fresh token for this one — persist it.
            if let Some(token) = v["token"].as_str() {
                let mut cfg = config::load();
                cfg.token = Some(token.to_string());
                config::save(&cfg)?;
            }
            if ctx.json {
                out::print_json(&v);
            } else {
                println!("Password changed.");
            }
            Ok(())
        }
        _ => whoami(ctx, m),
    }
}

// ---------- version ----------

fn version(ctx: &Ctx, _m: &clap::ArgMatches) -> Result<()> {
    let cli = env!("CARGO_PKG_VERSION");
    match ctx.client.get("/api/health") {
        Ok(h) => {
            if ctx.json {
                out::print_json(&json!({
                    "cli": cli,
                    "server": h["version"],
                    "status": h["status"],
                }));
            } else {
                println!("ppm {cli}");
                println!("server {} ({})", out::s(&h["version"]), out::s(&h["status"]));
            }
        }
        Err(e) => {
            if ctx.json {
                out::print_json(&json!({ "cli": cli, "server": Value::Null }));
            } else {
                println!("ppm {cli}");
                println!("server unreachable: {e}");
            }
            // An unreachable server is a failure: scripts must be
            // able to tell from the exit code alone.
            std::process::exit(1);
        }
    }
    Ok(())
}

// ---------- registration / dispatch ----------

pub fn register(app: Command) -> Command {
    app.subcommand(
        Command::new("setup")
            .about("Create the first admin on a fresh panel (scripted install)")
            .arg(
                Arg::new("name")
                    .long("name")
                    .value_name("NAME")
                    .required(true)
                    .help("Admin display name"),
            )
            .arg(
                Arg::new("email")
                    .long("email")
                    .value_name("EMAIL")
                    .required(true)
                    .help("Admin email"),
            )
            .arg(
                Arg::new("password")
                    .long("password")
                    .value_name("PASSWORD")
                    .help("Admin password, at least 10 characters (prompted when omitted)"),
            )
            .arg(
                Arg::new("setup-token")
                    .long("setup-token")
                    .value_name("TOKEN")
                    .help("Setup token, when the deployment requires one"),
            ),
    )
    .subcommand(
        Command::new("login")
            .about("Log in to a panel and store the session token")
            .arg(
                Arg::new("email")
                    .long("email")
                    .value_name("EMAIL")
                    .required(true)
                    .help("Account email"),
            )
            .arg(
                Arg::new("password")
                    .long("password")
                    .value_name("PASSWORD")
                    .help("Account password (prompted when omitted)"),
            ),
    )
    .subcommand(
        Command::new("step-up")
            .about("Prove the 2FA code to unlock sensitive operations for 5 minutes")
            .arg(
                Arg::new("code")
                    .long("code")
                    .value_name("CODE")
                    .help("TOTP or recovery code (prompted when omitted)"),
            ),
    )
    .subcommand(Command::new("logout").about("Clear the stored session token"))
    .subcommand(Command::new("whoami").about("Show the current account"))
    .subcommand(Command::new("dashboard").about("Panel dashboard summary"))
    .subcommand(
        Command::new("system")
            .about("Host and container resource usage")
            .subcommand(
                Command::new("history")
                    .about("Resource history samples")
                    .arg(
                        Arg::new("minutes")
                            .long("minutes")
                            .value_name("N")
                            .value_parser(clap::value_parser!(u32))
                            .default_value("30")
                            .help("Window in minutes (1..10080)"),
                    ),
            ),
    )
    .subcommand(
        Command::new("settings")
            .about("Panel settings")
            .subcommand_required(true)
            .arg_required_else_help(true)
            .subcommand(Command::new("get").about("Print the settings document"))
            .subcommand(
                Command::new("set")
                    .about("Set one settings key and save the document")
                    .arg(Arg::new("key").value_name("KEY").required(true))
                    .arg(
                        Arg::new("value")
                            .value_name("JSON")
                            .required(true)
                            .help("JSON value (a bare word is stored as a string)"),
                    ),
            ),
    )
    .subcommand(
        Command::new("panel-domain")
            .about("Manage the panel's own domain")
            .subcommand_required(true)
            .arg_required_else_help(true)
            .subcommand(Command::new("get").about("Show panel domain status"))
            .subcommand(
                Command::new("set")
                    .about("Set the panel domain")
                    .arg(Arg::new("domain").value_name("DOMAIN").required(true)),
            )
            .subcommand(
                Command::new("remove")
                    .about("Remove the panel domain")
                    .arg(yes_arg()),
            ),
    )
    .subcommand(
        Command::new("profile")
            .about("Your account profile")
            .subcommand(
                Command::new("update")
                    .about("Update your name and/or email")
                    .arg(Arg::new("name").long("name").value_name("NAME").help("New display name"))
                    .arg(Arg::new("email").long("email").value_name("EMAIL").help("New email")),
            )
            .subcommand(
                Command::new("password").about("Change your password (prompted)"),
            )
            .subcommand(
                Command::new("2fa")
                    .about("Two-factor authentication")
                    .subcommand(Command::new("status").about("Show 2FA and step-up status")),
            ),
    )
    .subcommand(Command::new("version").about("CLI and server versions"))
}

pub fn dispatch(ctx: &Ctx, name: &str, m: &clap::ArgMatches) -> Option<Result<()>> {
    let r = match name {
        "setup" => setup(ctx, m),
        "login" => login(ctx, m),
        "step-up" => step_up(ctx, m),
        "logout" => logout(ctx, m),
        "whoami" => whoami(ctx, m),
        "dashboard" => dashboard(ctx, m),
        "system" => system(ctx, m),
        "settings" => settings(ctx, m),
        "panel-domain" => panel_domain(ctx, m),
        "profile" => profile(ctx, m),
        "version" => version(ctx, m),
        _ => return None,
    };
    Some(r)
}
