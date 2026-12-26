//! `ppm` — command-line client for Pingora Proxy Manager.
//!
//! Commands are grouped by module, each exposing the same plumbing:
//! `register(app) -> app` adds its subcommands to the root command and
//! `dispatch(ctx, name, matches) -> Option<Result<()>>` runs one
//! (returning `None` for commands it does not own). Dispatch order:
//! core → resources → cloudflare.
//!
//! Global flags: `--json` (machine-readable output) and `--url`
//! (panel base URL override). Connection settings come from the config
//! file (see config.rs) with `PPM_URL` / `PPM_TOKEN` overrides.

mod client;
mod cloudflare_cmd;
mod config;
mod core;
mod extras;
mod mcp;
mod mcp_cloudflare;
mod mcp_extras;
mod mcp_resources;
mod output;
mod resources;

use anyhow::Result;
use clap::{Arg, ArgAction, Command};

use client::Client;

/// Shared context handed to every command module.
pub struct Ctx {
    pub client: Client,
    pub json: bool,
}

fn build_app() -> Command {
    let app = Command::new("ppm")
        .version(env!("CARGO_PKG_VERSION"))
        .about("Command-line client for Pingora Proxy Manager")
        .arg(
            Arg::new("json")
                .long("json")
                .global(true)
                .action(ArgAction::SetTrue)
                .help("Print raw JSON instead of human-readable output"),
        )
        .arg(
            Arg::new("url")
                .long("url")
                .global(true)
                .value_name("URL")
                .help("Panel base URL (overrides the stored config)"),
        );
    let app = core::register(app);
    let app = resources::register(app);
    let app = cloudflare_cmd::register(app);
    let app = extras::register(app);
    app.subcommand(
        Command::new("mcp")
            .about("Run the Model Context Protocol server over stdio")
            .arg(
                Arg::new("read-only")
                    .long("read-only")
                    .action(ArgAction::SetTrue)
                    .help("Expose only read-only tools (no mutations, deletes or secret disclosure)"),
            ),
    )
}

fn run() -> Result<()> {
    let mut app = build_app();
    let matches = app.clone().get_matches();

    let cfg = config::load();
    let url = matches
        .get_one::<String>("url")
        .cloned()
        .unwrap_or(cfg.url.clone());
    let ctx = Ctx {
        client: Client::new(url, cfg.token.clone()),
        json: matches.get_flag("json"),
    };

    let Some((name, sub)) = matches.subcommand() else {
        app.print_help()?;
        println!();
        return Ok(());
    };

    if name == "mcp" {
        let read_only = sub.get_flag("read-only");
        if !ctx.client.has_token() {
            if mcp::setup_allowed() && !read_only {
                eprintln!(
                    "warning: no panel token configured (PPM_TOKEN/config); \
                     only first-admin setup (PPM_MCP_ALLOW_SETUP=1) and                      unauthenticated health checks can succeed"
                );
            } else {
                anyhow::bail!(
                    "no panel token configured: run `ppm login` or set PPM_TOKEN \
                     before starting the MCP server (or set PPM_MCP_ALLOW_SETUP=1 \
                     to allow first-admin setup on a fresh panel)"
                );
            }
        }
        return mcp::serve(&ctx.client, read_only);
    }

    let result = core::dispatch(&ctx, name, sub)
        .or_else(|| resources::dispatch(&ctx, name, sub))
        .or_else(|| cloudflare_cmd::dispatch(&ctx, name, sub))
        .or_else(|| extras::dispatch(&ctx, name, sub));

    match result {
        Some(r) => r,
        None => {
            eprintln!("unknown command: {name}");
            app.print_help()?;
            std::process::exit(2);
        }
    }
}

fn main() {
    // Standard Unix CLI behavior: Rust's runtime ignores SIGPIPE, so
    // writing to a closed pipe (e.g. `ppm logs text | head`) panics
    // with a broken-pipe error and exit 101. Restoring the default
    // disposition makes the process die quietly on SIGPIPE instead.
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    if let Err(e) = run() {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}
