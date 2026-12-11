//! Persistent CLI configuration: the panel URL and the session token.
//!
//! Stored as JSON at `$XDG_CONFIG_HOME/ppm/config.json` (falling back to
//! `~/.config/ppm/config.json`) with file mode 0600 — the token is a
//! session credential and must not be readable by other users. The
//! environment variables `PPM_URL` and `PPM_TOKEN` override the file.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const DEFAULT_URL: &str = "http://127.0.0.1:81";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            url: DEFAULT_URL.to_string(),
            token: None,
        }
    }
}

/// Path of the config file (not necessarily existing).
pub fn config_path() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| {
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            home.join(".config")
        });
    base.join("ppm").join("config.json")
}

/// The on-disk config, without environment overrides.
fn load_file() -> Config {
    let path = config_path();
    let Ok(text) = std::fs::read_to_string(&path) else {
        return Config::default();
    };
    serde_json::from_str(&text).unwrap_or_default()
}

/// Effective config: file values with `PPM_URL` / `PPM_TOKEN` overrides.
pub fn load() -> Config {
    let mut cfg = load_file();
    if let Ok(url) = std::env::var("PPM_URL") {
        if !url.trim().is_empty() {
            cfg.url = url;
        }
    }
    if let Ok(token) = std::env::var("PPM_TOKEN") {
        if !token.trim().is_empty() {
            cfg.token = Some(token);
        }
    }
    cfg
}

/// Write the config, creating the directory (0700) and file (0600).
pub fn save(cfg: &Config) -> Result<()> {
    let path = config_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("cannot create config directory {}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
    }
    let text = serde_json::to_string_pretty(cfg)?;
    write_private(&path, &text)
        .with_context(|| format!("cannot write config file {}", path.display()))?;
    Ok(())
}

#[cfg(unix)]
fn write_private(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    // Tighten permissions even if the file pre-existed with a wider mode.
    use std::os::unix::fs::PermissionsExt;
    let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
    f.write_all(text.as_bytes())
}

#[cfg(not(unix))]
fn write_private(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    std::fs::write(path, text)
}

/// Remove the stored token (logout). The URL is kept.
pub fn clear_token() -> Result<()> {
    let mut cfg = load_file();
    cfg.token = None;
    save(&cfg)
}
