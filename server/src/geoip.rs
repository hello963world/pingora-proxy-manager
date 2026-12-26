//! GeoIP country lookup for per-host geo routing (Wave G).
//!
//! The database is DB-IP's free country-lite MMDB
//! (https://download.db-ip.com/free/dbip-country-lite-YYYY-MM.mmdb.gz,
//! CC BY 4.0 — attribution is surfaced in the status payload),
//! stored at `<data_dir>/geoip-country.mmdb` and memory-mapped, so
//! resident memory stays limited to the pages actually touched.
//!
//! Lifecycle, deliberately quiet: `init` loads an existing file and
//! kicks a background download when it is missing; the snapshot
//! poller's 5s cadence calls `maybe_maintain`, which re-checks at
//! most once a day and refreshes when the file is older than 32
//! days (DB-IP publishes monthly). There is no always-on task: a
//! download runs on a one-shot thread and exits. Every failure —
//! network, gunzip, validation — leaves the previous database (or
//! none) in place and geo rules simply inert; boot and proxying are
//! never blocked.

use axum::{extract::State, http::StatusCode, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

use crate::api::{err, require_admin, ApiResult, AppState, AuthUser};
use crate::auth::now_unix;

pub const DB_FILENAME: &str = "geoip-country.mmdb";
const ATTRIBUTION: &str =
    "IP Geolocation by DB-IP (https://db-ip.com), licensed under CC BY 4.0";
/// Refresh when the on-disk database is older than this (DB-IP
/// publishes a new lite file monthly).
const MAX_AGE_SECS: i64 = 32 * 24 * 3600;
/// `maybe_maintain` does its (cheap) staleness check at most daily.
const CHECK_INTERVAL_SECS: i64 = 24 * 3600;
/// Hard cap on the decompressed database; the real file is ~9 MiB.
const MAX_DB_BYTES: u64 = 64 * 1024 * 1024;

struct GeoState {
    reader: Option<maxminddb::Reader<maxminddb::Mmap>>,
    updated_at: Option<i64>,
    path: PathBuf,
}

fn state() -> &'static RwLock<GeoState> {
    static STATE: OnceLock<RwLock<GeoState>> = OnceLock::new();
    STATE.get_or_init(|| {
        RwLock::new(GeoState {
            reader: None,
            updated_at: None,
            path: PathBuf::from(DB_FILENAME),
        })
    })
}

#[derive(Deserialize)]
struct CountryRecord {
    country: Option<Country>,
}

#[derive(Deserialize)]
struct Country {
    iso_code: Option<String>,
}

/// Boot hook (main.rs): point the state at the data dir, load an
/// existing database if present, and start a background download
/// when it is missing or stale. Never blocks, never fails boot.
pub fn init(data_dir: &Path) {
    {
        let mut st = state().write().unwrap();
        st.path = data_dir.join(DB_FILENAME);
    }
    load_from_disk();
    maybe_maintain(data_dir, true);
}

/// Load (or reload) the reader from the file on disk. A missing or
/// corrupt file leaves the previous reader untouched.
fn load_from_disk() -> bool {
    let path = state().read().unwrap().path.clone();
    match maxminddb::Reader::open_mmap(&path) {
        Ok(reader) => {
            let updated_at = std::fs::metadata(&path)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64);
            let mut st = state().write().unwrap();
            st.reader = Some(reader);
            st.updated_at = updated_at;
            log::info!(
                "geoip: loaded {} ({})",
                path.display(),
                st.reader
                    .as_ref()
                    .map(|r| r.metadata.database_type.clone())
                    .unwrap_or_default()
            );
            true
        }
        Err(e) => {
            log::warn!("geoip: cannot load {}: {e}", path.display());
            false
        }
    }
}

/// ISO 3166-1 alpha-2 country for `ip`, or None when no database is
/// loaded or the address has no country record (private ranges,
/// unallocated space). Called on the request path only for hosts
/// with geo rules; the read lock is held for one tree walk.
pub fn country(ip: IpAddr) -> Option<String> {
    let st = state().read().unwrap();
    let reader = st.reader.as_ref()?;
    let record: CountryRecord = reader.lookup(ip).ok()?;
    let code = record.country?.iso_code?;
    let code = code.trim().to_uppercase();
    if code.len() == 2 && code.chars().all(|c| c.is_ascii_alphabetic()) {
        Some(code)
    } else {
        None
    }
}

pub fn status() -> Value {
    let st = state().read().unwrap();
    json!({
        "loaded": st.reader.is_some(),
        "source": "db-ip",
        "updated_at": st.updated_at,
        "path": st.path.to_string_lossy(),
        "attribution": ATTRIBUTION,
    })
}

/// Daily staleness check, piggybacked on the snapshot poller's 5s
/// loop (main.rs) — no dedicated always-on task. `force` is the
/// boot-time call. A needed download runs on a one-shot thread.
pub fn maybe_maintain(data_dir: &Path, force: bool) {
    static LAST_CHECK: AtomicI64 = AtomicI64::new(0);
    let now = now_unix();
    if !force {
        let last = LAST_CHECK.load(Ordering::Relaxed);
        if now - last < CHECK_INTERVAL_SECS {
            return;
        }
    }
    LAST_CHECK.store(now, Ordering::Relaxed);

    let path = data_dir.join(DB_FILENAME);
    let age = std::fs::metadata(&path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| now - d.as_secs() as i64);
    let needed = match age {
        None => true,
        Some(age) => age > MAX_AGE_SECS,
    };
    if needed {
        spawn_download(data_dir.to_path_buf());
    }
}

fn spawn_download(data_dir: PathBuf) {
    static DOWNLOADING: AtomicBool = AtomicBool::new(false);
    if DOWNLOADING.swap(true, Ordering::SeqCst) {
        return; // a download is already in flight
    }
    std::thread::spawn(move || {
        let result = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())
            .and_then(|rt| rt.block_on(download_and_install(&data_dir)));
        match result {
            Ok(()) => log::info!("geoip: database updated"),
            Err(e) => log::warn!("geoip: database download failed (geo rules inert): {e}"),
        }
        DOWNLOADING.store(false, Ordering::SeqCst);
    });
}

/// Civil (year, month) for a unix timestamp — Howard Hinnant's
/// days-from-civil inverse; avoids a chrono dependency for one URL.
pub(crate) fn year_month(unix: i64) -> (i64, u32) {
    let days = unix.div_euclid(86_400) + 719_468;
    let era = days.div_euclid(146_097);
    let doe = days.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32)
}

/// Download URLs to try, newest first: this month's file, then last
/// month's (the new month's file may not be published yet on the
/// 1st, and a clock-skewed host may ask for a future month).
fn candidate_urls(now: i64) -> Vec<String> {
    let (y, m) = year_month(now);
    let (py, pm) = if m == 1 { (y - 1, 12) } else { (y, m - 1) };
    [format!("{y:04}-{m:02}"), format!("{py:04}-{pm:02}")]
        .iter()
        .map(|ym| format!("https://download.db-ip.com/free/dbip-country-lite-{ym}.mmdb.gz"))
        .collect()
}

/// Read a response body with a hard cap, streaming chunk by chunk:
/// a hostile/broken origin cannot exhaust memory with an unbounded
/// (or lying-Content-Length) body. Shared with stealth.rs downloads.
pub(crate) async fn read_capped_body(
    mut resp: reqwest::Response,
    cap: u64,
) -> Result<Vec<u8>, String> {
    if let Some(len) = resp.content_length() {
        if len > cap {
            return Err(format!("download exceeds size cap ({len} > {cap} bytes)"));
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if body.len() as u64 + chunk.len() as u64 > cap {
            return Err(format!("download exceeds size cap ({cap} bytes)"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Download the newest available DB-IP country-lite file, gunzip,
/// validate, and atomically install it. On any failure the previous
/// database stays exactly as it was.
async fn download_and_install(data_dir: &Path) -> Result<(), String> {
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(120))
        .user_agent("PingoraProxyManager/0.1")
        .build()
        .map_err(|e| e.to_string())?;
    let mut last_err = String::new();
    for url in candidate_urls(now_unix()) {
        match client.get(&url).send().await {
            Ok(resp) if resp.status().is_success() => {
                // Compressed body capped too (streaming), not just
                // the decompressed output.
                let gz = match read_capped_body(resp, MAX_DB_BYTES).await {
                    Ok(gz) => gz,
                    Err(e) => return Err(e),
                };
                let mut decoder = flate2::read::GzDecoder::new(&gz[..]);
                let mut mmdb = Vec::new();
                decoder
                    .by_ref()
                    .take(MAX_DB_BYTES + 1)
                    .read_to_end(&mut mmdb)
                    .map_err(|e| format!("gunzip: {e}"))?;
                if mmdb.len() as u64 > MAX_DB_BYTES {
                    return Err("geoip database exceeds size cap".into());
                }
                return install_bytes(data_dir, &mmdb);
            }
            Ok(resp) => last_err = format!("{url}: HTTP {}", resp.status()),
            Err(e) => last_err = format!("{url}: {e}"),
        }
    }
    Err(last_err)
}

/// Validate candidate database bytes and atomically replace the
/// on-disk file, then reload the reader. Validation opens the
/// candidate as an MMDB and runs one lookup, so a truncated or
/// wrong-format download never displaces a working database.
fn install_bytes(data_dir: &Path, mmdb: &[u8]) -> Result<(), String> {
    let probe = maxminddb::Reader::from_source(mmdb.to_vec())
        .map_err(|e| format!("invalid mmdb: {e}"))?;
    // A country database must answer (or cleanly not-find) a public
    // address; a decoding error means the format is not what the
    // geo router reads.
    match probe.lookup::<CountryRecord>("8.8.8.8".parse().unwrap()) {
        Ok(_) => {}
        Err(maxminddb::MaxMindDBError::AddressNotFoundError(_)) => {}
        Err(e) => return Err(format!("invalid country database: {e}")),
    }
    drop(probe);

    std::fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    let final_path = data_dir.join(DB_FILENAME);
    let tmp_path = data_dir.join(format!(".{DB_FILENAME}.tmp-{}", std::process::id()));
    std::fs::write(&tmp_path, mmdb).map_err(|e| e.to_string())?;
    if let Err(e) = std::fs::rename(&tmp_path, &final_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e.to_string());
    }
    // Point the state at this data dir (the API update path may run
    // before/without init in tests) and reload.
    {
        let mut st = state().write().unwrap();
        st.path = final_path;
    }
    if load_from_disk() {
        Ok(())
    } else {
        Err("installed database failed to load".into())
    }
}

// ---------- API handlers (routes registered in api.rs) ----------

pub async fn status_h(State(_st): State<Arc<AppState>>, auth: AuthUser) -> ApiResult {
    require_admin(&auth)?;
    Ok(Json(status()))
}

pub async fn update_h(State(st): State<Arc<AppState>>, auth: AuthUser) -> ApiResult {
    require_admin(&auth)?;
    download_and_install(&st.store.data_dir)
        .await
        .map_err(|e| err(StatusCode::BAD_GATEWAY, &format!("geoip update failed: {e}")))?;
    st.store.audit(auth.id, "geoip_update", "geoip", 0);
    Ok(Json(status()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn year_month_conversion() {
        assert_eq!(year_month(0), (1970, 1));
        assert_eq!(year_month(1_797_063_000), (2026, 12)); // 2026-12-12
        assert_eq!(year_month(1_735_689_600), (2025, 1)); // 2025-01-01T00:00Z
        assert_eq!(year_month(1_735_689_599), (2024, 12)); // second before
        assert_eq!(year_month(951_782_400), (2000, 2)); // leap February
    }

    #[test]
    fn candidate_urls_current_then_previous_month() {
        let urls = candidate_urls(1_797_063_000); // 2026-12-12
        assert_eq!(
            urls[0],
            "https://download.db-ip.com/free/dbip-country-lite-2026-12.mmdb.gz"
        );
        assert_eq!(
            urls[1],
            "https://download.db-ip.com/free/dbip-country-lite-2026-11.mmdb.gz"
        );
        // January rolls back to December of the previous year.
        let urls = candidate_urls(1_735_689_600); // 2025-01-01
        assert!(urls[0].contains("2025-01"));
        assert!(urls[1].contains("2024-12"));
    }

    #[test]
    fn garbage_bytes_are_rejected_and_nothing_is_installed() {
        let dir = std::env::temp_dir().join(format!("ppm-geoip-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(install_bytes(&dir, b"not an mmdb at all").is_err());
        assert!(!dir.join(DB_FILENAME).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lookup_against_real_database_when_provided() {
        // Hermetic by default; set PPM_TEST_GEOIP_DB to a downloaded
        // dbip-country-lite .mmdb to exercise the real record shape.
        let Ok(path) = std::env::var("PPM_TEST_GEOIP_DB") else {
            return;
        };
        let bytes = std::fs::read(&path).expect("read test geoip db");
        let dir = std::env::temp_dir().join(format!("ppm-geoip-real-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        install_bytes(&dir, &bytes).expect("real DB-IP file must install");
        assert_eq!(country("8.8.8.8".parse().unwrap()).as_deref(), Some("US"));
        assert_eq!(country("127.0.0.1".parse().unwrap()), None);
        assert!(status()["loaded"].as_bool().unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_shape_and_attribution() {
        let s = status();
        assert_eq!(s["source"], "db-ip");
        assert!(s["attribution"].as_str().unwrap().contains("DB-IP"));
        assert!(s["attribution"].as_str().unwrap().contains("CC BY"));
        assert!(s["loaded"].is_boolean());
        assert!(s["path"].as_str().unwrap().ends_with(DB_FILENAME));
    }
}
