//! Advanced request logging: every request through the proxy data
//! plane is recorded in the `request_logs` table (see store.rs) so the
//! panel can monitor traffic per host/status/method.
//!
//! The data plane never touches SQLite directly. `ManagerProxy`'s
//! logging phase builds a [`RequestLog`] and hands it to a bounded
//! channel via `try_send` — a full channel drops the row instead of
//! ever blocking or slowing a proxied request. One writer task drains
//! the channel, batch-inserts (flush at [`FLUSH_ROWS`] rows or every
//! [`FLUSH_EVERY`]) and prunes the table to the newest [`MAX_ROWS`]
//! rows so the database cannot grow without bound. The same writer
//! task also runs the day-based retention prune for both log tables
//! (request + audit; see `Store::logs_retention_prune`) once at
//! startup and then once a minute — no extra task, and the age check
//! itself is a single elapsed-time comparison per tick.

use crate::store::Store;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

/// Cumulative proxy traffic counters (bytes), fed by the data
/// plane's logging phase for every session and drained by the
/// system sampler in main.rs, which converts each interval's delta
/// into bytes/sec for the Monitoring page's network graphs. Plain
/// relaxed atomics: counting must never block or fail a request,
/// and a lost increment under contention is acceptable noise.
pub static NET_IN_BYTES: AtomicU64 = AtomicU64::new(0);
pub static NET_OUT_BYTES: AtomicU64 = AtomicU64::new(0);

/// Add one request's byte counts to the cumulative traffic totals.
pub fn record_traffic(request_bytes: u64, response_bytes: u64) {
    NET_IN_BYTES.fetch_add(request_bytes, Ordering::Relaxed);
    NET_OUT_BYTES.fetch_add(response_bytes, Ordering::Relaxed);
}

/// Drain both counters and return the drained bytes as
/// bytes-per-second over `interval_secs` (the sampler's cadence).
pub fn take_traffic_bps(interval_secs: f64) -> (f64, f64) {
    let in_bytes = NET_IN_BYTES.swap(0, Ordering::Relaxed);
    let out_bytes = NET_OUT_BYTES.swap(0, Ordering::Relaxed);
    (
        in_bytes as f64 / interval_secs,
        out_bytes as f64 / interval_secs,
    )
}

/// Estimate the inbound size of one request: the body size from
/// Content-Length (0 when absent/unparsable) plus a wire estimate
/// of the request line and headers — `method SP uri SP HTTP/1.1`
/// (method + uri + 12) and `name: value` lines (name + value + 4
/// each). Saturating arithmetic keeps the estimate total.
pub fn estimate_request_bytes(
    method: &str,
    uri: &str,
    content_length: u64,
    header_lens: impl Iterator<Item = (usize, usize)>,
) -> u64 {
    let mut total = content_length
        .saturating_add(method.len() as u64)
        .saturating_add(uri.len() as u64)
        .saturating_add(12);
    for (name_len, value_len) in header_lens {
        total = total
            .saturating_add(name_len as u64)
            .saturating_add(value_len as u64)
            .saturating_add(4);
    }
    total
}

/// Channel capacity: bursts beyond this drop rows (counted nowhere —
/// logging must never break proxying, same policy as the file log).
const CHANNEL_CAP: usize = 1024;
/// Flush a batch once it reaches this many rows...
const FLUSH_ROWS: usize = 100;
/// ...or at least this often.
const FLUSH_EVERY: Duration = Duration::from_millis(250);
/// Retention cap: only the newest this many rows are kept.
pub const MAX_ROWS: i64 = 50_000;
/// How often the writer runs the day-based retention prune (request
/// logs + audit log). Once at startup, then on this cadence, so a
/// retention change in Settings takes effect within a minute.
const RETENTION_EVERY: Duration = Duration::from_secs(60);

/// One recorded data-plane request (mirrors the `request_logs` table).
#[derive(Debug, Clone)]
pub struct RequestLog {
    pub created_at: i64,
    pub method: String,
    pub host: String,
    pub path: String,
    pub status: i64,
    pub latency_ms: i64,
    pub response_bytes: i64,
    pub client_ip: String,
    pub upstream: String,
    pub user_agent: String,
    pub request_id: String,
    pub upstream_ms: i64,
    pub timing: String,
}

/// Cloneable producer handle shared by both data-plane instances.
#[derive(Clone)]
pub struct Logger {
    tx: mpsc::Sender<RequestLog>,
}

impl Logger {
    /// Non-blocking hand-off; a full (or closed) channel drops the row.
    /// Rows are sanitized here, centrally, so no producer can persist
    /// a credential-bearing query string or unbounded/control-char
    /// fields into the request log.
    pub fn log(&self, row: RequestLog) {
        let _ = self.tx.try_send(sanitize_row(row));
    }
}

const MAX_PATH_LEN: usize = 2048;
const MAX_FIELD_LEN: usize = 512;

fn cap_field(value: String, max: usize) -> String {
    // Strip CR/LF/control chars (log injection) and cap length on a
    // char boundary.
    let cleaned: String = value
        .chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect();
    cleaned
}

fn sensitive_param(key: &str) -> bool {
    // Percent-decode the key first so %74oken cannot slip past.
    let bytes = key.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) =
                u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16)
            {
                decoded.push(v);
                i += 3;
                continue;
            }
        }
        decoded.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    let key = String::from_utf8_lossy(&decoded).to_ascii_lowercase();
    [
        "token",
        "password",
        "passwd",
        "secret",
        "api_key",
        "apikey",
        "access_key",
        "private_key",
        "auth",
        "session",
        "signature",
        "otp",
    ]
    .iter()
    .any(|needle| key.contains(needle))
        || key == "key"
        || key == "code"
        || key.ends_with("_key")
        || key.ends_with("_code")
}

/// Redact sensitive query-parameter values (`?token=...`) and any
/// userinfo in an absolute-form URI before a path is persisted.
pub fn redact_path(path: &str) -> String {
    let mut out = path.to_string();
    // scheme://user:pass@host/... -> scheme://[redacted]@host/...
    if let Some(scheme_end) = out.find("://") {
        let rest = &out[scheme_end + 3..];
        let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        if let Some(at) = rest[..authority_end].rfind('@') {
            out = format!(
                "{}[redacted]@{}",
                &out[..scheme_end + 3],
                &rest[at + 1..]
            );
        }
    }
    if let Some(q) = out.find('?') {
        let (base, query) = out.split_at(q + 1);
        let (query, fragment) = match query.find('#') {
            Some(f) => (&query[..f], &query[f..]),
            None => (query, ""),
        };
        let redacted: Vec<String> = query
            .split('&')
            .map(|pair| match pair.split_once('=') {
                Some((k, _)) if sensitive_param(k) => format!("{k}=[redacted]"),
                _ => pair.to_string(),
            })
            .collect();
        out = format!("{base}{}{fragment}", redacted.join("&"));
    }
    out
}

fn sanitize_row(mut row: RequestLog) -> RequestLog {
    row.method = cap_field(row.method, 32);
    row.host = cap_field(row.host, MAX_FIELD_LEN);
    row.path = cap_field(redact_path(&row.path), MAX_PATH_LEN);
    row.client_ip = cap_field(row.client_ip, 64);
    row.upstream = cap_field(row.upstream, MAX_FIELD_LEN);
    row.user_agent = cap_field(row.user_agent, MAX_FIELD_LEN);
    row.request_id = cap_field(row.request_id, 128);
    row.timing = cap_field(row.timing, 512);
    row
}

/// Spawn the writer task on its own thread/runtime (same pattern as the
/// ACME worker and the stream manager: the Pingora data plane owns the
/// main thread, the control plane has its own runtime — the log writer
/// gets a small current-thread runtime of its own) and return the
/// producer handle.
pub fn spawn(store: Arc<Store>) -> Logger {
    let (tx, rx) = mpsc::channel::<RequestLog>(CHANNEL_CAP);
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("reqlog runtime");
        rt.block_on(writer_loop(store, rx));
    });
    Logger { tx }
}

async fn writer_loop(store: Arc<Store>, mut rx: mpsc::Receiver<RequestLog>) {
    let mut batch: Vec<RequestLog> = Vec::with_capacity(FLUSH_ROWS);
    let mut tick = tokio::time::interval(FLUSH_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Day-based retention (request + audit logs): once at startup so
    // a backlog accumulated while the panel was down drains
    // immediately, then on the RETENTION_EVERY cadence.
    retention_prune(&store);
    let mut last_retention = std::time::Instant::now();
    loop {
        tokio::select! {
            msg = rx.recv() => {
                match msg {
                    Some(row) => {
                        batch.push(row);
                        if batch.len() >= FLUSH_ROWS {
                            flush(&store, &mut batch);
                        }
                    }
                    // All producers dropped: flush what is left and exit.
                    None => {
                        flush(&store, &mut batch);
                        return;
                    }
                }
            }
            _ = tick.tick() => {
                if !batch.is_empty() {
                    flush(&store, &mut batch);
                }
                if last_retention.elapsed() >= RETENTION_EVERY {
                    retention_prune(&store);
                    last_retention = std::time::Instant::now();
                }
            }
        }
    }
}

/// One day-based retention pass over both log tables. Failures are
/// logged and swallowed, same policy as the row-cap prune: logging
/// housekeeping must never break proxying.
fn retention_prune(store: &Store) {
    match store.logs_retention_prune(crate::auth::now_unix()) {
        Ok((0, 0)) => {}
        Ok((request_deleted, audit_deleted)) => {
            log::info!(
                "log retention prune: deleted {request_deleted} request log rows, {audit_deleted} audit log rows"
            );
        }
        Err(e) => log::warn!("log retention prune failed: {e}"),
    }
}

fn flush(store: &Store, batch: &mut Vec<RequestLog>) {
    if batch.is_empty() {
        return;
    }
    let rows = std::mem::take(batch);
    if let Err(e) = store.request_logs_insert(&rows) {
        // Same policy as the file access log: a logging failure is
        // reported on stderr but never propagated into proxying.
        log::warn!("request log insert failed: {e}");
        return;
    }
    if let Err(e) = store.request_logs_prune(MAX_ROWS) {
        log::warn!("request log prune failed: {e}");
    }
}

/// Status filter parsed from the `status` query parameter: either an
/// exact code (`200`) or a class (`2xx`, `4xx`, `5xx`, ...).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusFilter {
    Exact(i64),
    Class(i64),
}

pub fn parse_status_filter(raw: &str) -> Option<StatusFilter> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    if let Some(prefix) = raw.strip_suffix("xx").or_else(|| raw.strip_suffix("XX")) {
        return match prefix {
            "1" | "2" | "3" | "4" | "5" => Some(StatusFilter::Class(prefix.parse().ok()?)),
            _ => None,
        };
    }
    match raw.parse::<i64>() {
        Ok(code) if (100..=599).contains(&code) => Some(StatusFilter::Exact(code)),
        _ => None,
    }
}

/// Filters for `GET /api/request-logs`, already sanitized by
/// [`RequestLogQuery::from_params`].
#[derive(Debug, Clone)]
pub struct RequestLogQuery {
    pub host: Option<String>,
    pub status: Option<StatusFilter>,
    pub method: Option<String>,
    /// Free text matched against path and host (substring, LIKE).
    pub q: Option<String>,
    pub page: i64,
    pub page_size: i64,
}

impl Default for RequestLogQuery {
    fn default() -> Self {
        RequestLogQuery {
            host: None,
            status: None,
            method: None,
            q: None,
            page: 1,
            page_size: 20,
        }
    }
}

impl RequestLogQuery {
    pub fn from_params(params: &std::collections::HashMap<String, String>) -> Self {
        let non_empty = |key: &str| {
            params
                .get(key)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let page = params
            .get("page")
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|p| *p >= 1)
            .unwrap_or(1);
        let page_size = params
            .get("page_size")
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(20)
            .clamp(1, 200);
        RequestLogQuery {
            host: non_empty("host"),
            status: params
                .get("status")
                .and_then(|v| parse_status_filter(v)),
            method: non_empty("method").map(|m| m.to_uppercase()),
            q: non_empty("q"),
            page,
            page_size,
        }
    }

    /// SQL WHERE fragment (without the keyword) + bound values for this
    /// filter set. Values are always bound parameters, never formatted
    /// into the SQL; the only literals are the fixed column fragments.
    pub fn where_clause(&self) -> (String, Vec<rusqlite::types::Value>) {
        use rusqlite::types::Value as SqlValue;
        let mut parts: Vec<&str> = Vec::new();
        let mut values: Vec<SqlValue> = Vec::new();
        if let Some(host) = &self.host {
            parts.push("host = ?");
            values.push(SqlValue::Text(host.clone()));
        }
        match self.status {
            Some(StatusFilter::Exact(code)) => {
                parts.push("status = ?");
                values.push(SqlValue::Integer(code));
            }
            Some(StatusFilter::Class(class)) => {
                parts.push("status >= ? AND status <= ?");
                values.push(SqlValue::Integer(class * 100));
                values.push(SqlValue::Integer(class * 100 + 99));
            }
            None => {}
        }
        if let Some(method) = &self.method {
            parts.push("method = ?");
            values.push(SqlValue::Text(method.clone()));
        }
        if let Some(q) = &self.q {
            parts.push("(path LIKE ? ESCAPE '\\' OR host LIKE ? ESCAPE '\\')");
            let like = format!("%{}%", escape_like(q));
            values.push(SqlValue::Text(like.clone()));
            values.push(SqlValue::Text(like));
        }
        if parts.is_empty() {
            (String::new(), values)
        } else {
            (format!(" WHERE {}", parts.join(" AND ")), values)
        }
    }
}

/// Escape LIKE wildcards in user text so `q` stays a plain substring
/// search (the patterns are used with the default LIKE semantics).
fn escape_like(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn traffic_counters_accumulate_and_drain() {
        // Only test touching the global counters, so no other test
        // can interleave increments into these assertions.
        let _ = take_traffic_bps(10.0); // start from a drained state
        record_traffic(1_000, 5_000);
        record_traffic(500, 2_500);
        let (in_bps, out_bps) = take_traffic_bps(10.0);
        assert_eq!(in_bps, 150.0);
        assert_eq!(out_bps, 750.0);
        // Drained: a second take over the same interval reads zero.
        assert_eq!(take_traffic_bps(10.0), (0.0, 0.0));
    }

    #[test]
    fn request_bytes_estimate_counts_line_headers_and_body() {
        // "GET" (3) + "/index.html" (11) + 12 + body 100, plus two
        // headers: host(4)+example.com(11)+4, accept(6)+*(1)+4.
        let n = estimate_request_bytes(
            "GET",
            "/index.html",
            100,
            [("host".len(), "example.com".len()), ("accept".len(), "*".len())].into_iter(),
        );
        assert_eq!(n, 100 + 3 + 11 + 12 + (4 + 11 + 4) + (6 + 1 + 4));
        // No body and no headers: request line only.
        assert_eq!(estimate_request_bytes("HEAD", "/", 0, [].into_iter()), 4 + 1 + 12);
    }

    #[test]
    fn redact_sensitive_query_params_and_cap_lengths() {
        assert_eq!(
            redact_path("/cb?code=abc&next=/home&token=xyz"),
            "/cb?code=[redacted]&next=/home&token=[redacted]"
        );
        assert_eq!(
            redact_path("/x?PASSWORD=hunter2&api_key=k&%74oken=t&monkey=see&key=v"),
            "/x?PASSWORD=[redacted]&api_key=[redacted]&%74oken=[redacted]&monkey=see&key=[redacted]"
        );
        assert_eq!(redact_path("/plain/path"), "/plain/path");
        assert_eq!(
            redact_path("https://user:pass@example.com/a?secret=1#frag"),
            "https://[redacted]@example.com/a?secret=[redacted]#frag"
        );
        let row = sanitize_row(RequestLog {
            created_at: 0,
            method: "GET\r\nINJECT".into(),
            host: "h".repeat(5000),
            path: format!("/{}?token=x", "a".repeat(5000)),
            status: 200,
            latency_ms: 0,
            response_bytes: 0,
            client_ip: "1.2.3.4".into(),
            upstream: "u".repeat(5000),
            request_id: String::new(), upstream_ms: 0, timing: String::new(), user_agent: "ua\n".repeat(1000),
        });
        assert!(!row.method.contains('\n'));
        assert!(row.host.len() <= MAX_FIELD_LEN);
        assert!(row.path.len() <= MAX_PATH_LEN);
        assert!(row.upstream.len() <= MAX_FIELD_LEN);
        assert!(row.user_agent.len() <= MAX_FIELD_LEN);
    }

    #[test]
    fn status_filter_exact_and_class() {
        assert_eq!(parse_status_filter("200"), Some(StatusFilter::Exact(200)));
        assert_eq!(parse_status_filter("404"), Some(StatusFilter::Exact(404)));
        assert_eq!(parse_status_filter("2xx"), Some(StatusFilter::Class(2)));
        assert_eq!(parse_status_filter("4xx"), Some(StatusFilter::Class(4)));
        assert_eq!(parse_status_filter("5XX"), Some(StatusFilter::Class(5)));
        assert_eq!(parse_status_filter(" 301 "), Some(StatusFilter::Exact(301)));
    }

    #[test]
    fn status_filter_rejects_garbage() {
        assert_eq!(parse_status_filter(""), None);
        assert_eq!(parse_status_filter("abc"), None);
        assert_eq!(parse_status_filter("9xx"), None);
        assert_eq!(parse_status_filter("99"), None);
        assert_eq!(parse_status_filter("600"), None);
        assert_eq!(parse_status_filter("20x"), None);
    }

    #[test]
    fn query_params_are_sanitized() {
        let mut p = HashMap::new();
        p.insert("page".into(), "0".into());
        p.insert("page_size".into(), "9999".into());
        let q = RequestLogQuery::from_params(&p);
        assert_eq!(q.page, 1, "page clamps to >= 1");
        assert_eq!(q.page_size, 200, "page_size clamps to <= 200");

        let mut p = HashMap::new();
        p.insert("method".into(), "get".into());
        p.insert("status".into(), "5xx".into());
        p.insert("host".into(), " example.com ".into());
        let q = RequestLogQuery::from_params(&p);
        assert_eq!(q.method.as_deref(), Some("GET"));
        assert_eq!(q.status, Some(StatusFilter::Class(5)));
        assert_eq!(q.host.as_deref(), Some("example.com"));
        assert_eq!(q.page, 1);
        assert_eq!(q.page_size, 20);
    }

    #[test]
    fn where_clause_binds_everything() {
        let mut p = HashMap::new();
        p.insert("host".into(), "a.com".into());
        p.insert("status".into(), "4xx".into());
        p.insert("q".into(), "50%_off".into());
        let q = RequestLogQuery::from_params(&p);
        let (sql, values) = q.where_clause();
        assert_eq!(
            sql,
            " WHERE host = ? AND status >= ? AND status <= ? AND (path LIKE ? ESCAPE '\\' OR host LIKE ? ESCAPE '\\')"
        );
        assert_eq!(values.len(), 5);
        // LIKE wildcards in user text are escaped.
        match &values[3] {
            rusqlite::types::Value::Text(t) => assert_eq!(t, "%50\\%\\_off%"),
            other => panic!("expected text param, got {other:?}"),
        }
        // No filter -> no WHERE at all.
        let (sql, values) = RequestLogQuery::default().where_clause();
        assert!(sql.is_empty());
        assert!(values.is_empty());
    }
}
