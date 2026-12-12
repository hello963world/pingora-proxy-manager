//! Human-readable rendering: pretty JSON, fixed-width tables and
//! key/value detail views. All commands print through here so the
//! output style stays uniform; `--json` bypasses it with `print_json`.

use serde_json::Value;

/// Print a value as indented JSON (the `--json` output path).
pub fn print_json(v: &Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string())
    );
}

/// Render a fixed-width text table: column widths are computed from the
/// widest cell, columns are separated by a two-space gutter, and the
/// header row is followed by a separator line of dashes.
pub fn table(headers: &[&str], rows: Vec<Vec<String>>) {
    let cols = headers.len();
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in &rows {
        for (i, cell) in row.iter().enumerate().take(cols) {
            widths[i] = widths[i].max(cell.chars().count());
        }
    }
    let render = |cells: &[String]| -> String {
        let mut out = String::new();
        for (i, cell) in cells.iter().enumerate().take(cols) {
            if i > 0 {
                out.push_str("  ");
            }
            let pad = widths[i].saturating_sub(cell.chars().count());
            out.push_str(cell);
            out.push_str(&" ".repeat(pad));
        }
        out.trim_end().to_string()
    };
    let header_cells: Vec<String> = headers.iter().map(|h| h.to_string()).collect();
    println!("{}", render(&header_cells));
    let sep: Vec<String> = widths.iter().map(|w| "-".repeat(*w)).collect();
    println!("{}", sep.join("  "));
    for row in &rows {
        println!("{}", render(row));
    }
}

/// Render key/value pairs with keys aligned to the widest key. Keys may
/// be `&str` literals or owned `String`s (dynamic keys).
pub fn kv<K: AsRef<str>>(pairs: Vec<(K, String)>) {
    let width = pairs
        .iter()
        .map(|(k, _)| k.as_ref().chars().count())
        .max()
        .unwrap_or(0);
    for (k, v) in pairs {
        let k = k.as_ref();
        let pad = width - k.chars().count();
        println!("{}{}  {}", k, " ".repeat(pad), v);
    }
}

/// Format a unix-seconds timestamp as `YYYY-MM-DD HH:MM:SS` (UTC).
/// Pure arithmetic (Howard Hinnant's civil-from-days) so the CLI
/// needs no date crate. Non-positive values render as "—".
pub fn fmt_ts(secs: i64) -> String {
    if secs <= 0 {
        return "—".to_string();
    }
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, mi, sec) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    if mo <= 2 {
        y += 1;
    }
    format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{sec:02}")
}

/// Render a value as one-line JSON with readable separators
/// (`{"a": 1, "b": [2, 3]}`) — the canonical kv/table rendering for
/// nested objects and arrays, so a structured value never lands in a
/// detail view as an unspaced multi-key dump.
pub fn compact(v: &Value) -> String {
    let mut out = String::new();
    write_compact(v, &mut out);
    out
}

fn write_compact(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(&b.to_string()),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => {
            out.push_str(&serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\"")))
        }
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_compact(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            for (i, (k, val)) in map.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                out.push_str(&serde_json::to_string(k).unwrap_or_else(|_| format!("\"{k}\"")));
                out.push_str(": ");
                write_compact(val, out);
            }
            out.push('}');
        }
    }
}

/// Stringify a JSON value for table/kv cells ("—" for null/missing);
/// nested objects/arrays render via `compact`.
pub fn s(v: &Value) -> String {
    match v {
        Value::Null => "—".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        other => compact(other),
    }
}

/// A JSON number as f64 (0.0 when absent or not numeric).
pub fn f(v: &Value) -> f64 {
    v.as_f64().unwrap_or(0.0)
}

/// One-decimal formatting for percentages and rates.
pub fn f1(x: f64) -> String {
    format!("{x:.1}")
}

/// Human byte count, 1024-based (e.g. `1.9 MB`).
pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KB", "MB", "GB", "TB", "PB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    format!("{v:.1} {}", UNITS[u])
}

/// Human bytes-per-second (e.g. `12.4 KB/s`).
pub fn bps(x: f64) -> String {
    if x < 1024.0 {
        return format!("{} B/s", x.round() as u64);
    }
    format!("{}/s", bytes(x as u64))
}

/// `HH:MM:SS` (UTC) for a unix timestamp — no date, for history tables.
pub fn ts_hms(ts: i64) -> String {
    let t = ts.rem_euclid(86400);
    format!("{:02}:{:02}:{:02}", t / 3600, (t / 60) % 60, t % 60)
}
