//! Per-proxy-host branding (opt-in, `ProxyHost.branding_enabled`).
//!
//! Contract (documented in README/docs, no brand hardcoded in code):
//! - Static files live under `<data_dir>/branding/<host-id>/` and are
//!   served only on the fixed branding routes: `/logo.svg`,
//!   `/favicon.ico`, `/apple-touch-icon.png`, `/site.webmanifest`
//!   (same-named files in the host's branding directory) and
//!   `/nastaro/*` (files under its `nastaro/` subdirectory).
//!   A missing file falls through to the upstream untouched.
//! - HTML responses (text/html, GET, 200, identity encoding, outside
//!   API/JMAP/auth paths) are rewritten in a bounded buffer: the
//!   configured title text is replaced, favicon / apple-touch-icon /
//!   manifest links are pointed at `/nastaro/...` (hash-proof, with
//!   `integrity` removed when the href changes), and
//!   `/nastaro/branding.js` is injected before `</body>`.
//! - Everything is fail-safe: oversized or non-UTF-8 HTML, a missing
//!   `</body>`, or any path that tries to escape the branding
//!   directory leaves the upstream response exactly as it was.

use std::path::{Path, PathBuf};

/// Upper bound on HTML we are willing to buffer for rewriting.
/// Panel index pages are a few KB; anything bigger streams through
/// unrewritten rather than risking memory or latency.
pub const MAX_REWRITE_BYTES: usize = 2 * 1024 * 1024;

/// Script injected into rewritten HTML.
pub const BRANDING_SCRIPT_PATH: &str = "/nastaro/branding.js";

const EXACT_ROUTES: &[&str] = &[
    "/logo.svg",
    "/favicon.ico",
    "/apple-touch-icon.png",
    "/site.webmanifest",
];

/// Percent-decode one path segment stack, rejecting anything that
/// could escape the branding directory: `..`, backslashes, NUL and
/// empty/dot segments. Decoding is byte-accurate then UTF-8
/// validated, so a percent-encoded multi-byte filename (e.g.
/// Persian) resolves to the real file instead of mojibake.
/// Returns the clean relative path segments.
fn clean_segments(raw: &str) -> Option<Vec<String>> {
    let bytes = raw.as_bytes();
    let mut decoded: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?;
            let byte = u8::from_str_radix(hex, 16).ok()?;
            if byte == 0 {
                return None;
            }
            decoded.push(byte);
            i += 3;
        } else {
            decoded.push(bytes[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8(decoded).ok()?;
    if decoded.contains('\\') || decoded.contains('\0') {
        return None;
    }
    let mut out = Vec::new();
    for seg in decoded.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        out.push(seg.to_string());
    }
    Some(out)
}

/// Resolve a branding route to a file inside
/// `<data_dir>/branding/<host-id>/`, or None when the path is not a
/// branding route, the file does not exist, or the resolved path
/// would escape the host's branding directory (symlinks included:
/// both sides are canonicalized before the prefix check).
pub fn static_file_for(data_dir: &Path, host_id: i64, path: &str) -> Option<PathBuf> {
    let path = path.split('?').next().unwrap_or(path);
    let base = data_dir.join("branding").join(host_id.to_string());
    let rel: PathBuf = if EXACT_ROUTES.contains(&path) {
        PathBuf::from(path.trim_start_matches('/'))
    } else if let Some(rest) = path.strip_prefix("/nastaro/") {
        let segs = clean_segments(rest)?;
        if segs.is_empty() {
            return None;
        }
        let mut p = PathBuf::from("nastaro");
        for seg in segs {
            p.push(seg);
        }
        p
    } else {
        return None;
    };
    let candidate = base.join(rel);
    let canon_base = base.canonicalize().ok()?;
    let canon = candidate.canonicalize().ok()?;
    if !canon.starts_with(&canon_base) || !canon.is_file() {
        return None;
    }
    Some(canon)
}

/// Open a branding static file and return the handle with metadata
/// taken from that same handle, so the ETag/length describe the
/// bytes actually read. On Unix the opened file's real path
/// (/proc/self/fd) is re-checked against the branding directory,
/// closing the symlink-swap window between canonicalize and open.
/// Blocking I/O: call from spawn_blocking.
pub fn open_static_file(
    data_dir: &Path,
    host_id: i64,
    path: &str,
) -> Option<(std::fs::File, std::fs::Metadata, PathBuf)> {
    let resolved = static_file_for(data_dir, host_id, path)?;
    let file = std::fs::File::open(&resolved).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let base = data_dir.join("branding").join(host_id.to_string());
        let canon_base = base.canonicalize().ok()?;
        let fd_path = format!("/proc/self/fd/{}", file.as_raw_fd());
        let real = std::fs::read_link(&fd_path).ok()?;
        if !real.starts_with(&canon_base) {
            return None;
        }
    }
    Some((file, meta, resolved))
}

/// Content-Type for a branding file, by extension.
pub fn mime_for(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "webmanifest" => "application/manifest+json",
        "json" => "application/json",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "html" => "text/html; charset=utf-8",
        "txt" => "text/plain; charset=utf-8",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        _ => "application/octet-stream",
    }
}

/// Strong ETag from length + mtime (nanosecond resolution): any
/// file replacement changes it, so revalidation is exact.
pub fn etag_for(meta: &std::fs::Metadata) -> String {
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| (d.as_secs(), d.subsec_nanos()))
        .unwrap_or((0, 0));
    format!("\"{:x}-{:x}-{:x}\"", meta.len(), mtime.0, mtime.1)
}

/// Cache policy for a branding file: a really-hashed filename gets
/// the immutable year (same rule as proxied assets); everything
/// else revalidates hourly against the ETag, so a replaced logo
/// shows up without a hard refresh.
pub fn cache_control_for(request_path: &str, behind_access_list: bool) -> &'static str {
    // Behind an access list the bytes are only for authenticated /
    // allow-listed clients: never a shared-cache policy.
    if behind_access_list {
        return "private, no-store";
    }
    if crate::compress::is_immutable_asset(request_path) {
        "public, max-age=31536000, immutable"
    } else {
        "public, max-age=3600, must-revalidate"
    }
}

/// Could this request path plausibly return an HTML document?
/// Used to limit identity-encoding requests (Accept-Encoding
/// removal) to real page navigations instead of every GET: known
/// asset/download extensions are never HTML.
pub fn may_be_html_path(path: &str) -> bool {
    if is_excluded_path(path) {
        return false;
    }
    let p = path.split('?').next().unwrap_or(path);
    let last = p.rsplit('/').next().unwrap_or("");
    match last.rsplit_once('.') {
        None => true,
        Some((_, ext)) => ext.eq_ignore_ascii_case("html") || ext.eq_ignore_ascii_case("htm"),
    }
}

/// Paths whose HTML must never be rewritten: APIs and auth flows
/// answer machines or carry credentials, not brandable pages.
pub fn is_excluded_path(path: &str) -> bool {
    let p = crate::compress::normalized_guard_path(path);
    p == "/api"
        || p.starts_with("/api/")
        || p == "/jmap"
        || p.starts_with("/jmap/")
        || p.starts_with("/.well-known/")
        || p == "/auth"
        || p.starts_with("/auth/")
        || p == "/oauth"
        || p.starts_with("/oauth/")
        || p.starts_with("/openid")
        || p == "/token"
        || p.starts_with("/nastaro/")
}

/// Decide whether this upstream response may be buffered and
/// rewritten. Identity encoding only: the data plane asks the
/// upstream for identity on branding hosts, and a body that still
/// arrives encoded streams through untouched (no decompression
/// guessing on the hot path).
pub fn should_rewrite_html(
    method: &str,
    status: u16,
    path: &str,
    content_type: Option<&str>,
    content_encoding: Option<&str>,
    content_length: Option<u64>,
    has_range: bool,
    cache_control: Option<&str>,
) -> bool {
    if !method.eq_ignore_ascii_case("GET") || status != 200 || has_range {
        return false;
    }
    // RFC 9111 no-transform: the origin forbids intermediaries
    // from modifying the payload.
    if cache_control.is_some_and(|cc| {
        cc.split(',')
            .any(|t| t.trim().eq_ignore_ascii_case("no-transform"))
    }) {
        return false;
    }
    if is_excluded_path(path) {
        return false;
    }
    if content_encoding.is_some_and(|v| !v.trim().is_empty() && !v.eq_ignore_ascii_case("identity"))
    {
        return false;
    }
    if content_length.is_some_and(|n| n as usize > MAX_REWRITE_BYTES) {
        return false;
    }
    content_type.is_some_and(|ct| {
        ct.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("text/html")
    })
}

fn find_case_insensitive(haystack: &str, needle: &str, from: usize) -> Option<usize> {
    let hay = haystack.as_bytes();
    let nee = needle.as_bytes();
    if nee.is_empty() || hay.len() < nee.len() || from > hay.len() - nee.len() {
        return None;
    }
    (from..=hay.len() - nee.len()).find(|&i| hay[i..i + nee.len()].eq_ignore_ascii_case(nee))
}

#[derive(Clone, Copy, PartialEq)]
enum IconKind {
    Favicon,
    AppleTouch,
    Manifest,
}

impl IconKind {
    fn target(self) -> &'static str {
        match self {
            IconKind::Favicon => "/nastaro/favicon.ico",
            IconKind::AppleTouch => "/nastaro/apple-touch-icon.png",
            IconKind::Manifest => "/nastaro/site.webmanifest",
        }
    }
}

/// Classify a <link> tag by its `rel` tokens (exact) and, only
/// when rel is absent, its `type`. The href filename alone never
/// classifies: a stylesheet named favicon.css stays a stylesheet,
/// and an icon with an unusual filename but rel="icon" is an icon.
fn classify_link(rel: &str, type_attr: &str) -> Option<IconKind> {
    let tokens: Vec<String> = rel
        .split_whitespace()
        .map(|t| t.to_ascii_lowercase())
        .collect();
    if tokens
        .iter()
        .any(|t| t == "apple-touch-icon" || t == "apple-touch-icon-precomposed")
    {
        return Some(IconKind::AppleTouch);
    }
    if tokens.iter().any(|t| t == "manifest") {
        return Some(IconKind::Manifest);
    }
    if tokens.iter().any(|t| t == "icon") {
        return Some(IconKind::Favicon);
    }
    if tokens.is_empty() {
        let ty = type_attr
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        return match ty.as_str() {
            "image/x-icon" | "image/vnd.microsoft.icon" => Some(IconKind::Favicon),
            "application/manifest+json" => Some(IconKind::Manifest),
            _ => None,
        };
    }
    None
}

/// Parse the attributes of one tag's inner text (between `<link`
/// and `>`), returning (name, value, value_range, attr_range) with
/// ranges relative to `inner`. Handles double/single/unquoted.
fn parse_attrs(inner: &str) -> Vec<(String, String, (usize, usize), (usize, usize))> {
    let bytes = inner.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] as char).is_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'/' {
            break;
        }
        let name_start = i;
        while i < bytes.len()
            && !(bytes[i] as char).is_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let name = inner[name_start..i].to_ascii_lowercase();
        while i < bytes.len() && (bytes[i] as char).is_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        let mut value_range = (i, i);
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && (bytes[i] as char).is_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                value = inner[start..i].to_string();
                value_range = (start, i);
                if i < bytes.len() {
                    i += 1;
                }
            } else {
                let start = i;
                while i < bytes.len() && !(bytes[i] as char).is_whitespace() {
                    i += 1;
                }
                value = inner[start..i].to_string();
                value_range = (start, i);
            }
        }
        if !name.is_empty() {
            out.push((name, value, value_range, (name_start, i)));
        }
    }
    out
}

/// Rewrite one <link ...> tag when it is an icon/manifest link:
/// point href at the branding file and drop `integrity` (the hash
/// described the old file; keeping it would make the browser
/// refuse the new one). Other tags return unchanged.
fn rewrite_link_tag(tag: &str) -> String {
    // tag includes the angle brackets.
    let inner = &tag[5..tag.len() - 1]; // after "<link", before ">"
    let attrs = parse_attrs(inner);
    let get = |name: &str| attrs.iter().find(|a| a.0 == name);
    let rel = get("rel").map(|a| a.1.clone()).unwrap_or_default();
    let type_attr = get("type").map(|a| a.1.clone()).unwrap_or_default();
    let Some(href) = get("href") else {
        return tag.to_string();
    };
    let Some(kind) = classify_link(&rel, &type_attr) else {
        return tag.to_string();
    };
    let target = kind.target();
    if href.1 == target && get("integrity").is_none() {
        return tag.to_string();
    }
    // Apply edits back-to-front so ranges stay valid.
    let mut edits: Vec<((usize, usize), String)> = vec![(href.2, target.to_string())];
    if let Some(integrity) = get("integrity") {
        // Remove the attribute plus one preceding space.
        let (mut start, end) = integrity.3;
        if start > 0 && inner.as_bytes()[start - 1] == b' ' {
            start -= 1;
        }
        edits.push(((start, end), String::new()));
    }
    edits.sort_by_key(|e| std::cmp::Reverse(e.0 .0));
    let mut new_inner = inner.to_string();
    for ((start, end), replacement) in edits {
        new_inner.replace_range(start..end, &replacement);
    }
    format!("<link{}>", new_inner)
}

/// End index (exclusive) of the tag starting at `open` ('<'),
/// respecting quoted attribute values; None when unterminated.
fn tag_end(html: &str, open: usize) -> Option<usize> {
    let bytes = html.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = open + 1;
    while i < bytes.len() {
        match quote {
            Some(q) => {
                if bytes[i] == q {
                    quote = None;
                }
            }
            None => match bytes[i] {
                b'"' | b'\'' => quote = Some(bytes[i]),
                b'>' => return Some(i + 1),
                _ => {}
            },
        }
        i += 1;
    }
    None
}

/// Tag name at `open` ('<'), lowercased, with a leading '/' for
/// closing tags; empty for declarations/comments handled elsewhere.
fn tag_name(html: &str, open: usize) -> String {
    let bytes = html.as_bytes();
    let mut i = open + 1;
    let mut name = String::new();
    if bytes.get(i) == Some(&b'/') {
        name.push('/');
        i += 1;
    }
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-') {
        name.push((bytes[i] as char).to_ascii_lowercase());
        i += 1;
    }
    name
}

/// Full HTML branding rewrite, context-aware: comments, script /
/// style / textarea raw text and inline SVG are copied verbatim
/// (a `<title>` or `</body>` inside them is not document markup),
/// only the real document title and real icon/manifest links are
/// rewritten, and the branding script is injected before the last
/// real `</body>` unless a real script tag already loads it.
/// Pure and total: any shape it does not recognize passes through
/// unchanged.
pub fn rewrite_html(html: &str, title_from: &str, title_to: &str) -> String {
    let mut out = String::with_capacity(html.len() + 64);
    let mut pos = 0usize;
    let mut svg_depth = 0usize;
    let mut title_done = false;
    let mut script_present = false;
    // Byte offset in `out` of the last real </body>.
    let mut body_close_at: Option<usize> = None;
    while pos < html.len() {
        let Some(rel_lt) = html[pos..].find('<') else {
            out.push_str(&html[pos..]);
            break;
        };
        let lt = pos + rel_lt;
        out.push_str(&html[pos..lt]);
        // Comments and CDATA: verbatim.
        if html[lt..].starts_with("<!--") {
            let end = html[lt + 4..]
                .find("-->")
                .map(|i| lt + 4 + i + 3)
                .unwrap_or(html.len());
            out.push_str(&html[lt..end]);
            pos = end;
            continue;
        }
        if html[lt..].starts_with("<![CDATA[") {
            let end = html[lt + 9..]
                .find("]]>")
                .map(|i| lt + 9 + i + 3)
                .unwrap_or(html.len());
            out.push_str(&html[lt..end]);
            pos = end;
            continue;
        }
        let name = tag_name(html, lt);
        if name.is_empty() {
            // Declaration, processing instruction or stray '<'.
            match tag_end(html, lt) {
                Some(end) => {
                    out.push_str(&html[lt..end]);
                    pos = end;
                }
                None => {
                    out.push_str(&html[lt..]);
                    break;
                }
            }
            continue;
        }
        let Some(end) = tag_end(html, lt) else {
            out.push_str(&html[lt..]);
            break;
        };
        let tag = &html[lt..end];
        let self_closing = tag.trim_end_matches('>').trim_end().ends_with('/');
        match name.as_str() {
            "svg" if !self_closing => {
                svg_depth += 1;
                out.push_str(tag);
                pos = end;
            }
            "/svg" => {
                svg_depth = svg_depth.saturating_sub(1);
                out.push_str(tag);
                pos = end;
            }
            _ if svg_depth > 0 => {
                out.push_str(tag);
                pos = end;
            }
            "script" | "style" | "textarea" if !self_closing => {
                if name == "script" {
                    let inner = &tag[7..tag.len() - 1];
                    if parse_attrs(inner).iter().any(|a| {
                        a.0 == "src" && a.1.split(['?', '#']).next() == Some(BRANDING_SCRIPT_PATH)
                    }) {
                        script_present = true;
                    }
                }
                let close = format!("</{name}>");
                let block_end = find_case_insensitive(html, &close, end)
                    .map(|i| i + close.len())
                    .unwrap_or(html.len());
                out.push_str(&html[lt..block_end]);
                pos = block_end;
            }
            "title" if !self_closing => {
                let block_end = find_case_insensitive(html, "</title>", end)
                    .map(|i| i + "</title>".len())
                    .unwrap_or(html.len());
                let inner_end = find_case_insensitive(html, "</title>", end).unwrap_or(html.len());
                let inner = &html[end..inner_end];
                if !title_done
                    && !title_from.is_empty()
                    && !title_to.is_empty()
                    && title_from != title_to
                    && inner.contains(title_from)
                {
                    let escaped = title_to
                        .replace('&', "&amp;")
                        .replace('<', "&lt;")
                        .replace('>', "&gt;");
                    out.push_str(tag);
                    out.push_str(&inner.replace(title_from, &escaped));
                    out.push_str(&html[inner_end..block_end]);
                    title_done = true;
                } else {
                    out.push_str(&html[lt..block_end]);
                }
                pos = block_end;
            }
            "link" => {
                out.push_str(&rewrite_link_tag(tag));
                pos = end;
            }
            "/body" => {
                body_close_at = Some(out.len());
                out.push_str(tag);
                pos = end;
            }
            _ => {
                out.push_str(tag);
                pos = end;
            }
        }
    }
    if !script_present {
        if let Some(at) = body_close_at {
            let script = format!("<script src=\"{BRANDING_SCRIPT_PATH}\" defer></script>");
            out.insert_str(at, &script);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("ppm-branding-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("branding/7/nastaro")).unwrap();
        dir
    }

    #[test]
    fn static_routes_and_traversal_guard() {
        let dir = temp_dir("static");
        std::fs::write(dir.join("branding/7/logo.svg"), "<svg/>").unwrap();
        std::fs::write(dir.join("branding/7/nastaro/branding.js"), "x=1").unwrap();
        std::fs::write(dir.join("secret.txt"), "nope").unwrap();

        assert!(static_file_for(&dir, 7, "/logo.svg").is_some());
        assert!(static_file_for(&dir, 7, "/nastaro/branding.js").is_some());
        // Missing file falls through (None), other routes untouched.
        assert!(static_file_for(&dir, 7, "/favicon.ico").is_none());
        assert!(static_file_for(&dir, 7, "/index.html").is_none());
        assert!(static_file_for(&dir, 7, "/nastaro/").is_none());
        // Traversal in every spelling is refused.
        for evil in [
            "/nastaro/../secret.txt",
            "/nastaro/%2e%2e/secret.txt",
            "/nastaro/..%2fsecret.txt",
            "/nastaro/..\\secret.txt",
            "/nastaro/%2e%2e%2fsecret.txt",
        ] {
            assert!(static_file_for(&dir, 7, evil).is_none(), "{evil}");
        }
        // Another host's directory is not reachable.
        assert!(static_file_for(&dir, 8, "/logo.svg").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mime_and_cache_policy() {
        assert_eq!(mime_for(Path::new("logo.svg")), "image/svg+xml");
        assert_eq!(mime_for(Path::new("favicon.ico")), "image/x-icon");
        assert_eq!(
            mime_for(Path::new("site.webmanifest")),
            "application/manifest+json"
        );
        assert_eq!(
            mime_for(Path::new("branding.js")),
            "text/javascript; charset=utf-8"
        );
        assert_eq!(
            cache_control_for("/nastaro/app-1234abcd.js", false),
            "public, max-age=31536000, immutable"
        );
        assert_eq!(
            cache_control_for("/logo.svg", false),
            "public, max-age=3600, must-revalidate"
        );
    }

    #[test]
    fn rewrite_decision_excludes_api_jmap_auth() {
        let ok =
            |path, ct, ce| should_rewrite_html("GET", 200, path, ct, ce, Some(1000), false, None);
        assert!(ok("/", Some("text/html; charset=utf-8"), None));
        assert!(ok("/admin", Some("text/html"), Some("identity")));
        assert!(!ok("/api/me", Some("text/html"), None));
        assert!(!ok("/%61pi/me", Some("text/html"), None));
        assert!(!ok("/jmap%2faccount", Some("text/html"), None));
        assert!(!ok("/jmap", Some("text/html"), None));
        assert!(!ok("/auth/login", Some("text/html"), None));
        assert!(!ok("/oauth/token", Some("text/html"), None));
        assert!(!ok("/", Some("application/json"), None));
        assert!(!ok("/", Some("text/html"), Some("gzip")));
        assert!(!should_rewrite_html(
            "POST",
            200,
            "/",
            Some("text/html"),
            None,
            None,
            false,
            None
        ));
        assert!(!should_rewrite_html(
            "GET",
            200,
            "/",
            Some("text/html"),
            None,
            Some((MAX_REWRITE_BYTES + 1) as u64),
            false,
            None
        ));
    }

    #[test]
    fn html_rewrite_title_links_script() {
        let html = "<!doctype html><html><head>\
            <title>Stalwart Management</title>\
            <link rel=\"icon\" href=\"/assets/favicon-AbC123dE.ico\" integrity=\"sha384-xyz\">\
            <link rel=\"apple-touch-icon\" sizes=\"180x180\" href='/apple-touch-icon-180x180.png?v=3'>\
            <link rel=\"manifest\" href=\"/site.webmanifest\">\
            <link rel=\"stylesheet\" href=\"/assets/index-1234abcd.css\">\
            </head><body><h1>Stalwart Management</h1></body></html>";
        let out = rewrite_html(html, "Stalwart Management", "Nastaro Mail");
        assert!(out.contains("<title>Nastaro Mail</title>"), "{out}");
        // Body copy is not the title: left alone.
        assert!(out.contains("<h1>Stalwart Management</h1>"));
        assert!(out.contains("href=\"/nastaro/favicon.ico\""), "{out}");
        assert!(!out.contains("integrity"), "{out}");
        assert!(
            out.contains("href='/nastaro/apple-touch-icon.png'"),
            "{out}"
        );
        assert!(out.contains("href=\"/nastaro/site.webmanifest\""), "{out}");
        // Stylesheet link untouched.
        assert!(out.contains("/assets/index-1234abcd.css"));
        assert!(
            out.contains("<script src=\"/nastaro/branding.js\" defer></script></body>"),
            "{out}"
        );
        // Idempotent: a second pass changes nothing.
        assert_eq!(
            rewrite_html(&out, "Stalwart Management", "Nastaro Mail"),
            out
        );
    }

    #[test]
    fn html_rewrite_fail_safe_shapes() {
        // No </body>: no injection, no corruption.
        let out = rewrite_html("<title>Old</title><p>x", "Old", "New");
        assert_eq!(out, "<title>New</title><p>x");
        // Empty title config: title untouched, links still rewritten.
        let out = rewrite_html(
            "<title>Keep</title><link rel=\"icon\" href=\"/favicon.ico\"></body>",
            "",
            "",
        );
        assert!(out.contains("<title>Keep</title>"));
        assert!(out.contains("/nastaro/favicon.ico"));
    }

    #[test]
    fn rewrite_respects_no_transform_and_rel_type_classification() {
        assert!(!should_rewrite_html(
            "GET",
            200,
            "/",
            Some("text/html"),
            None,
            Some(100),
            false,
            Some("public, no-transform")
        ));
        let html = "<html><head><title>Old</title>\
            <link rel=\"stylesheet\" href=\"/favicon.css\">\
            <link rel=\"icon\" href=\"/weird-name.png\">\
            <link type=\"application/manifest+json\" href=\"/m.json\">\
            <link rel=\"stylesheet\" type=\"image/x-icon\" href=\"/x.ico\">\
            </head><body></body></html>";
        let out = rewrite_html(html, "Old", "New");
        assert!(out.contains("href=\"/favicon.css\""), "{out}");
        assert!(out.contains("href=\"/nastaro/favicon.ico\""), "{out}");
        assert!(out.contains("href=\"/nastaro/site.webmanifest\""), "{out}");
        assert!(out.contains("href=\"/x.ico\""), "{out}");
    }

    #[test]
    fn rewrite_skips_comment_script_and_svg_contexts() {
        let html = "<html><head><!-- <title>Old</title> </body> -->\
            <script>var s = \"<title>Old</title></body> /nastaro/branding.js\";</script>\
            <title>Old</title></head><body>\
            <svg><title>Old</title><link rel=\"icon\" href=\"/svg.ico\"/></svg>\
            </body></html>";
        let out = rewrite_html(html, "Old", "New");
        // Comment, JS string and SVG title untouched; real title done.
        assert!(out.contains("<!-- <title>Old</title>"), "{out}");
        assert!(out.contains("<title>New</title>"), "{out}");
        assert!(out.contains("<svg><title>Old</title>"), "{out}");
        assert!(out.contains("href=\"/svg.ico\""), "{out}");
        // Script injected before the real </body> despite the string
        // mentioning the path inside JS.
        assert!(
            out.contains("<script src=\"/nastaro/branding.js\" defer></script></body>"),
            "{out}"
        );
    }

    #[test]
    fn static_utf8_filename_and_access_list_cache() {
        let dir = temp_dir("utf8");
        std::fs::write(dir.join("branding/7/nastaro/لوگو.svg"), "<svg/>").unwrap();
        let encoded = "/nastaro/%D9%84%D9%88%DA%AF%D9%88.svg";
        assert!(static_file_for(&dir, 7, encoded).is_some());
        assert_eq!(cache_control_for("/logo.svg", true), "private, no-store");
        assert_eq!(
            cache_control_for("/nastaro/app-1234abcd.js", true),
            "private, no-store"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
