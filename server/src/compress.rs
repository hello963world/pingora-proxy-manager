//! Upstream response compression + cache-header rules (data plane).
//!
//! PPM's own static frontend already serves pre-compressed `.br`/`.gz`
//! files with immutable caching (api.rs), but proxied upstream
//! responses passed through untouched: a 6.7 MiB uncompressed WASM
//! admin app (Stalwart) with no cache headers made its panel load
//! slowly / blank. This module lets the proxy compress upstream
//! bodies on the fly (streaming, chunk by chunk) and inject sane
//! cache headers for hashed static assets and HTML entry points.
//!
//! Safety rules:
//! - Only compressible content types; never re-encode a body that
//!   already carries Content-Encoding, never touch 1xx/204/205/304/206,
//!   HEAD, Range, `Cache-Control: no-transform` or
//!   `text/event-stream` (SSE must flush event by event, unbuffered
//!   by an encoder) responses.
//! - Cache headers are injected only when the upstream sent no
//!   Cache-Control of its own, never under `/api/`, and never on
//!   responses with Set-Cookie or requests carrying Cookie or
//!   Authorization — API/auth responses keep exactly the headers
//!   the upstream chose. A one-year immutable policy is injected
//!   only for a filename that really carries a content hash; living
//!   under `/assets/`, `/_astro/` or `/static/` is not enough.
//! - Encoder failures are returned to the caller, never swallowed:
//!   once Content-Encoding is on the wire a silent truncation would
//!   corrupt the body, so the data plane aborts the stream instead.

use std::io::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Brotli,
    Gzip,
    Zstd,
}

impl Encoding {
    pub fn header_value(self) -> &'static str {
        match self {
            Encoding::Brotli => "br",
            Encoding::Gzip => "gzip",
            Encoding::Zstd => "zstd",
        }
    }
}

/// Pick an encoding from an Accept-Encoding header value, honoring
/// q-values (q=0 forbids). Brotli wins ties (smaller for text/WASM).
/// `*` counts for both. Returns None when neither is acceptable.
pub fn negotiate(accept_encoding: Option<&str>) -> Option<Encoding> {
    negotiate_with(accept_encoding, false)
}

/// zstd is opt-in per host (phase 5 part 5): only negotiated when
/// the host enabled it, so existing hosts keep br/gzip exactly.
pub fn negotiate_with(accept_encoding: Option<&str>, allow_zstd: bool) -> Option<Encoding> {
    let header = accept_encoding?;
    let mut q_br: Option<f32> = None;
    let mut q_gzip: Option<f32> = None;
    let mut q_zstd: Option<f32> = None;
    let mut q_star: Option<f32> = None;
    for part in header.split(',') {
        let mut pieces = part.split(';');
        let token = pieces.next().unwrap_or("").trim().to_ascii_lowercase();
        // First occurrence of a token wins (later duplicates must not
        // resurrect a q=0 refusal or downgrade an explicit accept).
        let slot = match token.as_str() {
            "br" => &mut q_br,
            "gzip" | "x-gzip" => &mut q_gzip,
            "zstd" if allow_zstd => &mut q_zstd,
            "*" => &mut q_star,
            _ => continue,
        };
        if slot.is_some() {
            continue;
        }
        let mut q = 1.0f32;
        let mut seen_q = false;
        for param in pieces {
            let param = param.trim();
            // Parameter names are case-insensitive (`Q=0` forbids too);
            // first q parameter wins.
            if seen_q {
                continue;
            }
            if let Some((name, v)) = param.split_once('=') {
                if name.trim().eq_ignore_ascii_case("q") {
                    seen_q = true;
                    // RFC 9110 qvalue: 0..=1, at most 3 decimals.
                    // Anything else (2, -1, NaN, inf, junk) is invalid
                    // and treated as q=0 — never as acceptance.
                    q = parse_qvalue(v.trim()).unwrap_or(0.0);
                }
            }
        }
        *slot = Some(q);
    }
    let br = q_br.or(q_star).unwrap_or(0.0);
    let gzip = q_gzip.or(q_star).unwrap_or(0.0);
    let zstd = if allow_zstd { q_zstd.or(q_star).unwrap_or(0.0) } else { 0.0 };
    if zstd > 0.0 && zstd >= br && zstd >= gzip {
        Some(Encoding::Zstd)
    } else if br > 0.0 && br >= gzip {
        Some(Encoding::Brotli)
    } else if gzip > 0.0 {
        Some(Encoding::Gzip)
    } else {
        None
    }
}

fn parse_qvalue(v: &str) -> Option<f32> {
    // Grammar: "0" ["." 0*3DIGIT] / "1" ["." 0*3"0"]
    let (int, frac) = match v.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (v, None),
    };
    if int != "0" && int != "1" {
        return None;
    }
    if let Some(f) = frac {
        if f.len() > 3 || !f.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if int == "1" && f.bytes().any(|b| b != b'0') {
            return None;
        }
    }
    v.parse::<f32>().ok().filter(|q| (0.0..=1.0).contains(q))
}

/// Content types worth compressing. Already-compressed media
/// (images/video/archives) and unknown binary types are excluded.
pub fn compressible_content_type(content_type: Option<&str>) -> bool {
    let Some(ct) = content_type else { return false };
    let ct = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    // Server-Sent Events: an encoder buffers/flushes on its own
    // schedule and would delay or coalesce events. Never compress.
    if ct == "text/event-stream" {
        return false;
    }
    if ct.starts_with("text/") {
        return true;
    }
    matches!(
        ct.as_str(),
        "application/wasm"
            | "application/javascript"
            | "application/x-javascript"
            | "application/json"
            | "application/ld+json"
            | "application/xml"
            | "application/xhtml+xml"
            | "application/rss+xml"
            | "application/atom+xml"
            | "application/manifest+json"
            | "application/x-font-ttf"
            | "application/x-font-otf"
            | "font/ttf"
            | "font/otf"
            | "image/svg+xml"
            | "image/x-icon"
            | "image/vnd.microsoft.icon"
    ) || ct.ends_with("+json")
        || ct.ends_with("+xml")
}

/// Decide whether this upstream response may be compressed.
/// `content_length` is the upstream's, when known: tiny bodies are
/// not worth the CPU/header overhead.
#[allow(clippy::too_many_arguments)]
pub fn should_compress(
    method: &str,
    status: u16,
    content_type: Option<&str>,
    content_encoding: Option<&str>,
    cache_control: Option<&str>,
    content_length: Option<u64>,
    has_range: bool,
    request_has_authorization: bool,
    request_has_cookie: bool,
    response_has_set_cookie: bool,
) -> bool {
    // BREACH: compressing a response that reflects secrets alongside
    // attacker-chosen input leaks via compressed length. Any
    // credential-bearing request/response, or a response the
    // upstream marked private/no-store, is never compressed.
    if request_has_authorization || request_has_cookie || response_has_set_cookie {
        return false;
    }
    if method.eq_ignore_ascii_case("HEAD") || has_range {
        return false;
    }
    // 1xx, 204, 205, 304 have no (or no transformable) body; 206 is a
    // byte range of the identity representation.
    if status < 200 || matches!(status, 204 | 205 | 206 | 304) {
        return false;
    }
    if content_encoding.is_some_and(|v| !v.trim().is_empty() && !v.eq_ignore_ascii_case("identity"))
    {
        return false;
    }
    if cache_control.is_some_and(|v| {
        v.split(',').any(|d| {
            let d = d.trim().split('=').next().unwrap_or("").trim();
            d.eq_ignore_ascii_case("no-transform")
                || d.eq_ignore_ascii_case("private")
                || d.eq_ignore_ascii_case("no-store")
        })
    }) {
        return false;
    }
    if content_length.is_some_and(|n| n < 1024) {
        return false;
    }
    compressible_content_type(content_type)
}

const STATIC_EXTENSIONS: &[&str] = &[
    "js", "mjs", "css", "wasm", "woff", "woff2", "ttf", "otf", "eot", "png", "jpg", "jpeg", "gif",
    "webp", "avif", "svg", "ico", "map", "json",
];

/// One filename segment looks like a content hash: 8+ alphanumerics
/// mixing letters and digits, and either hex (webpack/Astro
/// `[contenthash]`), mixed-case (Vite/Rollup base64-ish hashes), or
/// long enough that a human-chosen word+number is implausible.
/// Deliberately fail-safe: `password123.js`, `bootstrap5.css` and
/// `logo-20240101.png` are NOT hashes, and a hash-like segment in
/// first position (the whole stem) must be at least 16 chars.
fn segment_is_hash(seg: &str, first: bool) -> bool {
    if seg.len() < 8 || seg.len() > 64 {
        return false;
    }
    if !seg.chars().all(|c| c.is_ascii_alphanumeric()) {
        return false;
    }
    let has_digit = seg.chars().any(|c| c.is_ascii_digit());
    let has_lower = seg.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = seg.chars().any(|c| c.is_ascii_uppercase());
    if !has_digit || !(has_lower || has_upper) {
        return false;
    }
    let is_hex = seg.chars().all(|c| c.is_ascii_hexdigit());
    let strong = is_hex || (has_lower && has_upper) || seg.len() >= 20;
    if !strong {
        return false;
    }
    !first || seg.len() >= 16
}

fn filename_is_hashed(filename: &str) -> bool {
    let stem = filename
        .rsplit_once('.')
        .map(|(s, _)| s)
        .unwrap_or(filename);
    stem.split(['-', '_', '.'])
        .enumerate()
        .any(|(i, seg)| segment_is_hash(seg, i == 0))
}

/// Normalize a path for guard checks (API/auth/branding/cache):
/// percent-decode twice, backslashes become slashes, `;path-params`
/// are stripped per segment, dot segments resolve lexically (never
/// above the root) and duplicate slashes collapse. An upstream
/// that decodes or normalizes any of these spellings must not let
/// `/assets/../api/...`, `/api\...` or `/;x/api/...` slip past a
/// guard that only recognizes the canonical `/api/...`.
pub fn normalized_guard_path(path: &str) -> String {
    let mut p = path.split('?').next().unwrap_or(path).to_string();
    for _ in 0..2 {
        let bytes = p.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                if let Ok(v) =
                    u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""), 16)
                {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        let next = String::from_utf8_lossy(&out).into_owned();
        if next == p {
            break;
        }
        p = next;
    }
    let p = p.replace('\\', "/");
    let trailing_slash = p.ends_with('/') || p.ends_with("/.") || p.ends_with("/..");
    let mut segments: Vec<&str> = Vec::new();
    for raw in p.split('/') {
        // Strip matrix/path parameters (`;jsessionid=...`): servlet
        // containers route on the part before the semicolon.
        let seg = raw.split(';').next().unwrap_or("");
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            _ => segments.push(seg),
        }
    }
    let mut out = String::from("/");
    out.push_str(&segments.join("/"));
    if trailing_slash && !out.ends_with('/') {
        out.push('/');
    }
    out.to_ascii_lowercase()
}

/// True when the path is the panel/upstream API namespace. Cache
/// headers are never injected there, whatever the filename or
/// content type looks like.
pub fn is_api_path(path: &str) -> bool {
    let p = normalized_guard_path(path);
    p == "/api" || p.starts_with("/api/")
}

/// True only for a static asset whose filename really carries a
/// content hash (Vite `index-AbC123dE.js`, webpack
/// `main.9f2ab41c.css`, a hashed WASM bundle). The directory alone
/// (`/assets/app.js`, `/_astro/page.css`, `/static/logo.png`)
/// proves nothing about versioning, so it earns no immutable
/// policy — a redeployed file at the same URL must not be pinned
/// in browsers for a year.
pub fn is_immutable_asset(path: &str) -> bool {
    if is_api_path(path) {
        return false;
    }
    let path = path.split('?').next().unwrap_or(path);
    let lower = path.to_ascii_lowercase();
    let filename = lower.rsplit('/').next().unwrap_or("");
    // Hash detection runs on the original-case filename: mixed case
    // is one of the hash signals, lowercasing would erase it.
    let orig_filename = path.rsplit('/').next().unwrap_or("");
    let ext = filename.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    if !STATIC_EXTENSIONS.contains(&ext) {
        return false;
    }
    filename_is_hashed(orig_filename)
}

fn is_html(path: &str, content_type: Option<&str>) -> bool {
    if content_type.is_some_and(|ct| {
        ct.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .eq_ignore_ascii_case("text/html")
    }) {
        return true;
    }
    let p = path.split('?').next().unwrap_or(path).to_ascii_lowercase();
    p.ends_with('/') || p.ends_with(".html") || p.ends_with(".htm")
}

/// Cache-Control value to inject, or None to leave the response
/// exactly as the upstream sent it. Injection happens only when the
/// upstream set no Cache-Control of its own (its policy is never
/// overridden), the path is outside `/api/`, the response carries
/// no Set-Cookie, and the request carried neither Cookie nor
/// Authorization (a personalized/authenticated answer must never
/// gain a shared-cache policy from us).
#[allow(clippy::too_many_arguments)]
pub fn cache_control_to_inject(
    method: &str,
    path: &str,
    status: u16,
    content_type: Option<&str>,
    upstream_cache_control: Option<&str>,
    has_set_cookie: bool,
    request_has_authorization: bool,
    request_has_cookie: bool,
    // Upstream sent Expires / Pragma / Surrogate-Control / Vary:
    // it expressed a caching/variance policy in another spelling —
    // injecting ours could contradict or widen it.
    upstream_has_other_cache_headers: bool,
) -> Option<&'static str> {
    if status != 200
        || !(method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD"))
        || upstream_cache_control.is_some()
        || upstream_has_other_cache_headers
        // A query string makes the URL potentially personalized /
        // versioned-by-query; never pin it immutable or no-cache.
        || path.contains('?')
        || is_api_path(path)
        || has_set_cookie
        || request_has_authorization
        || request_has_cookie
    {
        return None;
    }
    if is_immutable_asset(path) {
        Some("public, max-age=31536000, immutable")
    } else if is_html(path, content_type) {
        Some("no-cache")
    } else {
        None
    }
}

/// Response headers that describe the exact identity body bytes.
/// Compression changes those bytes, so every one of them must be
/// removed when an encoder is armed (Digest/Content-MD5 are the
/// legacy spellings, Content-Digest/Repr-Digest the RFC 9530 ones).
pub const BODY_DIGEST_HEADERS: &[&str] =
    &["digest", "content-md5", "content-digest", "repr-digest"];

/// Streaming encoder: feed upstream chunks, get compressed bytes
/// back per chunk (sync-flushed), finish at end of stream. Memory
/// stays O(chunk), never O(body).
///
/// Every fallible step returns its `io::Error`: the caller has
/// already put Content-Encoding on the response, so an encoder
/// failure must abort the stream loudly rather than silently
/// truncate or corrupt the body.
/// Writer wrapper recording the first I/O error, so a finish-time
/// failure inside `CompressorWriter::into_inner` (which returns no
/// Result) is still reported to the caller.
pub struct ErrorTrackingWriter<W: Write> {
    inner: W,
    error: Option<std::io::Error>,
}

impl<W: Write> Write for ErrorTrackingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self.inner.write(buf) {
            Ok(n) => Ok(n),
            Err(e) => {
                if self.error.is_none() {
                    self.error = Some(std::io::Error::new(e.kind(), e.to_string()));
                }
                Err(e)
            }
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self.inner.flush() {
            Ok(()) => Ok(()),
            Err(e) => {
                if self.error.is_none() {
                    self.error = Some(std::io::Error::new(e.kind(), e.to_string()));
                }
                Err(e)
            }
        }
    }
}

pub enum Encoder<W: Write = Vec<u8>> {
    Gzip(flate2::write::GzEncoder<W>),
    Brotli(Box<brotli::CompressorWriter<ErrorTrackingWriter<W>>>),
    Zstd(Box<zstd::Encoder<'static, W>>),
}

impl Encoder<Vec<u8>> {
    pub fn new(encoding: Encoding) -> Self {
        Encoder::with_writer(encoding, Vec::new())
    }
}

impl<W: Write> Encoder<W> {
    pub fn with_writer(encoding: Encoding, writer: W) -> Self {
        match encoding {
            // Level 6: the usual proxy sweet spot. Brotli quality 5
            // keeps latency low on multi-MB WASM while still beating
            // gzip; higher qualities are for pre-compression.
            Encoding::Gzip => Encoder::Gzip(flate2::write::GzEncoder::new(
                writer,
                flate2::Compression::new(6),
            )),
            Encoding::Brotli => Encoder::Brotli(Box::new(brotli::CompressorWriter::new(
                ErrorTrackingWriter {
                    inner: writer,
                    error: None,
                },
                8192,
                5,
                22,
            ))),
            // Level 3: zstd's default sweet spot for streaming.
            Encoding::Zstd => Encoder::Zstd(Box::new(
                zstd::Encoder::new(writer, 3).expect("zstd encoder"),
            )),
        }
    }

    pub fn encoding(&self) -> Encoding {
        match self {
            Encoder::Gzip(_) => Encoding::Gzip,
            Encoder::Brotli(_) => Encoding::Brotli,
            Encoder::Zstd(_) => Encoding::Zstd,
        }
    }

    /// Compress one chunk into the writer, flushing so the bytes
    /// are ready to send now.
    pub fn encode_chunk(&mut self, chunk: &[u8]) -> std::io::Result<()> {
        match self {
            Encoder::Gzip(enc) => {
                enc.write_all(chunk)?;
                enc.flush()
            }
            Encoder::Brotli(enc) => {
                enc.write_all(chunk)?;
                enc.flush()
            }
            Encoder::Zstd(enc) => {
                enc.write_all(chunk)?;
                enc.flush()
            }
        }
    }

    /// Flush the trailer at end of stream and return the writer.
    pub fn finish(self) -> std::io::Result<W> {
        match self {
            Encoder::Gzip(enc) => enc.finish(),
            Encoder::Brotli(mut enc) => {
                // CompressorWriter::into_inner runs the finish
                // operation itself and cannot report its error, so
                // the writer records the first I/O error it sees —
                // including any raised by the finish trailer inside
                // into_inner — and it is reported here.
                enc.flush()?;
                let tracked = enc.into_inner();
                match tracked.error {
                    Some(e) => Err(e),
                    None => Ok(tracked.inner),
                }
            }
            Encoder::Zstd(enc) => enc.finish(),
        }
    }
}

impl Encoder<Vec<u8>> {
    /// Take the bytes compressed so far, leaving an empty buffer.
    pub fn take_output(&mut self) -> Vec<u8> {
        match self {
            Encoder::Gzip(enc) => std::mem::take(enc.get_mut()),
            Encoder::Brotli(enc) => std::mem::take(&mut enc.get_mut().inner),
            Encoder::Zstd(enc) => std::mem::take(enc.get_mut()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn negotiate_prefers_brotli_and_honors_q() {
        assert_eq!(negotiate(Some("gzip, deflate, br")), Some(Encoding::Brotli));
        assert_eq!(negotiate(Some("gzip")), Some(Encoding::Gzip));
        assert_eq!(negotiate(Some("br;q=0, gzip")), Some(Encoding::Gzip));
        assert_eq!(
            negotiate(Some("gzip;q=0.5, br;q=0.9")),
            Some(Encoding::Brotli)
        );
        assert_eq!(negotiate(Some("*")), Some(Encoding::Brotli));
        assert_eq!(negotiate(Some("identity")), None);
        assert_eq!(negotiate(None), None);
        // Case-insensitive q name; first token/q wins; q range validated.
        assert_eq!(negotiate(Some("br;Q=0, gzip")), Some(Encoding::Gzip));
        assert_eq!(negotiate(Some("BR; q = 0")), None);
        assert_eq!(negotiate(Some("br;q=0, br")), None);
        assert_eq!(negotiate(Some("gzip, gzip;q=0")), Some(Encoding::Gzip));
        assert_eq!(negotiate(Some("br;q=0;q=1")), None);
        for bad in ["br;q=2", "br;q=-1", "br;q=NaN", "br;q=inf", "br;q=1.5", "br;q=0.1234", "br;q="] {
            assert_eq!(negotiate(Some(bad)), None, "{bad}");
        }
        assert_eq!(negotiate(Some("br;q=1.000")), Some(Encoding::Brotli));
        assert_eq!(negotiate(Some("br;q=0.001, gzip;q=0")), Some(Encoding::Brotli));
    }

    #[test]
    fn zstd_negotiation_is_opt_in_and_roundtrips() {
        assert_eq!(negotiate(Some("zstd")), None);
        assert_eq!(negotiate_with(Some("zstd, br"), true), Some(Encoding::Zstd));
        assert_eq!(negotiate_with(Some("zstd;q=0, br"), true), Some(Encoding::Brotli));
        let mut enc = Encoder::new(Encoding::Zstd);
        enc.encode_chunk(b"hello zstd hello zstd").unwrap();
        let mut out = enc.take_output();
        out.extend(enc.finish().unwrap());
        let decoded = zstd::decode_all(&out[..]).unwrap();
        assert_eq!(decoded, b"hello zstd hello zstd");
    }

    #[test]
    fn compressible_types() {
        assert!(compressible_content_type(Some("application/wasm")));
        assert!(compressible_content_type(Some("text/html; charset=utf-8")));
        assert!(compressible_content_type(Some("application/json")));
        assert!(compressible_content_type(Some("image/svg+xml")));
        // SSE must never be buffered by an encoder.
        assert!(!compressible_content_type(Some("text/event-stream")));
        assert!(!compressible_content_type(Some(
            "text/event-stream; charset=utf-8"
        )));
        assert!(!compressible_content_type(Some("image/png")));
        assert!(!compressible_content_type(Some("video/mp4")));
        assert!(!compressible_content_type(None));
    }

    #[test]
    fn should_compress_guards() {
        let ok = |status, ct, ce, cc, len, range| {
            should_compress("GET", status, ct, ce, cc, len, range, false, false, false)
        };
        assert!(ok(
            200,
            Some("application/wasm"),
            None,
            None,
            Some(6_700_000),
            false
        ));
        assert!(!ok(
            200,
            Some("application/wasm"),
            Some("gzip"),
            None,
            None,
            false
        ));
        assert!(!ok(304, Some("text/html"), None, None, None, false));
        assert!(!ok(206, Some("application/wasm"), None, None, None, true));
        assert!(!ok(
            200,
            Some("text/html"),
            None,
            Some("no-transform"),
            None,
            false
        ));
        assert!(!ok(200, Some("text/html"), None, None, Some(200), false));
        assert!(!ok(
            200,
            Some("text/event-stream"),
            None,
            None,
            Some(1_000_000),
            false
        ));
        assert!(!should_compress(
            "HEAD",
            200,
            Some("text/html"),
            None,
            None,
            None,
            false,
            false,
            false,
            false
        ));
        // BREACH guards: credentials / Set-Cookie / private / no-store.
        for (auth, cookie, set_cookie, cc) in [
            (true, false, false, None),
            (false, true, false, None),
            (false, false, true, None),
            (false, false, false, Some("private, max-age=60")),
            (false, false, false, Some("no-store")),
            (false, false, false, Some("Private")),
        ] {
            assert!(
                !should_compress(
                    "GET",
                    200,
                    Some("text/html"),
                    None,
                    cc,
                    Some(5000),
                    false,
                    auth,
                    cookie,
                    set_cookie
                ),
                "auth={auth} cookie={cookie} set_cookie={set_cookie} cc={cc:?}"
            );
        }
    }

    #[test]
    fn immutable_asset_detection() {
        assert!(is_immutable_asset("/assets/index-AbC123dE.js"));
        assert!(is_immutable_asset("/_astro/page.9f2ab41c.css"));
        assert!(is_immutable_asset("/stalwart-webui-1a2b3c4d_bg.wasm"));
        assert!(is_immutable_asset("/app/main.abcdef123456.js"));
        assert!(!is_immutable_asset("/index.html"));
        assert!(!is_immutable_asset("/api/users.json"));
        assert!(!is_immutable_asset("/logo.png"));
        // A build-output directory alone is not a hash: unversioned
        // files under it must not be pinned for a year.
        assert!(!is_immutable_asset("/assets/app.js"));
        assert!(!is_immutable_asset("/_astro/page.css"));
        assert!(!is_immutable_asset("/static/logo.png"));
        assert!(!is_immutable_asset("/assets/index.js"));
        // Human-chosen word+number names are not content hashes.
        assert!(!is_immutable_asset("/assets/password123.js"));
        assert!(!is_immutable_asset("/static/bootstrap5.css"));
        assert!(!is_immutable_asset("/assets/logo-20240101.png"));
        assert!(!is_immutable_asset("/assets/jquery-3.7.1.min.js"));
        // Real hashes still qualify wherever they live.
        assert!(is_immutable_asset("/assets/app-1234abcd.js"));
        assert!(is_immutable_asset("/chunk.9f2ab41c8d.js"));
    }

    #[test]
    fn cache_injection_rules() {
        let inject = |path, ct, cc, set_cookie, auth| {
            cache_control_to_inject("GET", path, 200, ct, cc, set_cookie, auth, false, false)
        };
        assert_eq!(
            inject(
                "/assets/app-1234abcd.js",
                Some("application/javascript"),
                None,
                false,
                false
            ),
            Some("public, max-age=31536000, immutable")
        );
        assert_eq!(
            inject("/", Some("text/html"), None, false, false),
            Some("no-cache")
        );
        assert_eq!(
            inject("/index.html", Some("text/html"), None, false, false),
            Some("no-cache")
        );
        // Upstream chose its own policy: never override.
        assert_eq!(
            inject("/", Some("text/html"), Some("max-age=60"), false, false),
            None
        );
        assert_eq!(
            inject(
                "/assets/app-1234abcd.js",
                None,
                Some("private, no-store"),
                false,
                false
            ),
            None
        );
        // Auth/API responses: never inject.
        assert_eq!(inject("/", Some("text/html"), None, true, false), None);
        assert_eq!(inject("/", Some("text/html"), None, false, true), None);
        assert_eq!(
            inject("/api/me", Some("application/json"), None, false, false),
            None
        );
        // Encoded/duplicate-slash spellings of /api are still /api.
        for encoded in ["/%61pi/me", "/api%2fme", "//api/me", "/%2561pi/me"] {
            assert_eq!(
                inject(encoded, Some("text/html"), None, false, false),
                None,
                "{encoded}"
            );
        }
        assert!(!is_api_path("/apiary/index.html"));
        // /api/ is protected even for HTML and hashed-looking names.
        assert_eq!(inject("/api/", Some("text/html"), None, false, false), None);
        assert_eq!(
            inject(
                "/api/assets/app-1234abcd.js",
                Some("application/javascript"),
                None,
                false,
                false
            ),
            None
        );
        // A request Cookie makes the answer personalized: no policy.
        assert_eq!(
            cache_control_to_inject(
                "GET",
                "/assets/app-1234abcd.js",
                200,
                Some("application/javascript"),
                None,
                false,
                false,
                true,
                false
            ),
            None
        );
        assert_eq!(
            cache_control_to_inject(
                "GET",
                "/",
                200,
                Some("text/html"),
                None,
                false,
                false,
                true,
                false
            ),
            None
        );
        // Other upstream cache spellings / query strings: no injection.
        assert_eq!(
            cache_control_to_inject(
                "GET",
                "/assets/app-1234abcd.js",
                200,
                Some("application/javascript"),
                None,
                false,
                false,
                false,
                true
            ),
            None
        );
        assert_eq!(
            inject(
                "/assets/app-1234abcd.js?v=2",
                Some("application/javascript"),
                None,
                false,
                false
            ),
            None
        );
        assert_eq!(
            inject("/?next=/home", Some("text/html"), None, false, false),
            None
        );
    }

    #[test]
    fn gzip_round_trip_streaming() {
        let data = b"hello wasm world ".repeat(10_000);
        let mut enc = Encoder::new(Encoding::Gzip);
        let mut out = Vec::new();
        for chunk in data.chunks(4096) {
            enc.encode_chunk(chunk).unwrap();
            out.extend(enc.take_output());
        }
        out.extend(enc.finish().unwrap());
        assert!(
            out.len() < data.len() / 10,
            "gzip must shrink repetitive data"
        );
        let mut dec = flate2::read::GzDecoder::new(&out[..]);
        let mut back = Vec::new();
        dec.read_to_end(&mut back).unwrap();
        assert_eq!(back, data);
    }

    #[test]
    fn brotli_round_trip_streaming() {
        let data = b"hello wasm world ".repeat(10_000);
        let mut enc = Encoder::new(Encoding::Brotli);
        let mut out = Vec::new();
        for chunk in data.chunks(4096) {
            enc.encode_chunk(chunk).unwrap();
            out.extend(enc.take_output());
        }
        out.extend(enc.finish().unwrap());
        assert!(
            out.len() < data.len() / 10,
            "brotli must shrink repetitive data"
        );
        let mut dec = brotli::Decompressor::new(&out[..], 8192);
        let mut back = Vec::new();
        dec.read_to_end(&mut back).unwrap();
        assert_eq!(back, data);
    }
    #[test]
    fn encoder_errors_are_returned_not_swallowed() {
        struct FailingWriter;
        impl Write for FailingWriter {
            fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(std::io::ErrorKind::Other, "disk gone"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::Error::new(std::io::ErrorKind::Other, "disk gone"))
            }
        }
        for encoding in [Encoding::Gzip, Encoding::Brotli] {
            let mut enc = Encoder::with_writer(encoding, FailingWriter);
            // Enough data that the encoder must emit (and fail)
            // during encode_chunk, not only at finish.
            let data = vec![b'x'; 256 * 1024];
            assert!(
                enc.encode_chunk(&data).is_err(),
                "{encoding:?} encode error must surface"
            );
        }
        // The digest headers stripped on compression are exactly the
        // identity-body descriptors.
        assert!(BODY_DIGEST_HEADERS.contains(&"digest"));
        assert!(BODY_DIGEST_HEADERS.contains(&"content-md5"));
        assert!(BODY_DIGEST_HEADERS.contains(&"content-digest"));
        assert!(BODY_DIGEST_HEADERS.contains(&"repr-digest"));
    }

    #[test]
    fn guard_path_normalizes_dot_backslash_semicolon() {
        for evil in [
            "/assets/../api/users",
            "/assets/%2e%2e/api/users",
            "/api\\users",
            "\\api\\users",
            "/api;/users",
            "/;jsessionid=x/api/users",
            "/api/%2e%2e/api/users",
            "//api//users",
        ] {
            assert!(
                is_api_path(evil),
                "{evil} -> {}",
                normalized_guard_path(evil)
            );
        }
        assert!(!is_api_path("/apiary/index.html"));
        assert!(!is_api_path("/assets/../index.html"));
        assert_eq!(normalized_guard_path("/a/b/../c"), "/a/c");
        assert_eq!(normalized_guard_path("/../../api"), "/api");
    }

    #[test]
    fn brotli_finish_error_is_reported() {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct FlakyWriter {
            fail: std::sync::Arc<AtomicBool>,
            sink: Vec<u8>,
        }
        impl Write for FlakyWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                if self.fail.load(Ordering::SeqCst) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Other,
                        "disk gone at finish",
                    ));
                }
                self.sink.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                if self.fail.load(Ordering::SeqCst) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Other,
                        "disk gone at finish",
                    ));
                }
                Ok(())
            }
        }
        let fail = std::sync::Arc::new(AtomicBool::new(false));
        let mut enc = Encoder::with_writer(
            Encoding::Brotli,
            FlakyWriter {
                fail: fail.clone(),
                sink: Vec::new(),
            },
        );
        enc.encode_chunk(b"hello brotli finish").unwrap();
        fail.store(true, Ordering::SeqCst);
        assert!(enc.finish().is_err(), "finish error must surface");
    }
}
