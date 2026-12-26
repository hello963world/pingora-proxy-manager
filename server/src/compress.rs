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
//!   already carries Content-Encoding, never touch 1xx/204/304/206,
//!   HEAD, Range or `Cache-Control: no-transform` responses.
//! - Cache headers are injected only when the upstream sent no
//!   Cache-Control of its own, and never on responses with
//!   Set-Cookie or requests carrying Authorization — API/auth
//!   responses keep exactly the headers the upstream chose.

use std::io::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Brotli,
    Gzip,
}

impl Encoding {
    pub fn header_value(self) -> &'static str {
        match self {
            Encoding::Brotli => "br",
            Encoding::Gzip => "gzip",
        }
    }
}

/// Pick an encoding from an Accept-Encoding header value, honoring
/// q-values (q=0 forbids). Brotli wins ties (smaller for text/WASM).
/// `*` counts for both. Returns None when neither is acceptable.
pub fn negotiate(accept_encoding: Option<&str>) -> Option<Encoding> {
    let header = accept_encoding?;
    let mut q_br: Option<f32> = None;
    let mut q_gzip: Option<f32> = None;
    let mut q_star: Option<f32> = None;
    for part in header.split(',') {
        let mut pieces = part.split(';');
        let token = pieces.next().unwrap_or("").trim().to_ascii_lowercase();
        let mut q = 1.0f32;
        for param in pieces {
            let param = param.trim();
            if let Some(v) = param.strip_prefix("q=") {
                q = v.trim().parse().unwrap_or(0.0);
            }
        }
        match token.as_str() {
            "br" => q_br = Some(q),
            "gzip" | "x-gzip" => q_gzip = Some(q),
            "*" => q_star = Some(q),
            _ => {}
        }
    }
    let br = q_br.or(q_star).unwrap_or(0.0);
    let gzip = q_gzip.or(q_star).unwrap_or(0.0);
    if br > 0.0 && br >= gzip {
        Some(Encoding::Brotli)
    } else if gzip > 0.0 {
        Some(Encoding::Gzip)
    } else {
        None
    }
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
pub fn should_compress(
    method: &str,
    status: u16,
    content_type: Option<&str>,
    content_encoding: Option<&str>,
    cache_control: Option<&str>,
    content_length: Option<u64>,
    has_range: bool,
) -> bool {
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
        v.split(',')
            .any(|d| d.trim().eq_ignore_ascii_case("no-transform"))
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

/// A filename looks content-hashed when a `-`/`_`/`.`-separated
/// segment of >= 8 chars mixes letters and digits (Vite/Rollup
/// `index-AbC123dE.js`, webpack `main.9f2ab41c.css`, Stalwart's
/// hashed WASM bundle), or is a long hex digest.
fn filename_is_hashed(filename: &str) -> bool {
    let stem = filename
        .rsplit_once('.')
        .map(|(s, _)| s)
        .unwrap_or(filename);
    stem.split(['-', '_', '.']).any(|seg| {
        seg.len() >= 8
            && seg.chars().all(|c| c.is_ascii_alphanumeric())
            && seg.chars().any(|c| c.is_ascii_digit())
            && seg.chars().any(|c| c.is_ascii_alphabetic())
    })
}

/// True for static assets that are safe to cache forever: anything
/// under a conventional build-output directory, or a hashed
/// filename with a static extension.
pub fn is_immutable_asset(path: &str) -> bool {
    let path = path.split('?').next().unwrap_or(path);
    let lower = path.to_ascii_lowercase();
    let filename = lower.rsplit('/').next().unwrap_or("");
    let ext = filename.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    if !STATIC_EXTENSIONS.contains(&ext) {
        return false;
    }
    lower.contains("/assets/")
        || lower.contains("/_astro/")
        || lower.contains("/static/")
        || filename_is_hashed(filename)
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
/// upstream set no Cache-Control, the response carries no
/// Set-Cookie, and the request carried no Authorization.
#[allow(clippy::too_many_arguments)]
pub fn cache_control_to_inject(
    method: &str,
    path: &str,
    status: u16,
    content_type: Option<&str>,
    upstream_cache_control: Option<&str>,
    has_set_cookie: bool,
    request_has_authorization: bool,
) -> Option<&'static str> {
    if status != 200
        || !(method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD"))
        || upstream_cache_control.is_some()
        || has_set_cookie
        || request_has_authorization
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

/// Streaming encoder: feed upstream chunks, get compressed bytes
/// back per chunk (sync-flushed), finish at end of stream. Memory
/// stays O(chunk), never O(body).
pub enum Encoder {
    Gzip(flate2::write::GzEncoder<Vec<u8>>),
    Brotli(Box<brotli::CompressorWriter<Vec<u8>>>),
}

impl Encoder {
    pub fn new(encoding: Encoding) -> Self {
        match encoding {
            // Level 6: the usual proxy sweet spot. Brotli quality 5
            // keeps latency low on multi-MB WASM while still beating
            // gzip; higher qualities are for pre-compression.
            Encoding::Gzip => Encoder::Gzip(flate2::write::GzEncoder::new(
                Vec::new(),
                flate2::Compression::new(6),
            )),
            Encoding::Brotli => Encoder::Brotli(Box::new(brotli::CompressorWriter::new(
                Vec::new(),
                8192,
                5,
                22,
            ))),
        }
    }

    /// Compress one chunk; returns the bytes ready to send now.
    pub fn encode_chunk(&mut self, chunk: &[u8]) -> Vec<u8> {
        match self {
            Encoder::Gzip(enc) => {
                let _ = enc.write_all(chunk);
                let _ = enc.flush();
                std::mem::take(enc.get_mut())
            }
            Encoder::Brotli(enc) => {
                let _ = enc.write_all(chunk);
                let _ = enc.flush();
                std::mem::take(enc.get_mut())
            }
        }
    }

    /// Flush the trailer at end of stream.
    pub fn finish(self) -> Vec<u8> {
        match self {
            Encoder::Gzip(enc) => enc.finish().unwrap_or_default(),
            Encoder::Brotli(enc) => enc.into_inner(),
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
    }

    #[test]
    fn compressible_types() {
        assert!(compressible_content_type(Some("application/wasm")));
        assert!(compressible_content_type(Some("text/html; charset=utf-8")));
        assert!(compressible_content_type(Some("application/json")));
        assert!(compressible_content_type(Some("image/svg+xml")));
        assert!(!compressible_content_type(Some("image/png")));
        assert!(!compressible_content_type(Some("video/mp4")));
        assert!(!compressible_content_type(None));
    }

    #[test]
    fn should_compress_guards() {
        let ok =
            |status, ct, ce, cc, len, range| should_compress("GET", status, ct, ce, cc, len, range);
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
        assert!(!should_compress(
            "HEAD",
            200,
            Some("text/html"),
            None,
            None,
            None,
            false
        ));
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
    }

    #[test]
    fn cache_injection_rules() {
        let inject = |path, ct, cc, cookie, auth| {
            cache_control_to_inject("GET", path, 200, ct, cc, cookie, auth)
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
    }

    #[test]
    fn gzip_round_trip_streaming() {
        let data = b"hello wasm world ".repeat(10_000);
        let mut enc = Encoder::new(Encoding::Gzip);
        let mut out = Vec::new();
        for chunk in data.chunks(4096) {
            out.extend(enc.encode_chunk(chunk));
        }
        out.extend(enc.finish());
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
            out.extend(enc.encode_chunk(chunk));
        }
        out.extend(enc.finish());
        assert!(
            out.len() < data.len() / 10,
            "brotli must shrink repetitive data"
        );
        let mut dec = brotli::Decompressor::new(&out[..], 8192);
        let mut back = Vec::new();
        dec.read_to_end(&mut back).unwrap();
        assert_eq!(back, data);
    }
}
