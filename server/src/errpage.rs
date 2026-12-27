//! Branded error pages (owner order, Wave B): Cloudflare-style error
//! pages served by the data plane itself — the login-page cloud logo,
//! the glyph-field background pattern, and Cloudflare's information
//! anatomy (domain heading, big status code, Browser / Pingora Proxy
//! Manager / Origin status diagram, "What happened?" / "What can I
//! do?", Ray ID + client IP + timestamp footer).
//!
//! Pages are fully self-contained (inline CSS/SVG/JS, zero external
//! requests) and bilingual: `Accept-Language` containing `fa` gets
//! Persian (RTL), everything else English.
//!
//! Suppression: when the domain is behind Cloudflare's CDN, Cloudflare
//! serves its own error pages, so ours must stand down. When a
//! Cloudflare API token is stored (see cloudflare.rs) we maintain a
//! cached set of proxied hostnames (zones -> DNS records with
//! `proxied = true`); a request host in that set gets the plain
//! response instead. The cache refreshes opportunistically from the
//! request path behind a 5-minute gate and never blocks a request;
//! on any Cloudflare API failure the last known set is kept. No token
//! means an empty set and branded pages everywhere.
//!
//! Upstream failure mapping follows Cloudflare's 52x scheme; see
//! [`status_for_error`] for exactly which distinctions Pingora's error
//! types support.

use pingora::{ErrorSource, ErrorType};
use serde_json::Value;
use std::collections::HashSet;
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Every status code the renderer covers. 405 has no trigger in
/// the proxy today (Pingora answers CONNECT-method 405 itself,
/// before our hooks); 413/431 are the per-host request size caps
/// and 429 the DDoS rate limiter.
#[allow(dead_code)] // exercised by the renderer tests; documents coverage
pub const SUPPORTED: &[u16] = &[
    400, 401, 403, 404, 405, 408, 413, 429, 431, 500, 502, 503, 504, 520, 521, 522, 523, 524, 525,
    526,
];

/// Which diagram node carries the error.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fault {
    /// The request itself is the problem (Browser node errors).
    Client,
    /// This proxy refused/failed (middle node errors).
    Proxy,
    /// The origin server is the problem (Origin node errors).
    Origin,
}

struct Case {
    title_en: &'static str,
    title_fa: &'static str,
    happened_en: &'static str,
    happened_fa: &'static str,
    todo_en: &'static str,
    todo_fa: &'static str,
    fault: Fault,
}

fn case(status: u16) -> Case {
    match status {
        400 => Case {
            title_en: "Bad Request",
            title_fa: "درخواست نامعتبر",
            happened_en: "The request could not be understood by the server. It may be malformed, or it asked for something this site does not support (for example a WebSocket connection on a host where WebSockets are disabled).",
            happened_fa: "سرور نتوانست درخواست را بفهمد. ممکن است درخواست بدشکل باشد یا چیزی خواسته باشد که این سایت پشتیبانی نمی‌کند (برای نمونه اتصال WebSocket روی هاستی که WebSocket در آن غیرفعال است).",
            todo_en: "Check the address for typos, then reload the page. If you followed a link, go back and try the site's home page instead.",
            todo_fa: "نشانی را از نظر اشتباه تایپی بررسی کنید و صفحه را دوباره بارگذاری کنید. اگر از یک پیوند آمده‌اید، برگردید و صفحهٔ اصلی سایت را امتحان کنید.",
            fault: Fault::Client,
        },
        401 => Case {
            title_en: "Unauthorized",
            title_fa: "نیاز به احراز هویت",
            happened_en: "This site is protected by an access list and requires a username and password. The credentials were missing or incorrect.",
            happened_fa: "این سایت با یک لیست دسترسی محافظت می‌شود و به نام کاربری و رمز عبور نیاز دارد. اطلاعات ورود ارسال نشده یا نادرست بوده است.",
            todo_en: "Reload the page and enter the correct username and password when prompted. If you do not have credentials, contact the site owner.",
            todo_fa: "صفحه را دوباره بارگذاری کنید و نام کاربری و رمز عبور درست را وارد کنید. اگر اطلاعات ورود ندارید، با مالک سایت تماس بگیرید.",
            fault: Fault::Proxy,
        },
        403 => Case {
            title_en: "Forbidden",
            title_fa: "دسترسی ممنوع",
            happened_en: "Your IP address is not allowed to access this site. An access list on this host blocked the connection before it reached the origin server.",
            happened_fa: "نشانی IP شما اجازهٔ دسترسی به این سایت را ندارد. لیست دسترسی این هاست، اتصال را پیش از رسیدن به سرور مبدأ مسدود کرده است.",
            todo_en: "If you believe this is a mistake, contact the site owner and mention your IP address shown below. Trying from a different network may also help.",
            todo_fa: "اگر فکر می‌کنید اشتباهی رخ داده است، با مالک سایت تماس بگیرید و نشانی IP درج‌شده در پایین صفحه را ذکر کنید. تلاش از یک شبکهٔ دیگر هم ممکن است کمک کند.",
            fault: Fault::Proxy,
        },
        404 => Case {
            title_en: "Not Found",
            title_fa: "یافت نشد",
            happened_en: "No site is configured for this domain on this server, so there is nothing to serve here. The domain may be misspelled, or its DNS may point to the wrong server.",
            happened_fa: "برای این دامنه روی این سرور سایتی پیکربندی نشده است و چیزی برای نمایش وجود ندارد. ممکن است نام دامنه اشتباه نوشته شده باشد یا DNS آن به سرور نادرستی اشاره کند.",
            todo_en: "Check the domain name for typos. If you own this domain, add it as a proxy host in the panel and make sure its DNS records point to this server.",
            todo_fa: "نام دامنه را از نظر اشتباه تایپی بررسی کنید. اگر مالک این دامنه هستید، آن را به‌عنوان هاست پروکسی در پنل اضافه کنید و مطمئن شوید رکوردهای DNS آن به همین سرور اشاره می‌کنند.",
            fault: Fault::Origin,
        },
        405 => Case {
            title_en: "Method Not Allowed",
            title_fa: "متد مجاز نیست",
            happened_en: "The HTTP method used by this request is not allowed for this resource.",
            happened_fa: "متد HTTP به‌کاررفته در این درخواست برای این منبع مجاز نیست.",
            todo_en: "Reload the page normally in your browser. If you are calling an API, check that you are using the documented method for this endpoint.",
            todo_fa: "صفحه را به‌صورت معمول در مرورگر بارگذاری کنید. اگر در حال فراخوانی API هستید، مطمئن شوید متد درستِ مستندشده برای این نقطهٔ پایانی را به کار می‌برید.",
            fault: Fault::Client,
        },
        408 => Case {
            title_en: "Request Timeout",
            title_fa: "مهلت درخواست تمام شد",
            happened_en: "The server waited too long for the rest of your request and gave up. This usually happens on very slow or interrupted connections.",
            happened_fa: "سرور بیش از حد منتظر ادامهٔ درخواست شما ماند و آن را رها کرد. این معمولاً روی اتصال‌های بسیار کند یا قطع‌شونده رخ می‌دهد.",
            todo_en: "Check your connection and try again. If the problem continues, try a different network.",
            todo_fa: "اتصال خود را بررسی کنید و دوباره تلاش کنید. اگر مسئله ادامه داشت، شبکهٔ دیگری را امتحان کنید.",
            fault: Fault::Client,
        },
        413 => Case {
            title_en: "Payload Too Large",
            title_fa: "حجم درخواست بیش از حد مجاز",
            happened_en: "The request body — for example an uploaded file — is larger than this site accepts.",
            happened_fa: "بدنهٔ درخواست، برای نمونه فایل بارگذاری‌شده، بزرگ‌تر از حدی است که این سایت می‌پذیرد.",
            todo_en: "Try a smaller file, or split the upload into parts. If you own the site, raise the upload limit in its configuration.",
            todo_fa: "فایل کوچک‌تری را امتحان کنید یا بارگذاری را به چند بخش تقسیم کنید. اگر مالک سایت هستید، سقف بارگذاری را در پیکربندی آن افزایش دهید.",
            fault: Fault::Client,
        },
        429 => Case {
            title_en: "Too Many Requests",
            title_fa: "درخواست‌های بیش از حد",
            happened_en: "Too many requests were sent in a short time, so this one was turned away to protect the site.",
            happened_fa: "در بازهٔ کوتاهی درخواست‌های زیادی ارسال شده است و این درخواست برای محافظت از سایت رد شد.",
            todo_en: "Wait a moment and try again. Avoid refreshing repeatedly.",
            todo_fa: "کمی صبر کنید و دوباره تلاش کنید. از بارگذاری پی‌درپی صفحه خودداری کنید.",
            fault: Fault::Client,
        },
        431 => Case {
            title_en: "Request Header Fields Too Large",
            title_fa: "هدرهای درخواست بیش از حد بزرگ‌اند",
            happened_en: "The request headers — usually very large cookies — are bigger than this site accepts.",
            happened_fa: "هدرهای درخواست، معمولاً کوکی‌های بسیار بزرگ، بزرگ‌تر از حدی هستند که این سایت می‌پذیرد.",
            todo_en: "Clear this site's cookies and reload. If you own the site, raise the header size limit in its configuration.",
            todo_fa: "کوکی‌های این سایت را پاک کنید و صفحه را دوباره بارگذاری کنید. اگر مالک سایت هستید، سقف اندازهٔ هدر را در پیکربندی آن افزایش دهید.",
            fault: Fault::Client,
        },
        500 => Case {
            title_en: "Internal Server Error",
            title_fa: "خطای داخلی سرور",
            happened_en: "The proxy itself hit an unexpected internal error while handling this request. The origin server was not reached.",
            happened_fa: "خود پروکسی هنگام پردازش این درخواست با یک خطای داخلی غیرمنتظره روبه‌رو شد و درخواست به سرور مبدأ نرسید.",
            todo_en: "Try again in a few moments. If it keeps happening, the site owner should check the proxy logs for the Ray ID shown below.",
            todo_fa: "چند لحظه بعد دوباره تلاش کنید. اگر ادامه داشت، مالک سایت باید لاگ‌های پروکسی را با شناسهٔ Ray درج‌شده در پایین بررسی کند.",
            fault: Fault::Proxy,
        },
        502 => Case {
            title_en: "Bad Gateway",
            title_fa: "دروازهٔ نامعتبر",
            happened_en: "The origin server sent a response this proxy could not understand, or closed the connection in the middle of the response.",
            happened_fa: "سرور مبدأ پاسخی فرستاد که این پروکسی نتوانست آن را بفهمد، یا اتصال را در میانهٔ پاسخ بست.",
            todo_en: "Try again in a few moments. If you own the site, check that the origin application is running correctly and speaking HTTP on the configured port.",
            todo_fa: "چند لحظه بعد دوباره تلاش کنید. اگر مالک سایت هستید، بررسی کنید برنامهٔ مبدأ درست کار می‌کند و روی پورت پیکربندی‌شده به HTTP پاسخ می‌دهد.",
            fault: Fault::Origin,
        },
        503 => Case {
            title_en: "Service Unavailable",
            title_fa: "سرویس در دسترس نیست",
            happened_en: "No upstream is currently available for this host. The host may be disabled in the panel, or its upstream target is not permitted by the proxy's safety rules.",
            happened_fa: "در حال حاضر هیچ سرور بالادستی برای این هاست در دسترس نیست. ممکن است هاست در پنل غیرفعال باشد یا مقصد بالادستی آن طبق قواعد ایمنی پروکسی مجاز نباشد.",
            todo_en: "Try again later. If you own the site, check in the panel that this host is enabled and its upstream address is reachable and allowed.",
            todo_fa: "بعداً دوباره تلاش کنید. اگر مالک سایت هستید، در پنل بررسی کنید این هاست فعال است و نشانی بالادستی آن در دسترس و مجاز است.",
            fault: Fault::Origin,
        },
        504 => Case {
            title_en: "Gateway Timeout",
            title_fa: "مهلت دروازه تمام شد",
            happened_en: "The origin server took too long to accept or complete the request, and the proxy stopped waiting.",
            happened_fa: "سرور مبدأ برای پذیرفتن یا کامل‌کردن درخواست بیش از حد طول کشید و پروکسی از انتظار دست کشید.",
            todo_en: "Try again in a few moments. If you own the site, check the origin for overload or a stuck process.",
            todo_fa: "چند لحظه بعد دوباره تلاش کنید. اگر مالک سایت هستید، مبدأ را از نظر بار زیاد یا فرایند گیرکرده بررسی کنید.",
            fault: Fault::Origin,
        },
        520 => Case {
            title_en: "Unknown Origin Error",
            title_fa: "خطای ناشناختهٔ مبدأ",
            happened_en: "The origin server returned an empty, unknown, or unexpected response, or the connection to it failed in a way that does not fit the other error categories.",
            happened_fa: "سرور مبدأ پاسخی خالی، ناشناخته یا غیرمنتظره برگرداند، یا اتصال به آن به شکلی ناموفق بود که در دسته‌های خطای دیگر نمی‌گنجد.",
            todo_en: "Try again in a few moments. If you own the site, check the origin's logs around the timestamp shown below.",
            todo_fa: "چند لحظه بعد دوباره تلاش کنید. اگر مالک سایت هستید، لاگ‌های مبدأ را در حوالی زمان درج‌شده در پایین بررسی کنید.",
            fault: Fault::Origin,
        },
        521 => Case {
            title_en: "Origin Down",
            title_fa: "مبدأ خاموش است",
            happened_en: "The origin server refused the connection. It is likely down, not listening on the configured port, or a firewall is rejecting the proxy.",
            happened_fa: "سرور مبدأ اتصال را رد کرد. به احتمال زیاد خاموش است، روی پورت پیکربندی‌شده گوش نمی‌دهد، یا دیوار آتش پروکسی را رد می‌کند.",
            todo_en: "Try again in a few moments. If you own the site, make sure the origin application is running and reachable from this server on the configured host and port.",
            todo_fa: "چند لحظه بعد دوباره تلاش کنید. اگر مالک سایت هستید، مطمئن شوید برنامهٔ مبدأ در حال اجراست و از این سرور روی هاست و پورت پیکربندی‌شده در دسترس است.",
            fault: Fault::Origin,
        },
        522 => Case {
            title_en: "Connection Timed Out",
            title_fa: "مهلت اتصال تمام شد",
            happened_en: "The proxy could not open a TCP connection to the origin server in time. The origin may be overloaded, down, or dropping packets in a firewall.",
            happened_fa: "پروکسی نتوانست در مهلت مقرر اتصال TCP به سرور مبدأ برقرار کند. ممکن است مبدأ زیر بار سنگین باشد، خاموش باشد، یا بسته‌ها در دیوار آتش حذف شوند.",
            todo_en: "Try again in a few moments. If you own the site, check that the origin accepts connections from this server and is not overloaded.",
            todo_fa: "چند لحظه بعد دوباره تلاش کنید. اگر مالک سایت هستید، بررسی کنید مبدأ اتصال از این سرور را می‌پذیرد و زیر بار سنگین نیست.",
            fault: Fault::Origin,
        },
        523 => Case {
            title_en: "Origin Unreachable",
            title_fa: "مبدأ در دسترس نیست",
            happened_en: "The upstream hostname for this site could not be resolved, so the proxy does not know where the origin server is.",
            happened_fa: "نام میزبان بالادستی این سایت قابل حل نبود و پروکسی نمی‌داند سرور مبدأ کجاست.",
            todo_en: "If you own the site, check the upstream hostname configured for this host and that its DNS records exist and resolve correctly.",
            todo_fa: "اگر مالک سایت هستید، نام میزبان بالادستی پیکربندی‌شده برای این هاست و وجود و درستی رکوردهای DNS آن را بررسی کنید.",
            fault: Fault::Origin,
        },
        524 => Case {
            title_en: "Origin Response Timeout",
            title_fa: "مهلت پاسخ مبدأ تمام شد",
            happened_en: "The proxy connected to the origin server, but the origin took too long to send a response.",
            happened_fa: "پروکسی به سرور مبدأ متصل شد، اما مبدأ برای فرستادن پاسخ بیش از حد طول کشید.",
            todo_en: "Try again in a few moments. If you own the site, look for slow queries or long-running work in the origin application.",
            todo_fa: "چند لحظه بعد دوباره تلاش کنید. اگر مالک سایت هستید، در برنامهٔ مبدأ دنبال کوئری‌های کند یا کارهای طولانی بگردید.",
            fault: Fault::Origin,
        },
        525 => Case {
            title_en: "SSL Handshake Failed",
            title_fa: "دست‌دهی SSL ناموفق بود",
            happened_en: "The TLS handshake with the origin server failed, so a secure connection to it could not be established.",
            happened_fa: "دست‌دهی TLS با سرور مبدأ ناموفق بود و اتصال امن به آن برقرار نشد.",
            todo_en: "If you own the site, check that the origin really speaks HTTPS on the configured port and supports modern TLS versions and ciphers.",
            todo_fa: "اگر مالک سایت هستید، بررسی کنید مبدأ روی پورت پیکربندی‌شده واقعاً HTTPS ارائه می‌کند و از نسخه‌ها و رمزهای مدرن TLS پشتیبانی می‌کند.",
            fault: Fault::Origin,
        },
        526 => Case {
            title_en: "Invalid SSL Certificate",
            title_fa: "گواهی SSL نامعتبر",
            happened_en: "The origin server presented an SSL certificate that could not be validated — it may be expired, self-signed, or issued for a different hostname.",
            happened_fa: "سرور مبدأ گواهی SSLای ارائه کرد که قابل اعتبارسنجی نبود؛ ممکن است منقضی، خودامضا، یا برای نام میزبان دیگری صادر شده باشد.",
            todo_en: "If you own the site, install a valid certificate for the upstream hostname on the origin, or fix the upstream scheme/hostname in the panel.",
            todo_fa: "اگر مالک سایت هستید، روی مبدأ گواهی معتبری برای نام میزبان بالادستی نصب کنید، یا طرح و نام میزبان بالادستی را در پنل اصلاح کنید.",
            fault: Fault::Origin,
        },
        _ => Case {
            title_en: "Error",
            title_fa: "خطا",
            happened_en: "Something went wrong while handling this request.",
            happened_fa: "هنگام پردازش این درخواست مشکلی پیش آمد.",
            todo_en: "Try again in a few moments.",
            todo_fa: "چند لحظه بعد دوباره تلاش کنید.",
            fault: Fault::Origin,
        },
    }
}

/// Map a Pingora proxy error to the status code of the branded page
/// that should be served for it, following Cloudflare's 52x scheme.
/// `None` means: write nothing (the downstream connection is already
/// dead, or the error is not ours to brand).
///
/// Distinctions Pingora 0.9's error types support: connection refused
/// (521) vs TCP connect timeout (522) vs no route (523) vs TLS
/// handshake failure/timeout (525) vs invalid upstream certificate
/// (526) vs upstream read timeout (524) vs write timeout (504) vs
/// upstream protocol errors (502). DNS resolution failure never
/// reaches this function as a typed error — `HttpPeer::new` resolves
/// with `unwrap()` — so proxy.rs resolves the upstream hostname
/// itself first and forces 523 via a context override. Everything
/// else upstream is the 520 catch-all.
pub fn status_for_error(etype: &ErrorType, esource: &ErrorSource) -> Option<u16> {
    use ErrorType::*;
    match esource {
        ErrorSource::Upstream => Some(match etype {
            ConnectRefused => 521,
            ConnectTimedout => 522,
            ConnectNoRoute => 523,
            TLSHandshakeTimedout | TLSHandshakeFailure | HandshakeError | TLSWantX509Lookup => 525,
            InvalidCert => 526,
            ReadTimedout => 524,
            WriteTimedout => 504,
            InvalidHTTPHeader | H1Error | H2Error | InvalidH2 | H2Downgrade => 502,
            HTTPStatus(code) => *code,
            _ => 520,
        }),
        ErrorSource::Downstream => match etype {
            // The client was too slow sending its request, or sent a
            // malformed one after the header phase: both are still
            // answerable on a live downstream connection.
            ReadTimedout => Some(408),
            InvalidHTTPHeader | H1Error => Some(400),
            HTTPStatus(code) => Some(*code),
            // WriteError / ReadError / ConnectionClosed and friends:
            // the client is gone; writing a page is pointless.
            _ => None,
        },
        ErrorSource::Internal | ErrorSource::Unset => match etype {
            HTTPStatus(code) => Some(*code),
            _ => Some(500),
        },
    }
}

/// Pure suppression decision: brand unless the host opted out
/// (`error_pages = false`) or the hostname is proxied by Cloudflare
/// (Cloudflare serves its own error pages for those). Proxied names
/// may be wildcard patterns, matched like panel domain names.
pub fn should_brand(error_pages_enabled: bool, host: &str, proxied: &HashSet<String>) -> bool {
    if !error_pages_enabled {
        return false;
    }
    let host = host.to_lowercase();
    !proxied
        .iter()
        .any(|pattern| crate::model::domain_matches(pattern, &host))
}

// ---------- Cloudflare-proxied hostname cache ----------

fn proxied_set() -> &'static RwLock<HashSet<String>> {
    static SET: OnceLock<RwLock<HashSet<String>>> = OnceLock::new();
    SET.get_or_init(|| RwLock::new(HashSet::new()))
}

/// Last refresh *attempt* (unix seconds); the 5-minute gate.
static LAST_ATTEMPT: AtomicU64 = AtomicU64::new(0);
static REFRESHING: AtomicBool = AtomicBool::new(false);
const REFRESH_GATE_SECS: u64 = 300;

/// Drop the cached proxied-hostname set and re-arm the refresh gate
/// so the next request re-fetches it (panel cache-clear, see perf.rs).
pub(crate) fn clear_proxied_cache() {
    proxied_set().write().unwrap().clear();
    LAST_ATTEMPT.store(0, Ordering::Relaxed);
}

/// Decision used by the data plane: per-host opt-out + the cached
/// Cloudflare-proxied set.
pub fn brand_decision(error_pages_enabled: bool, host: &str) -> bool {
    if !error_pages_enabled {
        return false;
    }
    let set = proxied_set().read().unwrap();
    should_brand(true, host, &set)
}

/// Opportunistic cache refresh: called from the request path, gated
/// to one attempt per 5 minutes, executed in a background task. Never
/// blocks the request; a failed refresh keeps the last known set.
pub fn maybe_refresh(data_dir: &Path) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let last = LAST_ATTEMPT.load(Ordering::Relaxed);
    if now.saturating_sub(last) < REFRESH_GATE_SECS {
        return;
    }
    if LAST_ATTEMPT
        .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    if REFRESHING.swap(true, Ordering::Relaxed) {
        return;
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        REFRESHING.store(false, Ordering::Relaxed);
        return;
    };
    let data_dir = data_dir.to_path_buf();
    handle.spawn(async move {
        match refresh(&data_dir).await {
            Ok(set) => {
                let count = set.len();
                *proxied_set().write().unwrap() = set;
                log::debug!("errpage: cloudflare-proxied hostnames refreshed ({count})");
            }
            Err(e) => {
                log::warn!("errpage: proxied-hostname refresh failed, keeping last set: {e}");
            }
        }
        REFRESHING.store(false, Ordering::Relaxed);
    });
}

/// One refresh round. `Ok(empty)` when no token is stored (branded
/// pages everywhere); `Err` on any read/API failure so the caller
/// keeps the last known set.
async fn refresh(data_dir: &Path) -> Result<HashSet<String>, String> {
    let token = match read_token(data_dir)? {
        Some(token) => token,
        None => return Ok(HashSet::new()),
    };
    fetch_proxied(&token).await
}

/// Read the stored Cloudflare token straight from the settings
/// document (read-only SQLite; the data plane holds no Store handle).
/// Outer `Err` = could not read (keep last set); `Ok(None)` = no
/// token configured (clear the set).
fn read_token(data_dir: &Path) -> Result<Option<String>, String> {
    let path = data_dir.join("database.sqlite");
    let conn = rusqlite::Connection::open_with_flags(
        &path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .map_err(|e| e.to_string())?;
    let raw: Option<String> = conn
        .query_row("SELECT value FROM settings WHERE key = 'main'", [], |r| {
            r.get(0)
        })
        .ok();
    let Some(raw) = raw else {
        return Ok(None);
    };
    let doc: Value = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    // The token is encrypted at rest (Wave J); decrypt + verify via
    // the store helper. Failure keeps the last known proxied set.
    crate::store::decrypt_stored_cf_token(data_dir, &doc)
}

/// Zones -> DNS records, collecting proxied A/AAAA/CNAME names. Any
/// failure aborts the whole round (the last known set stays in force)
/// rather than publishing a partial set.
async fn fetch_proxied(token: &str) -> Result<HashSet<String>, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| e.to_string())?;
    let mut zone_ids: Vec<String> = Vec::new();
    for page in 1..=10 {
        let body = cf_get(
            &client,
            token,
            &format!("/zones?per_page=50&page={page}"),
        )
        .await?;
        if let Some(items) = body["result"].as_array() {
            for z in items {
                if let Some(id) = z["id"].as_str() {
                    zone_ids.push(id.to_string());
                }
            }
        }
        if page as u64 >= body["result_info"]["total_pages"].as_u64().unwrap_or(1) {
            break;
        }
    }
    let mut set = HashSet::new();
    for zid in &zone_ids {
        for page in 1..=20 {
            let body = cf_get(
                &client,
                token,
                &format!("/zones/{zid}/dns_records?per_page=100&page={page}"),
            )
            .await?;
            if let Some(items) = body["result"].as_array() {
                extract_proxied(items, &mut set);
            }
            if page as u64 >= body["result_info"]["total_pages"].as_u64().unwrap_or(1) {
                break;
            }
        }
    }
    Ok(set)
}

async fn cf_get(client: &reqwest::Client, token: &str, path: &str) -> Result<Value, String> {
    let resp = client
        .get(format!("https://api.cloudflare.com/client/v4{path}"))
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let body: Value = resp.json().await.map_err(|e| e.to_string())?;
    if body["success"].as_bool() != Some(true) {
        let msg = body["errors"][0]["message"]
            .as_str()
            .unwrap_or("unknown error");
        return Err(format!("cloudflare: {msg}"));
    }
    Ok(body)
}

/// Collect proxied A/AAAA/CNAME record names (lowercased) from one
/// page of DNS records.
fn extract_proxied(records: &[Value], set: &mut HashSet<String>) {
    for r in records {
        if r["proxied"].as_bool() != Some(true) {
            continue;
        }
        match r["type"].as_str() {
            Some("A") | Some("AAAA") | Some("CNAME") => {}
            _ => continue,
        }
        if let Some(name) = r["name"].as_str() {
            set.insert(name.trim().to_lowercase());
        }
    }
}

// ---------- rendering ----------

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// 16-hex Ray ID, Cloudflare-shaped. Randomness from /dev/urandom,
/// with a time/counter fallback so it never fails.
fn ray_id() -> String {
    use std::io::Read;
    let mut buf = [0u8; 8];
    let filled = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .is_ok();
    if !filled {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0)
            ^ COUNTER.fetch_add(0x9e3779b97f4a7c15, Ordering::Relaxed);
        buf = n.to_be_bytes();
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

/// `2026-12-12 01:09:33` in UTC from unix seconds (no chrono dep).
fn format_utc(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

fn is_persian(accept_language: Option<&str>) -> bool {
    accept_language
        .map(|v| {
            v.split(',')
                .any(|part| part.trim().to_lowercase().starts_with("fa"))
        })
        .unwrap_or(false)
}

const LOGO_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48" role="img" aria-label="Pingora Proxy Manager"><defs><linearGradient id="ppm-g" x1="0" y1="0" x2="48" y2="48" gradientUnits="userSpaceOnUse"><stop offset="0" stop-color="#ff5e1f"/><stop offset="1" stop-color="#ff7038"/></linearGradient></defs><rect x="3" y="3" width="42" height="42" rx="9" fill="url(#ppm-g)"/><path transform="translate(7 7) scale(1.416667)" fill="#FFFFFF" d="M16.5088 16.8447c.1475-.5068.0908-.9707-.1553-1.3154-.2246-.3164-.6045-.499-1.0615-.5205l-8.6592-.1123a.1559.1559 0 0 1-.1333-.0713c-.0283-.042-.0351-.0986-.021-.1553.0278-.084.1123-.1484.2036-.1562l8.7359-.1123c1.0351-.0489 2.1601-.8868 2.5537-1.9136l.499-1.3013c.0215-.0561.0293-.1128.0147-.168-.5625-2.5463-2.835-4.4453-5.5499-4.4453-2.5039 0-4.6284 1.6177-5.3876 3.8614-.4927-.3658-1.1187-.5625-1.794-.499-1.2026.119-2.1665 1.083-2.2861 2.2856-.0283.31-.0069.6128.0635.894C1.5683 13.171 0 14.7754 0 16.752c0 .1748.0142.3515.0352.5273.0141.083.0844.1475.1689.1475h15.9814c.0909 0 .1758-.0645.2032-.1553l.12-.4268zm2.7568-5.5634c-.0771 0-.1611 0-.2383.0112-.0566 0-.1054.0415-.127.0976l-.3378 1.1744c-.1475.5068-.0918.9707.1543 1.3164.2256.3164.6055.498 1.0625.5195l1.8437.1133c.0557 0 .1055.0263.1329.0703.0283.043.0351.1074.0214.1562-.0283.084-.1132.1485-.204.1553l-1.921.1123c-1.041.0488-2.1582.8867-2.5527 1.914l-.1406.3585c-.0283.0713.0215.1416.0986.1416h6.5977c.0771 0 .1474-.0489.169-.126.1122-.4082.1757-.837.1757-1.2803 0-2.6025-2.125-4.727-4.7344-4.727"/></svg>"##;

const CHECK_SVG: &str = r##"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>"##;
const CROSS_SVG: &str = r##"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" aria-hidden="true"><path d="M18 6 6 18M6 6l12 12"/></svg>"##;
const DASH_SVG: &str = r##"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" aria-hidden="true"><path d="M5 12h14"/></svg>"##;

const CSS: &str = r#"
*{box-sizing:border-box;margin:0;padding:0}
:root{--bg:#ffffff;--card:#ffffff;--border:#e5e5e5;--text:#171717;--muted:#707070;--accent:#ff5e1f;--ok:#0a7d4f;--err:#d63c01;--shadow:0 1px 2px rgba(23,23,23,.06),0 12px 36px rgba(23,23,23,.08)}
@media(prefers-color-scheme:dark){:root{--bg:#151414;--card:#1a1a1a;--border:#262626;--text:#f0e3de;--muted:#a3a3a3;--ok:#3ecf8e;--err:#ff7038;--shadow:0 1px 2px rgba(0,0,0,.4),0 12px 36px rgba(0,0,0,.45)}}
body{background:var(--bg);color:var(--text);font-family:IRANSans,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;min-height:100vh}
#bg{position:fixed;inset:0;z-index:0;pointer-events:none}
.wrap{position:relative;z-index:1;max-width:900px;margin:0 auto;padding:54px 24px 36px}
header{display:flex;align-items:center;gap:18px;margin-bottom:27px}
header svg{width:54px;height:54px;flex:none}
h1{font-size:30px;font-weight:700;line-height:1.25;word-break:break-all}
.meta{color:var(--muted);font-size:14px;margin-top:6px}
.meta b{color:var(--err);font-weight:600}
.card{background:var(--card);border:1px solid var(--border);border-radius:9px;box-shadow:var(--shadow);padding:36px}
.code-row{display:flex;align-items:baseline;gap:18px;border-bottom:1px solid var(--border);padding-bottom:24px}
.code{font-size:63px;font-weight:800;line-height:1;color:var(--accent);font-variant-numeric:tabular-nums}
h2{font-size:24px;font-weight:700}
.diagram{display:flex;align-items:flex-start;justify-content:space-between;padding:36px 9px 30px;position:relative}
.diagram::before{content:"";position:absolute;top:63px;inset-inline:12%;border-top:2px dashed var(--border)}
.node{position:relative;z-index:1;display:flex;flex-direction:column;align-items:center;gap:9px;width:33.333%;text-align:center}
.node .badge{width:54px;height:54px;border-radius:50%;background:var(--card);border:2px solid var(--border);display:flex;align-items:center;justify-content:center}
.node .badge svg{width:27px;height:27px}
.node.ok .badge{border-color:var(--ok);color:var(--ok)}
.node.err .badge{border-color:var(--err);color:var(--err)}
.node.na .badge{color:var(--muted)}
.node .name{font-weight:600;font-size:15px}
.node .state{font-size:13px;color:var(--muted)}
.node.ok .state{color:var(--ok)}
.node.err .state{color:var(--err);font-weight:600}
.cols{display:grid;grid-template-columns:1fr 1fr;gap:36px;border-top:1px solid var(--border);padding-top:27px}
h3{font-size:17px;font-weight:700;margin-bottom:9px}
.cols p{color:var(--muted);line-height:1.9;font-size:15px}
footer{margin-top:27px;text-align:center;color:var(--muted);font-size:13px;line-height:2}
footer .ltr{direction:ltr;unicode-bidi:embed}
@media(max-width:720px){.wrap{padding:36px 18px 27px}.card{padding:27px 18px}.cols{grid-template-columns:1fr;gap:27px}.code{font-size:48px}h1{font-size:24px}}
"#;

/// Glyph-field background, ported from the panel's AsciiCloud field
/// mode: 11x14 cell grid, ink #FF500A, resting alpha 0.09 (light) /
/// 0.055 (dark), pointer ripples brighten nearby cells. Static under
/// prefers-reduced-motion; idle (no rAF) when the pointer is still.
const SCRIPT: &str = r#"
(function(){
var c=document.getElementById('bg'),x=c.getContext('2d');
var dark=window.matchMedia('(prefers-color-scheme: dark)').matches;
var reduced=window.matchMedia('(prefers-reduced-motion: reduce)').matches;
var base=dark?0.055:0.09, glyphs='01<>/\\|+=*xX#;:';
var W=0,H=0,cells=[],mx=-9999,my=-9999,raf=0,lastMove=0;
function build(){
  W=c.width=window.innerWidth;H=c.height=window.innerHeight;cells=[];
  for(var r=0;r*14<H;r++)for(var col=0;col*11<W;col++)
    cells.push({x:col*11,y:r*14,g:glyphs[(col*7+r*13)%glyphs.length]});
}
function draw(){
  x.clearRect(0,0,W,H);x.font='10px ui-monospace,Menlo,Consolas,monospace';x.textBaseline='top';
  var now=performance.now(),active=now-lastMove<900;
  for(var i=0;i<cells.length;i++){
    var cell=cells[i],a=base;
    if(active){
      var dx=cell.x-mx,dy=cell.y-my,d=Math.sqrt(dx*dx+dy*dy);
      if(d<110)a=base+(1-d/110)*0.5;
    }
    x.fillStyle='rgba(255,80,10,'+a.toFixed(3)+')';
    x.fillText(cell.g,cell.x,cell.y+2);
  }
  if(active&&!reduced)raf=requestAnimationFrame(draw);else raf=0;
}
build();draw();
window.addEventListener('resize',function(){build();draw();});
if(!reduced){
  window.addEventListener('pointermove',function(e){
    mx=e.clientX;my=e.clientY;lastMove=performance.now();
    if(!raf)raf=requestAnimationFrame(draw);
  },{passive:true});
}
})();
"#;

/// Render the branded page for `status`. Host and IP are escaped;
/// the page references nothing external.
pub fn render(
    status: u16,
    host: &str,
    client_ip: Option<IpAddr>,
    accept_language: Option<&str>,
) -> String {
    let fa = is_persian(accept_language);
    let c = case(status);
    let host_e = escape_html(if host.is_empty() { "—" } else { host });
    let ray = ray_id();
    let ts = format_utc(crate::auth::now_unix());
    let ip = client_ip
        .map(|i| i.to_string())
        .unwrap_or_else(|| "—".to_string());

    let (lang, dir) = if fa { ("fa", "rtl") } else { ("en", "ltr") };
    let title = if fa { c.title_fa } else { c.title_en };
    let happened = if fa { c.happened_fa } else { c.happened_en };
    let todo = if fa { c.todo_fa } else { c.todo_en };
    let (happened_h, todo_h) = if fa {
        ("چه اتفاقی افتاد؟", "چه کاری می‌توانم انجام دهم؟")
    } else {
        ("What happened?", "What can I do?")
    };
    let (browser, origin) = if fa {
        ("مرورگر", "سرور مبدأ")
    } else {
        ("Browser", "Origin")
    };
    let (working, error, not_reached) = if fa {
        ("سالم", "خطا", "بررسی نشد")
    } else {
        ("Working", "Error", "Not reached")
    };
    let (ray_label, ip_label, host_label, perf) = if fa {
        (
            "شناسهٔ Ray",
            "نشانی IP شما",
            "میزبان",
            "کارایی و امنیت با Pingora Proxy Manager",
        )
    } else {
        (
            "Ray ID",
            "Your IP",
            "Host",
            "Performance & security by Pingora Proxy Manager",
        )
    };
    let error_word = if fa { "خطای" } else { "Error" };

    // Diagram node states: the fault node errors; nodes after a
    // client/proxy fault were never reached.
    let states: [(&str, &str, &str); 3] = match c.fault {
        Fault::Client => [
            ("err", CROSS_SVG, error),
            ("ok", CHECK_SVG, working),
            ("na", DASH_SVG, not_reached),
        ],
        Fault::Proxy => [
            ("ok", CHECK_SVG, working),
            ("err", CROSS_SVG, error),
            ("na", DASH_SVG, not_reached),
        ],
        Fault::Origin => [
            ("ok", CHECK_SVG, working),
            ("ok", CHECK_SVG, working),
            ("err", CROSS_SVG, error),
        ],
    };
    let names = [browser, "Pingora Proxy Manager", origin];
    let mut diagram = String::new();
    for (i, (cls, icon, state)) in states.iter().enumerate() {
        diagram.push_str(&format!(
            "<div class=\"node {cls}\"><div class=\"badge\">{icon}</div>\
             <div class=\"name\">{}</div><div class=\"state\">{state}</div></div>",
            names[i]
        ));
    }

    format!(
        "<!DOCTYPE html>\n<html lang=\"{lang}\" dir=\"{dir}\">\n<head>\n\
         <meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>{error_word} {status} • {host_e}</title>\n<style>{CSS}</style>\n</head>\n<body>\n\
         <canvas id=\"bg\" aria-hidden=\"true\"></canvas>\n<main class=\"wrap\">\n\
         <header>{LOGO_SVG}<div><h1>{host_e}</h1>\
         <p class=\"meta\"><b>{error_word} {status}</b> • {ray_label}: \
         <span dir=\"ltr\">{ray}</span> • <span dir=\"ltr\">{ts} UTC</span></p></div></header>\n\
         <section class=\"card\">\n\
         <div class=\"code-row\"><span class=\"code\">{status}</span><h2>{title}</h2></div>\n\
         <div class=\"diagram\">{diagram}</div>\n\
         <div class=\"cols\"><section><h3>{happened_h}</h3><p>{happened}</p></section>\
         <section><h3>{todo_h}</h3><p>{todo}</p></section></div>\n</section>\n\
         <footer>{ray_label}: <span class=\"ltr\">{ray}</span> • {ip_label}: \
         <span class=\"ltr\">{ip}</span> • {host_label}: <span class=\"ltr\">{host_e}</span> • \
         <span class=\"ltr\">{ts} UTC</span><br>{perf}</footer>\n\
         </main>\n<script>{SCRIPT}</script>\n</body>\n</html>\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_supported_code_renders_fa_and_en() {
        for &status in SUPPORTED {
            let en = render(status, "example.com", Some("203.0.113.7".parse().unwrap()), Some("en-US"));
            assert!(en.contains(&format!("<span class=\"code\">{status}</span>")), "{status} en code");
            assert!(en.contains("What happened?"), "{status} en happened");
            assert!(en.contains("What can I do?"), "{status} en todo");
            assert!(en.contains("dir=\"ltr\""), "{status} en dir");
            let fa = render(status, "example.com", None, Some("fa-IR,fa;q=0.9"));
            assert!(fa.contains("چه اتفاقی افتاد؟"), "{status} fa happened");
            assert!(fa.contains("چه کاری می‌توانم انجام دهم؟"), "{status} fa todo");
            assert!(fa.contains("dir=\"rtl\""), "{status} fa dir");
            assert!(fa.contains("lang=\"fa\""), "{status} fa lang");
        }
    }

    #[test]
    fn page_is_self_contained_with_logo_diagram_and_ray_id() {
        let html = render(521, "shop.example.com", Some("198.51.100.9".parse().unwrap()), Some("en"));
        // Login cloud logo tile + gradient.
        assert!(html.contains("url(#ppm-g)"));
        assert!(html.contains("#ff5e1f"));
        // Glyph field port markers.
        assert!(html.contains("255,80,10"));
        assert!(html.contains("col*11"));
        assert!(html.contains("r*14"));
        // Diagram anatomy.
        assert!(html.contains("Browser"));
        assert!(html.contains("Pingora Proxy Manager"));
        assert!(html.contains("Origin"));
        assert!(html.contains("Working"));
        assert!(html.contains("Error"));
        // Footer info block.
        assert!(html.contains("198.51.100.9"));
        assert!(html.contains("shop.example.com"));
        assert!(html.contains("UTC"));
        // Zero external requests.
        assert!(!html.contains("src=\"http"));
        assert!(!html.contains("href=\"http"));
        assert!(!html.contains("@import"));
        assert!(!html.contains("url(http"));
        // Ray ID: 16 lowercase hex chars after the label.
        let marker = "Ray ID: <span dir=\"ltr\">";
        let start = html.find(marker).expect("ray id present") + marker.len();
        let ray = &html[start..start + 16];
        assert!(ray.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()), "ray {ray}");
    }

    #[test]
    fn host_is_escaped() {
        let html = render(404, "<script>alert(1)</script>", None, Some("en"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;"));
    }

    #[test]
    fn language_detection() {
        assert!(is_persian(Some("fa")));
        assert!(is_persian(Some("fa-IR,fa;q=0.9,en;q=0.8")));
        assert!(is_persian(Some("en-US, fa;q=0.5")));
        assert!(!is_persian(Some("en-US,en;q=0.9")));
        assert!(!is_persian(Some("fr-FR")));
        assert!(!is_persian(None));
    }

    #[test]
    fn suppression_decision() {
        let mut proxied = HashSet::new();
        proxied.insert("shop.example.com".to_string());
        proxied.insert("*.cdn.example.com".to_string());
        // Opt-out wins over everything.
        assert!(!should_brand(false, "other.example.com", &proxied));
        assert!(!should_brand(false, "shop.example.com", &proxied));
        // Cloudflare-proxied hostnames stand down (exact + wildcard).
        assert!(!should_brand(true, "shop.example.com", &proxied));
        assert!(!should_brand(true, "SHOP.example.com", &proxied));
        assert!(!should_brand(true, "a.cdn.example.com", &proxied));
        // Everything else brands, including with an empty set.
        assert!(should_brand(true, "direct.example.com", &proxied));
        assert!(should_brand(true, "shop.example.com", &HashSet::new()));
    }

    #[test]
    fn extract_proxied_filters_records() {
        let records = vec![
            serde_json::json!({"type":"A","name":"Shop.Example.com","proxied":true}),
            serde_json::json!({"type":"AAAA","name":"v6.example.com","proxied":true}),
            serde_json::json!({"type":"CNAME","name":"www.example.com","proxied":true}),
            serde_json::json!({"type":"A","name":"direct.example.com","proxied":false}),
            serde_json::json!({"type":"MX","name":"example.com","proxied":true}),
            serde_json::json!({"type":"TXT","name":"example.com","proxied":true}),
            serde_json::json!({"type":"A","proxied":true}),
        ];
        let mut set = HashSet::new();
        extract_proxied(&records, &mut set);
        assert_eq!(set.len(), 3);
        assert!(set.contains("shop.example.com"));
        assert!(set.contains("v6.example.com"));
        assert!(set.contains("www.example.com"));
    }

    #[test]
    fn upstream_error_mapping() {
        use ErrorSource::*;
        use ErrorType::*;
        let up = |t| status_for_error(&t, &Upstream);
        assert_eq!(up(ConnectRefused), Some(521));
        assert_eq!(up(ConnectTimedout), Some(522));
        assert_eq!(up(ConnectNoRoute), Some(523));
        assert_eq!(up(TLSHandshakeFailure), Some(525));
        assert_eq!(up(TLSHandshakeTimedout), Some(525));
        assert_eq!(up(InvalidCert), Some(526));
        assert_eq!(up(ReadTimedout), Some(524));
        assert_eq!(up(WriteTimedout), Some(504));
        assert_eq!(up(InvalidHTTPHeader), Some(502));
        assert_eq!(up(H1Error), Some(502));
        assert_eq!(up(ConnectError), Some(520));
        assert_eq!(up(ConnectionClosed), Some(520));
        assert_eq!(up(UnknownError), Some(520));
        // Downstream: answerable client errors only.
        assert_eq!(status_for_error(&ReadTimedout, &Downstream), Some(408));
        assert_eq!(status_for_error(&InvalidHTTPHeader, &Downstream), Some(400));
        assert_eq!(status_for_error(&ConnectionClosed, &Downstream), None);
        assert_eq!(status_for_error(&WriteError, &Downstream), None);
        // Internal failures are 500.
        assert_eq!(status_for_error(&InternalError, &Internal), Some(500));
        assert_eq!(status_for_error(&UnknownError, &Unset), Some(500));
    }

    #[test]
    fn utc_format_known_values() {
        assert_eq!(format_utc(0), "1970-01-01 00:00:00");
        assert_eq!(format_utc(1_700_000_000), "2023-11-14 22:13:20");
        assert_eq!(format_utc(1_796_975_424), "2026-12-11 07:50:24");
    }
}
