//! Shared entity models — the fixed cross-track API contract lives here.
//! Field names are contractual; do not rename.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Location {
    pub path: String,
    pub forward_scheme: String,
    pub forward_host: String,
    pub forward_port: u16,
}

/// One load-balancer pool member (Wave G). When `ProxyHost.upstreams`
/// is non-empty the data plane balances across these instead of the
/// legacy single `forward_host`/`forward_port`; the scheme stays the
/// host's `forward_scheme` for every member.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Upstream {
    pub host: String,
    pub port: u16,
    #[serde(default = "default_weight")]
    pub weight: u32,
    /// Drain (phase 5 part 2): a drained member receives no new
    /// requests; in-flight requests finish normally. Default off.
    #[serde(default, skip_serializing_if = "is_false")]
    pub drain: bool,
}

fn is_false(v: &bool) -> bool { !*v }

fn default_weight() -> u32 {
    1
}

/// Active health-check settings for a load-balancer pool (Wave G).
/// Probes run only when `enabled` and the host has more than one
/// upstream member — see proxy.rs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthCheck {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_health_path")]
    pub path: String,
    #[serde(default = "default_health_interval")]
    pub interval_seconds: u32,
    /// HTTP status a probe must see to count as healthy; 0 = any
    /// status below 500.
    #[serde(default = "default_expected_status")]
    pub expected_status: u16,
    /// Per-probe timeout in seconds (connect + TLS + response).
    #[serde(default = "default_health_timeout")]
    pub timeout_seconds: u32,
    /// Consecutive probe successes required to mark a member up.
    #[serde(default = "default_healthy_threshold")]
    pub healthy_threshold: u32,
    /// Consecutive probe failures required to mark a member down.
    #[serde(default = "default_unhealthy_threshold")]
    pub unhealthy_threshold: u32,
    /// Probe port override; 0 = the member's own port.
    #[serde(default)]
    pub port: u16,
    /// Optional response-body substring a probe must see (empty =
    /// status only). Read is bounded; see proxy.rs probe_one.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expected_body: String,
    /// Verify the upstream TLS certificate on https probes
    /// (chain + hostname; IP-literal hosts skip the name check,
    /// mirroring the data plane). Default on; turn off only for
    /// self-signed origins.
    #[serde(default = "default_true")]
    pub verify_tls: bool,
}

fn default_health_timeout() -> u32 { 3 }
fn default_healthy_threshold() -> u32 { 1 }
fn default_unhealthy_threshold() -> u32 { 2 }

fn default_health_path() -> String {
    "/".to_string()
}

fn default_health_interval() -> u32 {
    30
}

fn default_expected_status() -> u16 {
    200
}

impl Default for HealthCheck {
    fn default() -> Self {
        HealthCheck {
            enabled: false,
            path: default_health_path(),
            interval_seconds: default_health_interval(),
            expected_status: default_expected_status(),
            timeout_seconds: default_health_timeout(),
            healthy_threshold: default_healthy_threshold(),
            unhealthy_threshold: default_unhealthy_threshold(),
            port: 0,
            expected_body: String::new(),
            verify_tls: true,
        }
    }
}

/// GeoIP routing rule (Wave G): clients whose country (ISO 3166-1
/// alpha-2, uppercase) is listed go to this host:port instead of the
/// load-balancer pool / legacy forward target. Scheme stays the
/// host's `forward_scheme`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoRule {
    #[serde(default)]
    pub countries: Vec<String>,
    pub host: String,
    pub port: u16,
}

fn default_passive_max_fails() -> u32 { 1 }

fn default_lb_algorithm() -> String {
    "round_robin".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyHost {
    pub id: i64,
    pub domain_names: Vec<String>,
    pub forward_scheme: String,
    pub forward_host: String,
    pub forward_port: u16,
    pub certificate_id: Option<i64>,
    #[serde(default)]
    pub ssl_forced: bool,
    /// One-click SSL intent while issuance is still in flight: the
    /// certificate is attached (and `pending_ssl_forced` applied)
    /// only after the ACME worker publishes it successfully, so a
    /// failed/pending issuance never takes the site down. Server-
    /// managed: the API preserves these from the stored document
    /// and ignores client input. Absent on older hosts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_certificate_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_ssl_forced: Option<bool>,
    /// Terminal one-click SSL failure, recorded on the host when
    /// issuance or activation definitively failed (CA refusal,
    /// domains changed mid-issuance, activation error). The pending
    /// intent is cleared at the same time, so the panel shows the
    /// real outcome after a reload instead of "issuing" forever.
    /// Server-managed like the pending fields; cleared by the next
    /// one-click request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_ssl_error: Option<String>,
    /// Strict per-host scanner block (see proxy.rs): *.php*/*.asp*/
    /// *.cgi*/wp-* and common scan probes get 403 before the
    /// upstream. Opt-in per host so PHP applications on other
    /// hosts keep working. Default off.
    #[serde(default)]
    pub exploit_block_strict: bool,
    /// Per-host branding (see branding.rs): static files from
    /// `<data>/branding/<host-id>/` on the fixed branding routes
    /// plus HTML title/icon/manifest rewriting and a branding
    /// script injection. Default off.
    #[serde(default)]
    pub branding_enabled: bool,
    /// HTML <title> text to replace when branding is on; empty =
    /// no title rewrite. Configurable so no brand is hardcoded.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub branding_title_from: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub branding_title_to: String,
    #[serde(default)]
    pub http2_support: bool,
    #[serde(default)]
    pub hsts_enabled: bool,
    #[serde(default)]
    pub block_exploits: bool,
    #[serde(default)]
    pub websocket_support: bool,
    pub access_list_id: Option<i64>,
    #[serde(default)]
    pub locations: Vec<Location>,
    /// Branded error pages for this host (see errpage.rs). Default on;
    /// older stored docs and create payloads without the field get
    /// `true` via the serde default, and api.rs `prepare()` round-trips
    /// the struct so the value persists once written.
    #[serde(default = "default_true")]
    pub error_pages: bool,
    /// Load-balancer pool (Wave G); empty = legacy single
    /// forward_host/forward_port. Serde-default so hosts stored
    /// before Wave G load unchanged.
    #[serde(default)]
    pub upstreams: Vec<Upstream>,
    /// "round_robin" | "least_connections" | "weighted" | "ip_hash"
    /// | "ketama" (consistent hashing on the client IP, phase 4).
    #[serde(default = "default_lb_algorithm")]
    pub lb_algorithm: String,
    #[serde(default)]
    pub health_check: HealthCheck,
    /// Cookie sticky sessions (phase 5 part 2): opt-in per host,
    /// default off. When on, responses from a pool member carry
    /// `Set-Cookie: PPM_STICKY=<member hash>` and requests bearing
    /// it return to that member while it is healthy and not
    /// drained. See proxy.rs.
    #[serde(default)]
    pub lb_sticky_cookie: bool,
    /// Passive failover (phase 5 part 2): consecutive connect
    /// failures / upstream 5xx responses / read timeouts that
    /// eject a member (then the existing 30s→5min backoff
    /// applies). Default 1, the pre-0.1.8 connect behaviour.
    #[serde(default = "default_passive_max_fails")]
    pub lb_passive_max_fails: u32,
    /// GeoIP country routing rules (Wave G); empty = no geo routing.
    #[serde(default)]
    pub geo_rules: Vec<GeoRule>,
    /// DDoS protection for this host (Wave I, see ddos.rs). Default
    /// on; the panel-managed host is exempt regardless.
    #[serde(default = "default_true")]
    pub ddos_protection: bool,
    /// Optional per-host total rate override (requests/minute),
    /// replacing the global ddos_rate_per_host_per_minute for this
    /// host. None/0 = global value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ddos_rate_per_minute: Option<u32>,
    /// Bot challenge for datacenter/automation visitors on this
    /// host (Wave L, see stealth.rs). Default off; the
    /// panel-managed host is gated whenever bot protection is
    /// enabled globally, regardless of this flag.
    #[serde(default)]
    pub bot_protection: bool,
    /// Upstream response compression (gzip/Brotli) in the data
    /// plane (see compress.rs). Default on; hosts stored before the
    /// field existed get `true` via the serde default.
    #[serde(default = "default_true")]
    pub compression_enabled: bool,
    /// Inject cache headers for hashed static assets (immutable)
    /// and HTML entry points (no-cache) when the upstream sent
    /// none (see compress.rs). Default on.
    #[serde(default = "default_true")]
    pub cache_headers_enabled: bool,
    /// In-memory HTTP response cache for public GET/HEAD
    /// responses (see httpcache.rs). Default OFF (opt-in):
    /// caching changes freshness semantics per host.
    #[serde(default)]
    pub http_cache_enabled: bool,
    /// Cap on cached freshness in seconds; also the TTL for
    /// static assets without explicit upstream headers.
    #[serde(default = "default_http_cache_ttl")]
    pub http_cache_ttl_secs: u32,
    /// Negative caching (phase 5 part 3): store RFC 9111
    /// negative answers (404/410/405/414/501) for the separate
    /// negative TTL. Default off.
    #[serde(default)]
    pub http_cache_negative_enabled: bool,
    #[serde(default = "default_http_cache_negative_ttl")]
    pub http_cache_negative_ttl_secs: u32,
    /// Per-host cache caps (phase 5 part 3); 0 = unlimited
    /// (only the global cap applies), the pre-0.1.9 behaviour.
    #[serde(default)]
    pub http_cache_max_mb: u32,
    #[serde(default)]
    pub http_cache_max_entries: u32,
    /// Admission policy (phase 5 part 3): "always" (default,
    /// pre-0.1.9), "min_uses_2" or "min_uses_3" — a key must be
    /// seen that many times before it may fill the cache.
    #[serde(default = "default_http_cache_admission")]
    pub http_cache_admission: String,
    /// Query parameters removed from the cache key only
    /// (comma-separated names; a trailing `*` is a prefix
    /// wildcard, e.g. `utm_*`). Empty = key keeps the full
    /// query, the pre-0.1.9 behaviour. The upstream request is
    /// never rewritten.
    #[serde(default)]
    pub http_cache_strip_query_params: String,
    /// Background revalidation (phase 5 part 3): serve stale
    /// inside the SWR window while Pingora refreshes the entry
    /// in a background subrequest. Default off; when on, the
    /// stored stale-while-revalidate window is at least
    /// `http_cache_swr_secs`.
    #[serde(default)]
    pub http_cache_background_revalidate: bool,
    #[serde(default = "default_http_cache_swr")]
    pub http_cache_swr_secs: u32,
    /// Upstream HTTP/2 (phase 3): speak h2 to the origin — ALPN
    /// `h2` on TLS upstreams, h2c prior-knowledge on plaintext.
    /// Default off; hosts stored before the field load unchanged
    /// and keep exact HTTP/1.1 upstream behaviour.
    #[serde(default)]
    pub upstream_http2: bool,
    /// gRPC upstream (phase 3): implies upstream h2 and preserves
    /// `application/grpc` semantics — trailers (grpc-status) pass
    /// through, body compression and the HTTP cache are bypassed
    /// for gRPC requests. Default off.
    #[serde(default)]
    pub upstream_grpc: bool,
    /// Per-host upstream pool tuning (phase 3); 0 = the built-in
    /// default for every field. Pingora's keepalive pool size is a
    /// server-global (`ServerConf::upstream_keepalive_pool_size`),
    /// not per-peer, so `upstream_pool_size` caps concurrent h2
    /// streams per pooled connection (`PeerOptions::max_h2_streams`)
    /// and pooled-connection lifetime is governed by
    /// `upstream_idle_timeout_secs`. See ROADMAP phase 3.
    #[serde(default)]
    pub upstream_connect_timeout_secs: u32,
    #[serde(default)]
    pub upstream_read_timeout_secs: u32,
    #[serde(default)]
    pub upstream_idle_timeout_secs: u32,
    /// TCP keepalive idle time before probes start; 0 = OS default
    /// (no explicit keepalive option on the peer).
    #[serde(default)]
    pub upstream_tcp_keepalive_secs: u32,
    #[serde(default)]
    pub upstream_pool_size: u32,
    /// Upstream mTLS (phase 4): present the selected certificate
    /// as the client certificate on TLS connections to the origin
    /// (`HttpPeer::client_cert_key`). The certificate is an
    /// existing Certificate record; its files live at
    /// certs/<id>.crt|.key like every other certificate. Default
    /// off; a load failure fails the connection, never falls back
    /// to no client certificate.
    #[serde(default)]
    pub upstream_mtls_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_client_cert_id: Option<i64>,
    /// Downstream client-certificate verification (phase 4): on
    /// TLS connections whose SNI matches this host, request a
    /// client certificate and require it to chain to the selected
    /// CA certificate (certs/<id>.crt; only the certificate file
    /// is read, never its key). Hosts without the toggle never
    /// request a client certificate. Default off.
    #[serde(default)]
    pub client_cert_verify_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_cert_ca_id: Option<i64>,
    /// Request size caps (phase 5 part 1); 0 = unlimited, the
    /// pre-0.1.7 behaviour. A body over the cap is answered 413
    /// (Content-Length pre-check, then streaming count in
    /// request_body_filter); request headers over the cap are
    /// answered 431 before routing to the upstream.
    #[serde(default)]
    pub max_request_body_bytes: u64,
    #[serde(default)]
    pub max_request_header_bytes: u64,

    // ---- Phase 5 parts 4-14 (all opt-in; defaults preserve 0.1.9) ----
    #[serde(default)] pub grpc_web_enabled: bool,
    #[serde(default)] pub compression_zstd_enabled: bool,
    #[serde(default)] pub tls_min_version: String,
    #[serde(default)] pub tls_max_version: String,
    #[serde(default)] pub tls_ciphers: String,
    #[serde(default)] pub tls_curves: String,
    #[serde(default)] pub ocsp_stapling_enabled: bool,
    #[serde(default)] pub upstream_alpn_mode: String,
    #[serde(default)] pub upstream_sni_override: String,
    #[serde(default, skip_serializing_if="Option::is_none")] pub upstream_ca_cert_id: Option<i64>,
    #[serde(default="default_true")] pub upstream_tls_verify_enabled: bool,
    #[serde(default="default_true")] pub upstream_verify_hostname: bool,
    #[serde(default)] pub upstream_alternative_cn: String,
    #[serde(default)] pub upstream_curves: String,
    #[serde(default)] pub upstream_second_keyshare: bool,
    #[serde(default)] pub proxy_protocol_outbound_enabled: bool,
    #[serde(default)] pub proxy_protocol_outbound_version: u32,
    #[serde(default)] pub request_id_enabled: bool,
    #[serde(default)] pub timing_headers_enabled: bool,
    #[serde(default)] pub custom_request_headers: String,
    #[serde(default)] pub custom_response_headers: String,
    #[serde(default)] pub host_override: String,
    #[serde(default)] pub rewrite_from: String,
    #[serde(default)] pub rewrite_to: String,
    #[serde(default)] pub strip_prefix: String,
    #[serde(default)] pub redirect_rules: String,
    #[serde(default)] pub cors_enabled: bool,
    #[serde(default)] pub cors_allow_origins: String,
    #[serde(default)] pub cors_allow_methods: String,
    #[serde(default)] pub cors_allow_headers: String,
    #[serde(default)] pub cors_expose_headers: String,
    #[serde(default)] pub cors_allow_credentials: bool,
    #[serde(default)] pub cors_max_age_secs: u32,
    #[serde(default)] pub forward_auth_url: String,
    #[serde(default)] pub forward_auth_headers: String,
    #[serde(default)] pub forward_auth_timeout_secs: u32,
    #[serde(default)] pub geo_block_countries: String,
    #[serde(default)] pub geo_allow_countries: String,
    #[serde(default)] pub waf_rules: String,
    #[serde(default)] pub upstream_write_timeout_secs: u32,
    #[serde(default)] pub upstream_total_connect_timeout_secs: u32,
    #[serde(default)] pub upstream_bind_to: String,
    #[serde(default)] pub upstream_dscp: u32,
    #[serde(default)] pub upstream_tcp_fast_open: bool,
    #[serde(default)] pub upstream_tcp_recv_buf: u32,
    #[serde(default)] pub upstream_h2_stream_window: u32,
    #[serde(default)] pub upstream_h2_connection_window: u32,
    #[serde(default)] pub upstream_h2_ping_interval_secs: u32,
    #[serde(default)] pub upstream_extra_proxy_headers: String,
    #[serde(default)] pub upstream_connect_proxy_host: String,
    #[serde(default)] pub upstream_connect_proxy_port: u16,
    #[serde(default)] pub websocket_ping_interval_secs: u32,
    #[serde(default)] pub websocket_timeout_secs: u32,
    #[serde(default)] pub service_discovery_enabled: bool,
    #[serde(default)] pub service_discovery_name: String,
    #[serde(default)] pub service_discovery_interval_secs: u32,
    #[serde(default)] pub lb_hash_key_source: String,
    #[serde(default)] pub lb_hash_key_name: String,
    #[serde(default)] pub circuit_breaker_enabled: bool,
    #[serde(default)] pub circuit_breaker_threshold: u32,
    #[serde(default)] pub circuit_breaker_cooldown_secs: u32,
    #[serde(default)] pub max_inflight_requests: u32,
    #[serde(default)] pub hsts_max_age_secs: u32,
    #[serde(default)] pub hsts_subdomains: bool,
    #[serde(default)] pub hsts_preload: bool,
    #[serde(default)] pub security_headers_enabled: bool,
    #[serde(default)] pub security_headers: String,
    #[serde(default)] pub tls_passthrough_enabled: bool,
    #[serde(default)] pub tls_passthrough_host: String,
    #[serde(default)] pub tls_passthrough_port: u16,
    #[serde(default)] pub happy_eyeballs_enabled: bool,
    #[serde(default)] pub dns_cache_ttl_secs: u32,
    #[serde(default)] pub mirror_enabled: bool,
    #[serde(default)] pub mirror_host: String,
    #[serde(default)] pub mirror_port: u16,
    #[serde(default)] pub mirror_percent: u32,
    #[serde(default)] pub mirror_methods: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
}

impl Default for ProxyHost {
    fn default() -> Self {
        // Serde defaults for legacy documents, in struct form: used by
        // panel host construction and tests via `..Default::default()`.
        let mut h: ProxyHost = serde_json::from_value(serde_json::json!({
            "id": 0, "domain_names": [], "forward_scheme": "http",
            "forward_host": "", "forward_port": 80, "certificate_id": null,
            "access_list_id": null
        })).expect("proxy host defaults");
        h.enabled = true;
        h
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedirectionHost {
    pub id: i64,
    pub domain_names: Vec<String>,
    pub forward_scheme: String,
    pub forward_domain: String,
    pub status_code: u16,
    #[serde(default)]
    pub preserve_path: bool,
    pub certificate_id: Option<i64>,
    #[serde(default)]
    pub ssl_forced: bool,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeadHost {
    pub id: i64,
    pub domain_names: Vec<String>,
    pub certificate_id: Option<i64>,
    #[serde(default)]
    pub ssl_forced: bool,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stream {
    /// Assigned by the store on insert. Create requests from the panel do
    /// not carry an id (track T observation: deserialization failed with
    /// "missing field `id`"), so it defaults to 0 on the way in and is
    /// patched to the real row id before persisting.
    #[serde(default)]
    pub id: i64,
    pub incoming_port: u16,
    #[serde(default = "default_protocol")]
    pub protocol: String,
    pub forward_host: String,
    pub forward_port: u16,
    pub certificate_id: Option<i64>,
    #[serde(default)]
    pub ssl_enabled: bool,
    #[serde(default)] pub upstream_tls_enabled: bool,
    #[serde(default)] pub upstream_sni: String,
    #[serde(default)] pub proxy_protocol_inbound_enabled: bool,
    #[serde(default)] pub proxy_protocol_outbound_enabled: bool,
    #[serde(default)] pub reuseport_enabled: bool,
    #[serde(default)] pub tcp_fastopen_enabled: bool,
    #[serde(default)] pub dscp: u32,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
}

fn default_protocol() -> String {
    "tcp".to_string()
}

fn default_true() -> bool {
    true
}

fn default_http_cache_ttl() -> u32 {
    300
}

fn default_http_cache_negative_ttl() -> u32 {
    60
}

fn default_http_cache_admission() -> String {
    "always".to_string()
}

fn default_http_cache_swr() -> u32 {
    60
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Certificate {
    pub id: i64,
    pub domain_names: Vec<String>,
    /// "letsencrypt" | "custom"
    pub provider: String,
    /// Upload-only fields: accepted on create, never stored in the doc,
    /// never returned by GET. The API layer writes them to
    /// /data/certs/<id>.crt|.key and strips them before persisting.
    #[serde(default, skip_serializing)]
    pub cert_pem: Option<String>,
    #[serde(default, skip_serializing)]
    pub key_pem: Option<String>,
    pub expires_at: Option<String>,
    #[serde(default)]
    pub auto_renew: bool,
    #[serde(default)] pub acme_challenge_type: String,
    #[serde(default)] pub acme_dns_provider: String,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AccessClient {
    pub address: String,
    /// "allow" | "deny"
    pub directive: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessAuthItem {
    pub username: String,
    /// On input: plaintext, hashed with bcrypt by the API layer before
    /// storage. In stored docs this field always holds a bcrypt hash.
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessList {
    pub id: i64,
    pub name: String,
    #[serde(default)]
    pub satisfy_any: bool,
    #[serde(default)]
    pub pass_auth: bool,
    #[serde(default)]
    pub clients: Vec<AccessClient>,
    #[serde(default)]
    pub auth_items: Vec<AccessAuthItem>,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: i64,
    pub email: String,
    pub name: String,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub created_at: i64,
    #[serde(default)]
    pub updated_at: i64,
}

/// Everything the data plane needs, in one atomically-swapped document.
/// Written by the API after every mutation, polled by the data plane.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Snapshot {
    #[serde(default)]
    pub proxy_hosts: Vec<ProxyHost>,
    #[serde(default)]
    pub redirection_hosts: Vec<RedirectionHost>,
    #[serde(default)]
    pub dead_hosts: Vec<DeadHost>,
    #[serde(default)]
    pub certificates: Vec<Certificate>,
    #[serde(default)]
    pub access_lists: Vec<AccessList>,
    /// Operator opt-in from settings: allow the data plane to connect to
    /// loopback/private/link-local upstreams (SSRF guard). Default false.
    #[serde(default)]
    pub allow_private_upstreams: bool,
    /// The panel-managed proxy host (panel domain feature): the one host
    /// whose loopback upstream (127.0.0.1:81, the admin API) the
    /// connect-time SSRF guard permits. Marked here at snapshot build
    /// time from settings; no other host gains loopback access.
    #[serde(default)]
    pub panel_proxy_host_id: Option<i64>,
    /// All panel-managed host ids (current + previous during a
    /// panel-domain change, while the old domain keeps serving
    /// until the new certificate attaches).
    #[serde(default)]
    pub panel_proxy_host_ids: Vec<i64>,
}

impl Snapshot {
    pub fn is_panel_host(&self, id: i64) -> bool {
        self.panel_proxy_host_id == Some(id) || self.panel_proxy_host_ids.contains(&id)
    }

    pub fn proxy_host_for(&self, host: &str) -> Option<&ProxyHost> {
        pick_host(&self.proxy_hosts, host, |h| h.enabled, |h| &h.domain_names)
    }

    pub fn redirection_host_for(&self, host: &str) -> Option<&RedirectionHost> {
        pick_host(
            &self.redirection_hosts,
            host,
            |h| h.enabled,
            |h| &h.domain_names,
        )
    }

    pub fn dead_host_for(&self, host: &str) -> Option<&DeadHost> {
        pick_host(&self.dead_hosts, host, |h| h.enabled, |h| &h.domain_names)
    }

    pub fn access_list(&self, id: i64) -> Option<&AccessList> {
        self.access_lists.iter().find(|l| l.id == id)
    }

    /// Certificate id that should terminate TLS for `host`, if any enabled
    /// host (proxy/redirection/dead) with a certificate matches it.
    pub fn certificate_id_for(&self, host: &str) -> Option<i64> {
        if let Some(h) = self.proxy_host_for(host) {
            return h.certificate_id;
        }
        if let Some(h) = self.redirection_host_for(host) {
            return h.certificate_id;
        }
        if let Some(h) = self.dead_host_for(host) {
            return h.certificate_id;
        }
        None
    }
}

/// Exact-domain hosts beat wildcard hosts regardless of list order:
/// `*.example.com` listed first must not shadow an explicit
/// `app.example.com` host (different upstream/access/cert).
fn pick_host<'a, T>(
    hosts: &'a [T],
    host: &str,
    enabled: impl Fn(&T) -> bool,
    domains: impl Fn(&T) -> &Vec<String>,
) -> Option<&'a T> {
    let host = host.to_lowercase();
    let enabled_hosts: Vec<&T> = hosts.iter().filter(|h| enabled(h)).collect();
    enabled_hosts
        .iter()
        .copied()
        .find(|h| {
            domains(h)
                .iter()
                .any(|d| !d.starts_with("*.") && domain_matches(d, &host))
        })
        .or_else(|| {
            enabled_hosts
                .into_iter()
                .find(|h| domains(h).iter().any(|d| domain_matches(d, &host)))
        })
}

/// Exact match, or single-label wildcard ("*.example.com").
pub fn domain_matches(pattern: &str, host: &str) -> bool {
    let pattern = pattern.to_lowercase();
    if pattern == host {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if let Some(rest) = host.strip_suffix(suffix) {
            let label = rest.strip_suffix('.').unwrap_or("");
            return !label.is_empty() && !label.contains('.');
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_create_without_id_deserializes() {
        // The panel's create form sends no `id`; the store assigns it.
        let body = serde_json::json!({
            "incoming_port": 8443,
            "protocol": "tcp",
            "forward_host": "127.0.0.1",
            "forward_port": 3000,
            "certificate_id": null,
            "ssl_enabled": false,
            "enabled": true
        });
        let s: Stream = serde_json::from_value(body).expect("stream without id must parse");
        assert_eq!(s.id, 0);
        assert_eq!(s.incoming_port, 8443);
        // And a stored doc (with a real id) still round-trips.
        let stored = serde_json::json!({
            "id": 7, "incoming_port": 9000, "forward_host": "10.0.0.2",
            "forward_port": 9001, "certificate_id": null, "enabled": true
        });
        let s: Stream = serde_json::from_value(stored).unwrap();
        assert_eq!(s.id, 7);
        assert_eq!(s.protocol, "tcp");
    }

    #[test]
    fn legacy_proxy_host_without_lb_fields_loads_with_defaults() {
        // A host document stored before Wave G (no upstreams /
        // lb_algorithm / health_check / geo_rules) must deserialize
        // with the contract defaults, and round-trip them back out.
        let legacy = serde_json::json!({
            "id": 3,
            "domain_names": ["app.example.com"],
            "forward_scheme": "http",
            "forward_host": "127.0.0.1",
            "forward_port": 3000,
            "certificate_id": null,
            "access_list_id": null,
            "enabled": true
        });
        let h: ProxyHost = serde_json::from_value(legacy).expect("legacy host must parse");
        assert!(h.upstreams.is_empty());
        assert_eq!(h.lb_algorithm, "round_robin");
        assert!(!h.health_check.enabled);
        assert_eq!(h.health_check.path, "/");
        assert_eq!(h.health_check.interval_seconds, 30);
        assert_eq!(h.health_check.expected_status, 200);
        assert!(h.geo_rules.is_empty());
        assert!(h.error_pages);
        // Phase 4 identity fields default off/absent on legacy docs.
        assert!(!h.upstream_mtls_enabled);
        assert_eq!(h.upstream_client_cert_id, None);
        assert!(!h.client_cert_verify_enabled);
        assert_eq!(h.client_cert_ca_id, None);
        // Phase 5 part 1 size caps default to unlimited.
        assert_eq!(h.max_request_body_bytes, 0);
        assert_eq!(h.max_request_header_bytes, 0);

        // Partial new fields: upstream weight and health-check
        // subfields default individually.
        let partial = serde_json::json!({
            "id": 4,
            "domain_names": ["lb.example.com"],
            "forward_scheme": "https",
            "forward_host": "127.0.0.1",
            "forward_port": 3000,
            "certificate_id": null,
            "access_list_id": null,
            "upstreams": [{"host": "10.0.0.1", "port": 8080}],
            "health_check": {"enabled": true},
            "geo_rules": [{"countries": ["IR"], "host": "10.0.0.9", "port": 9000}],
            "enabled": true
        });
        let h: ProxyHost = serde_json::from_value(partial).expect("partial host must parse");
        assert_eq!(h.upstreams[0].weight, 1);
        assert!(h.health_check.enabled);
        assert_eq!(h.health_check.path, "/");
        assert_eq!(h.health_check.interval_seconds, 30);
        assert_eq!(h.geo_rules[0].countries, vec!["IR".to_string()]);
    }

    #[test]
    fn exact_host_beats_earlier_wildcard() {
        let host = |id: i64, domain: &str| ProxyHost {
            id,
            domain_names: vec![domain.into()],
            forward_scheme: "http".into(),
            forward_host: "127.0.0.1".into(),
            forward_port: 3000,
            certificate_id: None,
            ssl_forced: false,
            pending_certificate_id: None,
            pending_ssl_forced: None,
            pending_ssl_error: None,
            exploit_block_strict: false,
            branding_enabled: false,
            branding_title_from: String::new(),
            branding_title_to: String::new(),
            http2_support: false,
            hsts_enabled: false,
            block_exploits: false,
            websocket_support: false,
            access_list_id: None,
            locations: Vec::new(),
            error_pages: true,
            upstreams: Vec::new(),
            lb_algorithm: "round_robin".into(),
            health_check: HealthCheck::default(),
            lb_sticky_cookie: false,
            lb_passive_max_fails: 1,
            geo_rules: Vec::new(),
            ddos_protection: true,
            ddos_rate_per_minute: None,
            bot_protection: false,
            compression_enabled: true,
            cache_headers_enabled: true,
            http_cache_enabled: false,
            http_cache_ttl_secs: 300,
            http_cache_negative_enabled: false,
            http_cache_negative_ttl_secs: 60,
            http_cache_max_mb: 0,
            http_cache_max_entries: 0,
            http_cache_admission: "always".into(),
            http_cache_strip_query_params: String::new(),
            http_cache_background_revalidate: false,
            http_cache_swr_secs: 60,
            upstream_http2: false,
            upstream_grpc: false,
            upstream_connect_timeout_secs: 0,
            upstream_read_timeout_secs: 0,
            upstream_idle_timeout_secs: 0,
            upstream_tcp_keepalive_secs: 0,
            upstream_pool_size: 0,
            upstream_mtls_enabled: false,
            upstream_client_cert_id: None,
            client_cert_verify_enabled: false,
            client_cert_ca_id: None,
            max_request_body_bytes: 0,
            max_request_header_bytes: 0,
            enabled: true,
            created_at: 0,
            updated_at: 0,
            ..Default::default()
        };
        let snap = Snapshot {
            proxy_hosts: vec![host(1, "*.example.com"), host(2, "app.example.com")],
            ..Default::default()
        };
        assert_eq!(snap.proxy_host_for("app.example.com").unwrap().id, 2);
        assert_eq!(snap.proxy_host_for("other.example.com").unwrap().id, 1);
    }

    #[test]
    fn wildcard_matching() {
        assert!(domain_matches("example.com", "example.com"));
        assert!(domain_matches("*.example.com", "a.example.com"));
        assert!(!domain_matches("*.example.com", "a.b.example.com"));
        assert!(!domain_matches("*.example.com", "example.com"));
        assert!(!domain_matches("example.com", "other.com"));
    }
}
