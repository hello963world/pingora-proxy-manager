export interface HostLocation {
	path: string;
	forward_scheme: string;
	forward_host: string;
	forward_port: number;
}

/** One load-balancer upstream of a proxy host. */
export interface ProxyUpstream {
	host: string;
	port: number;
	weight: number;
	/** Drain: no new requests; in-flight finish. Absent = off. */
	drain?: boolean;
}

export type LbAlgorithm = "round_robin" | "least_connections" | "weighted" | "ip_hash" | "ketama" | "random" | "fnv_hash";

/** Active health-check settings for a load-balanced proxy host. */
export interface HealthCheck {
	enabled: boolean;
	path: string;
	interval_seconds: number;
	expected_status: number;
	timeout_seconds?: number;
	healthy_threshold?: number;
	unhealthy_threshold?: number;
	/** Probe port override; 0/absent = member port. */
	port?: number;
	expected_body?: string;
	verify_tls?: boolean;
}

/** Country-based routing rule: clients from `countries` (ISO 3166
    alpha-2) go to this upstream instead of the normal/LB path. */
export interface GeoRule {
	countries: string[];
	host: string;
	port: number;
}

export interface ProxyHost {
	id: number;
	domain_names: string[];
	forward_scheme: string;
	forward_host: string;
	forward_port: number;
	certificate_id: number | null;
	__request_ssl?: boolean;
	ssl_forced: boolean;
	http2_support: boolean;
	hsts_enabled: boolean;
	hsts_subdomains: boolean;
	block_exploits: boolean;
	websocket_support: boolean;
	/** Branded error pages for upstream failures; absent on hosts created
	    before the field existed, where it defaults to on. */
	error_pages?: boolean;
	bot_protection?: boolean;
	/** Upstream gzip/Brotli compression; absent on older hosts = on. */
	compression_enabled?: boolean;
	/** Inject immutable/no-cache headers when upstream sends none; absent = on. */
	cache_headers_enabled?: boolean;
	/** In-memory HTTP response cache; absent/off = disabled (opt-in). */
	http_cache_enabled?: boolean;
	/** Cache freshness cap in seconds (default 300). */
	http_cache_ttl_secs?: number;
	/** Negative caching (404/410/405/414/501); absent/off = off. */
	http_cache_negative_enabled?: boolean;
	http_cache_negative_ttl_secs?: number;
	/** Per-host cache caps; 0/absent = unlimited. */
	http_cache_max_mb?: number;
	http_cache_max_entries?: number;
	/** Admission: always | min_uses_2 | min_uses_3. */
	http_cache_admission?: string;
	/** Query params stripped from the cache key (comma list, * wildcard). */
	http_cache_strip_query_params?: string;
	/** Background revalidation (stale-while-revalidate subrequest). */
	http_cache_background_revalidate?: boolean;
	http_cache_swr_secs?: number;
	/** Upstream HTTP/2 (ALPN h2 / h2c); absent/off = HTTP/1.1. */
	upstream_http2?: boolean;
	/** gRPC upstream (implies HTTP/2, trailers preserved). */
	upstream_grpc?: boolean;
	/** Per-host pool tuning; 0/absent = built-in defaults. */
	upstream_connect_timeout_secs?: number;
	upstream_read_timeout_secs?: number;
	upstream_idle_timeout_secs?: number;
	upstream_tcp_keepalive_secs?: number;
	/** Max concurrent h2 streams per pooled connection. */
	upstream_pool_size?: number;
	/** Upstream mTLS: present the selected certificate as the
	    client certificate to the https origin. Absent/off = off. */
	upstream_mtls_enabled?: boolean;
	upstream_client_cert_id?: number | null;
	/** Downstream client-certificate verification: TLS clients
	    must present a certificate chaining to the selected CA.
	    Absent/off = no client certificate requested. */
	client_cert_verify_enabled?: boolean;
	client_cert_ca_id?: number | null;
	/** Request size caps in bytes; 0/absent = unlimited.
	    Over-cap bodies get 413, over-cap headers 431. */
	max_request_body_bytes?: number;
	max_request_header_bytes?: number;
	/** One-click SSL intent while issuance is in flight; the cert
	    attaches only after successful issuance. Server-managed. */
	pending_certificate_id?: number | null;
	pending_ssl_forced?: boolean | null;
	/** Terminal one-click SSL failure recorded on the host. */
	pending_ssl_error?: string | null;
	/** Strict scanner block (php/asp/cgi/wp probes -> 403); absent = off. */
	exploit_block_strict?: boolean;
	/** Per-host branding static files + HTML rewrite; absent = off. */
	branding_enabled?: boolean;
	branding_title_from?: string;
	branding_title_to?: string;
	access_list_id: number | null;
	/** Load-balancer upstreams; empty/absent = legacy single
	    forward_host/forward_port destination. */
	upstreams?: ProxyUpstream[];
	lb_algorithm?: LbAlgorithm;
	health_check?: HealthCheck;
	lb_sticky_cookie?: boolean;
	lb_passive_max_fails?: number;
	geo_rules?: GeoRule[];
	grpc_web_enabled?: boolean;
	compression_zstd_enabled?: boolean;
	ocsp_stapling_enabled?: boolean;
	upstream_tls_verify_enabled?: boolean;
	upstream_verify_hostname?: boolean;
	upstream_second_keyshare?: boolean;
	proxy_protocol_outbound_enabled?: boolean;
	request_id_enabled?: boolean;
	timing_headers_enabled?: boolean;
	cors_enabled?: boolean;
	cors_allow_credentials?: boolean;
	service_discovery_enabled?: boolean;
	circuit_breaker_enabled?: boolean;
	hsts_preload?: boolean;
	security_headers_enabled?: boolean;
	tls_passthrough_enabled?: boolean;
	happy_eyeballs_enabled?: boolean;
	mirror_enabled?: boolean;
	upstream_tcp_fast_open?: boolean;
	tls_min_version?: string;
	tls_max_version?: string;
	tls_ciphers?: string;
	tls_curves?: string;
	upstream_alpn_mode?: string;
	upstream_sni_override?: string;
	upstream_alternative_cn?: string;
	upstream_curves?: string;
	custom_request_headers?: string;
	custom_response_headers?: string;
	host_override?: string;
	rewrite_from?: string;
	rewrite_to?: string;
	strip_prefix?: string;
	redirect_rules?: string;
	cors_allow_origins?: string;
	cors_allow_methods?: string;
	cors_allow_headers?: string;
	cors_expose_headers?: string;
	forward_auth_url?: string;
	forward_auth_headers?: string;
	geo_block_countries?: string;
	geo_allow_countries?: string;
	waf_rules?: string;
	upstream_bind_to?: string;
	upstream_extra_proxy_headers?: string;
	upstream_connect_proxy_host?: string;
	service_discovery_name?: string;
	lb_hash_key_source?: string;
	lb_hash_key_name?: string;
	security_headers?: string;
	tls_passthrough_host?: string;
	mirror_host?: string;
	mirror_methods?: string;
	proxy_protocol_outbound_version?: number;
	forward_auth_timeout_secs?: number;
	cors_max_age_secs?: number;
	upstream_write_timeout_secs?: number;
	upstream_total_connect_timeout_secs?: number;
	upstream_dscp?: number;
	upstream_tcp_recv_buf?: number;
	upstream_connect_proxy_port?: number;
	websocket_ping_interval_secs?: number;
	websocket_timeout_secs?: number;
	service_discovery_interval_secs?: number;
	circuit_breaker_threshold?: number;
	circuit_breaker_cooldown_secs?: number;
	max_inflight_requests?: number;
	hsts_max_age_secs?: number;
	tls_passthrough_port?: number;
	dns_cache_ttl_secs?: number;
	mirror_port?: number;
	mirror_percent?: number;
	upstream_ca_cert_id?: number | null;
	upstream_h2_stream_window?: number;
	upstream_h2_connection_window?: number;
	upstream_h2_ping_interval_secs?: number;
	locations: HostLocation[];
	advanced_config: string;
	enabled: boolean;
	online?: boolean;
	created_on?: string;
	modified_on?: string;
}

export interface RedirectionHost {
	id: number;
	domain_names: string[];
	forward_scheme: string;
	forward_domain: string;
	preserve_path: boolean;
	status_code: number;
	certificate_id: number | null;
	ssl_forced: boolean;
	http2_support: boolean;
	hsts_enabled: boolean;
	block_exploits: boolean;
	enabled: boolean;
	created_on?: string;
	modified_on?: string;
}

export interface DeadHost {
	id: number;
	domain_names: string[];
	certificate_id: number | null;
	ssl_forced: boolean;
	http2_support: boolean;
	hsts_enabled: boolean;
	enabled: boolean;
	created_on?: string;
	modified_on?: string;
}

export interface Stream {
	id: number;
	incoming_port: number;
	/** "tcp" | "udp" */
	protocol: string;
	forward_host: string;
	forward_port: number;
	certificate_id: number | null;
	ssl_enabled: boolean;
	upstream_tls_enabled?: boolean;
	upstream_sni?: string;
	proxy_protocol_inbound_enabled?: boolean;
	proxy_protocol_outbound_enabled?: boolean;
	reuseport_enabled?: boolean;
	tcp_fastopen_enabled?: boolean;
	dscp?: number;
	enabled: boolean;
	created_on?: string;
	modified_on?: string;
}

export interface Certificate {
	id: number;
	provider: string; // "letsencrypt" | "custom"
	domain_names: string[];
	expires_at: string | null;
	/** Upload-only (create/update payload): accepted by the API, never
	    returned by GET. The download action answers with different keys
	    (`certificate` / `certificate_key`) — see Manage.tsx. */
	cert_pem?: string;
	key_pem?: string;
	auto_renew?: boolean;
	acme_challenge_type?: string;
	acme_dns_provider?: string;
	enabled?: boolean;
	created_on?: string;
	modified_on?: string;
}

export interface AccessListAuthItem {
	username: string;
	password?: string;
}

export interface AccessListClient {
	address: string;
	directive: string; // "allow" | "deny"
}

export interface AccessList {
	id: number;
	name: string;
	satisfy_any: boolean;
	pass_auth: boolean;
	items: AccessListAuthItem[];
	clients: AccessListClient[];
	proxy_host_count?: number;
	enabled?: boolean;
	created_on?: string;
	modified_on?: string;
}

export interface User {
	id: number;
	name: string;
	email: string;
	roles: string[];
	enabled: boolean;
	password?: string;
	/** Present on GET /api/auth/me: whether TOTP two-factor is on. */
	totp_enabled?: boolean;
	is_owner?: boolean;
	/** Present on GET /api/auth/me: unix seconds; 0 = unknown. */
	created_at?: number;
	created_on?: string;
	modified_on?: string;
}

export interface AuditLogEntry {
	id: number;
	user_id: number;
	user_name?: string;
	action: string;
	resource: string;
	resource_id: number | null;
	meta?: Record<string, unknown>;
	created_at: number;
}

export interface DashboardData {
	proxy_hosts?: number;
	redirection_hosts?: number;
	dead_hosts?: number;
	streams?: number;
	certificates?: number;
	users?: number;
	expiring_certificates?: Certificate[];
	upstreams?: { host: string; online: boolean }[];
	version?: string;
	[key: string]: unknown;
}

export interface SystemHostStats {
	cpu_percent: number;
	cores: number;
	mem_total_bytes: number;
	mem_used_bytes: number;
	mem_percent: number;
	swap_total_bytes: number;
	swap_used_bytes: number;
	disk_total_bytes: number;
	disk_used_bytes: number;
	disk_percent: number;
	load: [number, number, number];
	uptime_seconds: number;
}

export interface SystemContainerStats {
	cpu_percent: number;
	mem_rss_bytes: number;
	mem_limit_bytes: number | null;
	mem_percent: number | null;
	mem_current_bytes?: number;
	mem_host_percent?: number | null;
	uptime_seconds: number;
}

export interface SystemInfo {
	host: SystemHostStats;
	container: SystemContainerStats;
	version: string;
}

/** One resource sample of GET /api/system/history. All values are
    percents (0..100); container_mem is null when the container runs
    without a memory limit. */
export interface SystemHistoryPoint {
	/** Unix seconds. */
	t: number;
	host_cpu: number;
	host_mem: number;
	container_cpu: number;
	container_mem: number | null;
}

export interface SystemHistory {
	points: SystemHistoryPoint[];
}

export interface RequestLogEntry {
	id: number;
	/** Unix seconds. */
	created_at: number;
	method: string;
	host: string;
	path: string;
	status: number;
	latency_ms: number;
	response_bytes: number;
	client_ip: string;
	upstream: string;
	user_agent: string;
	request_id?: string;
	upstream_ms?: number;
	timing?: string;
}

export interface RequestLogPage {
	items: RequestLogEntry[];
	total: number;
	page: number;
	page_size: number;
}

export interface RequestLogStats {
	total: number;
	today: number;
	s2xx: number;
	s3xx: number;
	s4xx: number;
	s5xx: number;
	avg_latency_ms: number;
}

export interface PanelDomain {
	domain: string | null;
	status: "unset" | "pending" | "active" | "failed";
	proxy_host_id: number | null;
	certificate_id: number | null;
	/** Unix seconds; null until a certificate has been issued. */
	expires_at: number | null;
	error: string | null;
}

export interface SettingsData {
	default_host?: string; // "404" | "redirect" | "custom"
	default_redirect_url?: string;
	default_custom_html?: string;
	force_ssl_admin?: boolean;
	session_timeout_minutes?: number;
	request_log_retention_days?: number;
	audit_log_retention_days?: number;
	[key: string]: unknown;
}

/** POST /proxy-hosts/{id}/ssl response: the real issuance state.
 * "active" = already-valid cert attached, nothing queued;
 * "queued"/"already-queued" = issuance in flight, attached=false
 * until it succeeds (poll certAcmeStatus). */
export interface HostSslResult {
	id: number;
	certificate_id: number;
	certificate_created: boolean;
	attached: boolean;
	ssl_forced: boolean;
	pending_certificate_id: number | null;
	pending_ssl_forced: boolean | null;
	expires_at: string | null;
	status: "active" | "queued" | "already-queued";
	request: AcmeRequest | null;
	detail: string;
	pending_ssl_error?: string | null;
	/** Valid cert attached but renewal not queued (e.g. no ACME email). */
	renewal_warning?: string | null;
}

export interface AcmeRequest {
	id: number;
	certificate_id: number;
	action: string;
	status: "queued" | "processing" | "retry" | "done" | "failed";
	detail: string;
	attempts: number;
}

export interface CertAcmeStatus {
	id: number;
	request: AcmeRequest | null;
}
