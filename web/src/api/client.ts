const TOKEN_KEY = "ppm_token";

/* Secret panel path (Wave L): when active, the backend serves the SPA
   under /<secret>/ and injects window.__PPM_BASE__="/<secret>" into
   index.html. Every API call and public-asset URL must carry that
   prefix; with no secret path PPM_BASE is "" and URLs are unchanged. */
export const PPM_BASE: string =
	(typeof window !== "undefined" &&
		(window as unknown as { __PPM_BASE__?: string }).__PPM_BASE__) ||
	"";
export const assetUrl = (path: string) => `${PPM_BASE}${path}`;

export const getToken = () => localStorage.getItem(TOKEN_KEY);
export const setToken = (t: string | null) => {
	const prev = getToken();
	if (t) localStorage.setItem(TOKEN_KEY, t);
	else localStorage.removeItem(TOKEN_KEY);
	// The gate in App re-checks the setup/auth state only on this explicit
	// auth change (login / setup / logout / 401) — never on navigation.
	if (!t) resolveStepUp(false);
	if (prev !== t) window.dispatchEvent(new Event("ppm:auth-changed"));
};

export class ApiError extends Error {
	status: number;
	body: unknown;
	constructor(status: number, message: string, body?: unknown) {
		super(message);
		this.status = status;
		this.body = body;
	}
}

/* ---------- OTP step-up gate ----------
   Sensitive calls can answer 403 { error: "step_up_required" } when
   the admin has TOTP enabled and no fresh step-up window is active.
   The first such call opens the global StepUpModal; concurrent calls
   queue behind the same promise instead of stacking modals. A
   successful verification retries each original request exactly once;
   cancelling surfaces the original 403 to every queued caller. */
type StepUpListener = (open: boolean) => void;
const stepUpListeners = new Set<StepUpListener>();
let stepUpOpen = false;
let stepUpPromise: Promise<boolean> | null = null;
let stepUpResolve: ((ok: boolean) => void) | null = null;

function setStepUpOpen(open: boolean) {
	stepUpOpen = open;
	for (const listener of stepUpListeners) listener(open);
}

export function subscribeStepUp(listener: StepUpListener): () => void {
	stepUpListeners.add(listener);
	listener(stepUpOpen);
	return () => {
		stepUpListeners.delete(listener);
	};
}

export function resolveStepUp(ok: boolean) {
	const resolve = stepUpResolve;
	stepUpResolve = null;
	stepUpPromise = null;
	setStepUpOpen(false);
	resolve?.(ok);
}

function requestStepUp(): Promise<boolean> {
	if (!stepUpPromise) {
		stepUpPromise = new Promise<boolean>((resolve) => {
			stepUpResolve = resolve;
		});
		setStepUpOpen(true);
	}
	return stepUpPromise;
}

/** Only same-origin absolute paths may be a post-login return target. */
export function safeReturnTo(raw: string | null | undefined): string | null {
	if (!raw || !raw.startsWith("/") || raw.startsWith("//") || raw.includes("\\")) return null;
	const path = raw.split(/[?#]/)[0];
	if (path === "/login" || path === "/setup") return null;
	return raw;
}

const RETURN_KEY = "ppm_return_to";
let redirectingToLogin = false;

/** Read + clear the stored post-login return target, if any. */
export function consumeReturnTo(): string | null {
	try {
		const raw = sessionStorage.getItem(RETURN_KEY);
		sessionStorage.removeItem(RETURN_KEY);
		return safeReturnTo(raw);
	} catch {
		return null;
	}
}

/* A hung connection must not spin forever: 60s default, longer for the
   known slow operations (AI chat, ACME issuance, perf test, GeoIP
   download, checklist apply). */
function timeoutFor(path: string): number {
	return /^\/(ai\/chat|perf\/test|geoip\/update|checklists\/[^/]+\/apply|proxy-hosts\/\d+\/ssl|certificates\/\d+\/(renew|validate|test-http))/.test(
		path,
	)
		? 180_000
		: 60_000;
}

async function requestOnce<T>(path: string, options: RequestInit = {}): Promise<T> {
	const headers: Record<string, string> = {
		"Content-Type": "application/json",
		...((options.headers as Record<string, string>) || {}),
	};
	const token = getToken();
	if (token) headers.Authorization = `Bearer ${token}`;
	const timeoutSignal = AbortSignal.timeout(timeoutFor(path));
	const signal = options.signal ? AbortSignal.any([options.signal, timeoutSignal]) : timeoutSignal;
	let res: Response;
	try {
		res = await fetch(`${PPM_BASE}/api${path}`, { ...options, headers, signal });
	} catch {
		throw new ApiError(0, timeoutSignal.aborted && !options.signal?.aborted ? "timeout" : "network");
	}
	const text = await res.text();
	let data: unknown = null;
	try {
		data = text ? JSON.parse(text) : null;
	} catch {
		data = text;
	}
	if (!res.ok) {
		const msg =
			(data && typeof data === "object" && "error" in (data as Record<string, unknown>)
				? String((data as Record<string, unknown>).error)
				: "") ||
			(data && typeof data === "object" && "message" in (data as Record<string, unknown>)
				? String((data as Record<string, unknown>).message)
				: "") ||
			`HTTP ${res.status}`;
		if (res.status === 401 && !path.startsWith("/auth/login")) {
			setToken(null);
			if (location.pathname !== `${PPM_BASE}/login` && !redirectingToLogin) {
				redirectingToLogin = true;
				/* Preserve where the user was (minus the secret-path
				   prefix) so login can return there instead of "/". */
				const here = safeReturnTo(
					`${location.pathname.slice(PPM_BASE.length) || "/"}${location.search}${location.hash}`,
				);
				try {
					if (here) sessionStorage.setItem(RETURN_KEY, here);
					else sessionStorage.removeItem(RETURN_KEY);
				} catch {
					/* storage unavailable: ?next= below still carries it */
				}
				location.assign(`${PPM_BASE}/login${here ? `?next=${encodeURIComponent(here)}` : ""}`);
			}
		}
		throw new ApiError(res.status, msg, data);
	}
	return data as T;
}

async function request<T>(path: string, options: RequestInit = {}, retried = false): Promise<T> {
	try {
		return await requestOnce<T>(path, options);
	} catch (err) {
		const needsStepUp =
			err instanceof ApiError &&
			err.status === 403 &&
			err.message === "step_up_required" &&
			path !== "/auth/step-up" &&
			!retried;
		if (!needsStepUp) throw err;
		const verified = await requestStepUp();
		if (!verified) throw err;
		return request<T>(path, options, true);
	}
}

export interface Resource<T> {
	list: (query?: string) => Promise<T[]>;
	get: (id: number) => Promise<T>;
	create: (body: Partial<T>) => Promise<T>;
	update: (id: number, body: Partial<T>) => Promise<T>;
	remove: (id: number) => Promise<void>;
	toggle: (id: number) => Promise<T>;
	action: (id: number, name: string, body?: unknown) => Promise<unknown>;
}

export function resource<T>(name: string): Resource<T> {
	return {
		list: (query = "") => request<T[]>(`/${name}${query}`),
		get: (id) => request<T>(`/${name}/${id}`),
		create: (body) => request<T>(`/${name}`, { method: "POST", body: JSON.stringify(body) }),
		update: (id, body) => request<T>(`/${name}/${id}`, { method: "PUT", body: JSON.stringify(body) }),
		remove: async (id) => {
			await request(`/${name}/${id}`, { method: "DELETE" });
		},
		toggle: (id) => request<T>(`/${name}/${id}/toggle`, { method: "POST" }),
		action: (id, name2, body) =>
			request(`/${name}/${id}/${name2}`, { method: "POST", body: body ? JSON.stringify(body) : undefined }),
	};
}

/** POST /api/auth/login answers either a session or a 2FA challenge. */
export interface LoginResult {
	token?: string;
	user?: import("./types").User;
	requires_2fa?: boolean;
	challenge?: string;
}

export interface TwoFactorSetup {
	secret: string;
	otpauth_url: string;
	qr_svg: string;
}

/** Normalize a /api/system/history payload into typed points. The
    endpoint answers { points: [...] } (a bare array is also accepted);
    per-point field aliases are tolerated so a naming drift on either
    side degrades to fewer points instead of a crash. */
function normalizeHistoryPoints(raw: unknown): import("./types").SystemHistoryPoint[] {
	const list: unknown[] = Array.isArray(raw)
		? raw
		: raw && typeof raw === "object" && Array.isArray((raw as Record<string, unknown>).points)
			? ((raw as Record<string, unknown>).points as unknown[])
			: raw && typeof raw === "object" && Array.isArray((raw as Record<string, unknown>).samples)
				? ((raw as Record<string, unknown>).samples as unknown[])
				: [];
	const num = (v: unknown): number | null =>
		typeof v === "number" && Number.isFinite(v) ? v : null;
	const pick = (o: Record<string, unknown>, keys: string[]): number | null => {
		for (const k of keys) {
			const v = num(o[k]);
			if (v != null) return v;
		}
		return null;
	};
	const out: import("./types").SystemHistoryPoint[] = [];
	for (const item of list) {
		if (!item || typeof item !== "object") continue;
		const o = item as Record<string, unknown>;
		const t = pick(o, ["t", "ts", "time", "timestamp", "created_at"]);
		const host_cpu = pick(o, ["host_cpu", "hostCpu"]);
		const host_mem = pick(o, ["host_mem", "host_mem_pct", "host_memory", "hostMem", "hostMemory"]);
		const container_cpu = pick(o, ["container_cpu", "cont_cpu", "containerCpu"]);
		if (t == null || host_cpu == null || host_mem == null || container_cpu == null) continue;
		out.push({
			t,
			host_cpu,
			host_mem,
			container_cpu,
			container_mem: pick(o, ["container_mem", "cont_mem_pct", "container_memory", "containerMem", "containerMemory"]),
			// Network throughput (bytes/sec) rides along on the same point;
			// the fields are part of the /api/system/history contract.
			netInBps: pick(o, ["net_in_bps", "netInBps"]),
			netOutBps: pick(o, ["net_out_bps", "netOutBps"]),
		} as import("./types").SystemHistoryPoint);
	}
	out.sort((a, b) => a.t - b.t);
	return out;
}

export type SecurityCheckStatus = "pass" | "warn" | "fail" | "info";

export interface SecurityCheck {
	id: string;
	status: SecurityCheckStatus;
	title?: string;
	detail?: string;
	remediation?: string;
}

export interface SecurityChecks {
	checks: SecurityCheck[];
	generated_at?: string | number;
}

/** Normalize the security-check payload at the client boundary. The
    canonical shape is { checks: [...] }; a bare array and the common
    results/items envelopes are also accepted, as are status and field
    aliases, so a naming drift degrades to the same page instead of a
    blank one. Unknown statuses are surfaced as information rather
    than silently counted as passes. */
function normalizeSecurityChecks(raw: unknown): SecurityChecks {
	const root = raw && typeof raw === "object" ? (raw as Record<string, unknown>) : {};
	const list: unknown[] = Array.isArray(raw)
		? raw
		: Array.isArray(root.checks)
			? root.checks
			: Array.isArray(root.results)
				? root.results
				: Array.isArray(root.items)
					? root.items
					: [];
	const text = (o: Record<string, unknown>, keys: string[]): string | undefined => {
		for (const k of keys) {
			const v = o[k];
			if (typeof v === "string" && v.trim()) return v;
		}
		return undefined;
	};
	const status = (v: unknown): SecurityCheckStatus => {
		switch (String(v ?? "").toLowerCase()) {
			case "pass":
			case "passed":
			case "ok":
			case "success":
				return "pass";
			case "warn":
			case "warning":
				return "warn";
			case "fail":
			case "failed":
			case "error":
			case "critical":
				return "fail";
			default:
				return "info";
		}
	};
	const checks: SecurityCheck[] = [];
	for (const [index, item] of list.entries()) {
		if (!item || typeof item !== "object") continue;
		const o = item as Record<string, unknown>;
		checks.push({
			id: text(o, ["id", "key", "name"]) ?? `check-${index + 1}`,
			status: status(o.status ?? o.state ?? o.result),
			title: text(o, ["title", "label", "name"]),
			detail: text(o, ["detail", "details", "message", "description"]),
			remediation: text(o, ["remediation", "fix", "recommendation", "action"]),
		});
	}
	const generated = root.generated_at ?? root.checked_at ?? root.timestamp;
	return {
		checks,
		generated_at: typeof generated === "string" || typeof generated === "number" ? generated : undefined,
	};
}

/* ---------- Checklists (Wave K) ---------- */

/** One checklist category. Domain-scoped categories evaluate against a
    single proxy-host domain; global ones evaluate the panel itself. */
export interface ChecklistCategory {
	id: string;
	domain_scoped: boolean;
	item_count: number;
}

export interface ChecklistItem {
	id: string;
	status: SecurityCheckStatus;
	detail?: string;
	/** True when the panel can apply the fix itself (apply endpoint). */
	fixable: boolean;
	title?: string;
}

export interface ChecklistEvaluation {
	category: string;
	domain: string | null;
	summary: Record<SecurityCheckStatus, number>;
	items: ChecklistItem[];
}

export interface ChecklistApplyResult {
	id: string;
	ok: boolean;
	detail?: string;
}

/** Checklist payloads are normalized at the client boundary with the
    same tolerance as the security checks: envelope and status aliases
    are accepted, a missing summary is recomputed from the items, and
    unknown statuses surface as information instead of passes. */
function checklistStatus(v: unknown): SecurityCheckStatus {
	switch (String(v ?? "").toLowerCase()) {
		case "pass":
		case "passed":
		case "ok":
		case "success":
			return "pass";
		case "warn":
		case "warning":
			return "warn";
		case "fail":
		case "failed":
		case "error":
		case "critical":
			return "fail";
		default:
			return "info";
	}
}

function checklistText(o: Record<string, unknown>, keys: string[]): string | undefined {
	for (const k of keys) {
		const v = o[k];
		if (typeof v === "string" && v.trim()) return v;
	}
	return undefined;
}

function checklistList(raw: unknown, keys: string[]): unknown[] {
	if (Array.isArray(raw)) return raw;
	const root = raw && typeof raw === "object" ? (raw as Record<string, unknown>) : {};
	for (const k of keys) {
		if (Array.isArray(root[k])) return root[k] as unknown[];
	}
	return [];
}

function normalizeChecklistCategories(raw: unknown): ChecklistCategory[] {
	const out: ChecklistCategory[] = [];
	for (const item of checklistList(raw, ["categories", "items", "results"])) {
		if (!item || typeof item !== "object") continue;
		const o = item as Record<string, unknown>;
		const id = checklistText(o, ["id", "key", "name"]);
		if (!id) continue;
		const count = o.item_count ?? o.count ?? o.items;
		out.push({
			id,
			domain_scoped: o.domain_scoped === true || o.domainScoped === true || o.scoped === "domain",
			item_count: typeof count === "number" && Number.isFinite(count) ? count : 0,
		});
	}
	return out;
}

function normalizeChecklistEvaluation(
	raw: unknown,
	category: string,
	domain: string | null,
): ChecklistEvaluation {
	const root = raw && typeof raw === "object" ? (raw as Record<string, unknown>) : {};
	const items: ChecklistItem[] = [];
	for (const [index, item] of checklistList(raw, ["items", "checks", "results"]).entries()) {
		if (!item || typeof item !== "object") continue;
		const o = item as Record<string, unknown>;
		items.push({
			id: checklistText(o, ["id", "key", "name"]) ?? `item-${index + 1}`,
			status: checklistStatus(o.status ?? o.state ?? o.result),
			detail: checklistText(o, ["detail", "details", "message", "description"]),
			fixable: o.fixable === true || o.can_fix === true || o.fix_available === true,
			title: checklistText(o, ["title", "label", "name"]),
		});
	}
	const summary: Record<SecurityCheckStatus, number> = { pass: 0, warn: 0, fail: 0, info: 0 };
	const rawSummary =
		root.summary && typeof root.summary === "object" ? (root.summary as Record<string, unknown>) : null;
	if (rawSummary) {
		for (const s of ["pass", "warn", "fail", "info"] as SecurityCheckStatus[]) {
			const v = rawSummary[s];
			summary[s] = typeof v === "number" && Number.isFinite(v) ? v : 0;
		}
	} else {
		for (const item of items) summary[item.status]++;
	}
	return {
		category: checklistText(root, ["category", "id"]) ?? category,
		domain: checklistText(root, ["domain"]) ?? domain,
		summary,
		items,
	};
}

function normalizeChecklistApplyResults(raw: unknown): ChecklistApplyResult[] {
	const out: ChecklistApplyResult[] = [];
	for (const item of checklistList(raw, ["results", "items"])) {
		if (!item || typeof item !== "object") continue;
		const o = item as Record<string, unknown>;
		const id = checklistText(o, ["id", "key", "name"]);
		if (!id) continue;
		out.push({
			id,
			ok: o.ok === true || o.success === true || checklistStatus(o.status) === "pass",
			detail: checklistText(o, ["detail", "details", "message", "error"]),
		});
	}
	return out;
}

export interface PanelNotification {
	id: string;
	severity: string;
	title: string;
	subtitle: string;
	to: string;
	sig: string;
	read: boolean;
	dismissed: boolean;
}

export const api = {
	setupStatus: () => request<{ setup: boolean; setup_token_required?: boolean }>("/setup"),
	setup: (body: { name: string; email: string; password: string; setup_token?: string }) =>
		request<{ token?: string; user?: import("./types").User }>("/setup", {
			method: "POST",
			body: JSON.stringify(body),
		}),
	login: (email: string, password: string) =>
		request<LoginResult>("/auth/login", { method: "POST", body: JSON.stringify({ email, password }) }),
	login2fa: (challenge: string, code: string) =>
		request<{ token: string; user: import("./types").User }>("/auth/login/2fa", {
			method: "POST",
			body: JSON.stringify({ challenge, code }),
		}),
	me: () => request<import("./types").User>("/auth/me"),
	updateProfile: (body: { name: string; email: string }) =>
		request<import("./types").User>("/auth/profile", { method: "PUT", body: JSON.stringify(body) }),
	/* Password/2FA changes revoke all previous sessions server-side and
	   return a fresh token for this one — adopt it or we log ourselves out. */
	changePassword: async (current_password: string, new_password: string) => {
		const r = await request<{ token?: string }>("/auth/password", {
			method: "PUT",
			body: JSON.stringify({ current_password, new_password }),
		});
		if (r?.token) setToken(r.token);
		return r;
	},
	setup2fa: () => request<TwoFactorSetup>("/auth/2fa/setup", { method: "POST" }),
	enable2fa: async (code: string, currentPassword: string) => {
		const r = await request<{ recovery_codes: string[]; token?: string }>("/auth/2fa/enable", {
			method: "POST",
			body: JSON.stringify({ code, current_password: currentPassword }),
		});
		if (r?.token) setToken(r.token);
		return r;
	},
	disable2fa: async (code: string) => {
		const r = await request<{ token?: string }>("/auth/2fa/disable", {
			method: "POST",
			body: JSON.stringify({ code }),
		});
		if (r?.token) setToken(r.token);
		return r;
	},
	regenerateRecoveryCodes: async (code: string) => {
		const r = await request<{ recovery_codes: string[]; token?: string }>("/auth/2fa/recovery/regenerate", {
			method: "POST",
			body: JSON.stringify({ code }),
		});
		if (r?.token) setToken(r.token);
		return r;
	},
	dashboard: () => request<import("./types").DashboardData>("/dashboard"),
	getSystem: () => request<import("./types").SystemInfo>("/system"),
	getSystemHistory: async (minutes: number): Promise<import("./types").SystemHistory> => {
		const raw = await request<unknown>(`/system/history?minutes=${minutes}`);
		return { points: normalizeHistoryPoints(raw) };
	},
	securityChecks: async (): Promise<SecurityChecks> =>
		normalizeSecurityChecks(await request<unknown>("/security/checks")),
	checklists: async (): Promise<ChecklistCategory[]> =>
		normalizeChecklistCategories(await request<unknown>("/checklists")),
	checklistEvaluate: async (category: string, domain?: string | null): Promise<ChecklistEvaluation> =>
		normalizeChecklistEvaluation(
			await request<unknown>(
				`/checklists/${encodeURIComponent(category)}${domain ? `?domain=${encodeURIComponent(domain)}` : ""}`,
			),
			category,
			domain ?? null,
		),
	checklistApply: async (
		category: string,
		domain: string | null,
		items: string[],
	): Promise<ChecklistApplyResult[]> =>
		normalizeChecklistApplyResults(
			await request<unknown>(`/checklists/${encodeURIComponent(category)}/apply`, {
				method: "POST",
				body: JSON.stringify(domain ? { domain, items } : { items }),
			}),
		),
	/** One-click SSL: find/create a Let's Encrypt cert for the host
	    and queue issuance; it attaches (and Force SSL applies) only
	    after successful issuance. An already-valid cert attaches
	    immediately with status "active" and no renewal queued. */
	requestHostSsl: (hostId: number, forceSsl = true) =>
		request<import("./types").HostSslResult>(`/proxy-hosts/${hostId}/ssl`, {
			method: "POST",
			body: JSON.stringify({ force_ssl: forceSsl }),
		}),
	/** Latest ACME issuance state for one certificate (poll target
	    after requestHostSsl returns queued). */
	certAcmeStatus: (certId: number) =>
		request<import("./types").CertAcmeStatus>(`/certificates/${certId}/acme`),
	geoipStatus: () => request<GeoIpStatus>("/geoip/status"),
	geoipUpdate: () => request<GeoIpStatus>("/geoip/update", { method: "POST" }),
	ddosStatus: () => request<DdosStatus>("/ddos/status"),
	botStatus: () => request<BotStatus>("/bot/status"),
	ddosUnban: (ip: string) =>
		request<{ ok: boolean }>("/ddos/unban", { method: "POST", body: JSON.stringify({ ip }) }),
	stepUpStatus: () => request<StepUpStatus>("/auth/step-up"),
	stepUp: (code: string) =>
		request<StepUpResult>("/auth/step-up", { method: "POST", body: JSON.stringify({ code }) }),
	perfTest: (body: PerfTestInput) =>
		request<PerfTestResult>("/perf/test", { method: "POST", body: JSON.stringify(body) }),
	perfRuns: (limit = 20) => request<PerfRun[]>(`/perf/runs?limit=${limit}`),
	cacheStats: () => request<CacheStats>("/cache/stats"),
	metricsSummary: () => request<MetricsSummary>("/metrics/summary"),
	/** Raw Prometheus exposition text (admin-gated like the API). */
	metricsText: () => request<string>("/metrics"),
	cachePurgeAll: () => request<CachePurgeResult>("/cache/purge", { method: "POST" }),
	cachePurgeHost: (hostId: number) =>
		request<CachePurgeResult>(`/proxy-hosts/${hostId}/cache/purge`, { method: "POST" }),
	cachePurgeUrl: (hostId: number, url: string) =>
		request<CachePurgeResult>("/cache/purge-url", {
			method: "POST",
			body: JSON.stringify({ host_id: hostId, url }),
		}),
	cachePurgePattern: (hostId: number | null, pattern: string) =>
		request<CachePurgeResult>("/cache/purge-pattern", {
			method: "POST",
			body: JSON.stringify({ host_id: hostId, pattern }),
		}),
	cachePurgeTag: (hostId: number | null, tag: string) =>
		request<CachePurgeResult>("/cache/purge-tag", {
			method: "POST",
			body: JSON.stringify({ host_id: hostId, tag }),
		}),
	getPanelDomain: () => request<import("./types").PanelDomain>("/panel-domain"),
	setPanelDomain: (domain: string) =>
		request<import("./types").PanelDomain>("/panel-domain", {
			method: "PUT",
			body: JSON.stringify({ domain }),
		}),
	removePanelDomain: () => request<{ ok: boolean }>("/panel-domain", { method: "DELETE" }),
	settings: () => request<import("./types").SettingsData>("/settings"),
	updateSettings: (body: import("./types").SettingsData) =>
		request<import("./types").SettingsData>("/settings", { method: "PUT", body: JSON.stringify(body) }),
	getRequestLogs: (params: {
		page?: number;
		page_size?: number;
		host?: string;
		status?: string;
		method?: string;
		q?: string;
	} = {}) => {
		const qs = new URLSearchParams();
		if (params.page) qs.set("page", String(params.page));
		if (params.page_size) qs.set("page_size", String(params.page_size));
		if (params.host) qs.set("host", params.host);
		if (params.status) qs.set("status", params.status);
		if (params.method) qs.set("method", params.method);
		if (params.q) qs.set("q", params.q);
		const s = qs.toString();
		return request<import("./types").RequestLogPage>(`/request-logs${s ? `?${s}` : ""}`);
	},
	getRequestLogStats: () => request<import("./types").RequestLogStats>("/request-logs/stats"),
	logs: (source: string) => request<{ lines: string[] } | string[]>(`/logs?source=${encodeURIComponent(source)}`),
	proxyHostLogs: (id: number) => request<{ lines: string[] } | string[]>(`/proxy-hosts/${id}/logs`),
	clearLogs: (scope: "access" | "request" | "all") =>
		request<{ ok: boolean; cleared: Record<string, number> }>("/logs/clear", {
			method: "POST",
			body: JSON.stringify({ scope }),
		}),
	notifications: () =>
		request<{ items: PanelNotification[]; unread: number }>("/notifications?include_dismissed=1"),
	notificationState: (sig: string, state: "read" | "dismissed" | "") =>
		request<{ ok: boolean; affected: number }>("/notifications/state", {
			method: "POST",
			body: JSON.stringify({ sig, state }),
		}),
	downloadBackup: async (): Promise<Blob> => {
		const token = getToken();
		const res = await fetch(`${PPM_BASE}/api/backup`, {
			headers: token ? { Authorization: `Bearer ${token}` } : {},
		});
		if (!res.ok) throw new ApiError(res.status, "backup failed");
		return res.blob();
	},
	restoreBackup: async (file: File) => {
		const token = getToken();
		const res = await fetch(`${PPM_BASE}/api/backup/restore`, {
			method: "POST",
			headers: token ? { Authorization: `Bearer ${token}` } : {},
			body: file,
		});
		if (!res.ok) throw new ApiError(res.status, "restore failed");
		return (await res.json()) as { ok: boolean; staged_entries: number; restart_required: boolean };
	},
	cfStatus: () => request<CfStatus>("/cloudflare/status"),
	cfSetToken: (token: string) =>
		request<CfStatus>("/cloudflare/token", { method: "PUT", body: JSON.stringify({ token }) }),
	cfDeleteToken: () => request<{ connected: boolean }>("/cloudflare/token", { method: "DELETE" }),
	cfZones: () => request<CfZone[]>("/cloudflare/zones"),
	cfDnsList: (zid: string) => request<CfDnsRecord[]>(`/cloudflare/zones/${zid}/dns`),
	cfDnsCreate: (zid: string, body: CfDnsRecordInput) =>
		request<CfDnsRecord>(`/cloudflare/zones/${zid}/dns`, { method: "POST", body: JSON.stringify(body) }),
	cfDnsUpdate: (zid: string, rid: string, body: CfDnsRecordInput) =>
		request<CfDnsRecord>(`/cloudflare/zones/${zid}/dns/${rid}`, {
			method: "PUT",
			body: JSON.stringify(body),
		}),
	cfDnsDelete: async (zid: string, rid: string) => {
		await request(`/cloudflare/zones/${zid}/dns/${rid}`, { method: "DELETE" });
	},
	cfZoneSettings: (zid: string) => request<CfZoneSettings>(`/cloudflare/zones/${zid}/settings`),
	cfPatchSetting: (zid: string, key: string, value: string | number | boolean) =>
		request<unknown>(`/cloudflare/zones/${zid}/settings/${key}`, {
			method: "PATCH",
			body: JSON.stringify({ value }),
		}),
	cfPurge: (zid: string, body: { everything: true } | { files: string[] }) =>
		request<unknown>(`/cloudflare/zones/${zid}/purge`, { method: "POST", body: JSON.stringify(body) }),
	cfCacheSettings: (zid: string) => request<CfCacheSettings>(`/cloudflare/zones/${zid}/cache-settings`),
	cfPatchCacheSettings: (zid: string, body: { tiered_cache?: string; cache_reserve?: string }) =>
		request<CfCacheSettings>(`/cloudflare/zones/${zid}/cache-settings`, {
			method: "PATCH",
			body: JSON.stringify(body),
		}),
	cfOriginCertificates: (zid: string) =>
		request<CfOriginCertificate[]>(`/cloudflare/zones/${encodeURIComponent(zid)}/origin-certificates`),
	cfCreateOriginCertificate: (zid: string, body: CfOriginCertificateInput) =>
		request<CfOriginCertificateCreated>(`/cloudflare/zones/${encodeURIComponent(zid)}/origin-certificates`, {
			method: "POST",
			body: JSON.stringify(body),
		}),
	cfRevokeOriginCertificate: async (id: string) => {
		await request(`/cloudflare/origin-certificates/${encodeURIComponent(id)}`, { method: "DELETE" });
	},
	aiProviders: () => request<AiProvider[]>("/ai/providers"),
	aiCreateProvider: (body: AiProviderInput) =>
		request<AiProvider>("/ai/providers", { method: "POST", body: JSON.stringify(body) }),
	aiUpdateProvider: (id: number, body: AiProviderPatch) =>
		request<AiProvider>(`/ai/providers/${id}`, { method: "PUT", body: JSON.stringify(body) }),
	aiDeleteProvider: async (id: number) => {
		await request(`/ai/providers/${id}`, { method: "DELETE" });
	},
	aiTestProvider: (id: number) =>
		request<AiProviderTest>(`/ai/providers/${id}/test`, { method: "POST" }),
	aiConversations: () => request<AiConversationSummary[]>("/ai/conversations"),
	aiConversation: (id: number, page?: { limit?: number; before?: number }) => {
		const params = new URLSearchParams();
		if (page?.limit != null) params.set("limit", String(page.limit));
		if (page?.before != null) params.set("before", String(page.before));
		const query = params.toString();
		return request<AiConversation>(`/ai/conversations/${id}${query ? `?${query}` : ""}`);
	},
	aiDeleteConversation: async (id: number) => {
		await request(`/ai/conversations/${id}`, { method: "DELETE" });
	},
	aiChat: (
		body: {
			conversation_id?: number;
			provider_id?: number;
			message: string;
			attachments?: AiAttachmentInput[];
		},
		signal?: AbortSignal,
	) =>
		request<AiChatReply>("/ai/chat", { method: "POST", body: JSON.stringify(body), signal }),
	/* Streaming chat (SSE): progress events fire as the agent loop
	   actually works (stage, provider_reply with token usage,
	   tool_start/tool_done, pending), then a final done event
	   carrying the same payload as aiChat. */
	aiChatStream: async (
		body: {
			conversation_id?: number;
			provider_id?: number;
			message: string;
			attachments?: AiAttachmentInput[];
		},
		onProgress: (event: AiProgressEvent) => void,
		signal?: AbortSignal,
	): Promise<AiChatReply> => {
		const headers: Record<string, string> = { "Content-Type": "application/json" };
		const token = getToken();
		if (token) headers.Authorization = `Bearer ${token}`;
		const timeoutSignal = AbortSignal.timeout(600_000);
		const res = await fetch(`${PPM_BASE}/api/ai/chat/stream`, {
			method: "POST",
			headers,
			body: JSON.stringify(body),
			signal: signal ? AbortSignal.any([signal, timeoutSignal]) : timeoutSignal,
		});
		if (!res.ok || !res.body) {
			const text = await res.text().catch(() => "");
			let message = `HTTP ${res.status}`;
			try {
				message = (JSON.parse(text) as { error?: string }).error ?? message;
			} catch {
				/* keep status */
			}
			throw new ApiError(res.status, message);
		}
		const reader = res.body.getReader();
		const decoder = new TextDecoder();
		let buffer = "";
		for (;;) {
			const { done, value } = await reader.read();
			if (done) break;
			buffer += decoder.decode(value, { stream: true });
			let sep = buffer.indexOf("\n\n");
			while (sep >= 0) {
				const frame = buffer.slice(0, sep);
				buffer = buffer.slice(sep + 2);
				sep = buffer.indexOf("\n\n");
				const data = frame
					.split("\n")
					.filter((line) => line.startsWith("data:"))
					.map((line) => line.slice(5).trim())
					.join("\n");
				if (!data) continue;
				const event = JSON.parse(data) as AiProgressEvent & Partial<AiChatReply> & { error?: string };
				if (event.type === "done") return event as AiChatReply;
				if (event.type === "error") throw new ApiError(0, event.error ?? "chat failed");
				onProgress(event);
			}
		}
		throw new ApiError(0, "stream ended without a reply");
	},
	aiChatConfirm: (
		body: { conversation_id: number; action_id: string; approve: boolean },
		signal?: AbortSignal,
	) =>
		request<AiChatReply>("/ai/chat/confirm", {
			method: "POST",
			body: JSON.stringify(body),
			signal,
		}),
};

/* ---------- Cloudflare ---------- */

export interface CfStatus {
	connected: boolean;
	token_masked: string | null;
	account_email: string | null;
}

export interface CfZone {
	id: string;
	name: string;
	status: string;
	plan: string;
}

export interface CfDnsRecord {
	id: string;
	type: string;
	name: string;
	content: string;
	ttl: number;
	proxied: boolean;
	priority?: number | null;
}

export interface CfDnsRecordInput {
	type: string;
	name: string;
	content: string;
	ttl?: number;
	proxied?: boolean;
	priority?: number;
}

/** Zone settings are plan-dependent: any subset of the known keys may
    be present, and values keep the bool/number/string shape the API
    returns them in. */
export type CfZoneSettings = Record<string, string | number | boolean>;

export interface CfCacheSettings {
	tiered_cache: string | null;
	cache_reserve: string | null;
}

/** Cloudflare Origin CA certificate as listed for a zone. */
export interface CfOriginCertificate {
	id: string;
	hostnames: string[];
	expires_on: string;
	request_type: string;
}

export interface CfOriginCertificateInput {
	hostnames: string[];
	validity_days: number;
	key_type: "rsa" | "ecc";
	install: boolean;
}

/** Create result: with install=true the pair lands in the panel as a
    custom certificate (certificate_id set, no PEMs returned); without
    it the PEM pair comes back exactly once and is stored nowhere. */
export interface CfOriginCertificateCreated {
	id: string;
	hostnames: string[];
	expires_on: string;
	request_type?: string;
	installed: boolean;
	certificate_id?: number | null;
	cert_pem?: string;
	key_pem?: string;
}

/* ---------- AI assistant ---------- */

/** One configured model provider. Presets (OpenAI, Anthropic, Gemini,
    NVIDIA, ...) arrive from the API with builtin=true; their base_url
    stays editable. The API key itself never returns — only whether
    one is stored and its masked form. */
export interface AiProvider {
	id: number;
	name: string;
	kind: string;
	base_url: string;
	model: string;
	/** Optional fast vision model for images; "" = images go
	    directly to the analysis/main model. */
	vision_model: string;
	/** Optional strong analysis model; "" = the main model. */
	analysis_model: string;
	has_key: boolean;
	api_key_masked: string | null;
	enabled: boolean;
	is_default: boolean;
	builtin: boolean;
}

export interface AiProviderInput {
	name: string;
	kind: string;
	base_url: string;
	model: string;
	vision_model?: string;
	analysis_model?: string;
	api_key: string;
}

export interface AiProviderPatch {
	name?: string;
	base_url?: string;
	model?: string;
	/** "" clears the optional model. */
	vision_model?: string;
	analysis_model?: string;
	api_key?: string;
	enabled?: boolean;
	is_default?: boolean;
}

export interface AiProviderTest {
	ok: boolean;
	detail: string;
}

export interface AiConversationSummary {
	id: number;
	title: string;
	provider_name: string;
	model: string;
	message_count: number;
	updated_at: number | string;
	created_at: number | string;
}

/** One file attached to a chat message. The server re-validates
    count (max 4), size (max 5 MB), type and contents; only
    name/type/size metadata is kept in conversation history. */
export interface AiAttachmentInput {
	name: string;
	media_type: string;
	size: number;
	data_base64: string;
}

export interface AiAttachmentMeta {
	name: string;
	media_type: string;
	size: number;
	kind: "image" | "text" | string;
}

export interface AiMessage {
	id: number;
	role: string;
	content: string;
	created_at: number | string;
	pending_actions?: AiPendingAction[];
	attachments?: AiAttachmentMeta[];
}

export interface AiConversation {
	id: number;
	title: string;
	provider_id: number;
	provider_name?: string;
	model: string;
	message_count?: number;
	created_at?: number | string;
	updated_at?: number | string;
	messages: AiMessage[];
	pending_actions: AiPendingAction[];
	has_more: boolean;
	oldest_id: number | null;
}

/** A mutating tool call the assistant wants to run. It applies only
    after the admin approves it in the chat (POST /ai/chat/confirm). */
export interface AiPendingAction {
	action_id: string;
	tool: string;
	summary: string;
	args: unknown;
}

/** One real work-progress event from the agent loop (SSE). */
export interface AiProgressEvent {
	type: "stage" | "provider_reply" | "tool_start" | "tool_done" | "pending" | "done" | "error";
	stage?: string;
	round?: number;
	max_rounds?: number;
	provider?: string;
	model?: string;
	/** Routing detail for vision/analysis/direct-image stages. */
	detail?: string;
	tokens?: number | null;
	tool_calls?: string[];
	tool?: string;
	elapsed_ms?: number;
	count?: number;
}

export interface AiChatReply {
	conversation_id: number;
	title: string;
	reply: string;
	pending_actions: AiPendingAction[];
	navigate_to?: string;
}

/* ---------- DDoS protection + OTP step-up ---------- */

export interface DdosBan {
	ip: string;
	until: number | string;
	reason: string;
}

export interface DdosEvent {
	time: number | string;
	/** Backend event timestamp (unix seconds). */
	at?: number | string;
	ip: string;
	host: string;
	kind: string;
	count: number;
}

export interface DdosStatus {
	enabled: boolean;
	settings?: {
		enabled?: boolean;
		whitelist?: string[];
		[key: string]: unknown;
	};
	active_bans: DdosBan[];
	events: DdosEvent[];
	counters: {
		rate_limited_1h: number;
		banned_1h: number;
	};
}

export interface BotStatus {
	enabled: boolean;
	asn_db_loaded: boolean;
	good_bot_ranges: {
		google: number;
		bing: number;
		cloudflare: number;
		/** Unix seconds or ISO string; null until ranges first load. */
		updated_at: number | string | null;
	};
	counters: {
		challenged_24h: number;
		passed_24h: number;
		failed_24h: number;
	};
}

export interface StepUpStatus {
	required: boolean;
	active_until: number | string | null;
}

export interface StepUpResult {
	ok: boolean;
	expires_at: number | string;
}

/* ---------- GeoIP database ---------- */

/** State of the server-side GeoIP country database used by geo
    routing rules. `updated_at` is unix seconds (null until the first
    successful download); `attribution` carries the data source credit
    the panel must display. */
export interface GeoIpStatus {
	loaded: boolean;
	source: string | null;
	updated_at: number | null;
	attribution: string | null;
}

/* ---------- Performance tests ---------- */

export type PerfTarget = { kind: "host"; host_id: number } | { kind: "url"; url: string };

export interface PerfTestInput {
	target: PerfTarget;
	requests: number;
	concurrency: number;
}

export interface PerfTestResult {
	target_label: string;
	requests: number;
	concurrency: number;
	duration_ms: number;
	success: number;
	failed: number;
	status_counts: Record<string, number>;
	bytes_total: number;
	latency_ms: { min: number; avg: number; p50: number; p95: number; p99: number; max: number };
	ttfb_ms: { avg: number; p95: number };
	started_at: number | string;
}

export interface PerfRun {
	id: number;
	target_label: string;
	requests: number;
	concurrency: number;
	duration_ms: number;
	success: number;
	failed: number;
	avg_ms: number;
	p95_ms: number;
	created_at: number | string;
}

/* ---------- HTTP response cache ---------- */

/** Per-host cache state inside GET /api/cache/stats. `enabled` and
    `ttl_secs` mirror the host's http_cache_enabled /
    http_cache_ttl_secs fields; `entries` is this host's share of the
    shared cache. */
export interface CacheHostStats {
	host_id: number;
	domains: string[];
	enabled: boolean;
	ttl_secs: number;
	negative_enabled: boolean;
	negative_ttl_secs: number;
	max_mb: number;
	max_entries: number;
	admission: string;
	strip_query_params: string;
	background_revalidate: boolean;
	swr_secs: number;
	entries: number;
	bytes: number;
	negative_hits: number;
	variance_hits: number;
	admission_deferred: number;
	background_revalidations: number;
	head_hits: number;
	partial_hits: number;
	hits: number;
	misses: number;
	stores: number;
	bypasses: number;
	range_hits: number;
	predictor_bypasses: number;
	hit_ratio: number;
}

/** GET /api/cache/stats: live counters of the shared HTTP
    response cache. `hit_ratio` is 0..1; `backend` / `storage` /
    `eviction` / `predictor` are the engine's own identifiers,
    shown verbatim. `persistent` + `storage_dir` report the
    optional file-backed storage (PPM_HTTP_CACHE_DIR). */
export interface CacheStats {
	entries: number;
	bytes: number;
	max_bytes: number;
	hits: number;
	misses: number;
	stores: number;
	bypasses: number;
	range_hits: number;
	predictor_bypasses: number;
	negative_hits: number;
	variance_hits: number;
	admission_deferred: number;
	background_revalidations: number;
	head_hits: number;
	partial_hits: number;
	evictions: number;
	per_host_evictions: number;
	eviction_shards: number;
	admission: string;
	hit_ratio: number;
	backend: string;
	storage: string;
	storage_dir: string | null;
	persistent: boolean;
	predictor: string;
	eviction: string;
	max_entry_bytes: number;
	hosts: CacheHostStats[];
}

/** Purge answers: how many entries were removed (`host_id` echoes
    the target on the per-host endpoint). */
export interface CachePurgeResult {
	purged: number;
	host_id?: number;
}

/** GET /api/metrics/summary: the Monitoring card's view of the
    Prometheus counters (full exposition at GET /api/metrics). */
export interface MetricsSummary {
	version: string;
	uptime_seconds: number;
	proxy_hosts: number;
	proxy_hosts_enabled: number;
	redirection_hosts: number;
	dead_hosts: number;
	certificates: number;
	requests_total: number;
	cache: {
		hits: number;
		misses: number;
		stores: number;
		bypasses: number;
		range_hits: number;
		predictor_bypasses: number;
		evictions: number;
		entries: number;
		bytes: number;
	};
	scrape_path: string;
}
