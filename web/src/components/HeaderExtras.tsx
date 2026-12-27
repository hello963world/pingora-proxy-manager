import {
	IconAlertTriangle,
	IconBan,
	IconCheck,
	IconCertificate,
	IconEraser,
	IconFileText,
	IconHeartbeat,
	IconRoute,
	IconTrash,
	IconX,
	IconSearch,
} from "@tabler/icons-react";
import { useCallback, useEffect, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type ReactNode } from "react";
import { useNavigate } from "react-router-dom";
import { buttonVariants } from "@/components/ui/button";
import { Dialog, DialogPopup } from "@/components/ui/dialog";
import { Menu, MenuItem, MenuPopup, MenuTrigger } from "@/components/ui/menu";
import { cn } from "@/lib/utils";
import { api, getToken, PPM_BASE, resource } from "../api/client";
import { CfIcon } from "./CfIcon";
import type { AuditLogEntry, Certificate, DeadHost, ProxyHost, RedirectionHost, Stream } from "../api/types";
import { useLocale } from "../context/LocaleContext";
import { useToast } from "../context/ToastContext";
import { sfx } from "../lib/sfx";

/* Same 36px square box as the rest of the header control family
   (controlBoxClass in components/ui.tsx — kept in sync by hand). */
const controlBoxClass = "size-9 shrink-0 self-center rounded-[9px] p-0 sm:size-9";

const proxyRes = resource<ProxyHost>("proxy-hosts");
const redirectRes = resource<RedirectionHost>("redirection-hosts");
const deadRes = resource<DeadHost>("dead-hosts");
const streamRes = resource<Stream>("streams");
const certRes = resource<Certificate>("certificates");
const auditRes = resource<AuditLogEntry>("audit-log");

/** Whole calendar days from today until `iso` (negative = already past). */
function daysUntil(iso: string): number {
	const now = new Date();
	const startToday = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
	const d = new Date(iso);
	const startExpiry = new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
	return Math.round((startExpiry - startToday) / 86_400_000);
}

/* ================= Global search palette ================= */

export interface SearchPage {
	to: string;
	label: string;
	icon: ReactNode;
}

interface SearchResult {
	key: string;
	label: string;
	hint?: string;
	ltr?: boolean;
	to: string;
	icon: ReactNode;
}

interface SearchGroup {
	title: string;
	items: SearchResult[];
}

const GROUP_CAP = 8;

export function SearchPalette({ pages }: { pages: SearchPage[] }) {
	const { t } = useLocale();
	const navigate = useNavigate();
	const [open, setOpen] = useState(false);
	const [query, setQuery] = useState("");
	const [loading, setLoading] = useState(false);
	const [active, setActive] = useState(0);
	const [data, setData] = useState<{
		proxy: ProxyHost[];
		redirect: RedirectionHost[];
		dead: DeadHost[];
		streams: Stream[];
		certs: Certificate[];
	}>({ proxy: [], redirect: [], dead: [], streams: [], certs: [] });
	const inputRef = useRef<HTMLInputElement>(null);
	const listRef = useRef<HTMLDivElement>(null);

	/* Ctrl/Cmd+K opens the palette from anywhere in the shell (this
	   component is only mounted inside the shell, never on auth). */
	useEffect(() => {
		const onKey = (e: KeyboardEvent) => {
			if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
				e.preventDefault();
				setOpen(true);
			}
		};
		window.addEventListener("keydown", onKey);
		return () => window.removeEventListener("keydown", onKey);
	}, []);

	/* Entity lists are fetched fresh every time the palette opens —
	   they are small, and this keeps results current without any
	   background polling. A failed source degrades to an empty
	   group instead of breaking the palette. */
	useEffect(() => {
		if (!open) return;
		setQuery("");
		setActive(0);
		setLoading(true);
		requestAnimationFrame(() => inputRef.current?.focus());
		let cancelled = false;
		Promise.allSettled([proxyRes.list(), redirectRes.list(), deadRes.list(), streamRes.list(), certRes.list()]).then(
			([proxy, redirect, dead, streams, certs]) => {
				if (cancelled) return;
				setData({
					proxy: proxy.status === "fulfilled" ? proxy.value : [],
					redirect: redirect.status === "fulfilled" ? redirect.value : [],
					dead: dead.status === "fulfilled" ? dead.value : [],
					streams: streams.status === "fulfilled" ? streams.value : [],
					certs: certs.status === "fulfilled" ? certs.value : [],
				});
				setLoading(false);
			},
		);
		return () => {
			cancelled = true;
		};
	}, [open ]);

	const groups = useMemo<SearchGroup[]>(() => {
		const q = query.trim().toLowerCase();
		const hit = (s: string) => q === "" || s.toLowerCase().includes(q);
		const out: SearchGroup[] = [];
		const pageItems: SearchResult[] = pages
			.filter((p) => hit(p.label))
			.map((p) => ({ key: `page:${p.to}`, label: p.label, to: p.to, icon: p.icon }));
		if (pageItems.length) out.push({ title: t("pages"), items: pageItems });
		if (q === "") return out;
		const hostGroup = (
			title: string,
			hosts: { id: number; domain_names: string[] }[],
			kind: string,
			to: string,
			icon: ReactNode,
			hintOf?: (id: number) => string | undefined,
		) => {
			const items: SearchResult[] = [];
			for (const h of hosts) {
				for (const d of h.domain_names ?? []) {
					if (hit(d)) items.push({ key: `${kind}:${h.id}:${d}`, label: d, hint: hintOf?.(h.id), ltr: true, to, icon });
				}
			}
			if (items.length) out.push({ title, items: items.slice(0, GROUP_CAP) });
		};
		const proxyById = new Map(data.proxy.map((h) => [h.id, h]));
		const redirectById = new Map(data.redirect.map((h) => [h.id, h]));
		hostGroup(t("proxyHosts"), data.proxy, "proxy", "/hosts/proxy", <IconRoute size={16} />, (id) => {
			const h = proxyById.get(id);
			return h ? `${h.forward_scheme}://${h.forward_host}:${h.forward_port}` : undefined;
		});
		hostGroup(t("redirectionHosts"), data.redirect, "redirect", "/hosts/redirection", <IconRoute size={16} />, (id) => {
			const h = redirectById.get(id);
			return h ? h.forward_domain : undefined;
		});
		hostGroup(t("deadHosts"), data.dead, "dead", "/hosts/404", <IconFileText size={16} />);
		const streamItems: SearchResult[] = data.streams
			.filter((s) => hit(String(s.incoming_port)) || hit(s.forward_host))
			.map((s) => ({
				key: `stream:${s.id}`,
				label: `:${s.incoming_port}`,
				hint: `${s.forward_host}:${s.forward_port}`,
				ltr: true,
				to: "/hosts/streams",
				icon: <CfIcon name="transmission-lte" size={16} />,
			}));
		if (streamItems.length) out.push({ title: t("streams"), items: streamItems.slice(0, GROUP_CAP) });
		const certItems: SearchResult[] = [];
		for (const c of data.certs) {
			for (const d of c.domain_names ?? []) {
				if (hit(d))
					certItems.push({
						key: `cert:${c.id}:${d}`,
						label: d,
						hint: c.provider === "letsencrypt" ? t("letsencrypt") : t("customCert"),
						ltr: true,
						to: "/certificates",
						icon: <CfIcon name="product-ssl" size={16} />,
					});
			}
		}
		if (certItems.length) out.push({ title: t("certificates"), items: certItems.slice(0, GROUP_CAP) });
		return out;
	}, [query, pages, data, t]);

	const flat = useMemo(() => groups.flatMap((g) => g.items), [groups]);

	useEffect(() => {
		setActive(0);
	}, [query]);

	useEffect(() => {
		listRef.current
			?.querySelector(`[data-search-idx="${active}"]`)
			?.scrollIntoView({ block: "nearest" });
	}, [active]);

	const activate = useCallback(
		(r: SearchResult | undefined) => {
			if (!r) return;
			setOpen(false);
			navigate(r.to);
		},
		[navigate],
	);

	const onKeyDown = (e: ReactKeyboardEvent) => {
		if (e.key === "ArrowDown") {
			e.preventDefault();
			setActive((a) => (flat.length ? (a + 1) % flat.length : 0));
		} else if (e.key === "ArrowUp") {
			e.preventDefault();
			setActive((a) => (flat.length ? (a - 1 + flat.length) % flat.length : 0));
		} else if (e.key === "Enter") {
			e.preventDefault();
			activate(flat[active]);
		}
	};

	let idx = -1;
	return (
		<>
			<button
				type="button"
				aria-label={t("search")}
				title={t("search")}
				onClick={() => setOpen(true)}
				className={cn(buttonVariants({ variant: "outline" }), controlBoxClass, "text-icon")}
			>
				<IconSearch size={20} stroke={1.5} className="size-5 opacity-100" />
			</button>
			<Dialog open={open} onOpenChange={(next) => setOpen(next)}>
				<DialogPopup showCloseButton={false} className="overflow-hidden p-0 sm:max-w-[560px]">
					<div className="flex items-center gap-2 border-b px-4">
						<IconSearch size={18} stroke={1.5} className="shrink-0 text-muted-foreground" />
						<input
							ref={inputRef}
							value={query}
							onChange={(e) => setQuery(e.target.value)}
							onKeyDown={onKeyDown}
							placeholder={t("searchPlaceholder")}
							aria-label={t("search")}
							className="h-12 w-full bg-transparent text-sm outline-none placeholder:text-muted-foreground"
						/>
					</div>
					<div ref={listRef} className="max-h-[50vh] overflow-y-auto p-2" data-lenis-prevent>
						{loading ? (
							<div className="py-8 text-center text-sm text-muted-foreground">{t("loading")}</div>
						) : flat.length === 0 ? (
							<div className="py-8 text-center text-sm text-muted-foreground">{t("noResults")}</div>
						) : (
							groups.map((g) => (
								<div key={g.title}>
									<div className="px-2 pb-1 pt-2 text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
										{g.title}
									</div>
									{g.items.map((r) => {
										idx += 1;
										const myIdx = idx;
										return (
											<button
												key={r.key}
												type="button"
												data-search-idx={myIdx}
												onMouseEnter={() => setActive(myIdx)}
												onClick={() => activate(r)}
												className={cn(
													"flex w-full items-center gap-[9px] rounded-[9px] px-2 py-2 text-start text-sm",
													myIdx === active && "bg-accent",
												)}
											>
												<span className="shrink-0 text-muted-foreground">{r.icon}</span>
												<span className="min-w-0 flex-1 truncate" dir={r.ltr ? "ltr" : undefined}>
													{r.label}
												</span>
												{r.hint && (
													<span className="max-w-[45%] shrink-0 truncate text-xs text-muted-foreground" dir="ltr">
														{r.hint}
													</span>
												)}
											</button>
										);
									})}
								</div>
							))
						)}
					</div>
				</DialogPopup>
			</Dialog>
		</>
	);
}

/* ================= Notifications bell ================= */

interface Notif {
	id: string;
	severity: "danger" | "warning";
	title: string;
	subtitle?: string;
	/** Count shown as a pill on the SAME line as the title. */
	badge?: string;
	/** Content signature: read/dismissed state sticks while the
	    signature is unchanged; new content resurfaces the item. */
	sig: string;
	to: string;
	icon: ReactNode;
}

export function NotificationsBell() {
	const { t } = useLocale();
	const navigate = useNavigate();
	const [items, setItems] = useState<Notif[]>([]);
	/* Danger items from the 5-minute panel health check (below),
	   merged ahead of the 60s-polled sources for rendering. Kept in
	   separate state so the generic alert/notice sound logic never
	   double-plays for them — health problems have their own sound. */
	const [healthItems, setHealthItems] = useState<Notif[]>([]);
	/* DDoS ban alerts have their own state/sound path for the same
	   reason as health items: the generic notification sound logic
	   must not double-play for them. */
	const [ddosItems, setDdosItems] = useState<Notif[]>([]);
	const loadMap = (key: string): Record<string, string> => {
		try {
			return JSON.parse(localStorage.getItem(key) ?? "{}") as Record<string, string>;
		} catch {
			return {};
		}
	};
	const [readMap, setReadMap] = useState<Record<string, string>>(() => loadMap("ppm-notif-read"));
	const [dismissedMap, setDismissedMap] = useState<Record<string, string>>(() => loadMap("ppm-notif-dismissed"));
	const saveMap = (key: string, map: Record<string, string>) => {
		try {
			localStorage.setItem(key, JSON.stringify(map));
		} catch {
			/* storage unavailable */
		}
	};
	const allItems = [...healthItems, ...ddosItems, ...items];
	const visible = allItems.filter((n) => dismissedMap[n.id] !== n.sig);
	const unreadCount = visible.filter((n) => readMap[n.id] !== n.sig).length;
	const markRead = (n: Notif) => {
		void api.notificationState(n.sig, "read").catch(() => {});
		setReadMap((prev) => {
			const next = { ...prev, [n.id]: n.sig };
			saveMap("ppm-notif-read", next);
			return next;
		});
	};
	const markAllRead = () => {
		void api.notificationState("*", "read").catch(() => {});
		setReadMap((prev) => {
			const next = { ...prev };
			for (const n of visible) next[n.id] = n.sig;
			saveMap("ppm-notif-read", next);
			return next;
		});
	};
	const dismiss = (n: Notif) => {
		void api.notificationState(n.sig, "dismissed").catch(() => {});
		setDismissedMap((prev) => {
			const next = { ...prev, [n.id]: n.sig };
			saveMap("ppm-notif-dismissed", next);
			return next;
		});
	};
	const clearAll = () => {
		setDismissedMap((prev) => {
			const next = { ...prev };
			for (const n of visible) next[n.id] = n.sig;
			saveMap("ppm-notif-dismissed", next);
			return next;
		});
	};

	const polledRef = useRef(false);

	/* Client-side aggregation over the existing endpoints, polled
	   every 60s. Each source is independent: an error skips that
	   source silently so one broken endpoint never breaks the panel. */
	const refresh = useCallback(async () => {
		const out: Notif[] = [];
		/* Server-side notifications (shared with the AI assistant):
		   same derivation, per-user read/dismissed state. When this
		   succeeds it replaces the legacy client-side aggregation. */
		try {
			const server = await api.notifications();
			const titles: Record<string, string> = {
				certificate_expired: t("certExpired"),
				certificate_expiring: t("certExpiringSoon"),
				certificate_error: t("certExpired"),
				panel_domain_failed: t("panelDomainIssue"),
				failed_2fa_logins: t("failedLogins"),
				ddos_ban: t("ddosBanAlert"),
			};
			for (const n of server.items) {
				if (n.dismissed) continue;
				out.push({
					id: n.id,
					severity: n.severity === "danger" ? "danger" : "warning",
					title: titles[n.title] ?? n.title,
					subtitle: n.subtitle || undefined,
					sig: n.sig,
					to: n.to,
					icon: <IconAlertTriangle size={18} stroke={1.5} />,
				});
				if (n.read) {
					setReadMap((prev) => (prev[n.id] === n.sig ? prev : { ...prev, [n.id]: n.sig }));
				}
			}
			polledRef.current = true;
			setItems(out);
			return;
		} catch {
			// fall through to legacy aggregation
		}
		try {
			const certs = await certRes.list();
			for (const c of certs) {
				if (!c.expires_at) continue;
				const days = daysUntil(c.expires_at);
				const domain = c.domain_names?.[0] ?? "";
				if (days < 0) {
					out.push({
						id: `cert-expired:${c.id}`,
						severity: "danger",
						title: t("certExpired"),
						sig: `${c.id}:${c.expires_at}`,
						subtitle: domain,
						to: "/certificates",
						icon: <IconCertificate size={18} stroke={1.5} />,
					});
				} else if (days <= 30) {
					out.push({
						id: `cert-expiring:${c.id}`,
						severity: "warning",
						title: t("certExpiringSoon"),
						sig: `${c.id}:${c.expires_at}`,
						subtitle: `${domain} · ${days} ${t("daysLeft")}`,
						to: "/certificates",
						icon: <IconCertificate size={18} stroke={1.5} />,
					});
				}
			}
		} catch {
			// source skipped
		}
		try {
			const pd = await api.getPanelDomain();
			if (pd.status === "failed") {
				out.push({
					id: "panel-domain",
					severity: "danger",
					title: t("panelDomainIssue"),
					sig: `${pd.domain ?? ""}:${pd.status}`,
					subtitle: pd.domain ?? pd.error ?? undefined,
					to: "/settings",
					icon: <IconAlertTriangle size={18} stroke={1.5} />,
				});
			}
		} catch {
			// source skipped
		}
		try {
			const entries = await auditRes.list();
			const since = Math.floor(Date.now() / 1000) - 86_400;
			const failed = entries.filter((e) => e.action === "login_2fa_failed" && e.created_at >= since);
			const count = failed.length;
			const latest = failed.reduce((m, e) => Math.max(m, e.created_at), 0);
			if (count > 0) {
				out.push({
					id: "failed-logins",
					severity: "warning",
					title: t("failedLogins"),
					sig: `${count}:${latest}`,
					badge: String(count),
					to: "/audit-log",
					icon: <IconAlertTriangle size={18} stroke={1.5} />,
				});
			}
		} catch {
			// source skipped
		}
		polledRef.current = true;
		setItems(out);
	}, [t]);

	useEffect(() => {
		void refresh();
		const id = setInterval(() => void refresh(), 60_000);
		return () => clearInterval(id);
	}, [refresh]);

	const readMapRef = useRef(readMap);
	readMapRef.current = readMap;
	const dismissedMapRef = useRef(dismissedMap);
	dismissedMapRef.current = dismissedMap;
	/* DDoS ban alerts: admin-only poll of /api/ddos/status every 60s.
	   The first successful poll is a silent baseline (recent bans are
	   shown in the bell, but opening the panel never sirens for an old
	   event). A genuinely new ban event after that adds a danger item
	   and plays the distinct healthAlert sound; the same event never
	   repeats, and read/dismissed events stay silent. Errors (including
	   the endpoint not being deployed yet) are skipped silently.
	   Test hook: ?ppm-ddos-interval-ms=NNN (>=1000). */
	const ddosSeenRef = useRef<Set<string> | null>(null);
	const ddosAdminRef = useRef(false);
	const refreshDdos = useCallback(async () => {
		if (!ddosAdminRef.current) return;
		try {
			const status = await api.ddosStatus();
			const banEvents = (status.events ?? [])
				.filter((event) => /(^|[_-])ban($|[_-])|banned/.test(event.kind.toLowerCase()))
				.sort((a, b) => {
					const at = typeof a.time === "number" ? a.time : Date.parse(String(a.time)) / 1000;
					const bt = typeof b.time === "number" ? b.time : Date.parse(String(b.time)) / 1000;
					return (Number.isFinite(bt) ? bt : 0) - (Number.isFinite(at) ? at : 0);
				})
				.slice(0, 5);
			const next: Notif[] = banEvents.map((event) => ({
				id: `ddos-ban:${event.ip}:${event.time}:${event.host}`,
				severity: "danger",
				title: t("ddosBanAlert"),
				subtitle: `${event.ip} · ${event.host}`,
				badge: event.count > 1 ? String(event.count) : undefined,
				sig: `${event.kind}:${event.count}`,
				to: "/settings",
				icon: <IconBan size={18} stroke={1.5} />,
			}));
			const keys = new Set(next.map((n) => `${n.id}:${n.sig}`));
			const prev = ddosSeenRef.current;
			ddosSeenRef.current = keys;
			setDdosItems(next);
			if (prev === null) return;
			const fresh = next.filter(
				(n) =>
					!prev.has(`${n.id}:${n.sig}`) &&
					readMapRef.current[n.id] !== n.sig &&
					dismissedMapRef.current[n.id] !== n.sig,
			);
			if (fresh.length > 0) sfx.play("healthAlert");
		} catch {
			/* admin-only endpoint unavailable/transient: skip silently */
		}
	}, [t]);

	useEffect(() => {
		let cancelled = false;
		let timer: number | undefined;
		const param = Number(new URLSearchParams(window.location.search).get("ppm-ddos-interval-ms"));
		const intervalMs = Number.isFinite(param) && param >= 1000 ? param : 60_000;
		api
			.me()
			.then((me) => {
				if (cancelled) return;
				ddosAdminRef.current = me.roles?.includes("admin") ?? false;
				if (!ddosAdminRef.current) return;
				void refreshDdos();
				timer = window.setInterval(() => {
					if (!document.hidden) void refreshDdos();
				}, intervalMs);
			})
			.catch(() => {
				/* stay silent for non-admin/unknown sessions */
			});
		return () => {
			cancelled = true;
			if (timer !== undefined) window.clearInterval(timer);
		};
	}, [refreshDdos]);

	/* Panel health check every 5 minutes (first run 30s after mount):
	   GET /api/health (status + ACME failed-request count),
	   GET /api/security/checks fail count (admin-only; a 403 for
	   non-admins is skipped silently), GET /api/system thresholds
	   (disk >90%, host/container memory >90%). Three small requests
	   per 5 minutes, nothing else polls.
	   Alerting rules: a problem that is NEW or WORSENED (disk crossing
	   90% then 95%, ACME failures growing, security fail count rising)
	   adds a danger bell item and plays the distinct healthAlert
	   sound (respecting the sound toggle, and read/dismissed state).
	   A persisting problem never re-alerts. Recovery removes the item
	   silently. Baseline: health/disk/memory/ACME already failing at
	   the first check DO alert (that is the point of a health check),
	   but the security fail count is baselined silently — pre-existing
	   known fails (e.g. admin 2FA off) must not siren on every load;
	   only an increase above the baseline alerts, and the item clears
	   when the count returns to the baseline. Pauses while the tab is
	   hidden; on return, an overdue check runs immediately.
	   Test hook: ?ppm-health-interval-ms=NNN (>=1000) shortens the
	   interval (and the first delay) for headless verification. */
	useEffect(() => {
		const param = Number(new URLSearchParams(window.location.search).get("ppm-health-interval-ms"));
		const intervalMs = Number.isFinite(param) && param >= 1000 ? param : 5 * 60_000;
		let cancelled = false;
		let timer: number | undefined;
		let running = false;
		let lastRun = 0;
		const prevSigs = new Map<string, string>();
		let securityBaseline: number | null = null;
		let prevFail: number | null = null;
		const icon = <IconHeartbeat size={18} stroke={1.5} />;

		const run = async () => {
			if (cancelled || running || document.hidden) return;
			running = true;
			lastRun = Date.now();
			const problems: Notif[] = [];
			const worsened = new Set<string>();
			const consider = (n: Notif, isWorse: boolean) => {
				problems.push(n);
				if (isWorse) worsened.add(n.id);
			};
			const apiDown = () =>
				consider(
					{ id: "health:api", severity: "danger", title: t("healthProblemApi"), sig: "down", to: "/monitoring", icon },
					prevSigs.get("health:api") === undefined,
				);
			try {
				const res = await fetch(`${PPM_BASE}/api/health`);
				const body = (await res.json().catch(() => null)) as {
					status?: string;
					acme?: { requests?: Record<string, number> };
				} | null;
				if (!res.ok || body?.status !== "ok") {
					apiDown();
				} else {
					const failed = Number(body.acme?.requests?.failed ?? 0);
					if (failed > 0) {
						consider(
							{
								id: "health:acme",
								severity: "danger",
								title: t("healthProblemAcme"),
								sig: String(failed),
								badge: String(failed),
								to: "/certificates",
								icon,
							},
							failed > Number(prevSigs.get("health:acme") ?? 0),
						);
					}
				}
			} catch {
				apiDown();
			}
			try {
				const sc = await api.securityChecks();
				const fail = sc.checks.filter((c) => c.status === "fail").length;
				if (securityBaseline === null) {
					securityBaseline = fail;
					prevFail = fail;
				} else {
					if (fail > securityBaseline) {
						consider(
							{
								id: "health:security",
								severity: "danger",
								title: t("healthProblemSecurity"),
								sig: String(fail),
								badge: String(fail),
								to: "/security",
								icon,
							},
							prevFail !== null && fail > prevFail,
						);
					}
					prevFail = fail;
				}
			} catch {
				/* non-admin (403) or transient: skip silently */
			}
			try {
				const sys = await api.getSystem();
				const bucket = (pct: number) => (pct > 95 ? "95" : "90");
				const disk = sys.host.disk_percent;
				if (disk > 90) {
					consider(
						{
							id: "health:disk",
							severity: "danger",
							title: t("healthProblemDisk"),
							sig: bucket(disk),
							subtitle: `${disk.toFixed(1)}%`,
							to: "/monitoring",
							icon,
						},
						prevSigs.get("health:disk") !== bucket(disk),
					);
				}
				const mem = Math.max(sys.host.mem_percent, sys.container.mem_percent ?? 0);
				if (mem > 90) {
					consider(
						{
							id: "health:memory",
							severity: "danger",
							title: t("healthProblemMemory"),
							sig: bucket(mem),
							subtitle: `${mem.toFixed(1)}%`,
							to: "/monitoring",
							icon,
						},
						prevSigs.get("health:memory") !== bucket(mem),
					);
				}
			} catch {
				/* transient: skip silently */
			}
			running = false;
			if (cancelled) return;
			prevSigs.clear();
			for (const p of problems) prevSigs.set(p.id, p.sig);
			setHealthItems(problems);
			const shouldSound = problems.some(
				(p) =>
					worsened.has(p.id) &&
					readMapRef.current[p.id] !== p.sig &&
					dismissedMapRef.current[p.id] !== p.sig,
			);
			if (shouldSound) sfx.play("healthAlert");
		};

		const schedule = (delay: number) => {
			timer = window.setTimeout(() => {
				void run().finally(() => {
					if (!cancelled) schedule(intervalMs);
				});
			}, delay);
		};
		schedule(Math.min(30_000, intervalMs));
		const onVisible = () => {
			if (!document.hidden && lastRun !== 0 && Date.now() - lastRun >= intervalMs) void run();
		};
		document.addEventListener("visibilitychange", onVisible);
		return () => {
			cancelled = true;
			if (timer !== undefined) window.clearTimeout(timer);
			document.removeEventListener("visibilitychange", onVisible);
		};
	}, [t]);

	/* Audible important reports. An item's identity is `id:sig`, so a
	   genuinely new arrival is either a new id or the same id with new
	   content (e.g. the failed-login count grew). The FIRST poll only
	   establishes the baseline — pre-existing unread danger items stay
	   silent on load/reload, so the sound always means "something just
	   happened", never "you opened the panel". Items the user already
	   read or dismissed (for that exact signature) never sound. The
	   sfx master switch (Settings -> sound effects) silences both. */
	const seenKeysRef = useRef<Set<string> | null>(null);
	useEffect(() => {
		const keys = new Set(items.map((n) => `${n.id}:${n.sig}`));
		const prev = seenKeysRef.current;
		if (prev === null) {
			// Baseline only once the first poll has actually landed; the
			// initial empty render must not become the baseline, or
			// pre-existing danger items would sound on every load.
			if (polledRef.current) seenKeysRef.current = keys;
			return;
		}
		seenKeysRef.current = keys;
		const fresh = items.filter(
			(n) => !prev.has(`${n.id}:${n.sig}`) && readMap[n.id] !== n.sig && dismissedMap[n.id] !== n.sig,
		);
		if (fresh.some((n) => n.severity === "danger")) sfx.play("alert");
		else if (fresh.length > 0) sfx.play("notice");
	}, [items, readMap, dismissedMap]);

	/* The clear-cache header button wipes the read/dismissed maps from
	   localStorage; mirror that in state so the bell updates without a
	   reload. Items themselves are untouched, so no alert sounds. */
	useEffect(() => {
		const onCleared = () => {
			setReadMap({});
			setDismissedMap({});
		};
		window.addEventListener("ppm:cache-cleared", onCleared);
		return () => window.removeEventListener("ppm:cache-cleared", onCleared);
	}, []);

	return (
		<>
		<Menu
			onOpenChange={(next) => {
				if (next) {
					void refresh();
					void refreshDdos();
				}
			}}
		>
			<MenuTrigger
				render={
					<button
						type="button"
						className={cn(buttonVariants({ variant: "outline" }), controlBoxClass, "relative text-icon")}
						aria-label={t("notifications")}
						title={t("notifications")}
					/>
				}
			>
				<CfIcon name="bell-ringing" size={20} className="opacity-100" />
				{unreadCount > 0 && (
					<span className="absolute -end-1 -top-1 flex h-4 min-w-4 items-center justify-center rounded-full bg-primary px-1 text-[10px] font-semibold leading-none text-primary-foreground">
						{unreadCount}
					</span>
				)}
			</MenuTrigger>
			<MenuPopup align="end" className="max-h-[80vh] w-[420px] max-w-[92vw] overflow-y-auto" data-lenis-prevent>
				<div className="flex items-center justify-between px-2 pb-1 pt-1.5">
					<span className="text-[13px] font-semibold">{t("notifications")}</span>
					{visible.length > 0 && (
						<span className="flex items-center gap-1">
							<button
								type="button"
								className="flex size-7 items-center justify-center rounded-[9px] border border-primary bg-transparent text-icon transition-colors hover:bg-icon-tile"
								title={t("markAllRead")}
								aria-label={t("markAllRead")}
								onClick={(e) => {
									e.stopPropagation();
									markAllRead();
								}}
							>
								<IconCheck size={16} stroke={1.5} />
							</button>
							<button
								type="button"
								className="flex size-7 items-center justify-center rounded-[9px] border border-primary bg-transparent text-icon transition-colors hover:bg-icon-tile"
								title={t("clearAll")}
								aria-label={t("clearAll")}
								onClick={(e) => {
									e.stopPropagation();
									clearAll();
								}}
							>
								<IconTrash size={16} stroke={1.5} />
							</button>
						</span>
					)}
				</div>
				{visible.length === 0 ? (
					<div className="px-3 py-6 text-center text-[13px] text-muted-foreground">{t("noNotifications")}</div>
				) : (
					visible.map((n) => (
						<MenuItem
							key={n.id}
							className={`items-start gap-[9px] py-2 ${readMap[n.id] === n.sig ? "opacity-55" : ""}`}
							onClick={() => {
								markRead(n);
								navigate(n.to);
							}}
						>
							<span className={n.severity === "danger" ? "mt-px shrink-0 text-destructive" : "mt-px shrink-0 text-warning-foreground"}>
								{n.icon}
							</span>
							<span className="flex min-w-0 flex-1 flex-col gap-0.5">
								<span className="flex items-center gap-2">
									<span className="min-w-0 flex-1 whitespace-normal break-words text-[13px] font-medium leading-snug">{n.title}</span>
									{n.badge && (
										<span className="flex h-[18px] min-w-[18px] shrink-0 items-center justify-center rounded-full bg-primary px-1.5 text-[11px] font-semibold leading-none text-primary-foreground tabular-nums">
											{n.badge}
										</span>
									)}
								</span>
								{n.subtitle && (
									<span className="whitespace-normal break-all text-xs leading-snug text-muted-foreground" dir="ltr">
										{n.subtitle}
									</span>
								)}
							</span>
							<button
								type="button"
								className="mt-px flex size-6 shrink-0 items-center justify-center rounded-[9px] text-muted-foreground transition-colors hover:bg-accent hover:text-foreground"
								title={t("dismiss")}
								aria-label={t("dismiss")}
								onClick={(e) => {
									e.stopPropagation();
									dismiss(n);
								}}
							>
								<IconX size={14} stroke={1.5} />
							</button>
						</MenuItem>
					))
				)}
			</MenuPopup>
		</Menu>
		<ClearCacheButton />
		</>
	);
}

/* ================= Clear panel cache ================= */

/** Header control beside the bell: clears the server-side panel cache
    (POST /api/cache/clear, admin), the browser's own HTTP cache for
    this origin (the endpoint answers `Clear-Site-Data: "cache"`,
    honored on secure contexts), Cache Storage, and the client-side
    state that is safe to drop (notification read/dismissed state,
    remembered Cloudflare zone) — then reloads so every asset is
    refetched fresh. Language, theme and the auth token are NOT
    touched. The success toast is shown after the reload via a
    sessionStorage flag. Admin-only: the header itself does not know
    roles, so the button asks /api/auth/me once and stays hidden for
    non-admins (the endpoint would 403 them anyway). */
function ClearCacheButton() {
	const { t } = useLocale();
	const toast = useToast();
	const [isAdmin, setIsAdmin] = useState(false);
	const [busy, setBusy] = useState(false);

	useEffect(() => {
		/* Post-reload success toast for a cache clear that just ran. */
		try {
			if (sessionStorage.getItem("ppm-cache-cleared-toast")) {
				sessionStorage.removeItem("ppm-cache-cleared-toast");
				toast.push("success", t("cacheCleared"));
			}
		} catch {
			/* storage unavailable */
		}
		let cancelled = false;
		api
			.me()
			.then((me) => {
				if (!cancelled) setIsAdmin(me.roles?.includes("admin") ?? false);
			})
			.catch(() => {
				/* stay hidden */
			});
		return () => {
			cancelled = true;
		};
	}, []);

	if (!isAdmin) return null;

	const clear = async () => {
		if (busy) return;
		setBusy(true);
		try {
			const token = getToken();
			const res = await fetch(`${PPM_BASE}/api/cache/clear`, {
				method: "POST",
				headers: token ? { Authorization: `Bearer ${token}` } : {},
			});
			if (!res.ok) {
				let detail = "";
				try {
					detail = ((await res.json()) as { error?: string }).error ?? "";
				} catch {
					/* non-JSON error body */
				}
				throw new Error(detail || `HTTP ${res.status}`);
			}
			try {
				localStorage.removeItem("ppm-notif-read");
				localStorage.removeItem("ppm-notif-dismissed");
				localStorage.removeItem("ppm-cf-zone");
			} catch {
				/* storage unavailable */
			}
			if ("caches" in window) {
				try {
					const names = await caches.keys();
					await Promise.all(names.map((n) => caches.delete(n)));
				} catch {
					/* Cache Storage unavailable */
				}
			}
			window.dispatchEvent(new Event("ppm:cache-cleared"));
			/* The endpoint's Clear-Site-Data header wiped the browser
			   HTTP cache; reload so all assets refetch fresh, and let
			   the mount effect above show the success toast (with its
			   sound) after the reload. */
			try {
				sessionStorage.setItem("ppm-cache-cleared-toast", "1");
			} catch {
				/* storage unavailable */
			}
			window.location.reload();
		} catch {
			toast.push("error", t("cacheClearFailed"));
		} finally {
			setBusy(false);
		}
	};

	return (
		<button
			type="button"
			onClick={() => void clear()}
			disabled={busy}
			aria-label={t("clearCache")}
			title={t("clearCache")}
			className={cn(buttonVariants({ variant: "outline" }), controlBoxClass, "text-icon")}
		>
			<IconEraser size={20} stroke={1.5} className={cn("size-5 opacity-100", busy && "animate-spin")} />
		</button>
	);
}
