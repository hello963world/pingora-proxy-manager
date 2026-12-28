import {
	IconAlertTriangle,
	IconArchive,
	IconCertificate,
	IconCircleCheck,
	IconCircleX,
	IconGauge,
	IconHeartbeat,
	IconInfoCircle,
	IconLayoutDashboard,
	IconListCheck,
	IconRefresh,
	IconRobot,
	IconRocket,
	IconShieldLock,
	IconTool,
	IconWorld,
} from "@tabler/icons-react";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Card, CardPanel } from "@/components/ui/card";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import {
	api,
	ApiError,
	resource,
	type ChecklistApplyResult,
	type ChecklistCategory,
	type ChecklistEvaluation,
	type ChecklistItem,
	type SecurityCheckStatus,
} from "../api/client";
import type { ProxyHost } from "../api/types";
import { CfIcon } from "../components/CfIcon";
import { Button, Checkbox, ModalDialog, SelectField } from "../components/primitives";
import { EmptyState, ErrorState, PageHeader } from "../components/ui";
import { localeMeta, useLocale, type Dict } from "../context/LocaleContext";
import { useToast } from "../context/ToastContext";

const proxyRes = resource<ProxyHost>("proxy-hosts");

/* Category presentation: icon + localized title/description. Unknown
   categories from the backend still render (raw id, generic icon) so a
   new backend category never blanks the page. */
const CATEGORY_META: Record<string, { title: keyof Dict; desc: keyof Dict; icon: ReactNode }> = {
	security: {
		title: "clCatSecurity",
		desc: "clCatSecurityDesc",
		icon: <IconShieldLock size={18} stroke={1.5} />,
	},
	performance: { title: "clCatPerformance", desc: "clCatPerformanceDesc", icon: <IconGauge size={18} stroke={1.5} /> },
	ssl: { title: "clCatSsl", desc: "clCatSslDesc", icon: <IconCertificate size={18} stroke={1.5} /> },
	dns: { title: "clCatDns", desc: "clCatDnsDesc", icon: <IconWorld size={18} stroke={1.5} /> },
	availability: {
		title: "clCatAvailability",
		desc: "clCatAvailabilityDesc",
		icon: <IconHeartbeat size={18} stroke={1.5} />,
	},
	cloudflare: { title: "clCatCloudflare", desc: "clCatCloudflareDesc", icon: <CfIcon name="cloud" size={18} /> },
	onboarding: { title: "clCatOnboarding", desc: "clCatOnboardingDesc", icon: <IconRocket size={18} stroke={1.5} /> },
	panel: { title: "clCatPanel", desc: "clCatPanelDesc", icon: <IconLayoutDashboard size={18} stroke={1.5} /> },
	backup: { title: "clCatBackup", desc: "clCatBackupDesc", icon: <IconArchive size={18} stroke={1.5} /> },
	incident: {
		title: "clCatIncident",
		desc: "clCatIncidentDesc",
		icon: <IconAlertTriangle size={18} stroke={1.5} />,
	},
};

/* Item titles by backend id; aliases share one title. Unknown ids fall
   back to the backend title, then the raw id — never a crash. */
const ITEM_TITLES: Record<string, keyof Dict> = {
	access_list_attached: "clItemAccessList",
	cert_valid: "clItemCertPresent",
	cf_ssl_strict: "clItemSslStrict",
	cf_always_https: "clItemAlwaysHttps",
	cf_min_tls: "clItemMinTls",
	websocket_if_needed: "clItemWebsocket",
	cf_cache_level: "clItemCacheLevel",
	cf_rocket_loader: "clItemRocketLoader",
	perf_baseline_exists: "clItemPerfBaseline",
	error_pages_on: "clItemErrorPages",
	cert_not_expiring_30d: "clItemCertExpiry",
	auto_renew_on: "clItemAutoRenew",
	chain_complete: "clItemCertChain",
	wildcard_coverage: "clItemWildcardCert",
	points_to_this_server: "clItemDnsRecords",
	cf_proxied_state: "clItemDnsProxied",
	spf_present: "clItemSpf",
	dmarc_present: "clItemDmarc",
	caa_present: "clItemCaa",
	lb_configured: "clItemLoadBalancer",
	health_check_on: "clItemHealthCheck",
	error_rate_24h: "clItemErrorRate",
	ddos_protection_on: "clItemDdosProtection",
	zone_found: "clItemCfConnected",
	cache_settings: "clItemTieredCache",
	host_exists: "clItemHostCreated",
	cert_issued: "clItemCertificate",
	monitoring_seen: "clItemMonitoring",
	perf_test_done: "clItemPerfTest",
	log_retention_set: "clItemLogRetention",
	disk_ok: "clItemDiskUsage",
	memory_ok: "clItemMemoryPressure",
	version_current: "clItemVersion",
	encryption_key_present: "clItemEncryptionKey",
	ddos_enabled: "clItemDdosProtection",
	step_up_active: "clItemAdmin2fa",
	data_volume_persistent: "clItemDataVolume",
	encryption_key_backed_up: "clItemEncryptionKey",
	config_export_available: "clItemConfigExport",
	cert_backup: "clItemBackupStatus",
	error_rate_spike: "clItemErrorRate",
	active_ddos_bans: "clItemDdosEvents",
	cert_failures: "clItemCertificate",
	acme_failures: "clItemCertificate",
	disk_pressure: "clItemDiskUsage",
	recent_failed_logins: "clItemFailedLogins",
	ssl_strict: "clItemSslStrict",
	ssl_mode_strict: "clItemSslStrict",
	always_https: "clItemAlwaysHttps",
	always_use_https: "clItemAlwaysHttps",
	hsts: "clItemHsts",
	hsts_enabled: "clItemHsts",
	min_tls: "clItemMinTls",
	min_tls_version: "clItemMinTls",
	security_headers: "clItemSecurityHeaders",
	block_exploits: "clItemBlockExploits",
	ssl_forced: "clItemSslForced",
	force_ssl: "clItemSslForced",
	access_list: "clItemAccessList",
	access_list_protection: "clItemAccessList",
	ddos_protection: "clItemDdosProtection",
	ddos: "clItemDdosProtection",
	error_pages: "clItemErrorPages",
	websocket: "clItemWebsocket",
	websocket_support: "clItemWebsocket",
	websockets: "clItemWebsocket",
	cf_cache: "clItemCfCache",
	cache_enabled: "clItemCfCache",
	compression: "clItemCompression",
	compression_on: "clItemCompression",
	cache_headers_on: "clItemCacheHeaders",
	brotli: "clItemCompression",
	gzip: "clItemCompression",
	http2: "clItemHttp2",
	http2_support: "clItemHttp2",
	http3: "clItemHttp3",
	perf_baseline: "clItemPerfBaseline",
	performance_baseline: "clItemPerfBaseline",
	cache_level: "clItemCacheLevel",
	rocket_loader: "clItemRocketLoader",
	tiered_cache: "clItemTieredCache",
	browser_cache_ttl: "clItemBrowserCacheTtl",
	always_online: "clItemAlwaysOnline",
	development_mode: "clItemDevelopmentMode",
	development_mode_off: "clItemDevelopmentMode",
	cert_present: "clItemCertPresent",
	certificate_present: "clItemCertPresent",
	cert_expiry: "clItemCertExpiry",
	certificate_expiry: "clItemCertExpiry",
	auto_renew: "clItemAutoRenew",
	cert_auto_renew: "clItemAutoRenew",
	cert_chain: "clItemCertChain",
	certificate_chain: "clItemCertChain",
	key_strength: "clItemKeyStrength",
	cert_key_strength: "clItemKeyStrength",
	wildcard_cert: "clItemWildcardCert",
	wildcard_certs: "clItemWildcardCert",
	https_redirect: "clItemHttpsRedirect",
	dns_records: "clItemDnsRecords",
	dns_record: "clItemDnsRecords",
	dns_proxied: "clItemDnsProxied",
	proxied_state: "clItemDnsProxied",
	proxied: "clItemDnsProxied",
	dns_ttl: "clItemDnsTtl",
	ttl: "clItemDnsTtl",
	dns_resolves: "clItemDnsResolves",
	dns_resolution: "clItemDnsResolves",
	spf: "clItemSpf",
	dkim: "clItemDkim",
	dmarc: "clItemDmarc",
	caa: "clItemCaa",
	health_check: "clItemHealthCheck",
	health_checks: "clItemHealthCheck",
	load_balancer: "clItemLoadBalancer",
	load_balancing: "clItemLoadBalancer",
	error_rate: "clItemErrorRate",
	upstream_health: "clItemUpstreamHealth",
	upstream_reachable: "clItemUpstreamHealth",
	geo_routing: "clItemGeoRouting",
	geo_rules: "clItemGeoRouting",
	failover: "clItemFailover",
	cf_connected: "clItemCfConnected",
	cloudflare_connected: "clItemCfConnected",
	cloudflare_token: "clItemCfConnected",
	ssl_mode: "clItemSslMode",
	opportunistic_encryption: "clItemOpportunisticEncryption",
	browser_check: "clItemBrowserCheck",
	hotlink_protection: "clItemHotlinkProtection",
	security_level: "clItemSecurityLevel",
	dns_ready: "clItemDnsReady",
	host_created: "clItemHostCreated",
	proxy_host: "clItemHostCreated",
	certificate: "clItemCertificate",
	monitoring: "clItemMonitoring",
	perf_test: "clItemPerfTest",
	performance_test: "clItemPerfTest",
	admin_2fa: "clItemAdmin2fa",
	users_2fa: "clItemAdmin2fa",
	log_retention: "clItemLogRetention",
	disk_usage: "clItemDiskUsage",
	version: "clItemVersion",
	version_info: "clItemVersion",
	panel_https: "clItemPanelHttps",
	panel_domain: "clItemPanelDomain",
	session_timeout: "clItemSessionTimeout",
	login_limiter: "clItemLoginLimiter",
	backup_status: "clItemBackupStatus",
	config_export: "clItemConfigExport",
	data_volume: "clItemDataVolume",
	encryption_key: "clItemEncryptionKey",
	backup_recent: "clItemBackupRecent",
	failed_logins: "clItemFailedLogins",
	ddos_events: "clItemDdosEvents",
	ddos_bans: "clItemDdosEvents",
	memory_pressure: "clItemMemoryPressure",
};

const STATUS_ORDER: Record<SecurityCheckStatus, number> = { fail: 0, warn: 1, info: 2, pass: 3 };

const STATUS_META: Record<
	SecurityCheckStatus,
	{ label: keyof Dict; icon: ReactNode; textClass: string; tileClass: string; pillClass: string; barClass: string }
> = {
	pass: {
		label: "securityPass",
		icon: <IconCircleCheck size={18} stroke={1.5} />,
		textClass: "text-success",
		tileClass: "bg-success-bg text-success",
		pillClass: "bg-success-bg text-success-text",
		barClass: "bg-success",
	},
	warn: {
		label: "securityWarn",
		icon: <IconAlertTriangle size={18} stroke={1.5} />,
		textClass: "text-warning",
		tileClass: "bg-warning-bg text-warning",
		pillClass: "bg-warning-bg text-warning-text",
		barClass: "bg-warning",
	},
	fail: {
		label: "securityFail",
		icon: <IconCircleX size={18} stroke={1.5} />,
		textClass: "text-destructive",
		tileClass: "bg-destructive-bg text-destructive",
		pillClass: "bg-destructive-bg text-destructive-text",
		barClass: "bg-destructive",
	},
	info: {
		label: "securityInfo",
		icon: <IconInfoCircle size={18} stroke={1.5} />,
		textClass: "text-info",
		tileClass: "bg-info-bg text-info",
		pillClass: "bg-info-bg text-info-foreground",
		barClass: "bg-info",
	},
};

function CategoryCard({
	category,
	selected,
	onSelect,
}: {
	category: ChecklistCategory;
	selected: boolean;
	onSelect: () => void;
}) {
	const { lang, t } = useLocale();
	const meta = CATEGORY_META[category.id];
	const nf = new Intl.NumberFormat(localeMeta(lang)?.intl);
	return (
		<button
			type="button"
			onClick={onSelect}
			aria-pressed={selected}
			data-category={category.id}
			className={`h-full w-full rounded-[9px] text-start transition-shadow focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
				selected ? "ring-2 ring-primary" : ""
			}`}
		>
			<Card className="h-full">
				<CardPanel className="flex h-full flex-col gap-[9px] p-[18px]">
					<div className="flex items-start gap-[9px]">
						<span className="flex size-9 shrink-0 items-center justify-center rounded-[9px] bg-icon-tile text-icon">
							{meta?.icon ?? <IconListCheck size={18} stroke={1.5} />}
						</span>
						<span className="min-w-0 flex-1 break-words text-[15px] font-semibold leading-6">
							{meta ? t(meta.title) : category.id}
						</span>
					</div>
					{meta && <p className="flex-1 text-sm leading-6 text-muted-foreground">{t(meta.desc)}</p>}
					<div className="flex flex-wrap items-center gap-[6px]">
						<span className="inline-flex items-center gap-1 rounded-full bg-muted px-2 py-0.5 text-xs font-medium text-muted-foreground">
							<IconListCheck size={14} stroke={1.5} className="shrink-0 text-icon" />
							<span className="tabular-nums">
								{t("clItemCount").replace("{count}", nf.format(category.item_count))}
							</span>
						</span>
						<span className="inline-flex items-center gap-1 rounded-full bg-muted px-2 py-0.5 text-xs font-medium text-muted-foreground">
							{category.domain_scoped ? (
								<IconWorld size={14} stroke={1.5} className="shrink-0 text-icon" />
							) : (
								<IconLayoutDashboard size={14} stroke={1.5} className="shrink-0 text-icon" />
							)}
							{t(category.domain_scoped ? "clDomainScoped" : "clGlobal")}
						</span>
					</div>
				</CardPanel>
			</Card>
		</button>
	);
}

function ItemRow({
	item,
	checked,
	onCheckedChange,
	result,
}: {
	item: ChecklistItem;
	checked: boolean;
	onCheckedChange: (checked: boolean) => void;
	result?: ChecklistApplyResult;
}) {
	const { t } = useLocale();
	const meta = STATUS_META[item.status];
	const titleKey = ITEM_TITLES[item.id];
	const title = titleKey ? t(titleKey) : (item.title ?? item.id);
	const selectable = item.fixable && item.status !== "pass";
	return (
		<div className="flex items-start gap-2 px-[12px] py-[15px] sm:gap-3 sm:px-[18px]" data-item={item.id}>
			{/* Fixed-width slot keeps every row aligned whether or not the
			    item can be selected for an automatic fix. */}
			<span className="flex min-h-9 w-9 shrink-0 items-center justify-center sm:w-5">
				{selectable && (
					<Checkbox checked={checked} onChange={onCheckedChange} label={undefined} />
				)}
			</span>
			<div className={`flex size-9 shrink-0 items-center justify-center rounded-[9px] ${meta.tileClass}`}>
				{meta.icon}
			</div>
			<div className="flex min-w-0 flex-1 flex-col gap-[3px]">
				<div className="flex min-w-0 flex-wrap items-center gap-2">
					<h3 className="min-w-0 flex-1 break-words text-[15px] font-semibold leading-6">{title}</h3>
					{item.fixable && item.status !== "pass" && (
						<span className="inline-flex shrink-0 items-center gap-1 rounded-full bg-icon-tile px-2 py-0.5 text-xs font-medium text-icon-active">
							<IconTool size={14} stroke={1.5} className="shrink-0" />
							{t("clFixable")}
						</span>
					)}
					<span
						className={`inline-flex shrink-0 items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium ${meta.pillClass}`}
					>
						{meta.icon}
						{t(meta.label)}
					</span>
				</div>
				{item.detail && (
					<p dir="auto" className="break-words text-sm leading-6 text-muted-foreground [unicode-bidi:plaintext]">
						{item.detail}
					</p>
				)}
				{result && (
					<p
						className={`flex items-start gap-1.5 text-sm leading-6 ${
							result.ok ? "text-success-text" : "text-destructive-text"
						}`}
					>
						{result.ok ? (
							<IconCircleCheck size={16} stroke={1.5} className="mt-1 shrink-0" />
						) : (
							<IconCircleX size={16} stroke={1.5} className="mt-1 shrink-0" />
						)}
						<span dir="auto" className="min-w-0 break-words [unicode-bidi:plaintext]">
							{t(result.ok ? "clResultOk" : "clResultFailed")}
							{result.detail ? ` — ${result.detail}` : ""}
						</span>
					</p>
				)}
			</div>
		</div>
	);
}

function ChecklistsSkeleton() {
	return (
		<>
			<div className="grid grid-cols-2 items-stretch gap-3 [&>*:last-child]:col-span-2 md:gap-[18px] lg:grid-cols-3 [&>*:last-child]:lg:col-span-1 xl:grid-cols-5" aria-hidden="true">
				{[0, 1, 2, 3, 4, 5, 6, 7, 8, 9].map((i) => (
					<Card key={i}>
						<CardPanel className="flex flex-col gap-[9px] p-[18px]">
							<div className="flex w-full flex-col gap-[9px] sm:w-auto sm:flex-row sm:items-center">
								<Skeleton className="size-9 shrink-0 rounded-[9px]" />
								<Skeleton className="h-4 w-2/3" />
							</div>
							<Skeleton className="h-3 w-full" />
							<Skeleton className="h-3 w-3/4" />
							<Skeleton className="h-5 w-24 rounded-full" />
						</CardPanel>
					</Card>
				))}
			</div>
			<Card aria-hidden="true">
				<CardPanel className="flex flex-col gap-[18px] p-[18px]">
					<Skeleton className="h-5 w-48" />
					<Skeleton className="h-3 w-full rounded-full" />
					{[0, 1, 2, 3].map((i) => (
						<div key={i} className="flex items-start gap-3">
							<Skeleton className="size-9 shrink-0 rounded-[9px]" />
							<div className="flex flex-1 flex-col gap-[6px]">
								<Skeleton className="h-4 w-2/5" />
								<Skeleton className="h-3 w-3/4" />
							</div>
						</div>
					))}
				</CardPanel>
			</Card>
		</>
	);
}

export function ChecklistsPage() {
	const { lang, t } = useLocale();
	const toast = useToast();
	const [categories, setCategories] = useState<ChecklistCategory[]>([]);
	const [domains, setDomains] = useState<string[]>([]);
	const [pageState, setPageState] = useState<"loading" | "ready" | "error" | "forbidden">("loading");
	const [selectedId, setSelectedId] = useState<string | null>(null);
	const [domain, setDomain] = useState<string>("");
	const [evaluation, setEvaluation] = useState<ChecklistEvaluation | null>(null);
	const [evalState, setEvalState] = useState<"idle" | "loading" | "ready" | "error">("idle");
	const [checked, setChecked] = useState<Set<string>>(new Set());
	const [results, setResults] = useState<Map<string, ChecklistApplyResult>>(new Map());
	const [confirmOpen, setConfirmOpen] = useState(false);
	const [applying, setApplying] = useState(false);
	const evalSeq = useRef(0);

	const selected = useMemo(
		() => categories.find((c) => c.id === selectedId) ?? null,
		[categories, selectedId],
	);
	const needsDomain = selected?.domain_scoped ?? false;
	const noDomains = needsDomain && domains.length === 0;

	const evaluate = useCallback(
		async (category: ChecklistCategory, forDomain: string) => {
			if (category.domain_scoped && !forDomain) {
				setEvaluation(null);
				setEvalState("idle");
				return;
			}
			const seq = ++evalSeq.current;
			setEvalState("loading");
			try {
				const data = await api.checklistEvaluate(
					category.id,
					category.domain_scoped ? forDomain : null,
				);
				if (evalSeq.current !== seq) return;
				setEvaluation(data);
				setEvalState("ready");
				// Keep only selections that are still fixable problems.
				setChecked((prev) => {
					const next = new Set<string>();
					for (const item of data.items) {
						if (prev.has(item.id) && item.fixable && item.status !== "pass") next.add(item.id);
					}
					return next;
				});
			} catch (e) {
				if (evalSeq.current !== seq) return;
				if (e instanceof ApiError && e.status === 403) setPageState("forbidden");
				else setEvalState("error");
			}
		},
		[],
	);

	const load = useCallback(async () => {
		setPageState("loading");
		const [cats, hosts] = await Promise.allSettled([api.checklists(), proxyRes.list()]);
		if (cats.status === "rejected") {
			setPageState(
				cats.reason instanceof ApiError && cats.reason.status === 403 ? "forbidden" : "error",
			);
			return;
		}
		const list = cats.value;
		setCategories(list);
		let firstDomain = "";
		if (hosts.status === "fulfilled") {
			const names = [
				...new Set(
					hosts.value.flatMap((h) => h.domain_names ?? []).filter((d) => d && !d.startsWith("*.")),
				),
			];
			setDomains(names);
			firstDomain = names[0] ?? "";
			setDomain(firstDomain);
		}
		setPageState("ready");
		const first = list[0];
		if (first) {
			setSelectedId(first.id);
			void evaluate(first, firstDomain);
		}
	}, [evaluate]);

	useEffect(() => {
		void load();
	}, [load]);

	const selectCategory = (category: ChecklistCategory) => {
		setSelectedId(category.id);
		setChecked(new Set());
		setResults(new Map());
		setEvaluation(null);
		void evaluate(category, domain);
	};

	const selectDomain = (next: string) => {
		setDomain(next);
		setChecked(new Set());
		setResults(new Map());
		setEvaluation(null);
		if (selected) void evaluate(selected, next);
	};

	const items = useMemo(
		() =>
			[...(evaluation?.items ?? [])].sort(
				(a, b) => STATUS_ORDER[a.status] - STATUS_ORDER[b.status],
			),
		[evaluation],
	);
	const summary = evaluation?.summary ?? { pass: 0, warn: 0, fail: 0, info: 0 };
	const total = summary.pass + summary.warn + summary.fail + summary.info;
	const selectedItems = items.filter((i) => checked.has(i.id));
	const nf = new Intl.NumberFormat(localeMeta(lang)?.intl);

	const itemTitle = (item: ChecklistItem) => {
		const key = ITEM_TITLES[item.id];
		return key ? t(key) : (item.title ?? item.id);
	};
	const categoryTitle = selected
		? CATEGORY_META[selected.id]
			? t(CATEGORY_META[selected.id].title)
			: selected.id
		: "";

	const askAssistant = () => {
		const prompt = needsDomain
			? t("clAssistantPrompt").replace("{category}", categoryTitle).replace("{domain}", domain)
			: t("clAssistantPromptGlobal").replace("{category}", categoryTitle);
		/* The widget opens on ppm:ai-open; the prompt rides along in the
		   detail so a future widget revision can prefill the composer. */
		window.dispatchEvent(new CustomEvent("ppm:ai-open", { detail: { prompt } }));
	};

	const applySelected = async () => {
		if (!selected || selectedItems.length === 0 || applying) return;
		setApplying(true);
		try {
			const applied = await api.checklistApply(
				selected.id,
				needsDomain ? domain : null,
				selectedItems.map((i) => i.id),
			);
			setResults(new Map(applied.map((r) => [r.id, r])));
			const allOk = applied.length > 0 && applied.every((r) => r.ok);
			toast.push(allOk ? "success" : "error", t(allOk ? "clApplyDone" : "clApplyPartial"));
			setConfirmOpen(false);
			// Re-evaluate so statuses reflect the fixes; results stay
			// visible beside their items until the next selection change.
			await evaluate(selected, domain);
		} catch {
			toast.push("error", t("clApplyFailed"));
		} finally {
			setApplying(false);
		}
	};

	return (
		<div className="ppm-page">
			<PageHeader
				title={t("checklists")}
				description={t("checklistsDesc")}
				icon={<IconListCheck size={20} stroke={1.5} />}
				actions={
					<Button variant="outline-primary" size="sm" className="max-md:min-h-9" onClick={askAssistant} disabled={!selected}>
						<IconRobot size={16} stroke={1.5} />
						{t("clAskAssistant")}
					</Button>
				}
			/>
			<div className="ppm-page-body">
				{pageState === "loading" ? (
					<ChecklistsSkeleton />
				) : pageState === "forbidden" ? (
					<Card>
						<Empty className="px-[18px] py-9 md:py-9">
							<EmptyHeader>
								<EmptyMedia variant="icon">
									<IconListCheck size={18} stroke={1.5} className="text-icon" />
								</EmptyMedia>
								<EmptyTitle className="text-[15px] font-semibold">{t("clAdminOnly")}</EmptyTitle>
								<EmptyDescription>{t("clAdminOnlyDesc")}</EmptyDescription>
							</EmptyHeader>
							<EmptyContent>
								<Button variant="default" size="sm" onClick={() => void load()}>
									{t("retry")}
								</Button>
							</EmptyContent>
						</Empty>
					</Card>
				) : pageState === "error" ? (
					<Card>
						<ErrorState onRetry={() => void load()} />
					</Card>
				) : (
					<>
						<div className="grid grid-cols-2 items-stretch gap-3 [&>*:last-child]:col-span-2 md:gap-[18px] lg:grid-cols-3 [&>*:last-child]:lg:col-span-1 xl:grid-cols-5">
							{categories.map((category) => (
								<CategoryCard
									key={category.id}
									category={category}
									selected={category.id === selectedId}
									onSelect={() => selectCategory(category)}
								/>
							))}
						</div>

						{selected && (
							<Card>
								<CardPanel className="flex flex-col gap-[18px] p-[18px]">
									<div className="flex flex-col gap-3 sm:flex-row sm:flex-wrap sm:items-center">
										<span className="flex size-9 shrink-0 items-center justify-center rounded-[9px] bg-icon-tile text-icon">
											{CATEGORY_META[selected.id]?.icon ?? <IconListCheck size={18} stroke={1.5} />}
										</span>
										<h2 className="w-full min-w-0 break-words text-lg font-semibold leading-6 sm:w-auto sm:flex-1">
											{categoryTitle}
										</h2>
										{needsDomain && domains.length > 0 && (
											<div className="flex items-center gap-[9px]">
												<span className="flex items-center gap-1.5 text-sm text-muted-foreground">
													<IconWorld size={16} stroke={1.5} className="shrink-0 text-icon" />
													{t("clDomain")}
												</span>
												<SelectField
													value={domain}
													onChange={selectDomain}
													ariaLabel={t("clDomain")}
													className="w-full sm:w-[240px]"
													options={domains.map((d) => ({ value: d, label: d }))}
												/>
											</div>
										)}
										<Button
											variant="primary"
											size="sm"
											className="max-md:min-h-9 max-sm:w-full"
										disabled={evalState === "loading" || noDomains}
											onClick={() => void evaluate(selected, domain)}
										>
											<IconRefresh
												size={16}
												stroke={1.5}
												className={evalState === "loading" ? "animate-spin" : undefined}
											/>
											{t("clRerun")}
										</Button>
									</div>

									{noDomains ? (
										<EmptyState text={t("clNoDomains")} description={t("clNoDomainsDesc")} />
									) : evalState === "loading" && !evaluation ? (
										<div className="flex flex-col gap-[18px]" aria-hidden="true">
											<Skeleton className="h-3 w-full rounded-full" />
											{[0, 1, 2, 3].map((i) => (
												<div key={i} className="flex items-start gap-3">
													<Skeleton className="size-9 shrink-0 rounded-[9px]" />
													<div className="flex flex-1 flex-col gap-[6px]">
														<Skeleton className="h-4 w-2/5" />
														<Skeleton className="h-3 w-3/4" />
													</div>
												</div>
											))}
										</div>
									) : evalState === "error" ? (
										<ErrorState onRetry={() => void evaluate(selected, domain)} />
									) : items.length === 0 ? (
										<EmptyState text={t("clNoItems")} />
									) : (
										<>
											<div className="flex flex-col gap-[9px]">
												<div
													className="flex h-3 w-full overflow-hidden rounded-full bg-muted"
													role="img"
													aria-label={(["pass", "warn", "fail", "info"] as SecurityCheckStatus[])
														.map((s) => `${t(STATUS_META[s].label)}: ${nf.format(summary[s])}`)
														.join("، ")}
												>
													{(["pass", "warn", "fail", "info"] as SecurityCheckStatus[])
														.filter((s) => summary[s] > 0 && total > 0)
														.map((s) => (
															<span
																key={s}
																className={`h-full ${STATUS_META[s].barClass}`}
																style={{ width: `${(summary[s] / total) * 100}%` }}
															/>
														))}
												</div>
												<div className="flex flex-wrap items-center gap-x-[18px] gap-y-[6px]">
													{(["pass", "warn", "fail", "info"] as SecurityCheckStatus[]).map((s) => (
														<span key={s} className="flex items-center gap-1.5 text-sm">
															<span className={`shrink-0 ${STATUS_META[s].textClass}`}>
																{STATUS_META[s].icon}
															</span>
															{t(STATUS_META[s].label)}
															<span className="font-semibold tabular-nums">{nf.format(summary[s])}</span>
														</span>
													))}
													<span className="ms-auto text-sm tabular-nums text-muted-foreground">
														{t("clItemCount").replace("{count}", nf.format(total))}
													</span>
												</div>
											</div>

											<div className="-mx-[18px] divide-y border-y">
												{items.map((item) => (
													<ItemRow
														key={item.id}
														item={item}
														checked={checked.has(item.id)}
														result={results.get(item.id)}
														onCheckedChange={(next) =>
															setChecked((prev) => {
																const copy = new Set(prev);
																if (next) copy.add(item.id);
																else copy.delete(item.id);
																return copy;
															})
														}
													/>
												))}
											</div>

											<div className="flex flex-wrap items-center gap-3">
												<span className="flex items-center gap-1.5 text-sm text-muted-foreground">
													<IconTool size={16} stroke={1.5} className="shrink-0 text-icon" />
													<span className="tabular-nums">
														{t("clSelectedCount").replace("{count}", nf.format(selectedItems.length))}
													</span>
												</span>
												<Button
													variant="primary"
													size="sm"
													className="max-md:min-h-9 max-sm:w-full sm:ms-auto"
													disabled={selectedItems.length === 0 || applying}
													onClick={() => setConfirmOpen(true)}
												>
													<IconTool size={16} stroke={1.5} />
													{t("clApplySelected")}
												</Button>
											</div>
										</>
									)}
								</CardPanel>
							</Card>
						)}
					</>
				)}
			</div>

			<ModalDialog
				open={confirmOpen}
				onClose={() => {
					if (!applying) setConfirmOpen(false);
				}}
				title={
					<span className="flex items-center gap-2">
						<IconTool size={18} stroke={1.5} className="shrink-0 text-icon" />
						{t("clApplyConfirmTitle")}
					</span>
				}
				closeLabel={t("cancel")}
			>
				<div className="flex flex-col gap-[18px]">
					<p dir="auto" className="text-sm leading-6 text-muted-foreground [unicode-bidi:plaintext]">
						{needsDomain
							? t("clApplyConfirmBody").replace("{domain}", domain)
							: t("clApplyConfirmBodyGlobal")}
					</p>
					<ul className="flex flex-col gap-[9px]">
						{selectedItems.map((item) => (
							<li key={item.id} className="flex items-start gap-[9px] text-sm leading-6">
								<IconCircleCheck size={16} stroke={1.5} className="mt-1 shrink-0 text-icon" />
								<span className="min-w-0 break-words">{itemTitle(item)}</span>
							</li>
						))}
					</ul>
					<div className="flex flex-col gap-[9px] sm:flex-row sm:flex-wrap sm:items-center sm:justify-end [&_button]:max-md:min-h-9">
						<Button variant="default" size="sm" disabled={applying} onClick={() => setConfirmOpen(false)}>
							{t("cancel")}
						</Button>
						<Button variant="primary" size="sm" disabled={applying} onClick={() => void applySelected()}>
							<IconTool size={16} stroke={1.5} className={applying ? "animate-pulse" : undefined} />
							{applying ? t("clApplying") : t("clApplySelected")}
						</Button>
					</div>
				</div>
			</ModalDialog>
		</div>
	);
}
