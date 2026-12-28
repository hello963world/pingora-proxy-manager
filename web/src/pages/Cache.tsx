import {
	IconActivity,
	IconAlertTriangle,
	IconArchive,
	IconBolt,
	IconCheck,
	IconCircleCheck,
	IconDatabase,
	IconEraser,
	IconRefresh,
	IconRoute,
	IconServer,
	IconSettings,
	IconTrash,
	IconWorldWww,
} from "@tabler/icons-react";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Card, CardPanel } from "@/components/ui/card";
import { Frame, FrameDescription, FrameHeader, FramePanel, FrameTitle } from "@/components/ui/frame";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, resource, type CacheHostStats, type CacheStats } from "../api/client";
import type { ProxyHost } from "../api/types";
import {
	Button,
	ConfirmDialog,
	FieldError,
	FieldHelp,
	FieldLabel,
	Input,
	SelectField,
	Switch,
} from "../components/primitives";
import { EmptyState, ErrorState, PageHeader } from "../components/ui";
import { localeMeta, useLocale } from "../context/LocaleContext";
import { useToast } from "../context/ToastContext";

const proxyRes = resource<ProxyHost>("proxy-hosts");
const REFRESH_MS = 5_000;

function StatTile({
	icon,
	label,
	value,
	sub,
}: {
	icon: ReactNode;
	label: string;
	value: string;
	sub?: string;
}) {
	return (
		<Card className="h-full min-w-0">
			<CardPanel className="flex h-full min-h-[104px] items-start justify-between gap-3 p-[18px]">
				<div className="flex min-w-0 flex-col gap-[3px]">
					<div className="ppm-stat-label flex items-center gap-1.5">
						<span className="shrink-0 text-icon">{icon}</span>
						<span className="min-w-0 break-words">{label}</span>
					</div>
					<div dir="ltr" className="ppm-stat-value truncate text-start tabular-nums">
						{value}
					</div>
					{sub && <div className="ppm-stat-sub break-words tabular-nums">{sub}</div>}
				</div>
				<div className="flex size-9 shrink-0 items-center justify-center rounded-[9px] bg-icon-tile text-icon max-sm:hidden">
					{icon}
				</div>
			</CardPanel>
		</Card>
	);
}

function FrameHeading({ icon, title, description }: { icon: ReactNode; title: string; description: string }) {
	return (
		<FrameHeader className="gap-[3px]">
			<FrameTitle className="flex items-center gap-2 text-[15px]">
				<span className="shrink-0 text-icon">{icon}</span>
				{title}
			</FrameTitle>
			<FrameDescription>{description}</FrameDescription>
		</FrameHeader>
	);
}

function DetailRow({ icon, label, value }: { icon: ReactNode; label: string; value: string }) {
	return (
		<div className="flex flex-col gap-[3px] text-sm sm:flex-row sm:items-center sm:justify-between sm:gap-3">
			<span className="flex min-w-0 items-center gap-1.5 text-muted-foreground">
				<span className="shrink-0 text-icon">{icon}</span>
				<span className="min-w-0 break-words">{label}</span>
			</span>
			<span dir="ltr" title={value} className="min-w-0 break-all text-start font-medium tabular-nums sm:truncate">
				{value}
			</span>
		</div>
	);
}

function CacheSkeleton() {
	return (
		<>
			<div className="grid grid-cols-2 items-stretch gap-3 md:gap-[18px] xl:grid-cols-3" aria-hidden="true">
				{[0, 1, 2, 3, 4, 5].map((tile) => (
					<Skeleton key={tile} className="h-[104px] w-full" />
				))}
			</div>
			<div className="grid items-start gap-[18px] xl:grid-cols-[minmax(360px,2fr)_minmax(0,3fr)]" aria-hidden="true">
				{[0, 1].map((frame) => (
					<Frame key={frame}>
						<FramePanel className="flex flex-col gap-[18px] p-[18px]">
							<Skeleton className="h-5 w-40" />
							<Skeleton className="h-9 w-full" />
							<Skeleton className="h-9 w-full" />
							<Skeleton className="h-10 w-full" />
						</FramePanel>
					</Frame>
				))}
			</div>
		</>
	);
}

/** Whole-host update body, mirroring Hosts.tsx: the form-only flags
    are stripped and the id/port fields coerced back to numbers, so
    saving cache settings never rewrites the rest of the host. */
function hostUpdateBody(host: ProxyHost, patch: Partial<ProxyHost>): Partial<ProxyHost> {
	const out = { ...host, ...patch } as Record<string, unknown>;
	delete out.__lb_geo;
	delete out.__request_ssl;
	for (const key of ["certificate_id", "access_list_id", "forward_port"]) {
		out[key] = out[key] === "" || out[key] === undefined || out[key] === null ? null : Number(out[key]);
	}
	return out as Partial<ProxyHost>;
}

export function CachePage() {
	const { lang, t } = useLocale();
	const toast = useToast();
	const intl = localeMeta(lang)?.intl;
	const nf = useMemo(() => new Intl.NumberFormat(intl), [intl]);
	const decimal = useMemo(() => new Intl.NumberFormat(intl, { maximumFractionDigits: 2 }), [intl]);

	const [loading, setLoading] = useState(true);
	const [loadError, setLoadError] = useState(false);
	const [refreshing, setRefreshing] = useState(false);
	const [stats, setStats] = useState<CacheStats | null>(null);
	const [hosts, setHosts] = useState<ProxyHost[]>([]);

	const [confirmPurgeAll, setConfirmPurgeAll] = useState(false);
	const [purgingAll, setPurgingAll] = useState(false);
	const [purgingHostId, setPurgingHostId] = useState<number | null>(null);
	const [savingHostId, setSavingHostId] = useState<number | null>(null);
	/* Optimistic switch position while a host save is in flight, so
	   the toggle answers the click before the stats round-trip. */
	const [pendingEnabled, setPendingEnabled] = useState<Record<number, boolean>>({});
	const [ttlDrafts, setTtlDrafts] = useState<Record<number, string>>({});

	const [purgeHostId, setPurgeHostId] = useState("");
	const [purgeUrl, setPurgeUrl] = useState("");
	const [purgeUrlError, setPurgeUrlError] = useState("");
	const [purgingUrl, setPurgingUrl] = useState(false);
	const [purgePattern, setPurgePattern] = useState("");
	const [purgeTag, setPurgeTag] = useState("");
	const [purgingPattern, setPurgingPattern] = useState(false);
	const [purgingTag, setPurgingTag] = useState(false);

	/* The 5s poll must not fight an in-flight save/purge: a stats
	   answer from before the mutation would flip switches back. */
	const busyRef = useRef(false);
	busyRef.current = purgingAll || purgingUrl || purgingPattern || purgingTag || purgingHostId !== null || savingHostId !== null;

	const loadStats = useCallback(async (opts: { silent?: boolean } = {}) => {
		if (!opts.silent) setRefreshing(true);
		try {
			const next = await api.cacheStats();
			setStats(next);
			setLoadError(false);
			setPurgeHostId((current) =>
				current && next.hosts.some((host) => String(host.host_id) === current)
					? current
					: next.hosts[0]
						? String(next.hosts[0].host_id)
						: "",
			);
		} catch {
			/* A failed silent poll keeps the last good numbers on
			   screen; only a load with nothing to show is an error. */
			if (!opts.silent) setLoadError(true);
		} finally {
			if (!opts.silent) setRefreshing(false);
		}
	}, []);

	const loadInitial = useCallback(async () => {
		setLoading(true);
		const [statsResult, hostsResult] = await Promise.allSettled([api.cacheStats(), proxyRes.list()]);
		if (hostsResult.status === "fulfilled") setHosts(hostsResult.value);
		if (statsResult.status === "fulfilled") {
			setStats(statsResult.value);
			setLoadError(false);
			setPurgeHostId((current) =>
				current && statsResult.value.hosts.some((host) => String(host.host_id) === current)
					? current
					: statsResult.value.hosts[0]
						? String(statsResult.value.hosts[0].host_id)
						: "",
			);
		} else {
			setLoadError(true);
		}
		setLoading(false);
	}, []);

	useEffect(() => {
		void loadInitial();
	}, [loadInitial]);

	useEffect(() => {
		const timer = window.setInterval(() => {
			if (!document.hidden && !busyRef.current) void loadStats({ silent: true });
		}, REFRESH_MS);
		return () => window.clearInterval(timer);
	}, [loadStats]);

	const formatBytes = useCallback(
		(value: number) => {
			const units = ["B", "KB", "MB", "GB", "TB"];
			let amount = value;
			let unit = 0;
			while (amount >= 1024 && unit < units.length - 1) {
				amount /= 1024;
				unit++;
			}
			return `${decimal.format(amount)} ${units[unit]}`;
		},
		[decimal],
	);

	const failToast = useCallback(
		(key: "cachePurgeFailed" | "cacheSaveFailed", error: unknown) => {
			const detail = error instanceof Error && error.message ? `: ${error.message}` : "";
			toast.push("error", `${t(key)}${detail}`);
		},
		[t, toast],
	);

	const purgedToast = useCallback(
		(purged: number) => toast.push("success", t("cachePurged").replace("{count}", nf.format(purged))),
		[nf, t, toast],
	);

	const purgeAll = async () => {
		setPurgingAll(true);
		try {
			const result = await api.cachePurgeAll();
			setConfirmPurgeAll(false);
			purgedToast(result.purged);
			await loadStats({ silent: true });
		} catch (error) {
			failToast("cachePurgeFailed", error);
		} finally {
			setPurgingAll(false);
		}
	};

	const purgeHost = async (host: CacheHostStats) => {
		setPurgingHostId(host.host_id);
		try {
			const result = await api.cachePurgeHost(host.host_id);
			purgedToast(result.purged);
			await loadStats({ silent: true });
		} catch (error) {
			failToast("cachePurgeFailed", error);
		} finally {
			setPurgingHostId(null);
		}
	};

	const submitPurgeUrl = async () => {
		const hostId = Number(purgeHostId);
		const url = purgeUrl.trim();
		if (!Number.isInteger(hostId) || hostId <= 0) {
			setPurgeUrlError(t("cacheNoHosts"));
			return;
		}
		let valid = url.startsWith("/");
		if (!valid) {
			try {
				const parsed = new URL(url);
				valid = parsed.protocol === "http:" || parsed.protocol === "https:";
			} catch {
				valid = false;
			}
		}
		if (!valid) {
			setPurgeUrlError(t("cacheInvalidUrl"));
			return;
		}
		setPurgeUrlError("");
		setPurgingUrl(true);
		try {
			const result = await api.cachePurgeUrl(hostId, url);
			purgedToast(result.purged);
			await loadStats({ silent: true });
		} catch (error) {
			failToast("cachePurgeFailed", error);
		} finally {
			setPurgingUrl(false);
		}
	};

	const submitPurgePattern = async () => {
		const pattern = purgePattern.trim();
		if (!pattern) return;
		setPurgingPattern(true);
		try {
			const hostId = Number(purgeHostId);
			const result = await api.cachePurgePattern(
				Number.isInteger(hostId) && hostId > 0 ? hostId : null,
				pattern,
			);
			purgedToast(result.purged);
			await loadStats({ silent: true });
		} catch (error) {
			failToast("cachePurgeFailed", error);
		} finally {
			setPurgingPattern(false);
		}
	};

	const submitPurgeTag = async () => {
		const tag = purgeTag.trim();
		if (!tag) return;
		setPurgingTag(true);
		try {
			const hostId = Number(purgeHostId);
			const result = await api.cachePurgeTag(
				Number.isInteger(hostId) && hostId > 0 ? hostId : null,
				tag,
			);
			purgedToast(result.purged);
			await loadStats({ silent: true });
		} catch (error) {
			failToast("cachePurgeFailed", error);
		} finally {
			setPurgingTag(false);
		}
	};

	/** Persist one host's cache settings by sending the whole host
	    through the proxy-hosts resource, exactly like the Hosts form. */
	const saveHost = async (hostId: number, patch: Partial<ProxyHost>) => {
		setSavingHostId(hostId);
		try {
			const full = hosts.find((host) => host.id === hostId) ?? (await proxyRes.get(hostId));
			const updated = await proxyRes.update(hostId, hostUpdateBody(full, patch));
			setHosts((current) =>
				current.some((host) => host.id === hostId)
					? current.map((host) => (host.id === hostId ? updated : host))
					: [...current, updated],
			);
			await loadStats({ silent: true });
			return true;
		} catch (error) {
			failToast("cacheSaveFailed", error);
			return false;
		} finally {
			setSavingHostId(null);
		}
	};

	const toggleHost = async (host: CacheHostStats, enabled: boolean) => {
		setPendingEnabled((current) => ({ ...current, [host.host_id]: enabled }));
		await saveHost(host.host_id, { http_cache_enabled: enabled });
		setPendingEnabled((current) => {
			const next = { ...current };
			delete next[host.host_id];
			return next;
		});
	};

	const toggleNegative = async (host: CacheHostStats, enabled: boolean) => {
		await saveHost(host.host_id, { http_cache_negative_enabled: enabled });
	};

	const toggleBgRevalidate = async (host: CacheHostStats, enabled: boolean) => {
		await saveHost(host.host_id, { http_cache_background_revalidate: enabled });
	};

	const setAdmission = async (host: CacheHostStats, admission: string) => {
		await saveHost(host.host_id, { http_cache_admission: admission });
	};

	const saveTtl = async (host: CacheHostStats) => {
		const draft = ttlDrafts[host.host_id];
		if (draft === undefined || draft === String(host.ttl_secs)) return;
		const ttl = Number(draft);
		if (!Number.isInteger(ttl) || ttl < 0) {
			toast.push("error", t("cacheInvalidTtl"));
			setTtlDrafts((current) => {
				const next = { ...current };
				delete next[host.host_id];
				return next;
			});
			return;
		}
		if (await saveHost(host.host_id, { http_cache_ttl_secs: ttl })) {
			setTtlDrafts((current) => {
				const next = { ...current };
				delete next[host.host_id];
				return next;
			});
		}
	};

	const sizePercent =
		stats && stats.max_bytes > 0 ? Math.min((stats.bytes / stats.max_bytes) * 100, 100) : null;
	const hitPercent = stats ? Math.min(Math.max(stats.hit_ratio, 0), 1) * 100 : 0;

	return (
		<div className="ppm-page">
			<PageHeader
				title={t("cache")}
				description={t("cacheDesc")}
				icon={<IconDatabase size={20} stroke={1.5} />}
				actions={
					<div className="flex flex-wrap items-center gap-2 max-md:w-full">
						<Button size="sm" className="max-md:min-h-9 max-md:flex-1" disabled={loading || refreshing} onClick={() => void loadStats()}>
							<IconRefresh size={15} stroke={1.5} className={refreshing ? "animate-spin" : undefined} />
							{t("cacheRefresh")}
						</Button>
						<Button
							variant="outline-danger"
							size="sm"
							className="max-md:min-h-9 max-md:flex-1"
							disabled={loading || !stats || purgingAll}
							onClick={() => setConfirmPurgeAll(true)}
						>
							<IconEraser size={15} stroke={1.5} />
							{t("cachePurgeAll")}
						</Button>
					</div>
				}
			/>
			<div className="ppm-page-body">
				{loading ? (
					<CacheSkeleton />
				) : loadError && !stats ? (
					<ErrorState onRetry={() => void loadInitial()} />
				) : stats ? (
					<>
						<div className="grid grid-cols-2 items-stretch gap-3 md:gap-[18px] xl:grid-cols-3">
							<StatTile
								icon={<IconDatabase size={18} stroke={1.5} />}
								label={t("cacheEntries")}
								value={nf.format(stats.entries)}
								sub={t("cacheHostsCount").replace("{count}", nf.format(stats.hosts.length))}
							/>
							<StatTile
								icon={<IconServer size={18} stroke={1.5} />}
								label={t("cacheSize")}
								value={formatBytes(stats.bytes)}
								sub={
									sizePercent !== null
										? `${t("cacheSizeOf").replace("{max}", formatBytes(stats.max_bytes))} · ${decimal.format(sizePercent)}%`
										: t("cacheSizeOf").replace("{max}", formatBytes(stats.max_bytes))
								}
							/>
							<StatTile
								icon={<IconCircleCheck size={18} stroke={1.5} />}
								label={t("cacheHitRatio")}
								value={`${decimal.format(hitPercent)}%`}
								sub={`${nf.format(stats.hits + stats.misses)} ${t("perfRequests")}`}
							/>
							<StatTile
								icon={<IconBolt size={18} stroke={1.5} />}
								label={t("cacheHits")}
								value={nf.format(stats.hits)}
								sub={t("cacheMissesCount").replace("{count}", nf.format(stats.misses))}
							/>
							<StatTile
								icon={<IconArchive size={18} stroke={1.5} />}
								label={t("cacheStores")}
								value={nf.format(stats.stores)}
							/>
							<StatTile
								icon={<IconTrash size={18} stroke={1.5} />}
								label={t("cacheEvictions")}
								value={nf.format(stats.evictions)}
								sub={stats.eviction}
							/>
						</div>

						<div className="grid items-start gap-[18px] xl:grid-cols-[minmax(360px,2fr)_minmax(0,3fr)]">
							<Frame>
								<FrameHeading
									icon={<IconSettings size={18} stroke={1.5} />}
									title={t("cacheBackendTitle")}
									description={t("cacheBackendDesc")}
								/>
								<FramePanel className="flex flex-col gap-[18px] p-[18px]">
									<div className="flex flex-col gap-[9px]">
										<DetailRow
											icon={<IconDatabase size={16} stroke={1.5} />}
											label={t("cacheBackend")}
											value={stats.backend || "—"}
										/>
										<DetailRow
											icon={<IconServer size={16} stroke={1.5} />}
											label={t("cacheStorage")}
											value={stats.storage || "—"}
										/>
										<DetailRow
											icon={<IconTrash size={16} stroke={1.5} />}
											label={t("cacheEvictionPolicy")}
											value={stats.eviction || "—"}
										/>
										<DetailRow
											icon={<IconArchive size={16} stroke={1.5} />}
											label={t("cacheMaxSize")}
											value={formatBytes(stats.max_bytes)}
										/>
										<DetailRow
											icon={<IconActivity size={16} stroke={1.5} />}
											label={t("cacheMaxEntrySize")}
											value={formatBytes(stats.max_entry_bytes)}
										/>
										<DetailRow
											icon={<IconBolt size={16} stroke={1.5} />}
											label={t("cachePredictor")}
											value={nf.format(stats.predictor_bypasses)}
										/>
										<DetailRow
											icon={<IconRoute size={16} stroke={1.5} />}
											label={t("cacheRangeHits")}
											value={nf.format(stats.range_hits)}
										/>
										<DetailRow
											icon={<IconActivity size={16} stroke={1.5} />}
											label={t("cacheNegativeHits")}
											value={nf.format(stats.negative_hits)}
										/>
										<DetailRow
											icon={<IconRoute size={16} stroke={1.5} />}
											label={t("cacheVarianceHits")}
											value={nf.format(stats.variance_hits)}
										/>
										<DetailRow
											icon={<IconBolt size={16} stroke={1.5} />}
											label={t("cacheAdmissionDeferred")}
											value={nf.format(stats.admission_deferred)}
										/>
										<DetailRow
											icon={<IconRefresh size={16} stroke={1.5} />}
											label={t("cacheBgRevalidations")}
											value={nf.format(stats.background_revalidations)}
										/>
										<DetailRow
											icon={<IconActivity size={16} stroke={1.5} />}
											label={t("cacheHeadHits")}
											value={nf.format(stats.head_hits)}
										/>
										<DetailRow
											icon={<IconBolt size={16} stroke={1.5} />}
											label={t("cachePartialHits")}
											value={nf.format(stats.partial_hits)}
										/>
										<DetailRow
											icon={<IconTrash size={16} stroke={1.5} />}
											label={t("cachePerHostEvictions")}
											value={nf.format(stats.per_host_evictions)}
										/>
										<DetailRow
											icon={<IconServer size={16} stroke={1.5} />}
											label={t("cacheEvictionShards")}
											value={nf.format(stats.eviction_shards)}
										/>
										<DetailRow
											icon={<IconArchive size={16} stroke={1.5} />}
											label={t("cachePersistent")}
											value={stats.persistent ? t("cachePersistentYes") : t("cachePersistentNo")}
										/>
										{stats.storage_dir && (
											<DetailRow
												icon={<IconDatabase size={16} stroke={1.5} />}
												label={t("cacheStorageDir")}
												value={stats.storage_dir}
											/>
										)}
									</div>
									<Button variant="outline-danger" disabled={purgingAll} onClick={() => setConfirmPurgeAll(true)}>
										<IconEraser size={16} stroke={1.5} />
										{t("cachePurgeAll")}
									</Button>
								</FramePanel>
							</Frame>

							<Frame>
								<FrameHeading
									icon={<IconWorldWww size={18} stroke={1.5} />}
									title={t("cachePurgeUrl")}
									description={t("cachePurgeUrlDesc")}
								/>
								<FramePanel className="flex flex-col gap-[18px] p-[18px]">
									<div>
										<FieldLabel htmlFor="cache-purge-host">
											<span className="flex items-center gap-1.5">
												<IconRoute size={16} stroke={1.5} className="text-icon" />
												{t("cachePurgeUrlHost")}
											</span>
										</FieldLabel>
										{stats.hosts.length > 0 ? (
											<SelectField
												id="cache-purge-host"
												value={purgeHostId}
												onChange={setPurgeHostId}
												ariaLabel={t("cachePurgeUrlHost")}
												className="w-full"
												options={stats.hosts.map((host) => ({
													value: String(host.host_id),
													label: host.domains.join(", ") || `#${host.host_id}`,
												}))}
											/>
										) : (
											<div className="flex items-center gap-2 rounded-[9px] bg-muted/60 px-3 py-[9px] text-sm text-muted-foreground">
												<IconAlertTriangle size={16} stroke={1.5} className="shrink-0 text-icon" />
												{t("cacheNoHosts")}
											</div>
										)}
									</div>
									<div>
										<FieldLabel htmlFor="cache-purge-url">
											<span className="flex items-center gap-1.5">
												<IconWorldWww size={16} stroke={1.5} className="text-icon" />
												{t("cachePurgeUrlUrl")}
											</span>
										</FieldLabel>
										<Input
											id="cache-purge-url"
											dir="ltr"
											type="text"
											inputMode="url"
											autoComplete="off"
											placeholder={t("cachePurgeUrlPlaceholder")}
											value={purgeUrl}
											onChange={(event) => setPurgeUrl(event.target.value)}
											onKeyDown={(event) => {
												if (event.key === "Enter") void submitPurgeUrl();
											}}
											disabled={purgingUrl}
										/>
										<FieldHelp>{t("cachePurgeUrlHelp")}</FieldHelp>
									</div>
									{purgeUrlError && <FieldError>{purgeUrlError}</FieldError>}
									<Button
										variant="primary"
										disabled={purgingUrl || stats.hosts.length === 0}
										loading={purgingUrl}
										onClick={() => void submitPurgeUrl()}
									>
										<IconEraser size={16} stroke={1.5} />
										{t("cachePurge")}
									</Button>
								<div>
									<FieldLabel htmlFor="cache-purge-pattern">
										<span className="flex items-center gap-1.5">
											<IconWorldWww size={16} stroke={1.5} className="text-icon" />
											{t("cachePurgePattern")}
										</span>
									</FieldLabel>
									<div className="flex flex-col gap-2 sm:flex-row sm:items-center">
										<Input
											id="cache-purge-pattern"
											dir="ltr"
											type="text"
											autoComplete="off"
											placeholder="/assets/*"
											value={purgePattern}
											onChange={(event) => setPurgePattern(event.target.value)}
											onKeyDown={(event) => {
												if (event.key === "Enter") void submitPurgePattern();
											}}
											disabled={purgingPattern}
										/>
										<Button
											variant="outline-danger"
											disabled={purgingPattern || !purgePattern.trim()}
											loading={purgingPattern}
											onClick={() => void submitPurgePattern()}
										>
											<IconEraser size={16} stroke={1.5} />
											{t("cachePurge")}
										</Button>
									</div>
									<FieldHelp>{t("cachePurgePatternHelp")}</FieldHelp>
								</div>
								<div>
									<FieldLabel htmlFor="cache-purge-tag">
										<span className="flex items-center gap-1.5">
											<IconWorldWww size={16} stroke={1.5} className="text-icon" />
											{t("cachePurgeTag")}
										</span>
									</FieldLabel>
									<div className="flex flex-col gap-2 sm:flex-row sm:items-center">
										<Input
											id="cache-purge-tag"
											dir="ltr"
											type="text"
											autoComplete="off"
											placeholder="product-42"
											value={purgeTag}
											onChange={(event) => setPurgeTag(event.target.value)}
											onKeyDown={(event) => {
												if (event.key === "Enter") void submitPurgeTag();
											}}
											disabled={purgingTag}
										/>
										<Button
											variant="outline-danger"
											disabled={purgingTag || !purgeTag.trim()}
											loading={purgingTag}
											onClick={() => void submitPurgeTag()}
										>
											<IconEraser size={16} stroke={1.5} />
											{t("cachePurge")}
										</Button>
									</div>
									<FieldHelp>{t("cachePurgeTagHelp")}</FieldHelp>
								</div>
								</FramePanel>
							</Frame>
						</div>

						<Frame>
							<FrameHeading
								icon={<IconRoute size={18} stroke={1.5} />}
								title={t("cacheHosts")}
								description={t("cacheHostsDesc")}
							/>
							<FramePanel className="overflow-hidden p-0">
								{stats.hosts.length === 0 ? (
									<EmptyState text={t("cacheEmptyHosts")} description={t("cacheEmptyHostsDesc")} />
								) : (
									<Table>
										<TableHeader>
											<TableRow>
												<TableHead>{t("cacheHost")}</TableHead>
												<TableHead>{t("cacheEnabled")}</TableHead>
												<TableHead>{t("cacheTtl")}</TableHead>
												<TableHead>{t("cacheEntries")}</TableHead>
												<TableHead>{t("cacheHits")}</TableHead>
												<TableHead>{t("cacheHitRatio")}</TableHead>
												<TableHead>{t("cacheNegative")}</TableHead>
												<TableHead>{t("cacheBgRevalidate")}</TableHead>
												<TableHead>{t("cacheAdmission")}</TableHead>
												<TableHead>{t("actions")}</TableHead>
											</TableRow>
										</TableHeader>
										<TableBody>
											{stats.hosts.map((host) => {
												const draft = ttlDrafts[host.host_id];
												const ttlValue = draft ?? String(host.ttl_secs);
												const ttlDirty = draft !== undefined && draft !== String(host.ttl_secs);
												const saving = savingHostId === host.host_id;
												return (
													<TableRow key={host.host_id}>
														<TableCell data-label={t("cacheHost")} className="min-w-0">
															<span dir="ltr" title={host.domains.join(", ") || `#${host.host_id}`} className="block max-w-full truncate font-medium md:max-w-[360px]">
																{host.domains.join(", ") || `#${host.host_id}`}
															</span>
														</TableCell>
														<TableCell data-label={t("cacheEnabled")}>
															<Switch
																checked={pendingEnabled[host.host_id] ?? host.enabled}
																disabled={saving}
																ariaLabel={`${t("cacheEnabled")}: ${host.domains.join(", ") || `#${host.host_id}`}`}
																onChange={(enabled) => void toggleHost(host, enabled)}
															/>
														</TableCell>
														<TableCell data-label={t("cacheTtl")}>
															<div className="flex w-full items-center gap-2">
																<Input
																	dir="ltr"
																	type="number"
																	min={0}
																	step={1}
																	className="w-full min-w-0 flex-1 tabular-nums md:w-[110px] md:flex-none"
																	aria-label={`${t("cacheTtl")}: ${host.domains.join(", ") || `#${host.host_id}`}`}
																	value={ttlValue}
																	disabled={saving}
																	onChange={(event) =>
																		setTtlDrafts((current) => ({ ...current, [host.host_id]: event.target.value }))
																	}
																	onBlur={() => void saveTtl(host)}
																	onKeyDown={(event) => {
																		if (event.key === "Enter") event.currentTarget.blur();
																	}}
																/>
																{ttlDirty && (
																	<Button
																		variant="primary"
																		size="sm"
																		iconOnly
																className="max-md:min-h-9 max-md:min-w-9"
																		title={t("save")}
																		disabled={saving}
																		loading={saving}
																		onMouseDown={(event) => event.preventDefault()}
																		onClick={() => void saveTtl(host)}
																	>
																		<IconCheck size={15} stroke={1.5} />
																	</Button>
																)}
															</div>
														</TableCell>
														<TableCell data-label={t("cacheEntries")} className="tabular-nums">
									{nf.format(host.entries)}
									<span className="block text-xs text-muted-foreground">{formatBytes(host.bytes)}</span>
								</TableCell>
														<TableCell data-label={t("cacheHits")} className="tabular-nums">{nf.format(host.hits)}</TableCell>
																			<TableCell data-label={t("cacheHitRatio")} className="tabular-nums">
															{decimal.format(Math.min(Math.max(host.hit_ratio, 0), 1) * 100)}%
														</TableCell>
																			<TableCell data-label={t("cacheNegative")}>
															<Switch
																checked={host.negative_enabled}
																disabled={saving}
																ariaLabel={`${t("cacheNegative")}: ${host.domains.join(", ") || `#${host.host_id}`}`}
																onChange={(enabled) => void toggleNegative(host, enabled)}
															/>
														</TableCell>
														<TableCell data-label={t("cacheBgRevalidate")}>
															<Switch
																checked={host.background_revalidate}
																disabled={saving}
																ariaLabel={`${t("cacheBgRevalidate")}: ${host.domains.join(", ") || `#${host.host_id}`}`}
																onChange={(enabled) => void toggleBgRevalidate(host, enabled)}
															/>
														</TableCell>
														<TableCell data-label={t("cacheAdmission")}>
															<SelectField
																className="w-full"
																value={host.admission || "always"}
																onChange={(admission) => void setAdmission(host, admission)}
																ariaLabel={`${t("cacheAdmission")}: ${host.domains.join(", ") || `#${host.host_id}`}`}
																options={[
																	{ value: "always", label: t("httpCacheAdmissionAlways") },
																	{ value: "min_uses_2", label: t("httpCacheAdmission2") },
																	{ value: "min_uses_3", label: t("httpCacheAdmission3") },
																]}
															/>
														</TableCell>
														<TableCell data-label={t("actions")}>
															<Button
																variant="outline-danger"
																size="sm"
																className="max-md:min-h-9"
															disabled={purgingHostId === host.host_id}
																loading={purgingHostId === host.host_id}
																onClick={() => void purgeHost(host)}
															>
																<IconEraser size={15} stroke={1.5} />
																{t("cachePurge")}
															</Button>
														</TableCell>
													</TableRow>
												);
											})}
										</TableBody>
									</Table>
								)}
							</FramePanel>
						</Frame>
					</>
				) : null}
			</div>
			<ConfirmDialog
				open={confirmPurgeAll}
				onCancel={() => setConfirmPurgeAll(false)}
				onConfirm={() => void purgeAll()}
				title={t("cachePurgeAllConfirmTitle")}
				body={t("cachePurgeAllConfirmBody")}
				confirmLabel={t("cachePurgeAll")}
				cancelLabel={t("cancel")}
				icon={<IconEraser size={18} stroke={1.5} className="shrink-0 text-destructive" />}
				busy={purgingAll}
			/>
		</div>
	);
}
