import {
	IconActivity,
	IconAlertTriangle,
	IconArrowsExchange,
	IconCalendar,
	IconCheck,
	IconClock,
	IconFileText,
	IconFlame,
	IconHistory,
	IconLanguage,
	IconList,
	IconLock,
	IconNetwork,
	IconRoute,
	IconSearch,
	IconSettings,
	IconShieldLock,
	IconTrash,
	IconVolume,
	IconWorldWww,
} from "@tabler/icons-react";
import { ChevronLeftIcon, ChevronRightIcon } from "lucide-react";
import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Badge as CossBadge, type BadgeProps } from "@/components/ui/badge";
import { Frame, FrameDescription, FrameFooter, FrameHeader, FramePanel, FrameTitle } from "@/components/ui/frame";
import {
	Pagination,
	PaginationContent,
	PaginationEllipsis,
	PaginationItem,
	PaginationLink,
} from "@/components/ui/pagination";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { ApiError, api, resource } from "../api/client";
import type {
	AuditLogEntry,
	PanelDomain,
	ProxyHost,
	RequestLogEntry,
	RequestLogStats,
	SettingsData,
} from "../api/types";
import { CfIcon } from "../components/CfIcon";
import { CRUD_PAGE_SIZE } from "../components/CrudPage";
import {
	Alert,
	Button,
	ConfirmDialog,
	FieldError,
	FieldLabel,
	Input,
	Segmented,
	SelectField,
	Switch,
	Textarea,
} from "../components/primitives";
import { EmptyState, ErrorState, PageHeader, Spinner } from "../components/ui";
import { LOCALES, localeMeta, useLocale, type Lang } from "../context/LocaleContext";
import { sfx } from "../lib/sfx";
import { useToast } from "../context/ToastContext";

const auditRes = resource<AuditLogEntry>("audit-log");
const proxyRes = resource<ProxyHost>("proxy-hosts");

/* ---------- Shared pagination (same pattern as CrudPage) ---------- */

/** Page-number sequence with ellipses: 1 … 4 5 6 … 12 (all pages when ≤ 7). */
function pageItems(current: number, total: number): (number | "ellipsis")[] {
	if (total <= 7) return Array.from({ length: total }, (_, i) => i + 1);
	const keep = [...new Set([1, total, current - 1, current, current + 1])]
		.filter((p) => p >= 1 && p <= total)
		.sort((a, b) => a - b);
	const out: (number | "ellipsis")[] = [];
	keep.forEach((p, i) => {
		if (i > 0 && p - keep[i - 1] > 1) out.push("ellipsis");
		out.push(p);
	});
	return out;
}

/** Frame footer with the total count and coss Pagination, as in CrudPage. */
function PaginationFooter({
	total,
	page,
	totalPages,
	onPage,
}: {
	total: number;
	page: number;
	totalPages: number;
	onPage: (page: number) => void;
}) {
	const goTo = (p: number) => (e: React.MouseEvent) => {
		e.preventDefault();
		onPage(Math.min(Math.max(1, p), totalPages));
	};
	return (
		<FrameFooter className="flex flex-wrap items-center justify-between gap-3 px-3 py-2.5">
			<span className="text-[13px] text-muted-foreground tabular-nums">{total}</span>
			{totalPages > 1 && (
				<Pagination className="mx-0 w-auto justify-end">
					<PaginationContent>
						<PaginationItem>
							<PaginationLink
								href="#"
								aria-label="Previous page"
								onClick={goTo(page - 1)}
								className={page <= 1 ? "pointer-events-none opacity-50" : undefined}
							>
								<ChevronLeftIcon className="rtl:rotate-180" />
							</PaginationLink>
						</PaginationItem>
						{pageItems(page, totalPages).map((item, i) =>
							item === "ellipsis" ? (
								<PaginationItem key={`e${i}`}>
									<PaginationEllipsis />
								</PaginationItem>
							) : (
								<PaginationItem key={item}>
									<PaginationLink
										href="#"
										isActive={item === page}
										onClick={goTo(item)}
										className="tabular-nums"
									>
										{item}
									</PaginationLink>
								</PaginationItem>
							),
						)}
						<PaginationItem>
							<PaginationLink
								href="#"
								aria-label="Next page"
								onClick={goTo(page + 1)}
								className={page >= totalPages ? "pointer-events-none opacity-50" : undefined}
							>
								<ChevronRightIcon className="rtl:rotate-180" />
							</PaginationLink>
						</PaginationItem>
					</PaginationContent>
				</Pagination>
			)}
		</FrameFooter>
	);
}

/* ---------- Audit Log ---------- */

function ActionPill({ children }: { children: ReactNode }) {
	return (
		<CossBadge variant="secondary" className="rounded-full">
			{children}
		</CossBadge>
	);
}

export function AuditLogPage() {
	const { t } = useLocale();
	const [rows, setRows] = useState<AuditLogEntry[]>([]);
	const [state, setState] = useState<"loading" | "error" | "ready">("loading");
	const [filter, setFilter] = useState("");
	const [page, setPage] = useState(1);
	const load = useCallback(async () => {
		setState("loading");
		try {
			setRows(await auditRes.list());
			setState("ready");
		} catch {
			setState("error");
		}
	}, []);
	useEffect(() => {
		load();
	}, [load]);
	const filtered = useMemo(() => {
		const q = filter.trim().toLowerCase();
		if (!q) return rows;
		return rows.filter((r) =>
			`${r.user_name ?? ""} ${r.action} ${r.resource} ${r.user_id}`.toLowerCase().includes(q),
		);
	}, [rows, filter]);
	/* Client-side pagination, identical in pattern to CrudPage: the page
	   resets when the filter changes and is clamped when the filtered
	   set shrinks below the current page. */
	const totalPages = Math.max(1, Math.ceil(filtered.length / CRUD_PAGE_SIZE));
	useEffect(() => {
		setPage(1);
	}, [filter]);
	useEffect(() => {
		if (page > totalPages) setPage(totalPages);
	}, [page, totalPages]);
	const paged = filtered.slice((page - 1) * CRUD_PAGE_SIZE, page * CRUD_PAGE_SIZE);
	return (
		<div className="ppm-page">
			<PageHeader
				title={t("auditLog")}
				description={t("descAuditLog")}
				icon={<IconHistory size={20} />}
				actions={
					<Input
						className="max-w-[270px]"
						type="search"
						placeholder={t("filter")}
						value={filter}
						onChange={(e) => setFilter(e.target.value)}
					/>
				}
			/>
			<div className="ppm-page-body">
				{state === "loading" ? (
					<Spinner />
				) : state === "error" ? (
					<ErrorState onRetry={load} />
				) : filtered.length === 0 ? (
					<EmptyState description={t("emptyHint")} />
				) : (
					<Frame className="w-full">
						<Table variant="card">
							<TableHeader>
								<TableRow>
									<TableHead>{t("user")}</TableHead>
									<TableHead>{t("action")}</TableHead>
									<TableHead>{t("object")}</TableHead>
									<TableHead>{t("time")}</TableHead>
								</TableRow>
							</TableHeader>
							<TableBody>
								{paged.map((r) => (
									<TableRow key={r.id}>
										<TableCell className="leading-normal whitespace-normal">
											<div className="font-medium">{r.user_name ?? `#${r.user_id}`}</div>
											{r.user_name && (
												<div className="mt-[3px] text-[12px] text-muted-foreground tabular-nums">#{r.user_id}</div>
											)}
										</TableCell>
										<TableCell className="leading-normal whitespace-normal">
											<ActionPill>
												<span dir="ltr">{r.action}</span>
											</ActionPill>
										</TableCell>
										<TableCell className="leading-normal whitespace-normal">
											<div className="font-medium" dir="ltr">
												{r.resource}
											</div>
											{r.resource_id != null && (
												<div className="mt-[3px] text-[12px] text-muted-foreground tabular-nums" dir="ltr">
													#{r.resource_id}
												</div>
											)}
										</TableCell>
										<TableCell className="leading-normal whitespace-normal">
											<span className="text-muted-foreground tabular-nums" dir="ltr">
												{new Date(r.created_at * 1000).toLocaleString()}
											</span>
										</TableCell>
									</TableRow>
								))}
							</TableBody>
						</Table>
						<PaginationFooter
							total={filtered.length}
							page={page}
							totalPages={totalPages}
							onPage={setPage}
						/>
					</Frame>
				)}
			</div>
		</div>
	);
}

/* ---------- Logs ---------- */

/**
 * One access-log line. Backend lines are space-separated key=value pairs
 * (`ts= host= ip= method= uri= status= tls=`): keys and the timestamp are
 * muted, the HTTP status is colored by its class (2xx/3xx success,
 * 4xx warning, 5xx destructive). Lines that do not match the format are
 * rendered verbatim.
 */
function LogLine({ line }: { line: string }) {
	const pairs = line
		.trim()
		.split(/\s+/)
		.map((part) => {
			const i = part.indexOf("=");
			return i > 0 ? ([part.slice(0, i), part.slice(i + 1)] as const) : null;
		});
	if (pairs.some((p) => p === null) || !pairs.some((p) => p?.[0] === "ts")) {
		return <div className="whitespace-pre-wrap break-all">{line}</div>;
	}
	return (
		<div className="whitespace-pre-wrap break-all">
			{(pairs as (readonly [string, string])[]).map(([key, value], idx) => {
				let valueClass = "";
				if (key === "ts") valueClass = "opacity-60 tabular-nums";
				if (key === "status") {
					const n = Number(value);
					valueClass = n >= 500 ? "text-destructive" : n >= 400 ? "text-warning" : n >= 200 ? "text-success" : "";
				}
				return (
					<span key={idx}>
						<span className="opacity-55">{key}=</span>
						<span className={valueClass}>{value}</span>{" "}
					</span>
				);
			})}
		</div>
	);
}

/* ---------- Request log monitor ---------- */

const REQUEST_LOG_PAGE_SIZE = 20;

type BadgeVariant = NonNullable<BadgeProps["variant"]>;

function statusVariant(status: number): BadgeVariant {
	if (status >= 500) return "error";
	if (status >= 400) return "warning";
	if (status >= 300) return "info";
	if (status >= 200) return "success";
	return "secondary";
}

function methodVariant(method: string): BadgeVariant {
	switch (method.toUpperCase()) {
		case "POST":
			return "info";
		case "PUT":
		case "PATCH":
			return "warning";
		case "DELETE":
			return "error";
		default:
			return "secondary";
	}
}

/**
 * Rounded pill for method/status. The coss "error" badge pairs its tinted
 * background with --destructive-foreground (white, meant for solid
 * destructive surfaces), which is unreadable on the tint — override the
 * text color with the palette's destructive-text token (red-700 light /
 * red-400 dark), the same fix the form FieldError uses.
 */
function TonePill({ variant, children }: { variant: BadgeVariant; children: ReactNode }) {
	return (
		<CossBadge
			variant={variant}
			className={`rounded-full ${variant === "error" ? "text-destructive-text" : ""}`}
		>
			{children}
		</CossBadge>
	);
}

function formatBytes(n: number): string {
	if (!Number.isFinite(n) || n < 0) return "0 B";
	if (n < 1024) return `${n} B`;
	if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
	return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

function StatChip({
	label,
	value,
	tone,
	icon,
}: {
	label: string;
	value: ReactNode;
	tone?: string;
	icon?: ReactNode;
}) {
	return (
		<div className="min-w-[96px] rounded-lg border border-border bg-card px-3 py-2">
			<div className="flex items-center gap-1.5 text-[11.5px] text-muted-foreground">
				{icon}
				{label}
			</div>
			<div className={`mt-0.5 text-[16px] font-semibold tabular-nums ${tone ?? ""}`} dir="ltr">
				{value}
			</div>
		</div>
	);
}

function RequestLogMonitor() {
	const { t } = useLocale();
	const [items, setItems] = useState<RequestLogEntry[]>([]);
	const [total, setTotal] = useState(0);
	const [stats, setStats] = useState<RequestLogStats | null>(null);
	const [state, setState] = useState<"loading" | "error" | "ready">("loading");
	const [live, setLive] = useState(false);
	const [expanded, setExpanded] = useState<number | null>(null);
	const [qInput, setQInput] = useState("");
	const [hostInput, setHostInput] = useState("");
	const [query, setQuery] = useState({ page: 1, q: "", host: "", status: "", method: "" });
	const queryRef = useRef(query);
	queryRef.current = query;

	/* Search and host filters are debounced; changing any filter returns
	   to the first page and collapses the expanded row. */
	useEffect(() => {
		const id = setTimeout(() => {
			setQuery((prev) =>
				prev.q === qInput.trim() && prev.host === hostInput.trim()
					? prev
					: { ...prev, page: 1, q: qInput.trim(), host: hostInput.trim() },
			);
		}, 300);
		return () => clearTimeout(id);
	}, [qInput, hostInput]);
	useEffect(() => {
		setExpanded(null);
	}, [query]);

	const load = useCallback(async (silent = false) => {
		if (!silent) setState("loading");
		try {
			const out = await api.getRequestLogs({ ...queryRef.current, page_size: REQUEST_LOG_PAGE_SIZE });
			setItems(out.items);
			setTotal(out.total);
			setState("ready");
		} catch {
			setItems((prev) => {
				if (prev.length === 0) setState("error");
				return prev;
			});
		}
		api.getRequestLogStats().then(setStats).catch(() => {});
	}, []);

	useEffect(() => {
		load();
	}, [query, load]);

	/* Live tail: poll every 3s while enabled; ticks are skipped while
	   the browser tab is hidden. */
	useEffect(() => {
		if (!live) return;
		const id = setInterval(() => {
			if (!document.hidden) load(true);
		}, 3000);
		return () => clearInterval(id);
	}, [live, load]);

	const totalPages = Math.max(1, Math.ceil(total / REQUEST_LOG_PAGE_SIZE));

	const headerRow = (
		<TableRow>
			<TableHead>{t("time")}</TableHead>
			<TableHead>{t("method")}</TableHead>
			<TableHead>{t("domains")}</TableHead>
			<TableHead>{t("path")}</TableHead>
			<TableHead>{t("status")}</TableHead>
			<TableHead>{t("latency")}</TableHead>
			<TableHead>
				<span className="font-mono text-[11px]" dir="ltr">
					size
				</span>
			</TableHead>
			<TableHead>{t("clientIp")}</TableHead>
			<TableHead>{t("upstream")}</TableHead>
		</TableRow>
	);

	return (
		<div>
			{stats && (
				<div className="mb-[18px] flex flex-wrap gap-3">
					<StatChip
						label={t("requestsToday")}
						value={stats.today}
						icon={<IconCalendar size={14} stroke={1.5} className="shrink-0 text-icon" />}
					/>
					<StatChip
						label={t("requestLogs")}
						value={stats.total}
						icon={<IconList size={14} stroke={1.5} className="shrink-0 text-icon" />}
					/>
					<StatChip
						label="2xx"
						value={stats.s2xx}
						tone="text-success"
						icon={<IconCheck size={14} stroke={1.5} className="shrink-0 text-success" />}
					/>
					<StatChip
						label="3xx"
						value={stats.s3xx}
						tone="text-info"
						icon={<IconArrowsExchange size={14} stroke={1.5} className="shrink-0 text-info" />}
					/>
					<StatChip
						label="4xx"
						value={stats.s4xx}
						tone="text-warning"
						icon={<IconAlertTriangle size={14} stroke={1.5} className="shrink-0 text-warning" />}
					/>
					<StatChip
						label="5xx"
						value={stats.s5xx}
						tone="text-destructive"
						icon={<IconFlame size={14} stroke={1.5} className="shrink-0 text-destructive" />}
					/>
					<StatChip
						label={t("avgLatency")}
						value={`${Math.round(stats.avg_latency_ms)} ms`}
						icon={<IconClock size={14} stroke={1.5} className="shrink-0 text-icon" />}
					/>
				</div>
			)}
			<div className="mb-[18px] flex flex-wrap items-center gap-3">
				<div className="relative w-full max-w-[270px]">
					<IconSearch
						size={16}
						className="pointer-events-none absolute start-3 top-1/2 z-10 -translate-y-1/2 text-muted-foreground"
					/>
					<Input
						className="ps-9"
						type="search"
						placeholder={t("search")}
						value={qInput}
						onChange={(e) => setQInput(e.target.value)}
					/>
				</div>
				<Input
					className="max-w-[180px] tabular-nums"
					dir="ltr"
					placeholder="example.com"
					value={hostInput}
					onChange={(e) => setHostInput(e.target.value)}
				/>
				<div className="w-[168px] shrink-0">
					<SelectField
						value={query.status}
					onChange={(v) => setQuery((prev) => ({ ...prev, page: 1, status: v }))}
					options={[
						{ value: "", label: t("allStatuses") },
						{ value: "2xx", label: "2xx" },
						{ value: "3xx", label: "3xx" },
						{ value: "4xx", label: "4xx" },
						{ value: "5xx", label: "5xx" },
						...["200", "201", "204", "301", "302", "304", "400", "401", "403", "404", "500", "502", "503"].map(
							(code) => ({ value: code, label: code }),
						),
					]}
					/>
				</div>
				<div className="w-[144px] shrink-0">
					<SelectField
						value={query.method}
						onChange={(v) => setQuery((prev) => ({ ...prev, page: 1, method: v }))}
						options={[
							{ value: "", label: t("method") },
							...["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map((m) => ({
								value: m,
								label: m,
							})),
						]}
					/>
				</div>
				<span className="ms-auto whitespace-nowrap">
					<Switch checked={live} onChange={setLive} label={t("live")} />
				</span>
			</div>
			<Frame className="w-full">
				{state === "loading" ? (
					<Table variant="card">
						<TableHeader>{headerRow}</TableHeader>
						<TableBody>
							{Array.from({ length: 6 }, (_, r) => (
								<TableRow key={r}>
									{["w-3/4", "w-1/3", "w-2/3", "w-full", "w-1/3", "w-1/2", "w-1/3", "w-2/3", "w-1/2"].map(
										(w, i) => (
											<TableCell key={i}>
												<Skeleton className={`h-4 ${w}`} />
											</TableCell>
										),
									)}
								</TableRow>
							))}
						</TableBody>
					</Table>
				) : state === "error" ? (
					<FramePanel className="p-0">
						<ErrorState onRetry={() => load()} />
					</FramePanel>
				) : items.length === 0 ? (
					<FramePanel className="p-0">
						<EmptyState text={t("noRequestLogs")} />
					</FramePanel>
				) : (
					<>
						<Table variant="card">
							<TableHeader>{headerRow}</TableHeader>
							<TableBody>
								{items.map((r) => (
									<Fragment key={r.id}>
										<TableRow className="cursor-pointer" onClick={() => setExpanded((cur) => (cur === r.id ? null : r.id))}>
											<TableCell className="leading-normal whitespace-nowrap">
												<span className="text-muted-foreground tabular-nums" dir="ltr">
													{new Date(r.created_at * 1000).toLocaleString()}
												</span>
											</TableCell>
											<TableCell className="leading-normal whitespace-nowrap">
												<TonePill variant={methodVariant(r.method)}>
													<span dir="ltr">{r.method}</span>
												</TonePill>
											</TableCell>
											<TableCell className="leading-normal whitespace-nowrap">
												<span dir="ltr">{r.host}</span>
											</TableCell>
											<TableCell className="max-w-[270px] leading-normal whitespace-nowrap">
												<span className="block truncate" dir="ltr">
													{r.path}
												</span>
											</TableCell>
											<TableCell className="leading-normal whitespace-nowrap">
												<TonePill variant={statusVariant(r.status)}>
													<span className="tabular-nums" dir="ltr">
														{r.status}
													</span>
												</TonePill>
											</TableCell>
											<TableCell className="leading-normal whitespace-nowrap">
												<span
													className={`tabular-nums ${r.latency_ms > 1000 ? "font-medium text-warning" : ""}`}
													dir="ltr"
												>
													{Math.round(r.latency_ms)} ms
												</span>
											</TableCell>
											<TableCell className="leading-normal whitespace-nowrap">
												<span className="tabular-nums" dir="ltr">
													{formatBytes(r.response_bytes)}
												</span>
											</TableCell>
											<TableCell className="leading-normal whitespace-nowrap">
												<span className="tabular-nums" dir="ltr">
													{r.client_ip}
												</span>
											</TableCell>
											<TableCell className="leading-normal whitespace-nowrap">
												<span dir="ltr">{r.upstream}</span>
											</TableCell>
										</TableRow>
										{expanded === r.id && (
											<TableRow>
												<TableCell colSpan={9} className="leading-normal whitespace-normal">
													<dl className="grid grid-cols-[repeat(auto-fill,minmax(210px,1fr))] gap-x-6 gap-y-2 py-1">
														{(
															[
																["id", `#${r.id}`],
																[t("time"), new Date(r.created_at * 1000).toLocaleString()],
																[t("method"), r.method],
																["host", r.host],
																[t("path"), r.path],
																[t("status"), String(r.status)],
																[t("latency"), `${Math.round(r.latency_ms)} ms`],
																["response_bytes", formatBytes(r.response_bytes)],
																[t("clientIp"), r.client_ip],
																[t("upstream"), r.upstream],
																["user_agent", r.user_agent],
															] as const
														).map(([label, value]) => (
															<div key={label} className="min-w-0">
																<dt className="font-mono text-[11px] text-muted-foreground" dir="ltr">
																	{label}
																</dt>
																<dd className="mt-0.5 text-[12.5px] break-all tabular-nums" dir="ltr">
																	{value}
																</dd>
															</div>
														))}
													</dl>
												</TableCell>
											</TableRow>
										)}
									</Fragment>
								))}
							</TableBody>
						</Table>
						<PaginationFooter
							total={total}
							page={query.page}
							totalPages={totalPages}
							onPage={(p) => setQuery((prev) => ({ ...prev, page: p }))}
						/>
					</>
				)}
			</Frame>
		</div>
	);
}

export function LogsPage() {
	const { t } = useLocale();
	const [tab, setTab] = useState<"requests" | "text">("requests");
	return (
		<div className="ppm-page">
			<PageHeader title={t("logs")} description={t("descLogs")} icon={<IconFileText size={20} />} />
			<div className="ppm-page-body">
				<div className="mb-[18px]">
					<Segmented
						value={tab}
						onChange={setTab}
						options={[
							{
								value: "requests",
								label: (
									<span className="flex items-center gap-2">
										<IconActivity size={18} stroke={1.5} className="shrink-0 text-icon" />
										{t("requestLogs")}
									</span>
								),
							},
							{
								value: "text",
								label: (
									<span className="flex items-center gap-2">
										<CfIcon name="product-logs" size={18} className="shrink-0 text-icon" />
										{t("textLogs")}
									</span>
								),
							},
						]}
					/>
				</div>
				{tab === "requests" ? <RequestLogMonitor /> : <TextLogsView />}
			</div>
		</div>
	);
}

function TextLogsView() {
	const { t } = useLocale();
	const [hosts, setHosts] = useState<ProxyHost[]>([]);
	const [source, setSource] = useState("global");
	const [lines, setLines] = useState<string[]>([]);
	const [state, setState] = useState<"loading" | "error" | "ready">("loading");
	const [query, setQuery] = useState("");
	const [auto, setAuto] = useState(false);

	useEffect(() => {
		proxyRes.list().then(setHosts).catch(() => {});
	}, []);

	const load = useCallback(async () => {
		try {
			const out =
				source === "global" ? await api.logs("global") : await api.proxyHostLogs(Number(source));
			setLines(Array.isArray(out) ? out : (out.lines ?? []));
			setState("ready");
		} catch {
			// Backend may not expose log endpoints yet: show empty state, client stays ready.
			setLines([]);
			setState("ready");
		}
	}, [source]);

	useEffect(() => {
		setState("loading");
		load();
	}, [load]);

	useEffect(() => {
		if (!auto) return;
		const id = setInterval(load, 3000);
		return () => clearInterval(id);
	}, [auto, load]);

	const shown = useMemo(() => {
		const q = query.trim().toLowerCase();
		return q ? lines.filter((l) => l.toLowerCase().includes(q)) : lines;
	}, [lines, query]);

	return (
		<>
			{/* coss Frame composition: toolbar zone on the frame's muted
			    header band, the code view inside the framed panel. */}
			<Frame>
					<FrameHeader className="flex-row flex-wrap items-center gap-[9px] py-3">
						<SelectField
							className="min-w-[180px]"
							value={source}
							onChange={setSource}
							options={[
								{ value: "global", label: t("globalLog") },
								...hosts.map((h) => ({ value: String(h.id), label: h.domain_names[0] ?? `#${h.id}` })),
							]}
						/>
						<Input
							className="min-w-[180px]"
							type="search"
							placeholder={t("search")}
							value={query}
							onChange={(e) => setQuery(e.target.value)}
						/>
						<span className="whitespace-nowrap">
							<Switch checked={auto} onChange={setAuto} label={t("autoRefresh")} />
						</span>
					</FrameHeader>
					<FramePanel className="overflow-hidden p-0">
						{state === "loading" ? (
							<Spinner />
						) : shown.length === 0 ? (
							<EmptyState text={t("noLogs")} />
						) : (
							<div
								className="max-h-[540px] overflow-auto bg-code p-[18px] font-mono text-[12.5px] leading-[1.8] text-code-foreground"
								dir="ltr"
							>
								{shown.map((line, i) => (
									<LogLine key={i} line={line} />
								))}
							</div>
						)}
					</FramePanel>
			</Frame>
		</>
	);
}

/* ---------- Settings ---------- */

/** coss settings row: title + muted description at the start, control at the end. */
function SettingRow({ title, desc, children }: { title: ReactNode; desc?: string; children: ReactNode }) {
	return (
		<div className="flex items-center justify-between gap-[18px] py-[12px]">
			<div className="min-w-0">
				<div className="text-[13.5px] font-medium">{title}</div>
				{desc && <div className="mt-[3px] text-[12px] leading-[1.5] text-muted-foreground">{desc}</div>}
			</div>
			<div className="shrink-0">{children}</div>
		</div>
	);
}

/* ---------- Panel domain ---------- */

const PANEL_DOMAIN_STATUS = {
	unset: { variant: "secondary", label: "panelDomainUnset" },
	pending: { variant: "warning", label: "panelDomainPending" },
	active: { variant: "success", label: "panelDomainActive" },
	failed: { variant: "error", label: "panelDomainFailed" },
} as const;

const DOMAIN_SHAPE = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/;

/**
 * Dedicated panel domain: the backend creates a proxy host for the domain,
 * issues a Let's Encrypt certificate via ACME and forces SSL. While the
 * status is "pending" this section polls every 5s so the admin watches the
 * certificate arrive; polling stops on active/failed.
 */
function PanelDomainSection() {
	const { t, lang } = useLocale();
	const toast = useToast();
	const [pd, setPd] = useState<PanelDomain | null>(null);
	const [loadState, setLoadState] = useState<"loading" | "error" | "ready">("loading");
	const [domain, setDomain] = useState("");
	const [fieldError, setFieldError] = useState("");
	const [formError, setFormError] = useState("");
	const [saving, setSaving] = useState(false);
	const [confirmRemove, setConfirmRemove] = useState(false);

	const load = useCallback(async (opts: { silent?: boolean; prefill?: boolean } = {}) => {
		if (!opts.silent) setLoadState("loading");
		try {
			const out = await api.getPanelDomain();
			setPd(out);
			setLoadState("ready");
			if (opts.prefill) setDomain(out.domain ?? "");
		} catch {
			if (!opts.silent) setLoadState("error");
		}
	}, []);
	useEffect(() => {
		load({ prefill: true });
	}, [load]);
	useEffect(() => {
		if (pd?.status !== "pending") return;
		const id = setInterval(() => load({ silent: true }), 5000);
		return () => clearInterval(id);
	}, [pd?.status, load]);

	const save = async () => {
		const value = domain.trim().toLowerCase();
		setFieldError("");
		setFormError("");
		if (!value) {
			setFieldError(t("validationRequired"));
			return;
		}
		if (!DOMAIN_SHAPE.test(value)) {
			setFormError("invalid_domain");
			return;
		}
		setSaving(true);
		try {
			const out = await api.setPanelDomain(value);
			setPd(out);
			setDomain(out.domain ?? value);
			toast.push("success", t("saved"));
		} catch (err) {
			const code = err instanceof ApiError ? err.message : "";
			setFormError(code === "invalid_domain" || code === "domain_in_use" ? code : t("serverError"));
		}
		setSaving(false);
	};

	const remove = async () => {
		setConfirmRemove(false);
		setFormError("");
		try {
			await api.removePanelDomain();
			setDomain("");
			toast.push("success", t("saved"));
			await load({ silent: true, prefill: true });
		} catch {
			setFormError(t("serverError"));
		}
	};

	const meta = pd ? PANEL_DOMAIN_STATUS[pd.status] : null;
	const expiry =
		pd?.status === "active" && pd.expires_at
			? new Intl.DateTimeFormat(localeMeta(lang)?.intl ?? "en-US", { dateStyle: "medium" }).format(
					new Date(pd.expires_at * 1000),
				)
			: null;

	return (
		<Frame>
			<FrameHeader className="flex-row flex-wrap items-center justify-between gap-3">
				<div>
					<FrameTitle className="flex items-center gap-2">
						<CfIcon name="globe-pin" size={18} className="shrink-0 text-icon" />
						{t("panelDomain")}
					</FrameTitle>
					<FrameDescription>{t("panelDomainDesc")}</FrameDescription>
				</div>
				{meta && (
					<CossBadge variant={meta.variant} className="rounded-full">
						<span aria-hidden="true" className="size-1.5 shrink-0 rounded-full bg-current" />
						{t(meta.label)}
					</CossBadge>
				)}
			</FrameHeader>
			<FramePanel>
				{loadState === "loading" ? (
					<Spinner />
				) : loadState === "error" ? (
					<ErrorState onRetry={() => load({ prefill: true })} />
				) : (
					<>
						{formError && <Alert>{formError}</Alert>}
						<div className="divide-y divide-border">
							{pd?.domain && (
								<SettingRow
									title={
										<span className="flex items-center gap-2">
											<CfIcon name="globe-pin" size={16} className="shrink-0 text-icon" />
											{t("domains")}
										</span>
									}
									desc={expiry ? `${t("expires")}: ${expiry}` : undefined}
								>
									<span dir="ltr" className="font-mono text-[13px]">
										{pd.domain}
									</span>
								</SettingRow>
							)}
							{pd?.status === "failed" && pd.error && (
								<div className="py-[12px] text-[12.5px] leading-[1.5] text-destructive-foreground">
									{pd.error}
								</div>
							)}
							<div className="py-[12px]">
								<FieldLabel htmlFor="panel-domain-input">{t("panelDomain")}</FieldLabel>
								<div className="flex items-center gap-2">
									<Input
										id="panel-domain-input"
										className="flex-1 tabular-nums"
										dir="ltr"
										inputMode="url"
										placeholder="ppm.example.com"
										value={domain}
										invalid={Boolean(fieldError)}
										onChange={(e) => setDomain(e.target.value)}
									/>
									<Button variant="primary" loading={saving} disabled={saving} onClick={save}>
										{t("panelDomainSave")}
									</Button>
								</div>
								{fieldError && <FieldError>{fieldError}</FieldError>}
							</div>
							{pd && pd.status !== "unset" && (
								<SettingRow
									title={
										<span className="flex items-center gap-2">
											<IconTrash size={16} stroke={1.5} className="shrink-0 text-destructive" />
											{t("panelDomainRemove")}
										</span>
									}
								>
									<Button variant="outline-danger" size="sm" onClick={() => setConfirmRemove(true)}>
										{t("panelDomainRemove")}
									</Button>
								</SettingRow>
							)}
						</div>
					</>
				)}
			</FramePanel>
			{confirmRemove && (
				<ConfirmDialog
					open
					onCancel={() => setConfirmRemove(false)}
					onConfirm={remove}
					title={t("panelDomainRemove")}
					body={t("panelDomainRemoveConfirm")}
					confirmLabel={t("panelDomainRemove")}
					cancelLabel={t("cancel")}
				/>
			)}
		</Frame>
	);
}

export function SettingsPage() {
	const { t, lang, setLang } = useLocale();
	const toast = useToast();
	/* UI sounds are a local browser preference (localStorage), NOT a
	   server setting: this state never enters the settings payload. */
	const [sfxOn, setSfxOn] = useState<boolean>(() => sfx.enabled());
	const toggleSfx = (on: boolean) => {
		sfx.setEnabled(on);
		setSfxOn(on);
		if (on) sfx.play("success");
	};
	const [data, setData] = useState<SettingsData>({});
	const [state, setState] = useState<"loading" | "error" | "ready">("loading");
	const [serverError, setServerError] = useState("");
	const [submitting, setSubmitting] = useState(false);
	const load = useCallback(async () => {
		setState("loading");
		try {
			setData(await api.settings());
			setState("ready");
		} catch {
			setState("error");
		}
	}, []);
	useEffect(() => {
		load();
	}, [load]);
	const submit = async (e: React.FormEvent) => {
		e.preventDefault();
		setSubmitting(true);
		setServerError("");
		try {
			await api.updateSettings(data);
			toast.push("success", t("saved"));
		} catch {
			setServerError(t("serverError"));
		}
		setSubmitting(false);
	};
	if (state === "loading")
		return (
			<div className="ppm-page">
				<PageHeader title={t("settings")} description={t("descSettings")} icon={<IconSettings size={20} />} />
				<div className="ppm-page-body">
					<Spinner />
				</div>
			</div>
		);
	if (state === "error")
		return (
			<div className="ppm-page">
				<PageHeader title={t("settings")} description={t("descSettings")} icon={<IconSettings size={20} />} />
				<div className="ppm-page-body">
					<ErrorState onRetry={load} />
				</div>
			</div>
		);
	return (
		<div className="ppm-page">
			<PageHeader title={t("settings")} description={t("descSettings")} icon={<IconSettings size={20} />} />
			<div className="ppm-page-body">
				{/* coss framed settings: full-width 2-column grid, one Frame
				    per group (header + settings rows), save in the security
				    frame footer. The form is display:contents so its two
				    Frames stay direct grid items while the submit flow
				    remains a single form with a single save button. */}
				<div className="grid w-full grid-cols-1 items-start gap-[18px] xl:grid-cols-2">
					<form onSubmit={submit} className="contents">
						<Frame>
							<FrameHeader>
								<FrameTitle className="flex items-center gap-2">
									<IconSettings size={18} stroke={1.5} className="shrink-0 text-icon" />
									{t("generalGroup")}
								</FrameTitle>
							</FrameHeader>
							<FramePanel>
								{serverError && <Alert>{serverError}</Alert>}
								<div className="divide-y divide-border">
									<SettingRow
										title={
											<span className="flex items-center gap-2">
												<IconRoute size={16} stroke={1.5} className="shrink-0 text-icon" />
												{t("defaultHost")}
											</span>
										}
										desc={t("defaultHostDesc")}
									>
										<SelectField
											className="w-[180px]"
											value={data.default_host ?? "404"}
											onChange={(v) => setData((p) => ({ ...p, default_host: v }))}
											options={[
												{ value: "404", label: "404" },
												{ value: "redirect", label: "redirect" },
												{ value: "custom", label: "custom" },
											]}
										/>
									</SettingRow>
									{data.default_host === "redirect" && (
										<SettingRow
											title={
												<span className="flex items-center gap-2">
													<IconWorldWww size={16} stroke={1.5} className="shrink-0 text-icon" />
													{t("forwardDomain")}
												</span>
											}
										>
											<Input
												className="w-[270px] tabular-nums"
												dir="ltr"
												value={data.default_redirect_url ?? ""}
												onChange={(e) => setData((p) => ({ ...p, default_redirect_url: e.target.value }))}
											/>
										</SettingRow>
									)}
									{data.default_host === "custom" && (
										<div className="py-[12px]">
											<div className="text-[13.5px] font-medium">{t("advancedConfig")}</div>
											<div className="mt-[9px]">
												<Textarea
													rows={4}
													dir="ltr"
													value={data.default_custom_html ?? ""}
													onChange={(e) => setData((p) => ({ ...p, default_custom_html: e.target.value }))}
												/>
											</div>
										</div>
									)}
									<SettingRow
										title={
											<span className="flex items-center gap-2">
												<IconLanguage size={16} stroke={1.5} className="shrink-0 text-icon" />
												{t("language")}
											</span>
										}
										desc={t("languageDesc")}
									>
										<SelectField
											className="w-[180px]"
											value={lang}
											onChange={(v) => setLang(v as Lang)}
											options={LOCALES.map((l) => ({ value: l.code, label: l.nativeName }))}
										/>
									</SettingRow>
									<SettingRow
										title={
											<span className="flex items-center gap-2">
												<IconActivity size={16} stroke={1.5} className="shrink-0 text-icon" />
												{t("requestLogRetention")}
											</span>
										}
										desc={t("requestLogRetentionDesc")}
									>
										<Input
											className="w-[120px] tabular-nums"
											dir="ltr"
											type="number"
											min={0}
											value={data.request_log_retention_days ?? 30}
											onChange={(e) =>
												setData((p) => ({ ...p, request_log_retention_days: Math.max(0, Number(e.target.value) || 0) }))
											}
										/>
									</SettingRow>
									<SettingRow
										title={
											<span className="flex items-center gap-2">
												<IconHistory size={16} stroke={1.5} className="shrink-0 text-icon" />
												{t("auditLogRetention")}
											</span>
										}
										desc={t("auditLogRetentionDesc")}
									>
										<Input
											className="w-[120px] tabular-nums"
											dir="ltr"
											type="number"
											min={0}
											value={data.audit_log_retention_days ?? 0}
											onChange={(e) =>
												setData((p) => ({ ...p, audit_log_retention_days: Math.max(0, Number(e.target.value) || 0) }))
											}
										/>
									</SettingRow>
								</div>
							</FramePanel>
						</Frame>
						<Frame>
							<FrameHeader>
								<FrameTitle className="flex items-center gap-2">
									<IconShieldLock size={18} stroke={1.5} className="shrink-0 text-icon" />
									{t("settingsSecurity")}
								</FrameTitle>
							</FrameHeader>
							<FramePanel>
								<div className="divide-y divide-border">
									<SettingRow
										title={
											<span className="flex items-center gap-2">
												<IconLock size={16} stroke={1.5} className="shrink-0 text-icon" />
												{t("forceSslAdmin")}
											</span>
										}
										desc={t("forceSslAdminDesc")}
									>
										<Switch
											checked={Boolean(data.force_ssl_admin)}
											onChange={(c) => setData((p) => ({ ...p, force_ssl_admin: c }))}
										/>
									</SettingRow>
									<SettingRow
										title={
											<span className="flex items-center gap-2">
												<IconNetwork size={16} stroke={1.5} className="shrink-0 text-icon" />
												{t("allowPrivateUpstreams")}
											</span>
										}
										desc={t("allowPrivateUpstreamsDesc")}
									>
										<Switch
											checked={Boolean(data.allow_private_upstreams)}
											onChange={(c) => setData((p) => ({ ...p, allow_private_upstreams: c }))}
										/>
									</SettingRow>
									<SettingRow
										title={
											<span className="flex items-center gap-2">
												<IconClock size={16} stroke={1.5} className="shrink-0 text-icon" />
												{t("sessionTimeout")}
											</span>
										}
										desc={t("sessionTimeoutDesc")}
									>
										<Input
											className="w-[120px] tabular-nums"
											dir="ltr"
											type="number"
											min={3}
											value={data.session_timeout_minutes ?? ""}
											onChange={(e) => setData((p) => ({ ...p, session_timeout_minutes: Number(e.target.value) }))}
										/>
									</SettingRow>
								</div>
							</FramePanel>
							<FrameFooter className="flex justify-end">
								<Button type="submit" variant="primary" loading={submitting} disabled={submitting}>
									{submitting ? t("loading") : t("save")}
								</Button>
							</FrameFooter>
						</Frame>
					</form>
					{/* Local preferences: kept outside the server-backed form
					    above — this frame never submits to /api/settings. */}
					<Frame>
						<FramePanel>
							<SettingRow
								title={
									<span className="flex items-center gap-2">
										<IconVolume size={18} stroke={1.5} className="shrink-0 text-icon" />
										{t("soundEffects")}
									</span>
								}
							>
								<Switch checked={sfxOn} onChange={toggleSfx} />
							</SettingRow>
						</FramePanel>
					</Frame>
					<PanelDomainSection />
				</div>
			</div>
		</div>
	);
}
