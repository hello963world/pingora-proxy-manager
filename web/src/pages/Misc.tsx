import {
	IconActivity,
	IconBan,
	IconAlertTriangle,
	IconArrowsExchange,
	IconCalendar,
	IconCheck,
	IconClock,
	IconCopy,
	IconDice,
	IconEyeOff,
	IconFileText,
	IconFingerprint,
	IconFlame,
	IconGauge,
	IconHistory,
	IconLanguage,
	IconList,
	IconKey,
	IconMail,
	IconLock,
	IconNetwork,
	IconPlus,
	IconRefresh,
	IconRobot,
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
import { Link } from "react-router-dom";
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
import { ApiError, api, resource, type BotStatus, type DdosStatus, type StepUpStatus } from "../api/client";
import type {
	AuditLogEntry,
	PanelDomain,
	ProxyHost,
	RequestLogEntry,
	RequestLogStats,
	SettingsData,
	User,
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
import { getSoundVolume, playSound, setSoundVolume } from "../lib/sound";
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
	const { t } = useLocale();
	const goTo = (p: number) => (e: React.MouseEvent) => {
		e.preventDefault();
		onPage(Math.min(Math.max(1, p), totalPages));
	};
	return (
		<FrameFooter className="flex flex-col items-center gap-3 px-3 py-2.5 sm:flex-row sm:flex-wrap sm:justify-between">
			<span className="text-[13px] text-muted-foreground tabular-nums">{total}</span>
			{totalPages > 1 && (
				<Pagination className="mx-0 w-auto justify-end">
					<PaginationContent>
						<PaginationItem>
							<PaginationLink
								href="#"
								aria-label={t("previousPage")}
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
								aria-label={t("nextPage")}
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
						className="w-full sm:max-w-[270px]"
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
										<TableCell data-label={t("user")} className="min-w-0 leading-normal whitespace-normal">
											<div className="break-words font-medium">{r.user_name ?? `#${r.user_id}`}</div>
											{r.user_name && (
												<div className="mt-[3px] text-[12px] text-muted-foreground tabular-nums">#{r.user_id}</div>
											)}
										</TableCell>
										<TableCell data-label={t("action")} className="min-w-0 leading-normal whitespace-normal">
											<ActionPill>
												<span dir="ltr" className="break-all">{r.action}</span>
											</ActionPill>
										</TableCell>
										<TableCell data-label={t("object")} className="min-w-0 leading-normal whitespace-normal">
											<div className="break-all font-medium" dir="ltr">
												{r.resource}
											</div>
											{r.resource_id != null && (
												<div className="mt-[3px] text-[12px] text-muted-foreground tabular-nums" dir="ltr">
													#{r.resource_id}
												</div>
											)}
										</TableCell>
										<TableCell data-label={t("time")} className="min-w-0 leading-normal whitespace-normal">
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
		<div className="h-full min-w-0 rounded-lg border border-border bg-card px-3 py-2 sm:min-w-[96px]">
			<div className="flex items-start gap-1.5 text-[11.5px] leading-[1.4] text-muted-foreground">
				{icon}
				<span className="min-w-0 break-words">{label}</span>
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
				<div className="mb-[18px] grid grid-cols-2 items-stretch gap-3 [&>*:last-child]:col-span-2 sm:flex sm:flex-wrap [&>*:last-child]:sm:col-span-1">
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
			<div className="mb-[18px] grid grid-cols-2 items-center gap-3 sm:flex sm:flex-wrap">
				<div className="relative col-span-2 w-full sm:w-[270px]">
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
					className="col-span-2 w-full tabular-nums sm:w-auto sm:max-w-[180px]"
					dir="ltr"
					placeholder="example.com"
					value={hostInput}
					onChange={(e) => setHostInput(e.target.value)}
				/>
				<div className="w-full min-w-0 sm:w-[168px] sm:shrink-0">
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
				<div className="w-full min-w-0 sm:w-[144px] sm:shrink-0">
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
				<span className="col-span-2 flex min-h-9 items-center sm:ms-auto sm:w-auto">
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
											<TableCell key={i} data-label={[t("time"), t("method"), t("domains"), t("path"), t("status"), t("latency"), "size", t("clientIp"), t("upstream")][i]}>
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
											<TableCell data-label={t("time")} className="min-w-0 leading-normal whitespace-nowrap">
												<span className="text-muted-foreground tabular-nums" dir="ltr">
													{new Date(r.created_at * 1000).toLocaleString()}
												</span>
											</TableCell>
											<TableCell data-label={t("method")} className="min-w-0 leading-normal whitespace-nowrap">
												<TonePill variant={methodVariant(r.method)}>
													<span dir="ltr">{r.method}</span>
												</TonePill>
											</TableCell>
											<TableCell data-label={t("domains")} className="min-w-0 leading-normal whitespace-nowrap">
												<span dir="ltr" className="break-all">{r.host}</span>
											</TableCell>
											<TableCell data-label={t("path")} className="min-w-0 leading-normal whitespace-nowrap md:max-w-[270px]">
												<span className="block break-all md:truncate" dir="ltr" title={r.path}>
													{r.path}
												</span>
											</TableCell>
											<TableCell data-label={t("status")} className="min-w-0 leading-normal whitespace-nowrap">
												<TonePill variant={statusVariant(r.status)}>
													<span className="tabular-nums" dir="ltr">
														{r.status}
													</span>
												</TonePill>
											</TableCell>
											<TableCell data-label={t("latency")} className="min-w-0 leading-normal whitespace-nowrap">
												<span
													className={`tabular-nums ${r.latency_ms > 1000 ? "font-medium text-warning" : ""}`}
													dir="ltr"
												>
													{Math.round(r.latency_ms)} ms
												</span>
											</TableCell>
											<TableCell data-label="size" className="min-w-0 leading-normal whitespace-nowrap">
												<span className="tabular-nums" dir="ltr">
													{formatBytes(r.response_bytes)}
												</span>
											</TableCell>
											<TableCell data-label={t("clientIp")} className="min-w-0 leading-normal whitespace-nowrap">
												<span className="tabular-nums" dir="ltr">
													{r.client_ip}
												</span>
											</TableCell>
											<TableCell data-label={t("upstream")} className="min-w-0 leading-normal whitespace-nowrap">
												<span dir="ltr" className="break-all">{r.upstream}</span>
											</TableCell>
										</TableRow>
										{expanded === r.id && (
											<TableRow>
												<TableCell colSpan={9} className="leading-normal whitespace-normal">
													<dl className="grid grid-cols-1 gap-x-6 gap-y-2 py-1 min-[560px]:grid-cols-[repeat(auto-fill,minmax(210px,1fr))]">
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
	const toast = useToast();
	const [tab, setTab] = useState<"requests" | "text">("requests");
	const [confirmClear, setConfirmClear] = useState(false);
	const [clearing, setClearing] = useState(false);
	const clearLogs = async () => {
		setClearing(true);
		try {
			await api.clearLogs("all");
			toast.push("success", t("logsCleared"));
			window.dispatchEvent(new Event("ppm:logs-cleared"));
		} catch {
			toast.push("error", t("serverError"));
		}
		setClearing(false);
		setConfirmClear(false);
	};
	return (
		<div className="ppm-page">
			<PageHeader title={t("logs")} description={t("descLogs")} icon={<IconFileText size={20} />} />
			<div className="ppm-page-body">
				<div className="mb-[18px] flex flex-col gap-3 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between">
					<div className="max-md:w-full max-md:[&_[data-slot=segmented-control]]:w-full max-md:[&_[data-slot=segmented-control-item]]:min-h-9 max-md:[&_[data-slot=segmented-control-item]]:min-w-0 max-md:[&_[data-slot=segmented-control-item]]:shrink max-md:[&_[data-slot=segmented-control-item]]:flex-1 max-md:[&_[data-slot=segmented-control-item]]:px-1 max-md:[&_[data-slot=segmented-control-item]]:text-center max-md:[&_[data-slot=segmented-control-item]]:leading-[1.3] max-md:[&_[data-slot=segmented-control-item]]:whitespace-normal">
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
					<Button type="button" variant="ghost-danger" className="max-md:min-h-9 max-sm:w-full" loading={clearing} onClick={() => setConfirmClear(true)}>
						<IconTrash size={16} stroke={1.5} />
						{t("clearLogs")}
					</Button>
				</div>
				{tab === "requests" ? <RequestLogMonitor /> : <TextLogsView />}
				{confirmClear && (
					<ConfirmDialog
						open
						onCancel={() => setConfirmClear(false)}
						onConfirm={() => void clearLogs()}
						title={t("clearLogs")}
						body={t("clearLogsConfirm")}
						confirmLabel={t("clearLogs")}
						cancelLabel={t("cancel")}
					/>
				)}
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
							className="w-full min-w-0 sm:w-auto sm:min-w-[180px]"
							value={source}
							onChange={setSource}
							options={[
								{ value: "global", label: t("globalLog") },
								...hosts.map((h) => ({ value: String(h.id), label: h.domain_names[0] ?? `#${h.id}` })),
							]}
						/>
						<Input
							className="w-full min-w-0 sm:w-auto sm:min-w-[180px]"
							type="search"
							placeholder={t("search")}
							value={query}
							onChange={(e) => setQuery(e.target.value)}
						/>
						<span className="flex min-h-9 items-center">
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
								className="max-h-[540px] overflow-auto bg-code p-3 sm:p-[18px] font-mono text-[12.5px] leading-[1.8] text-code-foreground"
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
		<div className="flex flex-col gap-[9px] py-[12px] sm:flex-row sm:items-center sm:justify-between sm:gap-[18px]">
			<div className="w-full min-w-0 sm:w-auto">
				<div className="break-words text-[13.5px] font-medium [&_span]:min-w-0">{title}</div>
				{desc && <div className="mt-[3px] text-[12px] leading-[1.5] text-muted-foreground">{desc}</div>}
			</div>
			<div className="w-full min-w-0 sm:w-auto sm:shrink-0 max-md:[&_[data-slot=segmented-control]]:w-full max-md:[&_[data-slot=segmented-control-item]]:min-h-9 max-md:[&_[data-slot=segmented-control-item]]:min-w-0 max-md:[&_[data-slot=segmented-control-item]]:shrink max-md:[&_[data-slot=segmented-control-item]]:flex-1 max-md:[&_[data-slot=segmented-control-item]]:px-1 max-md:[&_[data-slot=segmented-control-item]]:text-center max-md:[&_[data-slot=segmented-control-item]]:leading-[1.3] max-md:[&_[data-slot=segmented-control-item]]:whitespace-normal">{children}</div>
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
									<span dir="ltr" className="break-all font-mono text-[13px]">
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
								<div className="flex flex-col gap-2 sm:flex-row sm:items-center">
									<Input
										id="panel-domain-input"
										className="w-full min-w-0 flex-1 tabular-nums"
										dir="ltr"
										inputMode="url"
										placeholder="ppm.example.com"
										value={domain}
										invalid={Boolean(fieldError)}
										onChange={(e) => setDomain(e.target.value)}
									/>
									<Button variant="primary" className="max-md:min-h-9 max-sm:w-full" loading={saving} disabled={saving} onClick={save}>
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
									<Button variant="outline-danger" size="sm" className="max-md:min-h-9 max-sm:w-full" onClick={() => setConfirmRemove(true)}>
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


/* ---------- DDoS protection settings ---------- */

const DDOS_DEFAULTS = {
	ddos_enabled: true,
	ddos_rate_per_ip_per_minute: 600,
	ddos_burst_per_ip: 120,
	ddos_rate_per_host_per_minute: 6000,
	ddos_max_connections_per_ip: 100,
	ddos_ban_minutes: 15,
	ddos_whitelist: [] as string[],
} as const;

const CONN_DEFAULTS = {
	conn_pre_tls_reject_enabled: true,
	conn_filter_access_list_deny: false,
	conn_max_connections: 0,
	conn_max_connections_per_ip: 0,
	downstream_read_timeout_secs: 60,
	downstream_write_timeout_secs: 0,
	downstream_min_send_rate_bps: 0,
	downstream_keepalive_request_limit: 0,
	downstream_h2_idle_timeout_secs: 0,
} as const;

type ConnNumericKey =
	| "conn_max_connections"
	| "conn_max_connections_per_ip"
	| "downstream_read_timeout_secs"
	| "downstream_write_timeout_secs"
	| "downstream_min_send_rate_bps"
	| "downstream_keepalive_request_limit"
	| "downstream_h2_idle_timeout_secs";

type DdosNumericKey =
	| "ddos_rate_per_ip_per_minute"
	| "ddos_burst_per_ip"
	| "ddos_rate_per_host_per_minute"
	| "ddos_max_connections_per_ip"
	| "ddos_ban_minutes";

const STEALTH_BOT_DEFAULTS = {
	panel_secret_path: "",
	decoy_redirect_url: "https://www.google.com",
	bot_protection_enabled: false,
	bot_challenge_difficulty: "standard",
	ip_whitelist: [] as string[],
} as const;

function normalizeDdosSettings(data: SettingsData): SettingsData {
	return {
		...DDOS_DEFAULTS,
		...CONN_DEFAULTS,
		...STEALTH_BOT_DEFAULTS,
		...data,
		ddos_whitelist: Array.isArray(data.ddos_whitelist)
			? data.ddos_whitelist.filter((item): item is string => typeof item === "string")
			: [...DDOS_DEFAULTS.ddos_whitelist],
		ip_whitelist: Array.isArray(data.ip_whitelist)
			? data.ip_whitelist.filter((item): item is string => typeof item === "string")
			: [...STEALTH_BOT_DEFAULTS.ip_whitelist],
	};
}

function validIpOrCidr(value: string): boolean {
	const [address, prefix, ...rest] = value.trim().split("/");
	if (!address || rest.length > 0) return false;
	if (address.includes(":")) {
		if (!/^[0-9a-fA-F:.]+$/.test(address)) return false;
		return prefix === undefined || (/^\d+$/.test(prefix) && Number(prefix) >= 0 && Number(prefix) <= 128);
	}
	const octets = address.split(".");
	if (
		octets.length !== 4 ||
		octets.some((octet) => !/^\d+$/.test(octet) || Number(octet) < 0 || Number(octet) > 255)
	) {
		return false;
	}
	return prefix === undefined || (/^\d+$/.test(prefix) && Number(prefix) >= 0 && Number(prefix) <= 32);
}

function cleanDdosSettings(data: SettingsData): SettingsData {
	const whitelist = Array.isArray(data.ddos_whitelist) ? data.ddos_whitelist : [];
	return {
		...data,
		ddos_enabled: Boolean(data.ddos_enabled),
		ddos_rate_per_ip_per_minute: Number(data.ddos_rate_per_ip_per_minute),
		ddos_burst_per_ip: Number(data.ddos_burst_per_ip),
		ddos_rate_per_host_per_minute: Number(data.ddos_rate_per_host_per_minute),
		ddos_max_connections_per_ip: Number(data.ddos_max_connections_per_ip),
		ddos_ban_minutes: Number(data.ddos_ban_minutes),
		conn_pre_tls_reject_enabled: Boolean(data.conn_pre_tls_reject_enabled),
		conn_filter_access_list_deny: Boolean(data.conn_filter_access_list_deny),
		conn_max_connections: Number(data.conn_max_connections),
		conn_max_connections_per_ip: Number(data.conn_max_connections_per_ip),
		downstream_read_timeout_secs: Number(data.downstream_read_timeout_secs),
		downstream_write_timeout_secs: Number(data.downstream_write_timeout_secs),
		downstream_min_send_rate_bps: Number(data.downstream_min_send_rate_bps),
		downstream_keepalive_request_limit: Number(data.downstream_keepalive_request_limit),
		downstream_h2_idle_timeout_secs: Number(data.downstream_h2_idle_timeout_secs),
		ddos_whitelist: [...new Set(whitelist.map((item) => String(item).trim()).filter(Boolean))],
		acme_email: String(data.acme_email ?? "").trim(),
		panel_secret_path: String(data.panel_secret_path ?? "").trim().replace(/^\/+|\/+$/g, ""),
		decoy_redirect_url: String(data.decoy_redirect_url ?? "").trim(),
		bot_protection_enabled: Boolean(data.bot_protection_enabled),
		bot_challenge_difficulty: data.bot_challenge_difficulty === "hard" ? "hard" : "standard",
		ip_whitelist: [
			...new Set(
				(Array.isArray(data.ip_whitelist) ? data.ip_whitelist : [])
					.map((item) => String(item).trim())
					.filter(Boolean),
			),
		],
	};
}

function validateDdosSettings(
	data: SettingsData,
	t: ReturnType<typeof useLocale>["t"],
): string {
	const numericKeys: DdosNumericKey[] = [
		"ddos_rate_per_ip_per_minute",
		"ddos_burst_per_ip",
		"ddos_rate_per_host_per_minute",
		"ddos_max_connections_per_ip",
		"ddos_ban_minutes",
	];
	if (numericKeys.some((key) => !Number.isInteger(Number(data[key])) || Number(data[key]) < 1)) {
		return t("ddosNumericInvalid");
	}
	const connNumericKeys: ConnNumericKey[] = [
		"conn_max_connections",
		"conn_max_connections_per_ip",
		"downstream_read_timeout_secs",
		"downstream_write_timeout_secs",
		"downstream_min_send_rate_bps",
		"downstream_keepalive_request_limit",
		"downstream_h2_idle_timeout_secs",
	];
	if (connNumericKeys.some((key) => !Number.isInteger(Number(data[key])) || Number(data[key]) < 0)) {
		return t("connNumericInvalid");
	}
	const whitelist = Array.isArray(data.ddos_whitelist) ? data.ddos_whitelist : [];
	if (whitelist.some((item) => String(item).trim() && !validIpOrCidr(String(item)))) {
		return t("ddosWhitelistInvalid");
	}
	const secretPath = String(data.panel_secret_path ?? "").trim().replace(/^\/+|\/+$/g, "");
	if (secretPath && !/^[A-Za-z0-9_-]{8,64}$/.test(secretPath)) {
		return t("secretPathInvalid");
	}
	const decoy = String(data.decoy_redirect_url ?? "").trim();
	if (decoy) {
		try {
			const url = new URL(decoy);
			if (url.protocol !== "http:" && url.protocol !== "https:") return t("decoyUrlInvalid");
		} catch {
			return t("decoyUrlInvalid");
		}
	}
	const ipWhitelist = Array.isArray(data.ip_whitelist) ? data.ip_whitelist : [];
	if (ipWhitelist.some((item) => String(item).trim() && !validIpOrCidr(String(item)))) {
		return t("ipWhitelistInvalid");
	}
	const acmeEmail = String(data.acme_email ?? "").trim();
	if (acmeEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(acmeEmail)) {
		return t("validationEmail");
	}
	return "";
}

function formatDdosTime(value: number | string, lang: Lang): string {
	const date =
		typeof value === "number"
			? new Date(value > 10_000_000_000 ? value : value * 1000)
			: new Date(value);
	if (Number.isNaN(date.getTime())) return String(value);
	return new Intl.DateTimeFormat(localeMeta(lang)?.intl ?? "en-US", {
		dateStyle: "medium",
		timeStyle: "short",
	}).format(date);
}

function DdosSettingsSection({
	data,
	setData,
	submitting,
}: {
	data: SettingsData;
	setData: React.Dispatch<React.SetStateAction<SettingsData>>;
	submitting: boolean;
}) {
	const { t, lang } = useLocale();
	const toast = useToast();
	const [status, setStatus] = useState<DdosStatus | null>(null);
	const [statusState, setStatusState] = useState<"loading" | "error" | "ready">("loading");
	const [unbanning, setUnbanning] = useState<string | null>(null);
	const whitelist = Array.isArray(data.ddos_whitelist)
		? data.ddos_whitelist.filter((item): item is string => typeof item === "string")
		: [];

	const loadStatus = useCallback(async () => {
		setStatusState("loading");
		try {
			setStatus(await api.ddosStatus());
			setStatusState("ready");
		} catch {
			setStatusState("error");
		}
	}, []);

	useEffect(() => {
		void loadStatus();
	}, [loadStatus]);

	const setNumeric = (key: DdosNumericKey, value: string) => {
		setData((prev) => ({ ...prev, [key]: value === "" ? "" : Number(value) }));
	};

	const numericRow = (
		key: DdosNumericKey,
		title: string,
		desc: string,
		icon: ReactNode,
	) => (
		<SettingRow
			title={
				<span className="flex items-center gap-2">
					{icon}
					{title}
				</span>
			}
			desc={desc}
		>
			<Input
				className="w-full sm:w-[132px] tabular-nums"
				dir="ltr"
				type="number"
				min={1}
				step={1}
				value={typeof data[key] === "number" || typeof data[key] === "string" ? data[key] : ""}
				onChange={(event) => setNumeric(key, event.target.value)}
				aria-label={title}
			/>
		</SettingRow>
	);

	const unban = async (ip: string) => {
		if (unbanning) return;
		setUnbanning(ip);
		try {
			await api.ddosUnban(ip);
			toast.push("success", t("ddosUnbanned"));
			await loadStatus();
		} catch {
			toast.push("error", t("serverError"));
		} finally {
			setUnbanning(null);
		}
	};

	return (
		<Frame className="xl:col-span-2">
			<FrameHeader className="flex-row flex-wrap items-center justify-between gap-3">
				<div>
					<FrameTitle className="flex items-center gap-2">
						<IconShieldLock size={18} stroke={1.5} className="shrink-0 text-icon" />
						{t("ddosProtection")}
					</FrameTitle>
					<FrameDescription>{t("ddosProtectionDesc")}</FrameDescription>
				</div>
				<CossBadge variant={data.ddos_enabled ? "success" : "secondary"} className="rounded-full">
					<span aria-hidden="true" className="size-1.5 shrink-0 rounded-full bg-current" />
					{data.ddos_enabled ? t("enabled") : t("disabled")}
				</CossBadge>
			</FrameHeader>
			<FramePanel>
				<div className="divide-y divide-border">
					<SettingRow
						title={
							<span className="flex items-center gap-2">
								<IconShieldLock size={16} stroke={1.5} className="shrink-0 text-icon" />
								{t("ddosEnabled")}
							</span>
						}
						desc={t("ddosEnabledDesc")}
					>
						<Switch
							checked={Boolean(data.ddos_enabled)}
							onChange={(checked) => setData((prev) => ({ ...prev, ddos_enabled: checked }))}
						/>
					</SettingRow>
					{numericRow(
						"ddos_rate_per_ip_per_minute",
						t("ddosRatePerIp"),
						t("ddosRatePerIpDesc"),
						<IconGauge size={16} stroke={1.5} className="shrink-0 text-icon" />,
					)}
					{numericRow(
						"ddos_burst_per_ip",
						t("ddosBurstPerIp"),
						t("ddosBurstPerIpDesc"),
						<IconActivity size={16} stroke={1.5} className="shrink-0 text-icon" />,
					)}
					{numericRow(
						"ddos_rate_per_host_per_minute",
						t("ddosRatePerHost"),
						t("ddosRatePerHostDesc"),
						<IconRoute size={16} stroke={1.5} className="shrink-0 text-icon" />,
					)}
					{numericRow(
						"ddos_max_connections_per_ip",
						t("ddosMaxConnections"),
						t("ddosMaxConnectionsDesc"),
						<IconNetwork size={16} stroke={1.5} className="shrink-0 text-icon" />,
					)}
					{numericRow(
						"ddos_ban_minutes",
						t("ddosBanMinutes"),
						t("ddosBanMinutesDesc"),
						<IconClock size={16} stroke={1.5} className="shrink-0 text-icon" />,
					)}
					<div className="py-[12px]">
						<div className="flex items-center gap-2 text-[13.5px] font-medium">
							<IconCheck size={16} stroke={1.5} className="shrink-0 text-icon" />
							{t("ddosWhitelist")}
						</div>
						<div className="mt-[3px] text-[12px] leading-[1.5] text-muted-foreground">
							{t("ddosWhitelistDesc")}
						</div>
						<div className="mt-[9px] space-y-[9px]">
							{whitelist.map((entry, index) => (
								<div key={index} className="flex items-center gap-[9px]">
									<Input
										className="min-w-0 flex-1 tabular-nums"
										dir="ltr"
										value={entry}
										placeholder="203.0.113.10/32"
										invalid={Boolean(entry.trim()) && !validIpOrCidr(entry)}
										onChange={(event) =>
											setData((prev) => ({
												...prev,
												ddos_whitelist: whitelist.map((item, i) =>
													i === index ? event.target.value : item,
												),
											}))
										}
										aria-label={`${t("ddosWhitelist")} ${index + 1}`}
									/>
									<Button
										type="button"
										variant="ghost-danger"
										iconOnly
									className="max-md:min-h-9 max-md:min-w-9"
										title={t("ddosWhitelistRemove")}
										aria-label={t("ddosWhitelistRemove")}
										onClick={() =>
											setData((prev) => ({
												...prev,
												ddos_whitelist: whitelist.filter((_, i) => i !== index),
											}))
										}
									>
										<IconTrash size={16} stroke={1.5} />
									</Button>
								</div>
							))}
							<Button
								type="button"
								size="sm"
								className="max-md:min-h-9 max-sm:w-full"
								onClick={() =>
									setData((prev) => ({ ...prev, ddos_whitelist: [...whitelist, ""] }))
								}
							>
								<IconPlus size={15} stroke={1.5} />
								{t("ddosWhitelistAdd")}
							</Button>
						</div>
					</div>
				</div>

				<div className="mt-[18px] rounded-[9px] border border-border bg-muted/35 p-[12px]">
					<div className="flex flex-wrap items-center justify-between gap-3">
						<div className="flex items-center gap-2 text-[13.5px] font-semibold">
							<IconBan size={16} stroke={1.5} className="shrink-0 text-icon" />
							{t("ddosActiveBans")}
						</div>
						<Button type="button" size="sm" className="max-md:min-h-9" onClick={() => void loadStatus()}>
							<IconRefresh size={15} stroke={1.5} className={statusState === "loading" ? "animate-spin" : undefined} />
							{t("ddosRefresh")}
						</Button>
					</div>
					{statusState === "loading" ? (
						<div className="py-[12px] text-[13px] text-muted-foreground">{t("loading")}</div>
					) : statusState === "error" || !status ? (
						<div className="py-[12px] text-[13px] text-muted-foreground">{t("ddosStatusUnavailable")}</div>
					) : (
						<div className="mt-[12px] space-y-[18px]">
							<div className="grid grid-cols-2 items-stretch gap-[9px]">
								<div className="rounded-[9px] border border-border bg-card px-[12px] py-[9px]">
									<div className="text-[11.5px] text-muted-foreground">{t("ddosRateLimited1h")}</div>
									<div className="mt-[3px] text-[18px] font-semibold tabular-nums" dir="ltr">
										{status.counters?.rate_limited_1h ?? 0}
									</div>
								</div>
								<div className="rounded-[9px] border border-border bg-card px-[12px] py-[9px]">
									<div className="text-[11.5px] text-muted-foreground">{t("ddosBanned1h")}</div>
									<div className="mt-[3px] text-[18px] font-semibold tabular-nums" dir="ltr">
										{status.counters?.banned_1h ?? 0}
									</div>
								</div>
							</div>

							{status.active_bans.length === 0 ? (
								<p className="text-[13px] text-muted-foreground">{t("ddosNoActiveBans")}</p>
							) : (
								<div className="overflow-x-auto max-md:overflow-visible" data-lenis-prevent>
									<Table className="table-fixed text-[12.5px]">
										<colgroup>
											<col className="w-[24%]" />
											<col className="w-[27%]" />
											<col className="w-[31%]" />
											<col className="w-[18%]" />
										</colgroup>
										<TableHeader>
											<TableRow>
												<TableHead className="whitespace-normal">{t("clientIp")}</TableHead>
												<TableHead className="whitespace-normal">{t("ddosBanUntil")}</TableHead>
												<TableHead className="whitespace-normal">{t("ddosBanReason")}</TableHead>
												<TableHead className="whitespace-normal">{t("actions")}</TableHead>
											</TableRow>
										</TableHeader>
										<TableBody>
											{status.active_bans.map((ban) => (
												<TableRow key={`${ban.ip}-${ban.until}`}>
													<TableCell data-label={t("clientIp")} className="min-w-0 leading-normal whitespace-normal break-all tabular-nums" dir="ltr">{ban.ip}</TableCell>
													<TableCell data-label={t("ddosBanUntil")} className="min-w-0 leading-normal whitespace-normal tabular-nums">{formatDdosTime(ban.until, lang)}</TableCell>
													<TableCell data-label={t("ddosBanReason")} className="min-w-0 leading-normal whitespace-normal break-words">{ban.reason}</TableCell>
													<TableCell data-label={t("actions")}>
														<Button
															type="button"
															size="sm"
															className="max-md:min-h-9"
														disabled={unbanning === ban.ip}
															onClick={() => void unban(ban.ip)}
														>
															{unbanning === ban.ip ? t("loading") : t("ddosUnban")}
														</Button>
													</TableCell>
												</TableRow>
											))}
										</TableBody>
									</Table>
								</div>
							)}

							<div>
								<div className="mb-[9px] flex items-center gap-2 text-[13.5px] font-semibold">
									<IconActivity size={16} stroke={1.5} className="shrink-0 text-icon" />
									{t("ddosRecentEvents")}
								</div>
								{status.events.length === 0 ? (
									<p className="text-[13px] text-muted-foreground">{t("ddosNoEvents")}</p>
								) : (
									<div className="overflow-x-auto max-md:overflow-visible" data-lenis-prevent>
										<Table>
											<TableHeader>
												<TableRow>
													<TableHead className="whitespace-normal">{t("time")}</TableHead>
													<TableHead className="whitespace-normal">{t("clientIp")}</TableHead>
													<TableHead className="whitespace-normal">{t("domains")}</TableHead>
													<TableHead className="whitespace-normal">{t("ddosEventKind")}</TableHead>
													<TableHead className="whitespace-normal">{t("ddosEventCount")}</TableHead>
												</TableRow>
											</TableHeader>
											<TableBody>
												{status.events.slice(0, 10).map((event, index) => (
													<TableRow key={`${event.time}-${event.ip}-${event.host}-${index}`}>
														<TableCell data-label={t("time")} className="min-w-0 leading-normal whitespace-normal tabular-nums">{formatDdosTime(event.time, lang)}</TableCell>
														<TableCell data-label={t("clientIp")} className="min-w-0 leading-normal whitespace-normal break-all tabular-nums" dir="ltr">{event.ip}</TableCell>
														<TableCell data-label={t("domains")} className="min-w-0 leading-normal whitespace-normal break-all" dir="ltr">{event.host}</TableCell>
														<TableCell data-label={t("ddosEventKind")} className="min-w-0 leading-normal whitespace-normal break-all" dir="ltr">{event.kind}</TableCell>
														<TableCell data-label={t("ddosEventCount")} className="min-w-0 leading-normal whitespace-normal tabular-nums" dir="ltr">{event.count}</TableCell>
													</TableRow>
												))}
											</TableBody>
										</Table>
									</div>
								)}
							</div>
						</div>
					)}
				</div>
			</FramePanel>
			<FrameFooter className="flex justify-end max-sm:[&>button]:w-full [&>button]:max-md:min-h-9">
				<Button type="submit" variant="primary" loading={submitting} disabled={submitting}>
					{submitting ? t("loading") : t("save")}
				</Button>
			</FrameFooter>
		</Frame>
	);
}

/* ---------- Connection hardening settings (phase 5 part 1) ---------- */

function ConnSettingsSection({
	data,
	setData,
}: {
	data: SettingsData;
	setData: React.Dispatch<React.SetStateAction<SettingsData>>;
}) {
	const { t } = useLocale();
	const setNumeric = (key: ConnNumericKey, value: string) => {
		setData((prev) => ({ ...prev, [key]: value === "" ? "" : Number(value) }));
	};
	const numericRow = (key: ConnNumericKey, title: string, desc: string, icon: ReactNode) => (
		<SettingRow
			title={
				<span className="flex items-center gap-2">
					{icon}
					{title}
				</span>
			}
			desc={desc}
		>
			<Input
				className="w-full sm:w-[132px] tabular-nums"
				dir="ltr"
				type="number"
				min={0}
				step={1}
				value={typeof data[key] === "number" || typeof data[key] === "string" ? data[key] : ""}
				onChange={(event) => setNumeric(key, event.target.value)}
				aria-label={title}
			/>
		</SettingRow>
	);
	const switchRow = (
		key: "conn_pre_tls_reject_enabled" | "conn_filter_access_list_deny",
		title: string,
		desc: string,
	) => (
		<SettingRow
			title={
				<span className="flex items-center gap-2">
					<IconShieldLock size={16} stroke={1.5} className="shrink-0 text-icon" />
					{title}
				</span>
			}
			desc={desc}
		>
			<Switch
				checked={Boolean(data[key])}
				onChange={(checked) => setData((prev) => ({ ...prev, [key]: checked }))}
			/>
		</SettingRow>
	);
	return (
		<Frame className="xl:col-span-2">
			<FrameHeader className="flex-row flex-wrap items-center justify-between gap-3">
				<div>
					<FrameTitle className="flex items-center gap-2">
						<IconNetwork size={18} stroke={1.5} className="shrink-0 text-icon" />
						{t("connHardening")}
					</FrameTitle>
					<FrameDescription>{t("connHardeningDesc")}</FrameDescription>
				</div>
				<CossBadge variant={data.conn_pre_tls_reject_enabled ? "success" : "secondary"} className="rounded-full">
					<span aria-hidden="true" className="size-1.5 shrink-0 rounded-full bg-current" />
					{data.conn_pre_tls_reject_enabled ? t("enabled") : t("disabled")}
				</CossBadge>
			</FrameHeader>
			<FramePanel>
				<div className="divide-y divide-border">
					{switchRow("conn_pre_tls_reject_enabled", t("connPreTlsReject"), t("connPreTlsRejectDesc"))}
					{switchRow("conn_filter_access_list_deny", t("connAccessListDeny"), t("connAccessListDenyDesc"))}
					{numericRow(
						"conn_max_connections",
						t("connMaxConnections"),
						t("connMaxConnectionsDesc"),
						<IconNetwork size={16} stroke={1.5} className="shrink-0 text-icon" />,
					)}
					{numericRow(
						"conn_max_connections_per_ip",
						t("connMaxConnectionsPerIp"),
						t("connMaxConnectionsPerIpDesc"),
						<IconNetwork size={16} stroke={1.5} className="shrink-0 text-icon" />,
					)}
					{numericRow(
						"downstream_read_timeout_secs",
						t("downstreamReadTimeout"),
						t("downstreamReadTimeoutDesc"),
						<IconClock size={16} stroke={1.5} className="shrink-0 text-icon" />,
					)}
					{numericRow(
						"downstream_write_timeout_secs",
						t("downstreamWriteTimeout"),
						t("downstreamWriteTimeoutDesc"),
						<IconClock size={16} stroke={1.5} className="shrink-0 text-icon" />,
					)}
					{numericRow(
						"downstream_min_send_rate_bps",
						t("downstreamMinSendRate"),
						t("downstreamMinSendRateDesc"),
						<IconGauge size={16} stroke={1.5} className="shrink-0 text-icon" />,
					)}
					{numericRow(
						"downstream_keepalive_request_limit",
						t("downstreamKeepaliveLimit"),
						t("downstreamKeepaliveLimitDesc"),
						<IconActivity size={16} stroke={1.5} className="shrink-0 text-icon" />,
					)}
					{numericRow(
						"downstream_h2_idle_timeout_secs",
						t("downstreamH2IdleTimeout"),
						t("downstreamH2IdleTimeoutDesc"),
						<IconClock size={16} stroke={1.5} className="shrink-0 text-icon" />,
					)}
				</div>
			</FramePanel>
		</Frame>
	);
}

/* ---------- Panel stealth + bot protection settings ---------- */

const DECOY_CHOICES = [
	{ value: "google", url: "https://www.google.com", label: "decoyGoogle" },
	{ value: "fbi", url: "https://www.fbi.gov", label: "decoyFbi" },
] as const;

function randomSecretPath(): string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
	const bytes = new Uint8Array(16);
	crypto.getRandomValues(bytes);
	return [...bytes].map((b) => alphabet[b % alphabet.length]).join("");
}

function StealthSettingsSection({
	data,
	setData,
	submitting,
}: {
	data: SettingsData;
	setData: React.Dispatch<React.SetStateAction<SettingsData>>;
	submitting: boolean;
}) {
	const { t } = useLocale();
	const toast = useToast();
	const secretPath = String(data.panel_secret_path ?? "").trim().replace(/^\/+|\/+$/g, "");
	const decoy = String(data.decoy_redirect_url ?? "");
	const decoyChoice = DECOY_CHOICES.find((c) => c.url === decoy.trim())?.value ?? "custom";
	const panelUrl = secretPath ? `${window.location.origin}/${secretPath}/` : "";

	const copyUrl = async () => {
		try {
			await navigator.clipboard.writeText(panelUrl);
			sfx.play("copy");
			toast.push("success", t("copied"));
		} catch {
			toast.push("error", t("serverError"));
		}
	};

	return (
		<Frame>
			<FrameHeader className="flex-row flex-wrap items-center justify-between gap-3">
				<div>
					<FrameTitle className="flex items-center gap-2">
						<IconEyeOff size={18} stroke={1.5} className="shrink-0 text-icon" />
						{t("stealthTitle")}
					</FrameTitle>
					<FrameDescription>{t("stealthDesc")}</FrameDescription>
				</div>
				<CossBadge variant={secretPath ? "success" : "secondary"} className="rounded-full">
					<span aria-hidden="true" className="size-1.5 shrink-0 rounded-full bg-current" />
					{secretPath ? t("enabled") : t("disabled")}
				</CossBadge>
			</FrameHeader>
			<FramePanel>
				<div className="divide-y divide-border">
					<div className="py-[12px]">
						<FieldLabel htmlFor="panel-secret-path">{t("secretPath")}</FieldLabel>
						<div className="flex flex-col gap-[9px] sm:flex-row sm:items-center">
							<Input
								id="panel-secret-path"
								className="min-w-0 flex-1 tabular-nums"
								dir="ltr"
								value={String(data.panel_secret_path ?? "")}
								placeholder={t("secretPathPlaceholder")}
								invalid={Boolean(secretPath) && !/^[A-Za-z0-9_-]{8,64}$/.test(secretPath)}
								onChange={(e) => setData((p) => ({ ...p, panel_secret_path: e.target.value }))}
							/>
							<Button
								type="button"
								size="sm"
								className="max-md:min-h-9 max-sm:w-full"
								onClick={() => setData((p) => ({ ...p, panel_secret_path: randomSecretPath() }))}
							>
								<IconDice size={15} stroke={1.5} />
								{t("secretPathGenerate")}
							</Button>
						</div>
						<div className="mt-[3px] text-[12px] leading-[1.5] text-muted-foreground">
							{t("secretPathDesc")}
						</div>
					</div>
					<SettingRow
						title={
							<span className="flex items-center gap-2">
								<IconWorldWww size={16} stroke={1.5} className="shrink-0 text-icon" />
								{t("panelUrlPreview")}
							</span>
						}
						desc={secretPath ? undefined : t("secretPathOff")}
					>
						{secretPath ? (
							<span className="flex w-full flex-col gap-[9px] sm:w-auto sm:flex-row sm:items-center">
								<span dir="ltr" title={panelUrl} className="min-w-0 break-all font-mono text-[12.5px] sm:max-w-[270px] sm:truncate">
									{panelUrl}
								</span>
								<Button type="button" size="sm" className="max-md:min-h-9 max-sm:w-full" title={t("copyPanelUrl")} aria-label={t("copyPanelUrl")} onClick={() => void copyUrl()}>
									<IconCopy size={15} stroke={1.5} />
									{t("copy")}
								</Button>
							</span>
						) : (
							<span dir="ltr" className="break-all font-mono text-[12.5px] text-muted-foreground">
								{window.location.origin}/
							</span>
						)}
					</SettingRow>
					<div className="py-[12px]">
						<FieldLabel htmlFor="decoy-redirect-url">{t("decoyUrl")}</FieldLabel>
						<div className="flex flex-col gap-[9px] sm:flex-row sm:flex-wrap sm:items-center">
							<div className="max-md:w-full max-md:[&_[data-slot=segmented-control]]:w-full max-md:[&_[data-slot=segmented-control-item]]:min-h-9 max-md:[&_[data-slot=segmented-control-item]]:min-w-0 max-md:[&_[data-slot=segmented-control-item]]:shrink max-md:[&_[data-slot=segmented-control-item]]:flex-1 max-md:[&_[data-slot=segmented-control-item]]:px-1 max-md:[&_[data-slot=segmented-control-item]]:text-center max-md:[&_[data-slot=segmented-control-item]]:leading-[1.3] max-md:[&_[data-slot=segmented-control-item]]:whitespace-normal">
							<Segmented
								ariaLabel={t("decoyUrl")}
								value={decoyChoice}
								onChange={(choice) => {
									const found = DECOY_CHOICES.find((c) => c.value === choice);
									if (found) setData((p) => ({ ...p, decoy_redirect_url: found.url }));
								}}
								options={[
									...DECOY_CHOICES.map((c) => ({ value: c.value as string, label: t(c.label) })),
									{ value: "custom", label: t("decoyCustom") },
								]}
							/>
							</div>
							<Input
								id="decoy-redirect-url"
								className="w-full min-w-0 flex-1 tabular-nums sm:min-w-[216px]"
								dir="ltr"
								inputMode="url"
								value={decoy}
								placeholder="https://www.google.com"
								onChange={(e) => setData((p) => ({ ...p, decoy_redirect_url: e.target.value }))}
							/>
						</div>
						<div className="mt-[3px] text-[12px] leading-[1.5] text-muted-foreground">
							{t("decoyUrlDesc")}
						</div>
						<div className="mt-[9px] flex items-start gap-2 rounded-[9px] border border-border bg-muted/35 p-[12px] text-[12.5px] leading-[1.5]">
							<IconAlertTriangle size={16} stroke={1.5} className="mt-[1px] shrink-0 text-icon" />
							<span>{t("decoyNote")}</span>
						</div>
					</div>
				</div>
			</FramePanel>
			<FrameFooter className="flex justify-end max-sm:[&>button]:w-full [&>button]:max-md:min-h-9">
				<Button type="submit" variant="primary" loading={submitting} disabled={submitting}>
					{submitting ? t("loading") : t("save")}
				</Button>
			</FrameFooter>
		</Frame>
	);
}

function BotSettingsSection({
	data,
	setData,
	submitting,
}: {
	data: SettingsData;
	setData: React.Dispatch<React.SetStateAction<SettingsData>>;
	submitting: boolean;
}) {
	const { t, lang } = useLocale();
	const [status, setStatus] = useState<BotStatus | null>(null);
	const [statusState, setStatusState] = useState<"loading" | "error" | "ready">("loading");
	const whitelist = Array.isArray(data.ip_whitelist)
		? data.ip_whitelist.filter((item): item is string => typeof item === "string")
		: [];

	const loadStatus = useCallback(async () => {
		setStatusState("loading");
		try {
			setStatus(await api.botStatus());
			setStatusState("ready");
		} catch {
			setStatusState("error");
		}
	}, []);
	useEffect(() => {
		void loadStatus();
	}, [loadStatus]);

	const ranges = status?.good_bot_ranges;
	const rangesTotal = ranges ? ranges.google + ranges.bing + ranges.cloudflare : 0;

	return (
		<Frame>
			<FrameHeader className="flex-row flex-wrap items-center justify-between gap-3">
				<div>
					<FrameTitle className="flex items-center gap-2">
						<IconRobot size={18} stroke={1.5} className="shrink-0 text-icon" />
						{t("botProtection")}
					</FrameTitle>
					<FrameDescription>{t("botProtectionDesc")}</FrameDescription>
				</div>
				<CossBadge variant={data.bot_protection_enabled ? "success" : "secondary"} className="rounded-full">
					<span aria-hidden="true" className="size-1.5 shrink-0 rounded-full bg-current" />
					{data.bot_protection_enabled ? t("enabled") : t("disabled")}
				</CossBadge>
			</FrameHeader>
			<FramePanel>
				<div className="divide-y divide-border">
					<SettingRow
						title={
							<span className="flex items-center gap-2">
								<IconRobot size={16} stroke={1.5} className="shrink-0 text-icon" />
								{t("botEnabled")}
							</span>
						}
						desc={t("botEnabledDesc")}
					>
						<Switch
							checked={Boolean(data.bot_protection_enabled)}
							onChange={(checked) => setData((prev) => ({ ...prev, bot_protection_enabled: checked }))}
						/>
					</SettingRow>
					<SettingRow
						title={
							<span className="flex items-center gap-2">
								<IconFingerprint size={16} stroke={1.5} className="shrink-0 text-icon" />
								{t("botDifficulty")}
							</span>
						}
						desc={t("botDifficultyDesc")}
					>
						<Segmented
							ariaLabel={t("botDifficulty")}
							value={data.bot_challenge_difficulty === "hard" ? "hard" : "standard"}
							onChange={(value) => setData((prev) => ({ ...prev, bot_challenge_difficulty: value }))}
							options={[
								{ value: "standard", label: t("botDifficultyStandard") },
								{ value: "hard", label: t("botDifficultyHard") },
							]}
						/>
					</SettingRow>
					<div className="py-[12px]">
						<div className="flex items-center gap-2 text-[13.5px] font-medium">
							<IconCheck size={16} stroke={1.5} className="shrink-0 text-icon" />
							{t("ipWhitelist")}
						</div>
						<div className="mt-[3px] text-[12px] leading-[1.5] text-muted-foreground">
							{t("ipWhitelistDesc")}
						</div>
						<div className="mt-[9px] space-y-[9px]">
							{whitelist.map((entry, index) => (
								<div key={index} className="flex items-center gap-[9px]">
									<Input
										className="min-w-0 flex-1 tabular-nums"
										dir="ltr"
										value={entry}
										placeholder="203.0.113.10/32"
										invalid={Boolean(entry.trim()) && !validIpOrCidr(entry)}
										onChange={(event) =>
											setData((prev) => ({
												...prev,
												ip_whitelist: whitelist.map((item, i) =>
													i === index ? event.target.value : item,
												),
											}))
										}
										aria-label={`${t("ipWhitelist")} ${index + 1}`}
									/>
									<Button
										type="button"
										variant="ghost-danger"
										iconOnly
									className="max-md:min-h-9 max-md:min-w-9"
										title={t("ipWhitelistRemove")}
										aria-label={t("ipWhitelistRemove")}
										onClick={() =>
											setData((prev) => ({
												...prev,
												ip_whitelist: whitelist.filter((_, i) => i !== index),
											}))
										}
									>
										<IconTrash size={16} stroke={1.5} />
									</Button>
								</div>
							))}
							<Button
								type="button"
								size="sm"
								className="max-md:min-h-9 max-sm:w-full"
								onClick={() => setData((prev) => ({ ...prev, ip_whitelist: [...whitelist, ""] }))}
							>
								<IconPlus size={15} stroke={1.5} />
								{t("ipWhitelistAdd")}
							</Button>
						</div>
					</div>
				</div>

				<div className="mt-[18px] rounded-[9px] border border-border bg-muted/35 p-[12px]">
					<div className="flex flex-wrap items-center justify-between gap-3">
						<div className="flex items-center gap-2 text-[13.5px] font-semibold">
							<IconActivity size={16} stroke={1.5} className="shrink-0 text-icon" />
							{t("botStatus")}
						</div>
						<Button type="button" size="sm" className="max-md:min-h-9" onClick={() => void loadStatus()}>
							<IconRefresh size={15} stroke={1.5} className={statusState === "loading" ? "animate-spin" : undefined} />
							{t("ddosRefresh")}
						</Button>
					</div>
					{statusState === "loading" ? (
						<div className="py-[12px] text-[13px] text-muted-foreground">{t("loading")}</div>
					) : statusState === "error" || !status ? (
						<div className="py-[12px] text-[13px] text-muted-foreground">{t("botStatusUnavailable")}</div>
					) : (
						<div className="mt-[12px] space-y-[12px]">
							<div className="grid grid-cols-2 items-stretch gap-[9px] [&>*:last-child]:col-span-2 sm:grid-cols-3 [&>*:last-child]:sm:col-span-1">
								{(
									[
										["botChallenged24h", status.counters?.challenged_24h ?? 0],
										["botPassed24h", status.counters?.passed_24h ?? 0],
										["botFailed24h", status.counters?.failed_24h ?? 0],
									] as const
								).map(([label, value]) => (
									<div key={label} className="rounded-[9px] border border-border bg-card px-[12px] py-[9px]">
										<div className="text-[11.5px] text-muted-foreground">{t(label)}</div>
										<div className="mt-[3px] text-[18px] font-semibold tabular-nums" dir="ltr">
											{value}
										</div>
									</div>
								))}
							</div>
							<div className="divide-y divide-border rounded-[9px] border border-border bg-card px-[12px]">
								<SettingRow
									title={
										<span className="flex items-center gap-2">
											<IconNetwork size={16} stroke={1.5} className="shrink-0 text-icon" />
											{t("botAsnDb")}
										</span>
									}
								>
									<CossBadge variant={status.asn_db_loaded ? "success" : "warning"} className="rounded-full">
										<span aria-hidden="true" className="size-1.5 shrink-0 rounded-full bg-current" />
										{status.asn_db_loaded ? t("botAsnLoaded") : t("botAsnMissing")}
									</CossBadge>
								</SettingRow>
								<SettingRow
									title={
										<span className="flex items-center gap-2">
											<IconCheck size={16} stroke={1.5} className="shrink-0 text-icon" />
											{t("botGoodRanges")}
										</span>
									}
									desc={
										ranges?.updated_at
											? `${t("botRangesUpdated")}: ${formatDdosTime(ranges.updated_at, lang)}`
											: undefined
									}
								>
									<span dir="ltr" className="break-all font-mono text-[12.5px] tabular-nums">
										Google {ranges?.google ?? 0} · Bing {ranges?.bing ?? 0} · Cloudflare{" "}
										{ranges?.cloudflare ?? 0} ({rangesTotal})
									</span>
								</SettingRow>
							</div>
						</div>
					)}
				</div>
			</FramePanel>
			<FrameFooter className="flex justify-end max-sm:[&>button]:w-full [&>button]:max-md:min-h-9">
				<Button type="submit" variant="primary" loading={submitting} disabled={submitting}>
					{submitting ? t("loading") : t("save")}
				</Button>
			</FrameFooter>
		</Frame>
	);
}



type OutboundProxy = { id: string; name: string; scheme: string; host: string; port: number; username: string; password: string; has_password?: boolean };
function ProxySettingsSection({ data, setData }: { data: SettingsData; setData: React.Dispatch<React.SetStateAction<SettingsData>> }) {
	const { t } = useLocale();
	const proxies = (Array.isArray(data.outbound_proxies) ? data.outbound_proxies : []) as OutboundProxy[];
	const setProxies = (next: OutboundProxy[]) => setData((p) => ({ ...p, outbound_proxies: next }));
	const upd = (i: number, patch: Partial<OutboundProxy>) => setProxies(proxies.map((x, j) => (j === i ? { ...x, ...patch } : x)));
	const sections = [
		{ label: t("proxyForAi"), enabledKey: "proxy_ai_enabled", idKey: "proxy_ai_id" },
		{ label: t("proxyForAcme"), enabledKey: "proxy_acme_enabled", idKey: "proxy_acme_id" },
		{ label: t("proxyForCloudflare"), enabledKey: "proxy_cloudflare_enabled", idKey: "proxy_cloudflare_id" },
	] as const;
	return (
		<Frame>
			<FrameHeader><FrameTitle className="flex items-center gap-2"><IconRoute size={18} stroke={1.5} className="shrink-0 text-icon" />{t("outboundProxies")}</FrameTitle><FrameDescription>{t("outboundProxiesDesc")}</FrameDescription></FrameHeader>
			<FramePanel>
				<div className="divide-y divide-border">
					{sections.map((s) => (
						<SettingRow key={s.idKey} title={s.label}>
							<span className="flex w-full flex-col gap-3 sm:w-auto sm:flex-row sm:items-center">
								<SelectField className="w-full sm:w-[180px]" value={String(data[s.idKey] ?? "")} onChange={(v) => setData((p) => ({ ...p, [s.idKey]: v }))} options={[{ value: "", label: t("none") }, ...proxies.map((x) => ({ value: x.id, label: x.name || `${x.scheme}://${x.host}:${x.port}` }))]} />
								<Switch checked={Boolean(data[s.enabledKey])} onChange={(on) => setData((p) => ({ ...p, [s.enabledKey]: on }))} />
							</span>
						</SettingRow>
					))}
				</div>
				{proxies.map((x, i) => (
					<div key={x.id} className="mt-3 grid grid-cols-1 gap-2 rounded-[9px] border border-border p-3 sm:grid-cols-2">
						<Input placeholder={t("proxyName")} value={x.name} onChange={(e) => upd(i, { name: e.target.value })} />
						<SelectField className="w-full" value={x.scheme} onChange={(v) => upd(i, { scheme: v })} options={["socks5", "socks5h", "http", "https"].map((v) => ({ value: v, label: v.toUpperCase() }))} />
						<Input dir="ltr" placeholder={t("proxyHost")} value={x.host} onChange={(e) => upd(i, { host: e.target.value })} />
						<Input dir="ltr" type="number" placeholder={t("proxyPort")} value={x.port || ""} onChange={(e) => upd(i, { port: Number(e.target.value) || 0 })} />
						<Input dir="ltr" placeholder={t("proxyUsername")} value={x.username} onChange={(e) => upd(i, { username: e.target.value })} />
						<Input dir="ltr" type="password" placeholder={x.has_password ? "••••••••" : t("proxyPassword")} value={x.password} onChange={(e) => upd(i, { password: e.target.value })} />
						<Button type="button" variant="ghost-danger" className="max-md:min-h-9" onClick={() => setProxies(proxies.filter((_, j) => j !== i))}>{t("delete")}</Button>
					</div>
				))}
				<Button type="button" className="mt-3 max-md:min-h-9 max-sm:w-full" onClick={() => setProxies([...proxies, { id: `proxy-${Date.now()}`, name: "", scheme: "socks5", host: "", port: 1080, username: "", password: "" }])}>{t("addProxy")}</Button>
			</FramePanel>
		</Frame>
	);
}


/* ---------- Operations / listener / telemetry (phase 5) ---------- */

const OPS_NUMBERS: [string, string][] = [
	["ops_threads", "ops_threads"], ["ops_listener_tasks_per_fd", "ops_listener_tasks_per_fd"],
	["ops_max_retries", "ops_max_retries"], ["ops_upstream_keepalive_pool_size", "ops_upstream_keepalive_pool_size"],
	["ops_grace_period_secs", "ops_grace_period_secs"], ["ops_graceful_shutdown_timeout_secs", "ops_graceful_shutdown_timeout_secs"],
	["listener_tcp_fastopen", "listener_tcp_fastopen"], ["listener_dscp", "listener_dscp"],
	["listener_snd_buf", "listener_snd_buf"], ["listener_recv_buf", "listener_recv_buf"],
	["downstream_h2_max_streams", "downstream_h2_max_streams"],
	["proxy_protocol_inbound_version", "proxy_protocol_inbound_version"],
	["tls_passthrough_port", "tlsPassthroughPort"], ["foundations_port", "foundations_port"],
];
const OPS_SWITCHES: [string, string][] = [
	["ops_work_stealing", "ops_work_stealing"], ["listener_reuseport", "reuseport"],
	["listener_ipv6_only", "listener_ipv6_only"], ["h2c_enabled", "h2c"],
	["allow_connect_proxying", "allow_connect_proxying"],
	["proxy_protocol_inbound_enabled", "proxyProtocolInbound"],
	["foundations_enabled", "foundations"], ["http3_enabled", "http3"],
];
const OPS_TEXTS: [string, string][] = [
	["proxy_protocol_trusted_cidrs", "trustedCidrs"], ["sentry_environment", "sentry_environment"],
	["ops_ca_file", "ops_ca_file"], ["ops_client_bind_ipv4", "ops_client_bind_ipv4"],
	["ops_client_bind_ipv6", "ops_client_bind_ipv6"],
];

function OpsSettingsSection({ data, setData }: { data: SettingsData; setData: React.Dispatch<React.SetStateAction<SettingsData>> }) {
	const { t } = useLocale();
	const label = (k: string) => {
		const v = (t as (key: string) => string)(k);
		return v === k ? k : v;
	};
	return (
		<Frame>
			<FrameHeader>
				<FrameTitle className="flex items-center gap-2">
					<IconGauge size={18} stroke={1.5} className="shrink-0 text-icon" />
					{t("operations")}
				</FrameTitle>
				<FrameDescription>{t("restartRequired")}</FrameDescription>
			</FrameHeader>
			<FramePanel>
				<div className="divide-y divide-border">
					{OPS_SWITCHES.map(([key, lab]) => (
						<SettingRow key={key} title={label(lab)}>
							<Switch checked={Boolean(data[key])} onChange={(c) => setData((p) => ({ ...p, [key]: c }))} />
						</SettingRow>
					))}
					{OPS_NUMBERS.map(([key, lab]) => (
						<SettingRow key={key} title={label(lab)}>
							<Input className="w-full sm:w-[140px] tabular-nums" dir="ltr" type="number" min={0}
								value={Number(data[key] ?? 0)}
								onChange={(e) => setData((p) => ({ ...p, [key]: Math.max(0, Number(e.target.value) || 0) }))} />
						</SettingRow>
					))}
					{OPS_TEXTS.map(([key, lab]) => (
						<SettingRow key={key} title={label(lab)}>
							<Input className="w-full sm:w-[240px]" dir="ltr" value={String(data[key] ?? "")}
								onChange={(e) => setData((p) => ({ ...p, [key]: e.target.value }))} />
						</SettingRow>
					))}
					<SettingRow title={t("sentryDsn")}>
						<Input className="w-full sm:w-[240px]" dir="ltr" type="password" autoComplete="off"
							placeholder={data.sentry_configured ? "••••••••" : ""}
							value={String(data.sentry_dsn ?? "")}
							onChange={(e) => setData((p) => ({ ...p, sentry_dsn: e.target.value }))} />
					</SettingRow>
				</div>
			</FramePanel>
		</Frame>
	);
}

function BackupSection() {
	const { t } = useLocale();
	const toast = useToast();
	const fileRef = useRef<HTMLInputElement>(null);
	const download = async () => {
		try {
			const blob = await api.downloadBackup();
			const a = document.createElement("a");
			a.href = URL.createObjectURL(blob);
			a.download = "ppm-backup.ppmbak";
			a.click();
			URL.revokeObjectURL(a.href);
		} catch {
			toast.push("error", t("serverError"));
		}
	};
	const restore = async (file: File) => {
		try {
			await api.restoreBackup(file);
			toast.push("success", t("restartRequired"));
		} catch {
			toast.push("error", t("serverError"));
		}
	};
	return (
		<Frame>
			<FrameHeader>
				<FrameTitle className="flex items-center gap-2">
					<IconHistory size={18} stroke={1.5} className="shrink-0 text-icon" />
					{t("backup")}
				</FrameTitle>
				<FrameDescription>{t("restartRequired")}</FrameDescription>
			</FrameHeader>
			<FramePanel>
				<div className="flex flex-col gap-3 sm:flex-row sm:flex-wrap max-sm:[&>button]:w-full [&>button]:max-md:min-h-9">
					<Button type="button" onClick={() => void download()}>{t("downloadBackup")}</Button>
					<Button type="button" variant="ghost" onClick={() => fileRef.current?.click()}>{t("restoreBackup")}</Button>
					<input ref={fileRef} type="file" className="hidden"
						onChange={(e) => { const f = e.target.files?.[0]; if (f) void restore(f); e.target.value = ""; }} />
				</div>
			</FramePanel>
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
	const [sfxVolume, setSfxVolume] = useState<number>(() => getSoundVolume());
	const [data, setData] = useState<SettingsData>({});
	const [state, setState] = useState<"loading" | "error" | "ready">("loading");
	const [serverError, setServerError] = useState("");
	const [submitting, setSubmitting] = useState(false);
	const [me, setMe] = useState<User | null>(null);
	const [savedSecretPath, setSavedSecretPath] = useState("");
	const [confirmSecretPath, setConfirmSecretPath] = useState(false);
	const [stepUp, setStepUp] = useState<StepUpStatus | null>(null);
	const load = useCallback(async () => {
		setState("loading");
		try {
			const loaded = normalizeDdosSettings(await api.settings());
			setData(loaded);
			setSavedSecretPath(String(loaded.panel_secret_path ?? ""));
			setState("ready");
		} catch {
			setState("error");
		}
		const [meResult, stepUpResult] = await Promise.allSettled([api.me(), api.stepUpStatus()]);
		if (meResult.status === "fulfilled") setMe(meResult.value);
		if (stepUpResult.status === "fulfilled") setStepUp(stepUpResult.value);
	}, []);
	useEffect(() => {
		load();
	}, [load]);
	const submit = async (e?: React.FormEvent, secretPathConfirmed = false) => {
		e?.preventDefault();
		const nextSecretPath = String(data.panel_secret_path ?? "").trim().replace(/^\/+|\/+$/g, "");
		if (!secretPathConfirmed && nextSecretPath && nextSecretPath !== savedSecretPath) {
			setConfirmSecretPath(true);
			return;
		}
		const validationError = validateDdosSettings(data, t);
		if (validationError) {
			setServerError(validationError);
			return;
		}
		const payload = cleanDdosSettings(data);
		setData(payload);
		setSubmitting(true);
		setServerError("");
		try {
			const saved = normalizeDdosSettings(await api.updateSettings(payload));
			setData(saved);
			setSavedSecretPath(String(saved.panel_secret_path ?? ""));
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
											className="w-full sm:w-[180px]"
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
												className="w-full sm:w-[270px] tabular-nums"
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
											className="w-full sm:w-[180px]"
											value={lang}
											onChange={(v) => setLang(v as Lang)}
											options={LOCALES.map((l) => ({ value: l.code, label: l.nativeName }))}
										/>
									</SettingRow>
									<SettingRow
										title={
											<span className="flex items-center gap-2">
												<IconMail size={16} stroke={1.5} className="shrink-0 text-icon" />
												{t("acmeEmail")}
											</span>
										}
										desc={t("acmeEmailDesc")}
									>
										<Input
											className="w-full sm:w-[270px]"
											dir="ltr"
											type="email"
											autoComplete="email"
											placeholder="admin@example.com"
											value={String(data.acme_email ?? "")}
											onChange={(e) => setData((p) => ({ ...p, acme_email: e.target.value }))}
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
											className="w-full sm:w-[120px] tabular-nums"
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
											className="w-full sm:w-[120px] tabular-nums"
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
											className="w-full sm:w-[120px] tabular-nums"
											dir="ltr"
											type="number"
											min={3}
											value={data.session_timeout_minutes ?? 540}
											placeholder="540"
											onChange={(e) => setData((p) => ({ ...p, session_timeout_minutes: Number(e.target.value) }))}
										/>
									</SettingRow>
									<SettingRow
										title={
											<span className="flex items-center gap-2">
												<IconKey size={16} stroke={1.5} className="shrink-0 text-icon" />
												{t("stepUpTitle")}
											</span>
										}
										desc={
											me && !me.totp_enabled
												? t("stepUpHintNo2fa")
												: stepUp?.required
													? t("stepUpActive")
													: t("stepUpRequiredHint")
										}
									>
										{me && !me.totp_enabled ? (
											<Button type="button" size="sm" className="max-md:min-h-9 max-sm:w-full" render={<Link to="/profile" />}>
												{t("stepUpEnable2fa")}
											</Button>
										) : (
											<CossBadge variant={me?.totp_enabled || stepUp?.required ? "success" : "secondary"} className="rounded-full">
												<span aria-hidden="true" className="size-1.5 shrink-0 rounded-full bg-current" />
												{me?.totp_enabled || stepUp?.required ? t("enabled") : t("disabled")}
											</CossBadge>
										)}
									</SettingRow>
								</div>
							</FramePanel>
							<FrameFooter className="flex justify-end max-sm:[&>button]:w-full [&>button]:max-md:min-h-9">
								<Button type="submit" variant="primary" loading={submitting} disabled={submitting}>
									{submitting ? t("loading") : t("save")}
								</Button>
							</FrameFooter>
						</Frame>
						<ProxySettingsSection data={data} setData={setData} />
						<StealthSettingsSection data={data} setData={setData} submitting={submitting} />
						<BotSettingsSection data={data} setData={setData} submitting={submitting} />
						<DdosSettingsSection data={data} setData={setData} submitting={submitting} />
						<ConnSettingsSection data={data} setData={setData} />
						<OpsSettingsSection data={data} setData={setData} />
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
							<SettingRow
								title={
									<span className="flex items-center gap-2">
										<IconVolume size={18} stroke={1.5} className="shrink-0 text-icon" />
										{t("soundVolume")}
									</span>
								}
							>
								<div className="flex w-full items-center gap-[9px] sm:w-[270px]">
									<input
										type="range"
										min={0}
										max={100}
										step={5}
										dir="ltr"
										aria-label={t("soundVolume")}
										className="min-h-9 min-w-0 flex-1 accent-[var(--primary)]"
										value={sfxVolume}
										disabled={!sfxOn}
										onChange={(e) => {
											const v = Number(e.target.value);
											setSfxVolume(v);
											setSoundVolume(v);
										}}
										onPointerUp={() => playSound("confirm")}
										onKeyUp={() => playSound("confirm")}
									/>
									<span className="w-[42px] shrink-0 text-end text-[13px] tabular-nums" dir="ltr">
										{sfxVolume}%
									</span>
									<Button
										type="button"
										size="sm"
										className="max-md:min-h-9"
										disabled={!sfxOn}
										onClick={() => playSound("success")}
									>
										{t("soundPreview")}
									</Button>
								</div>
							</SettingRow>
						</FramePanel>
					</Frame>
					<PanelDomainSection />
					<BackupSection />
				</div>
			</div>
			{confirmSecretPath && (
				<ConfirmDialog
					open
					onCancel={() => setConfirmSecretPath(false)}
					onConfirm={() => {
						setConfirmSecretPath(false);
						void submit(undefined, true);
					}}
					title={t("secretPathWarnTitle")}
					body={t("secretPathWarnBody")}
					confirmLabel={t("secretPathWarnConfirm")}
					cancelLabel={t("cancel")}
				/>
			)}
		</div>
	);
}
