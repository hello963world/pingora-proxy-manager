import {
	useEffect,
	useId,
	useMemo,
	useRef,
	useState,
	type PointerEvent as ReactPointerEvent,
	type ReactNode,
} from "react";
import {
	IconActivity,
	IconCpu,
	IconDatabase,
	IconGauge,
	IconMemory,
} from "@tabler/icons-react";
import { Card, CardDescription, CardHeader, CardPanel, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, type CacheStats, type MetricsSummary } from "../api/client";
import type { SystemHistoryPoint, SystemInfo } from "../api/types";
import { CfIcon } from "../components/CfIcon";
import { Button, Segmented } from "../components/primitives";
import { ErrorState, PageHeader } from "../components/ui";
import { localeMeta, useLocale } from "../context/LocaleContext";

/* ---------- formatting (same helpers the dashboard resource cards used) ---------- */

const clampPercent = (v: number) => Math.min(100, Math.max(0, Number.isFinite(v) ? v : 0));

function formatGB(bytes: number, intl: string): string {
	const nf = new Intl.NumberFormat(intl, { maximumFractionDigits: 1, minimumFractionDigits: 1 });
	return `${nf.format(bytes / 1024 ** 3)} GB`;
}

function formatPercent(v: number, intl: string, digits = 0): string {
	return new Intl.NumberFormat(intl, {
		style: "percent",
		maximumFractionDigits: digits,
		minimumFractionDigits: digits,
	}).format(clampPercent(v) / 100);
}

/** Bytes/second with 1024-based units and at most one decimal. */
function formatBytesPerSec(v: number, intl: string): string {
	const units = ["B/s", "KB/s", "MB/s", "GB/s", "TB/s"];
	let value = Number.isFinite(v) && v > 0 ? v : 0;
	let u = 0;
	while (value >= 1024 && u < units.length - 1) {
		value /= 1024;
		u++;
	}
	const nf = new Intl.NumberFormat(intl, { maximumFractionDigits: 1, minimumFractionDigits: 0 });
	return `${nf.format(value)} ${units[u]}`;
}

function formatLoad(v: number, intl: string): string {
	return new Intl.NumberFormat(intl, { minimumFractionDigits: 2, maximumFractionDigits: 2 }).format(
		Number.isFinite(v) ? v : 0,
	);
}

/** Humanized uptime: the two largest units via Intl unit display. */
function formatUptime(totalSeconds: number, intl: string): string {
	const s = Math.max(0, Math.floor(totalSeconds));
	const d = Math.floor(s / 86400);
	const h = Math.floor((s % 86400) / 3600);
	const m = Math.floor((s % 3600) / 60);
	const unit = (value: number, u: "day" | "hour" | "minute") =>
		new Intl.NumberFormat(intl, { style: "unit", unit: u, unitDisplay: "short" }).format(value);
	if (d > 0) return h > 0 ? `${unit(d, "day")} ${unit(h, "hour")}` : unit(d, "day");
	if (h > 0) return m > 0 ? `${unit(h, "hour")} ${unit(m, "minute")}` : unit(h, "hour");
	return unit(m, "minute");
}

/* ---------- stat tile: the dashboard stat-card anatomy, verbatim ---------- */

function StatTile({
	label,
	value,
	sub,
	icon,
}: {
	label: string;
	value: ReactNode;
	sub: ReactNode;
	icon: ReactNode;
}) {
	return (
		<Card className="h-full min-w-0">
			<CardPanel className="flex h-full items-start justify-between gap-3 p-[18px]">
				<div className="flex min-w-0 flex-col gap-[3px]">
					<div className="ppm-stat-label break-words">{label}</div>
					<div className="ppm-stat-value tabular-nums">{value}</div>
					<div className="ppm-stat-sub break-words">{sub}</div>
				</div>
				<div className="ppm-state-icon shrink-0 max-sm:hidden">{icon}</div>
			</CardPanel>
		</Card>
	);
}

function TilesSkeleton() {
	return (
		<>
			<div className="ppm-stat-grid">
				{[0, 1, 2, 3].map((i) => (
					<Card key={i}>
						<CardPanel className="flex items-start justify-between gap-3 p-[18px]">
							<div className="flex flex-col gap-[6px]">
								<Skeleton className="h-3 w-[72px]" />
								<Skeleton className="h-[30px] w-12" />
								<Skeleton className="h-3 w-24" />
							</div>
							<Skeleton className="size-9 shrink-0 rounded-[9px]" />
						</CardPanel>
					</Card>
				))}
			</div>
			<div className="ppm-dash-grid">
				{[0, 1].map((i) => (
					<Card key={i}>
						<CardPanel className="flex items-start justify-between gap-3 p-[18px]">
							<div className="flex flex-col gap-[6px]">
								<Skeleton className="h-3 w-[72px]" />
								<Skeleton className="h-[30px] w-12" />
								<Skeleton className="h-3 w-24" />
							</div>
							<Skeleton className="size-9 shrink-0 rounded-[9px]" />
						</CardPanel>
					</Card>
				))}
			</div>
		</>
	);
}

/* ---------- area chart (custom SVG, no chart library) ---------- */

interface SeriesPoint {
	/** Unix seconds. */
	t: number;
	/** Percent 0..100. */
	v: number;
}

const CHART_H = 192;
const PAD_L = 38;
const PAD_R = 10;
const PAD_T = 12;
const PAD_B = 24;
const Y_TICKS = [0, 25, 50, 75, 100];

function AreaChart({
	points,
	series2,
	color2,
	formatValue,
	yMax,
	padL,
	intl,
	windowEnd,
	windowSec,
}: {
	points: SeriesPoint[];
	/** Optional second series over the same time domain (dual-line charts,
	    e.g. network in/out). Aligned with `points` by timestamp. */
	series2?: SeriesPoint[];
	/** Stroke/fill color of the second series. */
	color2?: string;
	/** Value formatter for the y-axis ticks and the tooltip. Defaults to
	    the percent formatting the original charts use. */
	formatValue?: (v: number) => string;
	/** Y domain top. Defaults to 100 (the percent charts); when set, the
	    axis auto-scales to 0..yMax instead. */
	yMax?: number;
	/** Left padding override (wide y-axis labels, e.g. "1.9 MB/s"). */
	padL?: number;
	intl: string;
	/** Live mode: anchor the x-domain to [windowEnd - windowSec, windowEnd]
	    so the series visibly scrolls as time passes. */
	windowEnd?: number;
	windowSec?: number;
}) {
	const wrapRef = useRef<HTMLDivElement>(null);
	const [width, setWidth] = useState(0);
	const [hover, setHover] = useState<number | null>(null);
	const gid = useId().replace(/[^a-zA-Z0-9]/g, "");
	const PL = padL ?? PAD_L;
	const yTop = yMax != null && yMax > 0 ? yMax : 100;
	const yTicks = yMax != null ? [0, 0.25, 0.5, 0.75, 1].map((f) => f * yTop) : Y_TICKS;

	useEffect(() => {
		const el = wrapRef.current;
		if (!el) return;
		const update = () => setWidth(el.clientWidth);
		update();
		const ro = new ResizeObserver(update);
		ro.observe(el);
		return () => ro.disconnect();
	}, []);

	const geom = useMemo(() => {
		if (width <= 0 || points.length < 2) return null;
		const plotW = width - PL - PAD_R;
		const plotH = CHART_H - PAD_T - PAD_B;
		let tMin = points[0].t;
		let tMax = points[points.length - 1].t;
		let pts = points;
		let pts2 = series2 ?? [];
		if (windowEnd != null && windowSec != null) {
			const wMin = windowEnd - windowSec;
			const inWindow = points.filter((p) => p.t >= wMin && p.t <= windowEnd);
			if (inWindow.length >= 2) {
				tMin = wMin;
				tMax = windowEnd;
				pts = inWindow;
				pts2 = pts2.filter((p) => p.t >= wMin && p.t <= windowEnd);
			}
		}
		if (tMax <= tMin) {
			tMin -= 30;
			tMax += 30;
		}
		const x = (t: number) => PL + ((t - tMin) / (tMax - tMin)) * plotW;
		const y = (v: number) => PAD_T + (1 - Math.min(1, Math.max(0, v / yTop))) * plotH;
		const xs = pts.map((p) => x(p.t));
		const line = pts
			.map((p, i) => `${i === 0 ? "M" : "L"}${x(p.t).toFixed(1)},${y(p.v).toFixed(1)}`)
			.join(" ");
		const bottom = PAD_T + plotH;
		const area = `${line} L${xs[xs.length - 1].toFixed(1)},${bottom} L${xs[0].toFixed(1)},${bottom} Z`;
		let line2: string | null = null;
		let area2: string | null = null;
		const byTime2 = new Map<number, number>();
		if (pts2.length >= 2) {
			for (const p of pts2) byTime2.set(p.t, p.v);
			line2 = pts2
				.map((p, i) => `${i === 0 ? "M" : "L"}${x(p.t).toFixed(1)},${y(p.v).toFixed(1)}`)
				.join(" ");
			area2 = `${line2} L${x(pts2[pts2.length - 1].t).toFixed(1)},${bottom} L${x(pts2[0].t).toFixed(1)},${bottom} Z`;
		}
		const xTicks = Array.from({ length: 5 }, (_, i) => tMin + ((tMax - tMin) * i) / 4);
		return { plotW, plotH, x, y, xs, pts, line, area, line2, area2, byTime2, xTicks, span: tMax - tMin, bottom };
	}, [width, points, series2, windowEnd, windowSec, PL, yTop]);

	const pctFmt = (v: number, digits = 0) => formatPercent(v, intl, digits);
	const timeFmt = useMemo(
		() =>
			new Intl.DateTimeFormat(
				intl,
				geom && geom.span > 86_400
					? { day: "numeric", month: "short" }
					: geom && geom.span <= 360
						? { hour: "2-digit", minute: "2-digit", second: "2-digit" }
						: { hour: "2-digit", minute: "2-digit" },
			),
		[intl, geom],
	);
	const tooltipTimeFmt = useMemo(
		() =>
			new Intl.DateTimeFormat(
				intl,
				geom && geom.span > 6 * 3600
					? { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }
					: { hour: "2-digit", minute: "2-digit" },
			),
		[intl, geom],
	);

	const onPointerMove = (e: ReactPointerEvent<SVGRectElement>) => {
		if (!geom) return;
		const rect = (e.currentTarget.ownerSVGElement as SVGSVGElement).getBoundingClientRect();
		const px = e.clientX - rect.left;
		// Nearest sample by x (binary search over the precomputed xs).
		let lo = 0;
		let hi = geom.xs.length - 1;
		while (lo < hi) {
			const mid = (lo + hi) >> 1;
			if (geom.xs[mid] < px) lo = mid + 1;
			else hi = mid;
		}
		const cand = [lo - 1, lo].filter((i) => i >= 0 && i < geom.xs.length);
		let best = cand[0] ?? 0;
		for (const i of cand) {
			if (Math.abs(geom.xs[i] - px) < Math.abs(geom.xs[best] - px)) best = i;
		}
		setHover(best);
	};

	const hoverPoint = hover != null && geom ? geom.pts[hover] : null;
	const hoverX = hover != null && geom ? geom.xs[hover] : 0;
	const hover2 = hoverPoint && geom ? geom.byTime2.get(hoverPoint.t) : undefined;
	const tipInset = series2 ? 66 : 54;

	return (
		<div ref={wrapRef} dir="ltr" className="relative w-full">
			{geom && (
				<svg
					width={width}
					height={CHART_H}
					className="block"
					role="img"
					onPointerLeave={() => setHover(null)}
				>
					<defs>
						<linearGradient id={`ppm-area-${gid}`} x1="0" y1="0" x2="0" y2="1">
							<stop offset="0%" stopColor="var(--accent-100, var(--primary))" stopOpacity={0.25} />
							<stop offset="100%" stopColor="var(--accent-100, var(--primary))" stopOpacity={0} />
						</linearGradient>
						{series2 && color2 && (
							<linearGradient id={`ppm-area2-${gid}`} x1="0" y1="0" x2="0" y2="1">
								<stop offset="0%" stopColor={color2} stopOpacity={0.25} />
								<stop offset="100%" stopColor={color2} stopOpacity={0} />
							</linearGradient>
						)}
					</defs>
					{/* grid + y labels (0..100%, or 0..yMax when auto-scaled) */}
					{yTicks.map((tick) => {
						const gy = geom.y(tick);
						return (
							<g key={tick}>
								<line
									x1={PL}
									x2={width - PAD_R}
									y1={gy}
									y2={gy}
									stroke="var(--border)"
									strokeWidth={1}
									opacity={tick === 0 ? 0.9 : 0.55}
								/>
								<text
									x={PL - 6}
									y={gy}
									textAnchor="end"
									dominantBaseline="middle"
									fontSize={10.5}
									fill="var(--muted-foreground)"
								>
									{formatValue ? formatValue(tick) : pctFmt(tick)}
								</text>
							</g>
						);
					})}
					{/* x time labels */}
					{geom.xTicks.map((tick, i) => (
						<text
							key={i}
							x={geom.x(tick)}
							y={CHART_H - 6}
							textAnchor={i === 0 ? "start" : i === geom.xTicks.length - 1 ? "end" : "middle"}
							fontSize={10.5}
							fill="var(--muted-foreground)"
						>
							{timeFmt.format(new Date(tick * 1000))}
						</text>
					))}
					{geom.area2 && color2 && (
						<path d={geom.area2} fill={`url(#ppm-area2-${gid})`} stroke="none" />
					)}
					<path d={geom.area} fill={`url(#ppm-area-${gid})`} stroke="none" />
					{geom.line2 && color2 && (
						<path
							d={geom.line2}
							fill="none"
							stroke={color2}
							strokeWidth={1.5}
							strokeLinejoin="round"
							strokeLinecap="round"
						/>
					)}
					<path
						d={geom.line}
						fill="none"
						stroke="var(--accent-100, var(--primary))"
						strokeWidth={1.5}
						strokeLinejoin="round"
						strokeLinecap="round"
					/>
					{hoverPoint && (
						<g>
							<line
								x1={hoverX}
								x2={hoverX}
								y1={PAD_T}
								y2={geom.bottom}
								stroke="var(--muted-foreground)"
								strokeWidth={1}
								strokeDasharray="3 3"
								opacity={0.5}
							/>
							<circle
								cx={hoverX}
								cy={geom.y(hoverPoint.v)}
								r={3.5}
								fill="var(--accent-100, var(--primary))"
								stroke="var(--background)"
								strokeWidth={1.5}
							/>
							{hover2 != null && color2 && (
								<circle
									cx={hoverX}
									cy={geom.y(hover2)}
									r={3.5}
									fill={color2}
									stroke="var(--background)"
									strokeWidth={1.5}
								/>
							)}
						</g>
					)}
					<rect
						x={PL}
						y={PAD_T}
						width={geom.plotW}
						height={geom.plotH}
						fill="transparent"
						onPointerMove={onPointerMove}
					/>
				</svg>
			)}
			{hoverPoint && geom && (
				<div
					className="pointer-events-none absolute top-0 z-10 flex -translate-x-1/2 flex-col items-center gap-0 rounded-[9px] border bg-popover px-[9px] py-[6px] whitespace-nowrap shadow-md"
					style={{ left: Math.min(Math.max(hoverX, tipInset), Math.max(tipInset, width - tipInset)) }}
				>
					{series2 ? (
						<>
							<span className="flex items-center gap-1.5 text-[13px] font-semibold text-popover-foreground tabular-nums">
								<span
									className="size-2 shrink-0 rounded-full"
									style={{ background: "var(--accent-100, var(--primary))" }}
								/>
								{formatValue ? formatValue(hoverPoint.v) : pctFmt(hoverPoint.v, 1)}
							</span>
							{hover2 != null && (
								<span className="flex items-center gap-1.5 text-[13px] font-semibold text-popover-foreground tabular-nums">
									<span
										className="size-2 shrink-0 rounded-full"
										style={{ background: color2 }}
									/>
									{formatValue ? formatValue(hover2) : pctFmt(hover2, 1)}
								</span>
							)}
						</>
					) : (
						<span className="text-[13px] font-semibold text-popover-foreground tabular-nums">
							{pctFmt(hoverPoint.v, 1)}
						</span>
					)}
					<span className="text-[11px] text-muted-foreground tabular-nums">
						{tooltipTimeFmt.format(new Date(hoverPoint.t * 1000))}
					</span>
				</div>
			)}
		</div>
	);
}

/** The panel's existing empty state (coss Empty composition), card-sized. */
function ChartEmpty() {
	const { t } = useLocale();
	return (
		<Empty className="px-[18px] py-6 md:py-6">
			<EmptyHeader>
				<EmptyMedia variant="icon">
					<IconActivity size={18} stroke={1.5} />
				</EmptyMedia>
				<EmptyTitle className="text-[15px] font-semibold">{t("empty")}</EmptyTitle>
				<EmptyDescription>{t("emptyHint")}</EmptyDescription>
			</EmptyHeader>
		</Empty>
	);
}

function ChartCard({
	title,
	icon,
	series,
	series2,
	color2,
	formatValue,
	yMax,
	padL,
	legend,
	className,
	latestText,
	loading,
	intl,
	windowEnd,
	windowSec,
}: {
	title: string;
	icon: ReactNode;
	series: SeriesPoint[];
	/** Optional second series (dual-line charts) + its color. */
	series2?: SeriesPoint[];
	color2?: string;
	/** Value formatter + auto-scaled y domain for non-percent charts. */
	formatValue?: (v: number) => string;
	yMax?: number;
	padL?: number;
	/** Legend row (colored dot + label) rendered above the chart. */
	legend?: { label: string; color: string }[];
	className?: string;
	latestText?: string;
	loading: boolean;
	intl: string;
	windowEnd?: number;
	windowSec?: number;
}) {
	return (
		<Card className={className}>
			<CardHeader className="border-b px-[18px] py-3">
				<CardTitle className="flex items-center gap-2 text-[14px]">
					{icon}
					{title}
				</CardTitle>
				{latestText ? (
					<CardDescription className="text-xs tabular-nums">{latestText}</CardDescription>
				) : null}
			</CardHeader>
			<CardPanel className="p-[18px]">
				{loading ? (
					<Skeleton className="h-[192px] w-full rounded-[9px]" />
				) : series.length < 2 ? (
					<ChartEmpty />
				) : (
					<>
						{legend && (
							<div className="mb-3 flex items-center gap-4">
								{legend.map((item) => (
									<span
										key={item.label}
										className="flex items-center gap-1.5 text-xs text-muted-foreground"
									>
										<span
											className="size-2 shrink-0 rounded-full"
											style={{ background: item.color }}
										/>
										{item.label}
									</span>
								))}
							</div>
						)}
						<AreaChart
							points={series}
							series2={series2}
							color2={color2}
							formatValue={formatValue}
							yMax={yMax}
							padL={padL}
							intl={intl}
							windowEnd={windowEnd}
							windowSec={windowSec}
						/>
					</>
				)}
			</CardPanel>
		</Card>
	);
}

/* ---------- page ---------- */

type RangeKey = "1" | "5" | "60" | "10080";

export function MonitoringPage() {
	const { t, lang } = useLocale();
	const intl = localeMeta(lang)?.intl ?? "en-US";
	const [sys, setSys] = useState<SystemInfo | null>(null);
	const [cacheStats, setCacheStats] = useState<CacheStats | null>(null);
	const [metrics, setMetrics] = useState<MetricsSummary | null>(null);
	const [metricsBusy, setMetricsBusy] = useState(false);
	const [metricsError, setMetricsError] = useState(false);
	const [range, setRange] = useState<RangeKey>("5");
	const [live, setLive] = useState(false);
	const [history, setHistory] = useState<SystemHistoryPoint[] | null>(null);
	/* First-load failure (no data yet) gets an error state + retry
	   instead of skeletons forever; later poll failures keep last good. */
	const [loadError, setLoadError] = useState(false);
	const [retryKey, setRetryKey] = useState(0);
	const sysRef = useRef<SystemInfo | null>(null);
	const historyRef = useRef<SystemHistoryPoint[] | null>(null);
	const retry = () => {
		setLoadError(false);
		setRetryKey((k) => k + 1);
	};
	/* Ticking clock while Live is on: anchors the charts' x-domain to
	   [now - range, now] so the series visibly scrolls, and drives the
	   seconds clock next to the Live button. */
	const [now, setNow] = useState(() => Math.floor(Date.now() / 1000));
	useEffect(() => {
		if (!live) return;
		setNow(Math.floor(Date.now() / 1000));
		const id = window.setInterval(() => setNow(Math.floor(Date.now() / 1000)), 1000);
		return () => window.clearInterval(id);
	}, [live]);
	const rangeSec = ({ "1": 60, "5": 300, "60": 3600, "10080": 604800 })[range];
	/* Live scrolling only makes sense on the short ranges; on 1h/1w the
	   toggle is disabled and any active live mode is dropped. */
	const liveAllowed = range === "1" || range === "5";
	useEffect(() => {
		if (!liveAllowed && live) setLive(false);
	}, [liveAllowed, live]);
	const nf = useMemo(() => new Intl.NumberFormat(intl), [intl]);
	const decimal = useMemo(
		() => new Intl.NumberFormat(intl, { maximumFractionDigits: 2 }),
		[intl],
	);
	const clockFmt = useMemo(
		() => new Intl.DateTimeFormat(intl, { hour: "2-digit", minute: "2-digit", second: "2-digit" }),
		[intl],
	);

	/* Live tiles: poll /api/system every 10s, pause while hidden, keep
	   the last good payload on error (same discipline as the dashboard). */
	useEffect(() => {
		let alive = true;
		const fetchOnce = async () => {
			if (document.hidden) return;
			try {
				const data = await api.getSystem();
				if (alive) {
					sysRef.current = data;
					setSys(data);
					setLoadError(false);
				}
			} catch {
				if (alive && !sysRef.current) setLoadError(true);
				/* otherwise keep the last good payload */
			}
		};
		fetchOnce();
		const id = window.setInterval(fetchOnce, 10000);
		const onVisible = () => {
			if (!document.hidden) fetchOnce();
		};
		document.addEventListener("visibilitychange", onVisible);
		return () => {
			alive = false;
			window.clearInterval(id);
			document.removeEventListener("visibilitychange", onVisible);
		};
	}, [retryKey]);

	/* HTTP cache per-host counters: same 10s poll discipline as the
	   system tiles, last good payload kept on error. */
	useEffect(() => {
		let alive = true;
		const fetchOnce = async () => {
			if (document.hidden) return;
			try {
				const data = await api.cacheStats();
				if (alive) setCacheStats(data);
				const summary = await api.metricsSummary();
				if (alive) setMetrics(summary);
			} catch {
				/* keep the last good payload */
			}
		};
		fetchOnce();
		const id = window.setInterval(fetchOnce, 10000);
		const onVisible = () => {
			if (!document.hidden) fetchOnce();
		};
		document.addEventListener("visibilitychange", onVisible);
		return () => {
			alive = false;
			window.clearInterval(id);
			document.removeEventListener("visibilitychange", onVisible);
		};
	}, [retryKey]);

	/* History for the selected range; a failed fetch keeps the previous
	   series, and only a first-load failure degrades to the empty state.
	   With Live on, the charts re-fetch on the backend sampler cadence
	   (10s) alongside the tiles; polling pauses while the tab is hidden
	   and resumes with an immediate fetch when it becomes visible. */
	useEffect(() => {
		let alive = true;
		const load = async () => {
			if (document.hidden) return;
			try {
				const d = await api.getSystemHistory(Number(range));
				if (alive) {
					historyRef.current = d.points;
					setHistory(d.points);
				}
			} catch {
				if (alive && !historyRef.current) setLoadError(true);
				/* otherwise keep the previous series */
			}
		};
		void load();
		if (!live) {
			return () => {
				alive = false;
			};
		}
		const id = window.setInterval(load, 10000);
		const onVisible = () => {
			if (!document.hidden) void load();
		};
		document.addEventListener("visibilitychange", onVisible);
		return () => {
			alive = false;
			window.clearInterval(id);
			document.removeEventListener("visibilitychange", onVisible);
		};
	}, [range, live, retryKey]);

	const seriesOf = (pick: (p: SystemHistoryPoint) => number | null): SeriesPoint[] => {
		if (!history) return [];
		const out: SeriesPoint[] = [];
		for (const p of history) {
			const v = pick(p);
			if (v != null && Number.isFinite(v)) out.push({ t: p.t, v });
		}
		return out;
	};
	const hostCpuSeries = seriesOf((p) => p.host_cpu);
	const hostMemSeries = seriesOf((p) => p.host_mem);
	const contCpuSeries = seriesOf((p) => p.container_cpu);
	const contMemSeries = seriesOf((p) => p.container_mem);
	/* Network throughput rides on the same history points (carried through
	   by the client normalizer as netInBps/netOutBps, bytes/sec). */
	type NetHistoryPoint = SystemHistoryPoint & {
		netInBps?: number | null;
		netOutBps?: number | null;
	};
	const netInSeries = seriesOf((p) => (p as NetHistoryPoint).netInBps ?? null);
	const netOutSeries = seriesOf((p) => (p as NetHistoryPoint).netOutBps ?? null);
	const netYMax =
		Math.max(1024, ...netInSeries.map((p) => p.v), ...netOutSeries.map((p) => p.v)) * 1.15;
	const lastText = (s: SeriesPoint[]) =>
		s.length > 0 ? formatPercent(s[s.length - 1].v, intl, 1) : undefined;

	/* The scrape endpoint needs the admin bearer token, so a plain
	   link cannot open it: fetch the exposition with the panel's
	   token and open the text as a blob document. */
	const viewScrape = async () => {
		if (metricsBusy) return;
		setMetricsBusy(true);
		setMetricsError(false);
		try {
			const text = await api.metricsText();
			const url = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
			window.open(url, "_blank", "noopener");
			window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
		} catch {
			setMetricsError(true);
		} finally {
			setMetricsBusy(false);
		}
	};

	const host = sys?.host;
	const container = sys?.container;
	const load = host && Array.isArray(host.load) ? host.load : [];

	return (
		<div className="ppm-page">
			<PageHeader
				title={t("monitoring")}
				icon={<IconGauge size={20} />}
				actions={
					<div className="flex flex-wrap items-center gap-2 max-md:w-full max-md:flex-col max-md:items-stretch">
						{live && (
							<span className="text-xs text-muted-foreground tabular-nums" dir="ltr">
								{clockFmt.format(new Date(now * 1000))}
							</span>
						)}
						<Button
							variant={live ? "primary" : "default"}
							size="sm"
							className="max-md:min-h-9 max-md:w-full"
							aria-pressed={live}
							aria-label={t("live")}
							disabled={!liveAllowed}
							onClick={() => setLive((v) => !v)}
						>
							<span
								className={`relative flex size-2 shrink-0 ${live ? "" : "text-primary"}`}
								aria-hidden="true"
							>
								{live && (
									<span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-current opacity-60" />
								)}
								<span className="relative inline-flex size-2 rounded-full bg-current" />
							</span>
							{t("live")}
						</Button>
						<div className="min-w-0 flex-1 sm:flex-none max-md:w-full max-md:[&_[data-slot=segmented-control]]:w-full max-md:[&_[data-slot=segmented-control-item]]:min-h-9 max-md:[&_[data-slot=segmented-control-item]]:min-w-0 max-md:[&_[data-slot=segmented-control-item]]:shrink max-md:[&_[data-slot=segmented-control-item]]:flex-1 max-md:[&_[data-slot=segmented-control-item]]:px-1 max-md:[&_[data-slot=segmented-control-item]]:text-center max-md:[&_[data-slot=segmented-control-item]]:leading-[1.3] max-md:[&_[data-slot=segmented-control-item]]:whitespace-nowrap">
						<Segmented
							value={range}
							onChange={setRange}
							ariaLabel={t("monitoring")}
							options={[
								{ value: "1", label: t("range1mShort") },
								{ value: "5", label: t("range5mShort") },
								{ value: "60", label: t("range1hShort") },
								{ value: "10080", label: t("range1wShort") },
							]}
						/>
						</div>
					</div>
				}
			/>
			<div className="ppm-page-body">
				{loadError && (!sys || history === null) ? (
					<ErrorState onRetry={retry} />
				) : (
					<>
				{!sys || !host || !container ? (
					<TilesSkeleton />
				) : (
					<>
						<div className="ppm-stat-grid">
							<StatTile
								label={t("hostCpu")}
								value={formatPercent(host.cpu_percent, intl)}
								sub={
									<>
										<span className="tabular-nums">{host.cores}</span> {t("cores")}
									</>
								}
								icon={<IconCpu size={18} stroke={1.5} />}
							/>
							<StatTile
								label={t("hostMemory")}
								value={formatPercent(host.mem_percent, intl)}
								sub={
									<span dir="ltr">
										{formatGB(host.mem_used_bytes, intl)} / {formatGB(host.mem_total_bytes, intl)}
									</span>
								}
								icon={<IconMemory size={18} stroke={1.5} />}
							/>
							<StatTile
								label={t("disk")}
								value={formatPercent(host.disk_percent, intl)}
								sub={
									<span dir="ltr">
										{formatGB(host.disk_used_bytes, intl)} / {formatGB(host.disk_total_bytes, intl)}
									</span>
								}
								icon={<IconDatabase size={18} stroke={1.5} />}
							/>
							<StatTile
								label={t("loadAverage")}
								value={<span dir="ltr">{formatLoad(load[0] ?? 0, intl)}</span>}
								sub={
									<span dir="ltr">
										{[0, 1, 2].map((i) => formatLoad(load[i] ?? 0, intl)).join(" · ")}
									</span>
								}
								icon={<IconGauge size={18} stroke={1.5} />}
							/>
						</div>
						<div className="ppm-dash-grid">
							<StatTile
								label={t("containerCpu")}
								value={formatPercent(container.cpu_percent, intl)}
								sub={formatUptime(container.uptime_seconds, intl)}
								icon={<IconCpu size={18} stroke={1.5} />}
							/>
							{container.mem_percent != null && container.mem_limit_bytes != null ? (
								<StatTile
									label={t("containerMemory")}
									value={formatPercent(container.mem_percent, intl)}
									sub={
										<span dir="ltr">
											{formatGB(container.mem_rss_bytes, intl)} /{" "}
											{formatGB(container.mem_limit_bytes, intl)}
										</span>
									}
									icon={<IconMemory size={18} stroke={1.5} />}
								/>
							) : (
								<StatTile
									label={t("containerMemory")}
									value={container.mem_host_percent != null ? formatPercent(container.mem_host_percent, intl) : <span dir="ltr">{formatGB(container.mem_current_bytes ?? container.mem_rss_bytes, intl)}</span>}
									sub={<span dir="ltr">{formatGB(container.mem_current_bytes ?? container.mem_rss_bytes, intl)}</span>}
									icon={<IconMemory size={18} stroke={1.5} />}
								/>
							)}
						</div>
					</>
				)}
				<div className="ppm-dash-grid">
					<ChartCard
						title={t("hostCpu")}
						icon={<IconCpu size={18} stroke={1.5} className="shrink-0 text-icon" />}
						series={hostCpuSeries}
						latestText={lastText(hostCpuSeries)}
						loading={history === null}
						intl={intl}
						windowEnd={live ? now : undefined}
						windowSec={rangeSec}
					/>
					<ChartCard
						title={t("hostMemory")}
						icon={<IconDatabase size={18} stroke={1.5} className="shrink-0 text-icon" />}
						series={hostMemSeries}
						latestText={lastText(hostMemSeries)}
						loading={history === null}
						intl={intl}
						windowEnd={live ? now : undefined}
						windowSec={rangeSec}
					/>
					<ChartCard
						title={t("containerCpu")}
						icon={<IconCpu size={18} stroke={1.5} className="shrink-0 text-icon" />}
						series={contCpuSeries}
						latestText={lastText(contCpuSeries)}
						loading={history === null}
						intl={intl}
						windowEnd={live ? now : undefined}
						windowSec={rangeSec}
					/>
					<ChartCard
						title={t("containerMemory")}
						icon={<IconDatabase size={18} stroke={1.5} className="shrink-0 text-icon" />}
						series={contMemSeries}
						latestText={lastText(contMemSeries)}
						loading={history === null}
						intl={intl}
						windowEnd={live ? now : undefined}
						windowSec={rangeSec}
					/>
					<ChartCard
						className="col-span-full"
						title={t("networkTraffic")}
						icon={<CfIcon name="product-network" size={18} className="shrink-0 text-icon" />}
						series={netInSeries}
						series2={netOutSeries}
						color2="var(--info)"
						formatValue={(v) => formatBytesPerSec(v, intl)}
						yMax={netYMax}
						padL={56}
						legend={[
							{ label: t("inbound"), color: "var(--accent-100, var(--primary))" },
							{ label: t("outbound"), color: "var(--info)" },
						]}
						loading={history === null}
						intl={intl}
						windowEnd={live ? now : undefined}
						windowSec={rangeSec}
					/>
				</div>
				<Card>
					<CardHeader className="border-b px-[18px] py-3">
						<CardTitle className="flex items-center gap-2 text-[14px]">
							<IconDatabase size={18} stroke={1.5} className="shrink-0 text-icon" />
							{t("cacheMonitoringTitle")}
						</CardTitle>
						<CardDescription className="text-xs">{t("cacheMonitoringDesc")}</CardDescription>
					</CardHeader>
					<CardPanel className="overflow-hidden p-0">
						{cacheStats === null ? (
							<div className="p-[18px]">
								<Skeleton className="h-[120px] w-full rounded-[9px]" />
							</div>
						) : cacheStats.hosts.length === 0 ? (
							<ChartEmpty />
						) : (
							<Table>
								<TableHeader>
									<TableRow>
										<TableHead>{t("cacheHost")}</TableHead>
										<TableHead>{t("cacheEntries")}</TableHead>
										<TableHead>{t("cacheHits")}</TableHead>
										<TableHead>{t("cacheMisses")}</TableHead>
										<TableHead>{t("cacheHitRatio")}</TableHead>
										<TableHead>{t("cacheRangeHits")}</TableHead>
										<TableHead>{t("cachePredictor")}</TableHead>
									</TableRow>
								</TableHeader>
								<TableBody>
									{cacheStats.hosts.map((host) => (
										<TableRow key={host.host_id}>
											<TableCell data-label={t("cacheHost")} className="min-w-0">
												<span dir="ltr" title={host.domains.join(", ") || `#${host.host_id}`} className="block max-w-full truncate font-medium md:max-w-[360px]">
													{host.domains.join(", ") || `#${host.host_id}`}
												</span>
											</TableCell>
											<TableCell data-label={t("cacheEntries")} className="tabular-nums">{nf.format(host.entries)}</TableCell>
											<TableCell data-label={t("cacheHits")} className="tabular-nums">{nf.format(host.hits)}</TableCell>
											<TableCell data-label={t("cacheMisses")} className="tabular-nums">{nf.format(host.misses)}</TableCell>
											<TableCell data-label={t("cacheHitRatio")} className="tabular-nums">
												{decimal.format(Math.min(Math.max(host.hit_ratio, 0), 1) * 100)}%
											</TableCell>
											<TableCell data-label={t("cacheRangeHits")} className="tabular-nums">{nf.format(host.range_hits)}</TableCell>
											<TableCell data-label={t("cachePredictor")} className="tabular-nums">
												{nf.format(host.predictor_bypasses)}
											</TableCell>
										</TableRow>
									))}
								</TableBody>
							</Table>
						)}
					</CardPanel>
				</Card>
				<Card>
					<CardHeader className="border-b px-[18px] py-3">
						<CardTitle className="flex items-center gap-2 text-[14px]">
							<IconActivity size={18} stroke={1.5} className="shrink-0 text-icon" />
							{t("metricsTitle")}
						</CardTitle>
						<CardDescription className="text-xs">{t("metricsDesc")}</CardDescription>
					</CardHeader>
					<CardPanel className="p-[18px]">
						{metrics === null ? (
							<Skeleton className="h-[72px] w-full rounded-[9px]" />
						) : (
							<div className="grid grid-cols-2 items-stretch gap-x-[18px] gap-y-3 sm:flex sm:flex-wrap sm:items-center sm:gap-x-8">
								{[
									[t("metricsRequests"), nf.format(metrics.requests_total)],
									[
										t("metricsHosts"),
										`${nf.format(metrics.proxy_hosts_enabled)}/${nf.format(metrics.proxy_hosts)}`,
									],
									[t("metricsCacheHits"), nf.format(metrics.cache.hits)],
									[t("metricsCacheMisses"), nf.format(metrics.cache.misses)],
									[t("metricsUptime"), formatUptime(metrics.uptime_seconds, intl)],
								].map(([label, value]) => (
									<div key={label} className="flex min-w-0 flex-col gap-[3px]">
										<div className="ppm-stat-label break-words">{label}</div>
										<div className="ppm-stat-value tabular-nums">{value}</div>
									</div>
								))}
								<div className="col-span-2 flex flex-wrap items-center gap-3 sm:ms-auto">
									<span dir="ltr" className="min-w-0 break-all font-mono text-[12px] text-muted-foreground">
										GET {metrics.scrape_path}
									</span>
									<Button size="sm" className="max-md:min-h-9 max-md:w-full" disabled={metricsBusy} onClick={() => void viewScrape()}>
										{t("metricsViewScrape")}
									</Button>
								</div>
								{metricsError && (
									<p className="w-full text-[12.5px] text-muted-foreground">{t("metricsScrapeFailed")}</p>
								)}
							</div>
						)}
					</CardPanel>
				</Card>
					</>
				)}
			</div>
		</div>
	);
}
