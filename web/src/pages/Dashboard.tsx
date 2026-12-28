import {
	useCallback,
	useEffect,
	useMemo,
	useRef,
	useState,
	type ReactNode,
} from "react";
import { Link } from "react-router-dom";
import {
	IconActivity,
	IconAlertTriangle,
	IconArrowDown,
	IconArrowUp,
	IconBan,
	IconBolt,
	IconCertificate,
	IconCircleCheck,
	IconCircleX,
	IconCloud,
	IconCpu,
	IconDatabase,
	IconExternalLink,
	IconGauge,
	IconGlobe,
	IconHistory,
	IconInfoCircle,
	IconListDetails,
	IconMemory,
	IconPlus,
	IconRefresh,
	IconRoute,
	IconServer,
	IconShield,
	IconShieldCheck,
	IconShieldLock,
	IconSparkles,
	IconStack2,
	IconWorld,
} from "@tabler/icons-react";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardPanel, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import {
	api,
	resource,
	type DdosStatus,
	type SecurityCheckStatus,
	type SecurityChecks,
} from "../api/client";
import type {
	AuditLogEntry,
	Certificate,
	DashboardData,
	ProxyHost,
	RequestLogStats,
	SystemHistory,
	SystemInfo,
	User,
} from "../api/types";
import { Segmented } from "../components/primitives";
import { PageHeader } from "../components/ui";
import { localeMeta, useLocale, type Dict } from "../context/LocaleContext";

const proxyRes = resource<ProxyHost>("proxy-hosts");
const certRes = resource<Certificate>("certificates");
const auditRes = resource<AuditLogEntry>("audit-log");

type SourceStatus = "loading" | "ready" | "error";
interface Source<T> {
	status: SourceStatus;
	data: T | null;
}

const loadingSource = <T,>(): Source<T> => ({ status: "loading", data: null });

function sourceFrom<T>(result: PromiseSettledResult<T>): Source<T> {
	return result.status === "fulfilled"
		? { status: "ready", data: result.value }
		: { status: "error", data: null };
}

function keepLastGood<T>(previous: Source<T>, result: PromiseSettledResult<T>): Source<T> {
	if (result.status === "fulfilled") return { status: "ready", data: result.value };
	return previous.data ? previous : { status: "error", data: null };
}

const clampPercent = (value: number | null | undefined) =>
	Math.min(100, Math.max(0, Number.isFinite(value) ? Number(value) : 0));

function formatNumber(value: number, intl: string, digits = 0): string {
	return new Intl.NumberFormat(intl, {
		maximumFractionDigits: digits,
		minimumFractionDigits: digits,
	}).format(Number.isFinite(value) ? value : 0);
}

function formatPercent(value: number | null | undefined, intl: string, digits = 0): string {
	if (value == null || !Number.isFinite(value)) return "—";
	return new Intl.NumberFormat(intl, {
		style: "percent",
		maximumFractionDigits: digits,
		minimumFractionDigits: digits,
	}).format(clampPercent(value) / 100);
}

/* Gauge numerals use Latin digits: IRANSans' Persian zero is a small
   dot that reads as punctuation at gauge size, and Latin digits keep
   the percent sign placement unambiguous inside the LTR arc. */
function formatGaugePercent(value: number | null, intl: string): string {
	if (value == null || !Number.isFinite(value)) return "—";
	const latin = intl.startsWith("fa") ? "fa-IR-u-nu-latn" : intl;
	return formatPercent(value, latin);
}

/* Percent values rendered inside RTL text get an LTR bidi isolate so
   the sign stays after the digits instead of jumping to the left. */
function PercentValue({ value, intl, digits = 0 }: { value: number; intl: string; digits?: number }) {
	return (
		<span dir="ltr" className="tabular-nums">
			{formatPercent(value, intl, digits)}
		</span>
	);
}

function formatBytes(bytes: number | null | undefined, intl: string): string {
	if (bytes == null || !Number.isFinite(bytes)) return "—";
	const units = ["B", "KB", "MB", "GB", "TB"];
	let value = Math.max(0, bytes);
	let unit = 0;
	while (value >= 1024 && unit < units.length - 1) {
		value /= 1024;
		unit++;
	}
	return `${formatNumber(value, intl, value >= 100 || unit === 0 ? 0 : 1)} ${units[unit]}`;
}

function formatBytesPerSecond(bytes: number | null | undefined, intl: string): string {
	return `${formatBytes(bytes, intl)}/s`;
}

function formatUptime(totalSeconds: number, intl: string): string {
	const seconds = Math.max(0, Math.floor(totalSeconds || 0));
	const days = Math.floor(seconds / 86400);
	const hours = Math.floor((seconds % 86400) / 3600);
	const minutes = Math.floor((seconds % 3600) / 60);
	const unit = (value: number, name: "day" | "hour" | "minute") =>
		new Intl.NumberFormat(intl, { style: "unit", unit: name, unitDisplay: "short" }).format(value);
	if (days > 0) return hours > 0 ? `${unit(days, "day")} ${unit(hours, "hour")}` : unit(days, "day");
	if (hours > 0) return minutes > 0 ? `${unit(hours, "hour")} ${unit(minutes, "minute")}` : unit(hours, "hour");
	return unit(minutes, "minute");
}

function timestampDate(value: number | string | null | undefined): Date | null {
	if (value == null) return null;
	const date =
		typeof value === "number"
			? new Date(value > 10_000_000_000 ? value : value * 1000)
			: new Date(value);
	return Number.isNaN(date.getTime()) ? null : date;
}

function formatTime(value: number | string | null | undefined, intl: string): string {
	const date = timestampDate(value);
	if (!date) return "—";
	const now = new Date();
	const sameDay =
		date.getFullYear() === now.getFullYear() &&
		date.getMonth() === now.getMonth() &&
		date.getDate() === now.getDate();
	return new Intl.DateTimeFormat(intl, {
		...(sameDay ? {} : { day: "numeric", month: "short" }),
		hour: "2-digit",
		minute: "2-digit",
	}).format(date);
}

function daysUntil(iso: string | null | undefined): number | null {
	if (!iso) return null;
	const expiry = new Date(iso);
	if (Number.isNaN(expiry.getTime())) return null;
	const now = new Date();
	const startToday = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
	const startExpiry = new Date(expiry.getFullYear(), expiry.getMonth(), expiry.getDate()).getTime();
	return Math.round((startExpiry - startToday) / 86_400_000);
}

function numericDashboardField(data: DashboardData | null, key: string): number | undefined {
	const value = data?.[key];
	return typeof value === "number" ? value : undefined;
}

function PanelError({ onRetry }: { onRetry: () => void }) {
	const { t } = useLocale();
	return (
		<div className="flex min-h-[144px] flex-1 flex-col items-center justify-center gap-[9px] px-[18px] py-6 text-center">
			<span className="flex size-9 items-center justify-center rounded-[9px] bg-destructive-bg text-destructive">
				<IconAlertTriangle size={18} stroke={1.5} />
			</span>
			<p className="text-sm text-muted-foreground">{t("dashDataUnavailable")}</p>
			<Button variant="outline" size="sm" onClick={onRetry}>
				<IconRefresh size={16} stroke={1.5} />
				{t("retry")}
			</Button>
		</div>
	);
}

function PanelSkeleton({ rows = 4 }: { rows?: number }) {
	return (
		<div className="flex flex-1 flex-col gap-[12px] p-[18px]" aria-hidden="true">
			{Array.from({ length: rows }, (_, index) => (
				<div key={index} className="flex items-center justify-between gap-[18px]">
					<Skeleton className="h-3 w-2/5" />
					<Skeleton className="h-3 w-1/5" />
				</div>
			))}
		</div>
	);
}

function PanelShell({
	title,
	description,
	icon,
	action,
	state = "ready",
	onRetry,
	className = "",
	children,
}: {
	title: string;
	description?: ReactNode;
	icon: ReactNode;
	action?: ReactNode;
	state?: SourceStatus;
	onRetry?: () => void;
	className?: string;
	children: ReactNode;
}) {
	return (
		<Card className={`h-full min-w-0 ${className}`}>
			<CardHeader className="border-b px-[18px] py-3">
				<div className="flex min-w-0 flex-col gap-[6px] sm:flex-row sm:items-start sm:justify-between sm:gap-[12px]">
					<div className="w-full min-w-0 sm:w-auto">
						<CardTitle className="flex items-center gap-2 text-[14px]">
							<span className="shrink-0 text-icon">{icon}</span>
							<span className="min-w-0 break-words">{title}</span>
						</CardTitle>
						{description ? (
							<CardDescription className="mt-[3px] break-words text-xs leading-5">{description}</CardDescription>
						) : null}
					</div>
					{action ? <div className="shrink-0 max-sm:[&_button]:min-h-9 max-sm:[&_a]:min-h-9">{action}</div> : null}
				</div>
			</CardHeader>
			{state === "loading" ? (
				<PanelSkeleton />
			) : state === "error" ? (
				<PanelError onRetry={onRetry ?? (() => undefined)} />
			) : (
				<CardPanel className="flex flex-1 flex-col p-[18px]">{children}</CardPanel>
			)}
		</Card>
	);
}

function ViewAllLink({ to }: { to: string }) {
	const { t } = useLocale();
	return (
		<Button variant="ghost" size="sm" className="max-md:min-h-9" render={<Link to={to} />}>
			{t("dashViewAll")}
		</Button>
	);
}

function EmptyPanel({ icon, title, description }: { icon: ReactNode; title: string; description?: string }) {
	return (
		<Empty className="min-h-[144px] flex-1 px-[18px] py-6 md:py-6">
			<EmptyHeader>
				<EmptyMedia variant="icon">{icon}</EmptyMedia>
				<EmptyTitle className="text-[15px] font-semibold">{title}</EmptyTitle>
				{description ? <EmptyDescription>{description}</EmptyDescription> : null}
			</EmptyHeader>
		</Empty>
	);
}

function gaugeColor(value: number | null): string {
	if (value == null) return "var(--muted-foreground)";
	if (value >= 90) return "var(--destructive)";
	if (value >= 70) return "var(--primary)";
	return "var(--success)";
}

function GaugeCard({
	label,
	value,
	sub,
	icon,
	intl,
}: {
	label: string;
	value: number | null;
	sub: ReactNode;
	icon: ReactNode;
	intl: string;
}) {
	const clamped = value == null ? 0 : clampPercent(value);
	const color = gaugeColor(value);
	const ticks = [0, 25, 50, 75, 100];
	return (
		<Card className="h-full min-w-0">
			<CardPanel className="flex h-full flex-col p-[18px]">
				<div className="flex items-center justify-between gap-[12px]">
					<div className="ppm-stat-label flex min-w-0 items-center gap-2">
						<span className="shrink-0 text-icon">{icon}</span>
						<span className="min-w-0 break-words leading-5">{label}</span>
					</div>
					<span
						className="size-[9px] shrink-0 rounded-full"
						style={{ backgroundColor: color }}
						aria-hidden="true"
					/>
				</div>

				<div className="relative mx-auto mt-[6px] w-full max-w-[180px]" dir="ltr">
					<svg viewBox="0 0 180 108" className="block w-full" role="img" aria-label={`${label}: ${formatGaugePercent(value, intl)}`}>
						<path
							d="M 18 90 A 72 72 0 0 1 162 90"
							fill="none"
							stroke="var(--border)"
							strokeWidth="14"
							strokeLinecap="round"
							pathLength={100}
						/>
						<path
							d="M 18 90 A 72 72 0 0 1 162 90"
							fill="none"
							stroke={color}
							strokeWidth="14"
							strokeLinecap="round"
							pathLength={100}
							strokeDasharray={`${clamped} 100`}
							style={{ transition: "stroke-dasharray 700ms ease, stroke 300ms ease" }}
						/>
						{ticks.map((tick) => {
							const angle = Math.PI * (1 - tick / 100);
							const inner = 55;
							const outer = tick % 50 === 0 ? 63 : 60;
							return (
								<line
									key={tick}
									x1={90 + Math.cos(angle) * inner}
									y1={90 - Math.sin(angle) * inner}
									x2={90 + Math.cos(angle) * outer}
									y2={90 - Math.sin(angle) * outer}
									stroke="var(--muted-foreground)"
									strokeWidth={tick % 50 === 0 ? 2 : 1.25}
									strokeLinecap="round"
									opacity={0.72}
								/>
							);
						})}
						<text x="18" y="106" textAnchor="middle" fontSize="10" fill="var(--muted-foreground)">
							0
						</text>
						<text x="162" y="106" textAnchor="middle" fontSize="10" fill="var(--muted-foreground)">
							100
						</text>
					</svg>
					<div className="pointer-events-none absolute inset-x-0 bottom-[18px] text-center">
						<span dir="ltr" className="text-[24px] font-semibold leading-none tabular-nums text-icon">
							{formatGaugePercent(value, intl)}
						</span>
					</div>
				</div>

				<div className="mt-auto pt-[6px] text-center text-xs leading-5 text-muted-foreground tabular-nums">
					{sub}
				</div>
			</CardPanel>
		</Card>
	);
}

function StatTile({
	label,
	value,
	sub,
	icon,
	to,
	valueClassName = "",
	subClassName = "",
}: {
	label: string;
	value: ReactNode;
	sub: ReactNode;
	icon: ReactNode;
	to: string;
	valueClassName?: string;
	subClassName?: string;
}) {
	return (
		<Link
			to={to}
			className="block h-full min-w-0 rounded-2xl outline-none transition-transform duration-150 hover:-translate-y-px focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background"
		>
			<Card className="h-full transition-colors hover:border-primary/40">
				<CardPanel className="flex h-full items-center p-[18px]">
					<div className="flex min-w-0 flex-1 flex-col gap-[3px]">
						<div className="ppm-stat-label flex items-center gap-[6px]">
							<span className="shrink-0 text-icon">{icon}</span>
							<span className="min-w-0 break-words leading-5">{label}</span>
						</div>
						<div className={`ppm-stat-value tabular-nums ${valueClassName}`}>{value}</div>
						<div className={`ppm-stat-sub break-words leading-5 sm:line-clamp-2 ${subClassName}`}>{sub}</div>
					</div>
				</CardPanel>
			</Card>
		</Link>
	);
}

interface NetworkPoint {
	t: number;
	inBps: number;
	outBps: number;
}

type NetRange = "1" | "5" | "60" | "10080";

function NetworkChart({
	history,
	intl,
	range,
	onRangeChange,
}: {
	history: SystemHistory;
	intl: string;
	range: NetRange;
	onRangeChange: (range: NetRange) => void;
}) {
	const { t } = useLocale();
	const wrapRef = useRef<HTMLDivElement>(null);
	const [width, setWidth] = useState(0);

	useEffect(() => {
		const element = wrapRef.current;
		if (!element) return;
		const update = () => setWidth(element.clientWidth);
		update();
		const observer = new ResizeObserver(update);
		observer.observe(element);
		return () => observer.disconnect();
	}, []);

	const points = useMemo<NetworkPoint[]>(
		() =>
			history.points
				.map((point) => {
					const raw = point as typeof point & {
						netInBps?: number | null;
						netOutBps?: number | null;
					};
					return {
						t: point.t,
						inBps: Math.max(0, raw.netInBps ?? 0),
						outBps: Math.max(0, raw.netOutBps ?? 0),
					};
				})
				.filter((point) => Number.isFinite(point.t))
				.sort((a, b) => a.t - b.t),
		[history.points],
	);

	const latest = points[points.length - 1];
	const geometry = useMemo(() => {
		if (width <= 0 || points.length < 2) return null;
		const height = 180;
		const padLeft = 54;
		const padRight = 12;
		const padTop = 12;
		const padBottom = 27;
		const plotWidth = Math.max(1, width - padLeft - padRight);
		const plotHeight = height - padTop - padBottom;
		const tMin = points[0].t;
		const tMax = points[points.length - 1].t;
		const span = Math.max(1, tMax - tMin);
		const maxValue = Math.max(1024, ...points.flatMap((point) => [point.inBps, point.outBps])) * 1.15;
		const x = (time: number) => padLeft + ((time - tMin) / span) * plotWidth;
		const y = (value: number) => padTop + (1 - Math.min(1, value / maxValue)) * plotHeight;
		const line = (key: "inBps" | "outBps") =>
			points.map((point, index) => `${index === 0 ? "M" : "L"}${x(point.t).toFixed(1)},${y(point[key]).toFixed(1)}`).join(" ");
		const bottom = padTop + plotHeight;
		const area = (key: "inBps" | "outBps") =>
			`${line(key)} L${x(points[points.length - 1].t).toFixed(1)},${bottom} L${x(points[0].t).toFixed(1)},${bottom} Z`;
		return {
			height,
			padLeft,
			padRight,
			bottom,
			maxValue,
			x,
			y,
			inLine: line("inBps"),
			outLine: line("outBps"),
			inArea: area("inBps"),
			outArea: area("outBps"),
			yTicks: [0, 0.25, 0.5, 0.75, 1].map((fraction) => fraction * maxValue),
			xTicks: Array.from({ length: 5 }, (_, index) => tMin + (span * index) / 4),
		};
	}, [points, width]);

	if (points.length < 2) {
		return <EmptyPanel icon={<IconActivity size={18} stroke={1.5} />} title={t("empty")} description={t("emptyHint")} />;
	}

	const spanSec = points.length > 1 ? points[points.length - 1].t - points[0].t : 0;
	const timeFormat = new Intl.DateTimeFormat(
		intl,
		spanSec > 86_400
			? { day: "numeric", month: "short" }
			: spanSec <= 360
				? { hour: "2-digit", minute: "2-digit", second: "2-digit" }
				: { hour: "2-digit", minute: "2-digit" },
	);
	return (
		<div className="flex flex-1 flex-col">
			<div className="mb-[9px] flex flex-wrap items-center gap-x-[18px] gap-y-[6px] text-xs text-muted-foreground">
				<span className="flex items-center gap-[6px]">
					<span className="size-2 rounded-full bg-primary" />
					<IconArrowDown size={14} stroke={1.5} className="text-icon" />
					{t("inbound")}
					<strong className="font-semibold text-foreground tabular-nums" dir="ltr">
						{formatBytesPerSecond(latest?.inBps, intl)}
					</strong>
				</span>
				<span className="flex items-center gap-[6px]">
					<span className="size-2 rounded-full bg-info" />
					<IconArrowUp size={14} stroke={1.5} className="text-icon" />
					{t("outbound")}
					<strong className="font-semibold text-foreground tabular-nums" dir="ltr">
						{formatBytesPerSecond(latest?.outBps, intl)}
					</strong>
				</span>
				<span className="ms-auto">
					<Segmented
						value={range}
						onChange={onRangeChange}
						ariaLabel={t("networkTraffic")}
						options={[
							{ value: "1", label: t("range1mShort") },
							{ value: "5", label: t("range5mShort") },
							{ value: "60", label: t("range1hShort") },
							{ value: "10080", label: t("range1wShort") },
						]}
					/>
				</span>
			</div>
			<div ref={wrapRef} dir="ltr" className="relative min-h-[180px] w-full flex-1">
				{geometry ? (
					<svg width={width} height={geometry.height} className="block" role="img" aria-label={t("networkTraffic")}>
						<defs>
							<linearGradient id="dash-network-in" x1="0" y1="0" x2="0" y2="1">
								<stop offset="0%" stopColor="var(--primary)" stopOpacity={0.28} />
								<stop offset="100%" stopColor="var(--primary)" stopOpacity={0} />
							</linearGradient>
							<linearGradient id="dash-network-out" x1="0" y1="0" x2="0" y2="1">
								<stop offset="0%" stopColor="var(--info)" stopOpacity={0.24} />
								<stop offset="100%" stopColor="var(--info)" stopOpacity={0} />
							</linearGradient>
						</defs>
						{geometry.yTicks.map((tick) => (
							<g key={tick}>
								<line
									x1={geometry.padLeft}
									x2={width - geometry.padRight}
									y1={geometry.y(tick)}
									y2={geometry.y(tick)}
									stroke="var(--border)"
									strokeWidth={1}
									opacity={tick === 0 ? 0.9 : 0.55}
								/>
								<text
									x={geometry.padLeft - 6}
									y={geometry.y(tick)}
									textAnchor="end"
									dominantBaseline="middle"
									fontSize={10.5}
									fill="var(--muted-foreground)"
								>
									{formatBytesPerSecond(tick, intl)}
								</text>
							</g>
						))}
						{geometry.xTicks.map((tick, index) => (
							<text
								key={tick}
								x={geometry.x(tick)}
								y={geometry.height - 6}
								textAnchor={index === 0 ? "start" : index === geometry.xTicks.length - 1 ? "end" : "middle"}
								fontSize={10.5}
								fill="var(--muted-foreground)"
							>
								{timeFormat.format(new Date(tick * 1000))}
							</text>
						))}
						<path d={geometry.outArea} fill="url(#dash-network-out)" />
						<path d={geometry.inArea} fill="url(#dash-network-in)" />
						<path d={geometry.outLine} fill="none" stroke="var(--info)" strokeWidth={1.8} strokeLinejoin="round" strokeLinecap="round" />
						<path d={geometry.inLine} fill="none" stroke="var(--primary)" strokeWidth={1.8} strokeLinejoin="round" strokeLinecap="round" />
					</svg>
				) : (
					<Skeleton className="h-[180px] w-full rounded-[9px]" />
				)}
			</div>
		</div>
	);
}

const CHECK_TITLES: Record<string, keyof Dict> = {
	admin_2fa: "secCheckAdmin2fa",
	panel_https: "secCheckPanelHttps",
	private_upstreams: "secCheckPrivateUpstreams",
	ssl_forced: "secCheckSslForced",
	hsts: "secCheckHsts",
	cert_expiry: "secCheckCertExpiry",
	session_timeout: "secCheckSessionTimeout",
	secret_file_perms: "secCheckSecretFilePerms",
	acme_configured: "secCheckAcmeConfigured",
	login_limiter: "secCheckLoginLimiter",
	admin_count: "secCheckAdminCount",
	cloudflare_token: "secCheckCloudflareToken",
	block_exploits: "secCheckBlockExploits",
	streams_exposure: "secCheckStreamsExposure",
	access_list_protection: "secCheckAccessListProtection",
	certificate_key_perms: "secCheckCertificateKeyPerms",
	data_integrity: "secCheckDataIntegrity",
	security_headers: "secCheckSecurityHeaders",
	cert_key_strength: "secCheckCertKeyStrength",
	wildcard_certs: "secCheckWildcardCerts",
	cert_chain: "secCheckCertChain",
	password_age: "secCheckPasswordAge",
	disk_usage: "secCheckDiskUsage",
	memory_pressure: "secCheckMemoryPressure",
	backup_status: "secCheckBackupStatus",
	error_rate: "secCheckErrorRate",
	failed_logins: "secCheckFailedLogins",
	access_list_coverage: "secCheckAccessListCoverage",
	panel_direct_port: "secCheckPanelDirectPort",
	version_info: "secCheckVersionInfo",
};

const SECURITY_META: Record<
	SecurityCheckStatus,
	{ label: keyof Dict; icon: ReactNode; barClass: string; textClass: string; pillClass: string }
> = {
	pass: {
		label: "securityPass",
		icon: <IconCircleCheck size={16} stroke={1.5} />,
		barClass: "bg-success",
		textClass: "text-success",
		pillClass: "bg-success-bg text-success-text",
	},
	warn: {
		label: "securityWarn",
		icon: <IconAlertTriangle size={16} stroke={1.5} />,
		barClass: "bg-warning",
		textClass: "text-warning",
		pillClass: "bg-warning-bg text-warning-text",
	},
	fail: {
		label: "securityFail",
		icon: <IconCircleX size={16} stroke={1.5} />,
		barClass: "bg-destructive",
		textClass: "text-destructive",
		pillClass: "bg-destructive-bg text-destructive-text",
	},
	info: {
		label: "securityInfo",
		icon: <IconInfoCircle size={16} stroke={1.5} />,
		barClass: "bg-info",
		textClass: "text-info",
		pillClass: "bg-info-bg text-info-foreground",
	},
};

function securityCounts(data: SecurityChecks | null) {
	const counts: Record<SecurityCheckStatus, number> = { pass: 0, warn: 0, fail: 0, info: 0 };
	for (const check of data?.checks ?? []) counts[check.status]++;
	return { counts, total: data?.checks.length ?? 0 };
}

function SecurityPanel({ data, intl }: { data: SecurityChecks; intl: string }) {
	const { t } = useLocale();
	const { counts, total } = securityCounts(data);
	const problems = data.checks
		.filter((check) => check.status === "fail" || check.status === "warn")
		.sort((a, b) => (a.status === b.status ? 0 : a.status === "fail" ? -1 : 1))
		.slice(0, 4);
	const statuses: SecurityCheckStatus[] = ["pass", "warn", "fail", "info"];

	return (
		<div className="flex flex-1 flex-col">
			<div className="flex h-[12px] w-full overflow-hidden rounded-full bg-muted" aria-label={t("dashSecuritySummary")}>
				{statuses.map((status) =>
					counts[status] > 0 && total > 0 ? (
						<span
							key={status}
							className={`${SECURITY_META[status].barClass} h-full transition-[width] duration-500`}
							style={{ width: `${(counts[status] / total) * 100}%` }}
						/>
					) : null,
				)}
			</div>
			<div className="mt-[12px] grid grid-cols-2 items-stretch gap-[9px]">
				{statuses.map((status) => (
					<div key={status} className="flex items-center justify-between gap-[9px] rounded-[9px] bg-muted/50 px-[9px] py-[6px]">
						<span className={`flex min-w-0 items-center gap-[6px] text-xs ${SECURITY_META[status].textClass}`}>
							{SECURITY_META[status].icon}
							<span className="min-w-0 break-words">{t(SECURITY_META[status].label)}</span>
						</span>
						<strong className="text-sm tabular-nums">{formatNumber(counts[status], intl)}</strong>
					</div>
				))}
			</div>

			<div className="mt-[18px] flex items-center gap-2 text-sm font-semibold">
				<IconShieldLock size={16} stroke={1.5} className="shrink-0 text-icon" />
				{t("dashTopSecurityProblems")}
			</div>
			{problems.length === 0 ? (
				<div className="mt-[9px] flex flex-1 items-center gap-[9px] rounded-[9px] bg-success-bg px-[12px] py-[9px] text-sm text-success-text">
					<IconShieldCheck size={18} stroke={1.5} className="shrink-0" />
					{t("dashNoSecurityProblems")}
				</div>
			) : (
				<ul className="mt-[6px] flex flex-1 flex-col divide-y divide-border">
					{problems.map((check) => {
						const meta = SECURITY_META[check.status];
						const titleKey = CHECK_TITLES[check.id];
						return (
							<li key={check.id}>
								<Link to="/security" className="flex items-center gap-[9px] py-[9px] outline-none focus-visible:ring-2 focus-visible:ring-ring">
									<span className={`shrink-0 ${meta.textClass}`}>{meta.icon}</span>
									<span className="min-w-0 flex-1 break-words text-sm">{titleKey ? t(titleKey) : (check.title ?? check.id)}</span>
									<span className={`shrink-0 rounded-full px-2 py-0.5 text-xs font-medium ${meta.pillClass}`}>
										{t(meta.label)}
									</span>
								</Link>
							</li>
						);
					})}
				</ul>
			)}
			<div className="mt-auto flex items-center justify-between gap-[9px] border-t pt-[12px] text-xs text-muted-foreground">
				<span className="flex items-center gap-[6px]">
					<IconShieldCheck size={15} stroke={1.5} className="text-icon" />
					{t("dashSecurityScore")}
				</span>
				<strong className="text-sm text-foreground tabular-nums">
					{total > 0 ? formatPercent((counts.pass / total) * 100, intl) : "—"} · {formatNumber(counts.pass, intl)}/{formatNumber(total, intl)}
				</strong>
			</div>
		</div>
	);
}

function CertificatePill({ host, certificates, intl }: { host: ProxyHost; certificates: Certificate[] | null; intl: string }) {
	const { t } = useLocale();
	if (!host.certificate_id) return null;
	const certificate = certificates?.find((item) => item.id === host.certificate_id);
	const days = daysUntil(certificate?.expires_at);
	if (days == null) {
		return (
			<span className="inline-flex items-center gap-[3px] rounded-full bg-muted px-2 py-0.5 text-xs text-muted-foreground">
				<IconCertificate size={13} stroke={1.5} />
				SSL
			</span>
		);
	}
	const className =
		days < 0
			? "bg-destructive-bg text-destructive-text"
			: days <= 30
				? "bg-warning-bg text-warning-text"
				: "bg-success-bg text-success-text";
	const label = days < 0 ? t("expired") : days === 0 ? t("expiresToday") : `${formatNumber(days, intl)} ${t("daysLeft")}`;
	return (
		<span className={`inline-flex items-center gap-[3px] rounded-full px-2 py-0.5 text-xs font-medium ${className}`}>
			<IconCertificate size={13} stroke={1.5} />
			{label}
		</span>
	);
}

function HostsPanel({
	hosts,
	certificates,
	intl,
}: {
	hosts: ProxyHost[];
	certificates: Certificate[] | null;
	intl: string;
}) {
	const { t } = useLocale();
	const visible = [...hosts]
		.sort((a, b) => Number(b.enabled) - Number(a.enabled) || (a.domain_names[0] ?? "").localeCompare(b.domain_names[0] ?? ""))
		.slice(0, 5);

	if (visible.length === 0) {
		return <EmptyPanel icon={<IconRoute size={18} stroke={1.5} />} title={t("dashHostsEmpty")} description={t("emptyHint")} />;
	}

	return (
		<ul className="flex flex-1 flex-col divide-y divide-border">
			{visible.map((host) => {
				const domain = host.domain_names[0] ?? `#${host.id}`;
				const linkDomain = domain.replace(/^\*\./, "");
				const upstreamCount = host.upstreams?.length ?? 0;
				const geoCount = host.geo_rules?.length ?? 0;
				return (
					<li key={host.id} className="flex min-w-0 flex-wrap items-center gap-x-[12px] gap-y-[6px] py-[10px] first:pt-0 last:pb-0">
						<span
							className={`flex size-9 shrink-0 items-center justify-center rounded-[9px] ${
								host.enabled ? "bg-icon-tile text-icon" : "bg-muted text-muted-foreground"
							}`}
						>
							<IconWorld size={18} stroke={1.5} />
						</span>
						<div className="w-full min-w-0 flex-1 sm:w-auto sm:min-w-[150px]">
							<div className="flex min-w-0 items-center gap-[6px]">
								<a
									href={`https://${linkDomain}`}
									target="_blank"
									rel="noopener noreferrer"
									dir="ltr"
									title={domain}
									className="min-w-0 truncate text-sm font-semibold text-primary hover:underline"
								>
									{domain}
								</a>
								<IconExternalLink size={13} stroke={1.5} className="shrink-0 text-muted-foreground" />
								{!host.enabled ? (
									<span className="shrink-0 rounded-full bg-muted px-2 py-0.5 text-xs text-muted-foreground">
										{t("disabled")}
									</span>
								) : null}
							</div>
							<div className="mt-[3px] truncate text-xs text-muted-foreground" dir="ltr" title={`${host.forward_scheme}://${host.forward_host}:${host.forward_port}`}>
								{host.forward_scheme}://{host.forward_host}:{host.forward_port}
							</div>
						</div>
						<div className="flex w-full flex-wrap items-center gap-[6px] sm:ms-auto sm:w-auto sm:shrink-0 sm:justify-end">
							{upstreamCount > 1 ? (
								<span className="inline-flex items-center gap-[3px] rounded-full bg-info-bg px-2 py-0.5 text-xs font-medium text-info-foreground">
									<IconStack2 size={13} stroke={1.5} />
									LB ×{formatNumber(upstreamCount, intl)}
								</span>
							) : null}
							{geoCount > 0 ? (
								<span className="inline-flex items-center gap-[3px] rounded-full bg-success-bg px-2 py-0.5 text-xs font-medium text-success-text">
									<IconGlobe size={13} stroke={1.5} />
									{formatNumber(geoCount, intl)}
								</span>
							) : null}
							<CertificatePill host={host} certificates={certificates} intl={intl} />
						</div>
					</li>
				);
			})}
		</ul>
	);
}

function auditLabel(entry: AuditLogEntry, t: (key: keyof Dict) => string): string {
	const action = entry.action.toLowerCase();
	if (action === "login") return t("dashAuditLogin");
	if (action.includes("login_2fa_failed") || action.includes("login_failed")) return t("dashAuditLoginFailed");
	if (action === "step_up") return t("dashAuditStepUp");
	if (action.includes("step_up_failed")) return t("dashAuditStepUpFailed");
	if (action.includes("panel_domain")) return t("dashAuditPanelDomain");
	if (action.includes("cloudflare")) return t("dashAuditCloudflare");
	if (action.includes("ddos")) return t("dashAuditDdos");
	if (action.includes("perf")) return t("dashAuditPerf");
	if (action.includes("cache_clear")) return t("dashAuditCache");
	if (action.includes("geoip")) return t("dashAuditGeoip");
	if (action.startsWith("ai_")) return t("dashAuditAssistant");
	if (action === "create" || action === "setup") return t("dashAuditCreated");
	if (action === "update" || action.includes("profile_update") || action.includes("password_change")) {
		return entry.resource === "settings" ? t("dashAuditSettings") : t("dashAuditUpdated");
	}
	if (action === "delete") return t("dashAuditDeleted");
	if (action === "toggle") return t("dashAuditToggled");
	if (entry.resource === "certificates" || action.includes("acme") || action === "renew" || action === "download") {
		return t("dashAuditCertificate");
	}
	if (entry.resource === "settings") return t("dashAuditSettings");
	return t("dashAuditGeneric");
}

function resourceLabel(resource: string, t: (key: keyof Dict) => string): string {
	switch (resource) {
		case "proxy-hosts":
			return t("proxyHosts");
		case "redirection-hosts":
			return t("totalRedirect");
		case "dead-hosts":
			return t("totalDead");
		case "streams":
			return t("streams");
		case "certificates":
			return t("certificates");
		case "access-lists":
			return t("accessLists");
		case "users":
			return t("users");
		case "settings":
			return t("settings");
		case "cloudflare":
			return t("cloudflare");
		case "panel_domain":
			return t("panelDomain");
		case "ddos":
			return t("ddosProtection");
		case "perf":
			return t("performance");
		case "geoip":
			return t("geoDns");
		case "ai":
			return t("assistant");
		default:
			return resource.replace(/[-_]/g, " ");
	}
}

function ActivityPanel({ entries, intl }: { entries: AuditLogEntry[]; intl: string }) {
	const { t } = useLocale();
	const visible = [...entries].sort((a, b) => b.created_at - a.created_at).slice(0, 6);
	if (visible.length === 0) {
		return <EmptyPanel icon={<IconHistory size={18} stroke={1.5} />} title={t("dashActivityEmpty")} description={t("emptyHint")} />;
	}
	return (
		<ul className="flex flex-1 flex-col divide-y divide-border">
			{visible.map((entry) => (
				<li key={entry.id} className="flex min-w-0 items-center gap-[12px] py-[9px] first:pt-0 last:pb-0">
					<span className="flex size-9 shrink-0 items-center justify-center rounded-[9px] bg-icon-tile text-icon">
						<IconHistory size={17} stroke={1.5} />
					</span>
					<div className="min-w-0 flex-1">
						<div className="break-words text-sm font-medium">{auditLabel(entry, t)}</div>
						<div className="mt-[2px] break-words text-xs text-muted-foreground">
							{resourceLabel(entry.resource, t)}
							{entry.resource_id ? (
								<>
									{" · "}
									<span dir="ltr">#{entry.resource_id}</span>
								</>
							) : null}
							{" · "}
							{entry.user_name ?? (entry.user_id > 0 ? `${t("dashAuditUser")} ${entry.user_id}` : t("dashAuditSystem"))}
						</div>
					</div>
					<time className="shrink-0 text-xs text-muted-foreground tabular-nums">{formatTime(entry.created_at, intl)}</time>
				</li>
			))}
		</ul>
	);
}

function DdosPanel({ data, intl }: { data: DdosStatus; intl: string }) {
	const { t } = useLocale();
	const events = [...(data.events ?? [])]
		.sort((a, b) => Number(timestampDate(b.at ?? b.time)?.getTime() ?? 0) - Number(timestampDate(a.at ?? a.time)?.getTime() ?? 0))
		.slice(0, 5);
	const whitelistCount = data.settings?.whitelist?.length ?? 0;

	return (
		<div className="flex flex-1 flex-col">
			<div className="grid grid-cols-3 items-stretch gap-[9px]">
				<div className="min-w-0 rounded-[9px] bg-muted/50 px-[9px] py-[9px] text-center">
					<div className="text-lg font-semibold tabular-nums">{formatNumber(data.counters.rate_limited_1h, intl)}</div>
					<div className="mt-[2px] text-[11px] leading-4 text-muted-foreground">{t("ddosRateLimited1h")}</div>
				</div>
				<div className="min-w-0 rounded-[9px] bg-muted/50 px-[9px] py-[9px] text-center">
					<div className="text-lg font-semibold tabular-nums">{formatNumber(data.active_bans.length, intl)}</div>
					<div className="mt-[2px] text-[11px] leading-4 text-muted-foreground">{t("ddosActiveBans")}</div>
				</div>
				<div className="min-w-0 rounded-[9px] bg-muted/50 px-[9px] py-[9px] text-center">
					<div className="text-lg font-semibold tabular-nums">{formatNumber(whitelistCount, intl)}</div>
					<div className="mt-[2px] text-[11px] leading-4 text-muted-foreground">{t("dashWhitelistCount")}</div>
				</div>
			</div>

			{events.length === 0 ? (
				<div className="mt-[12px] flex flex-1 items-center gap-[9px] rounded-[9px] bg-success-bg px-[12px] py-[9px] text-sm text-success-text">
					<IconShieldCheck size={18} stroke={1.5} className="shrink-0" />
					<span>
						{t("dashNoDdosAttacks")}
						<span className="block text-xs opacity-80">{t("ddosNoEvents")}</span>
					</span>
				</div>
			) : (
				<ul className="mt-[6px] flex flex-1 flex-col divide-y divide-border">
					{events.map((event, index) => (
						<li key={`${event.ip}-${event.at ?? event.time}-${index}`} className="flex min-w-0 items-center gap-[9px] py-[8px]">
							<span className={`shrink-0 ${event.kind === "banned" ? "text-destructive" : "text-warning"}`}>
								{event.kind === "banned" ? <IconBan size={16} stroke={1.5} /> : <IconShield size={16} stroke={1.5} />}
							</span>
							<div className="min-w-0 flex-1">
								<div className="break-all text-sm font-medium" dir="ltr" title={event.ip}>
									{event.ip}
								</div>
								<div className="break-all text-xs text-muted-foreground" dir="ltr" title={event.host}>
									{event.host}
								</div>
							</div>
							<div className="shrink-0 text-end">
								<div className="text-xs font-semibold tabular-nums">×{formatNumber(event.count, intl)}</div>
								<div className="text-[11px] text-muted-foreground tabular-nums">{formatTime(event.at ?? event.time, intl)}</div>
							</div>
						</li>
					))}
				</ul>
			)}
			<div className="mt-auto flex items-center justify-between gap-[9px] border-t pt-[12px] text-xs text-muted-foreground">
				<span className="flex items-center gap-[6px]">
					<IconShield size={15} stroke={1.5} className="text-icon" />
					{t("ddosEnabled")}
				</span>
				<strong className={data.enabled ? "text-success" : "text-destructive"}>
					{data.enabled ? t("enabled") : t("disabled")}
				</strong>
			</div>
		</div>
	);
}

function QuickActionsPanel({ isAdmin }: { isAdmin: boolean }) {
	const { t } = useLocale();
	const actions = isAdmin
		? [
				{ to: "/hosts/proxy", label: t("dashNewProxyHost"), icon: <IconPlus size={19} stroke={1.5} /> },
				{ to: "/performance", label: t("performance"), icon: <IconGauge size={19} stroke={1.5} /> },
				{ to: "/security", label: t("securityChecks"), icon: <IconShieldLock size={19} stroke={1.5} /> },
				{ to: "/cloudflare", label: t("cloudflare"), icon: <IconCloud size={19} stroke={1.5} /> },
				{ to: "/assistant", label: t("assistant"), icon: <IconSparkles size={19} stroke={1.5} /> },
			]
		: [
				{ to: "/hosts/proxy", label: t("proxyHosts"), icon: <IconRoute size={19} stroke={1.5} /> },
				{ to: "/certificates", label: t("certificates"), icon: <IconCertificate size={19} stroke={1.5} /> },
				{ to: "/access", label: t("accessLists"), icon: <IconShieldCheck size={19} stroke={1.5} /> },
				{ to: "/geodns", label: t("geoDns"), icon: <IconGlobe size={19} stroke={1.5} /> },
				{ to: "/profile", label: t("profile"), icon: <IconListDetails size={19} stroke={1.5} /> },
			];

	return (
		<div className="grid flex-1 grid-cols-2 gap-[9px]">
			{actions.map((action, index) => (
				<Link
					key={action.to + action.label}
					to={action.to}
					className={`flex min-h-[72px] flex-col items-center justify-center gap-[6px] rounded-[9px] border bg-muted/35 px-[9px] py-[12px] text-center text-sm font-medium outline-none transition-colors hover:border-primary/40 hover:bg-accent/60 focus-visible:ring-2 focus-visible:ring-ring ${
						index === actions.length - 1 ? "col-span-2" : ""
					}`}
				>
					<span className="flex size-9 items-center justify-center rounded-[9px] bg-icon-tile text-icon">{action.icon}</span>
					<span className="min-w-0 break-words leading-5">{action.label}</span>
				</Link>
			))}
		</div>
	);
}

function DashboardSkeleton() {
	return (
		<>
			<div className="grid grid-cols-2 items-stretch gap-3 md:gap-[18px] xl:grid-cols-4" aria-hidden="true">
				{[0, 1, 2, 3].map((index) => (
					<Card key={index} className="h-full">
						<CardPanel className="flex h-full flex-col items-center p-[18px]">
							<Skeleton className="h-3 w-24 self-start" />
							<Skeleton className="mt-[18px] h-[90px] w-full max-w-[180px] rounded-t-full" />
							<Skeleton className="mt-[12px] h-3 w-32" />
						</CardPanel>
					</Card>
				))}
			</div>
			<div className="grid grid-cols-2 items-stretch gap-3 md:gap-[18px] lg:grid-cols-3 xl:grid-cols-6" aria-hidden="true">
				{[0, 1, 2, 3, 4, 5].map((index) => (
					<Card key={index} className="h-full">
						<CardPanel className="flex h-full items-start justify-between gap-[12px] p-[18px]">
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
			{[0, 1].map((row) => (
				<div key={row} className="grid gap-[18px] lg:grid-cols-2 xl:grid-cols-3" aria-hidden="true">
					{[0, 1, 2].map((index) => (
						<Card key={index} className={`h-full ${index === 2 ? "lg:col-span-2 xl:col-span-1" : ""}`}>
							<CardHeader className="border-b px-[18px] py-3">
								<Skeleton className="h-4 w-32" />
								<Skeleton className="h-3 w-24" />
							</CardHeader>
							<PanelSkeleton rows={5} />
						</Card>
					))}
				</div>
			))}
		</>
	);
}

export function DashboardPage() {
	const { lang, t } = useLocale();
	const intl = localeMeta(lang)?.intl ?? "en-US";
	const [initialLoading, setInitialLoading] = useState(true);
	const [refreshing, setRefreshing] = useState(false);
	const [isAdmin, setIsAdmin] = useState<boolean | null>(null);
	const [dashboard, setDashboard] = useState<Source<DashboardData>>(loadingSource);
	const [system, setSystem] = useState<Source<SystemInfo>>(loadingSource);
	const [history, setHistory] = useState<Source<SystemHistory>>(loadingSource);
	const [netRange, setNetRange] = useState<NetRange>("5");
	const netRangeRef = useRef(netRange);
	netRangeRef.current = netRange;
	const [requestStats, setRequestStats] = useState<Source<RequestLogStats>>(loadingSource);
	const [hosts, setHosts] = useState<Source<ProxyHost[]>>(loadingSource);
	const [certificates, setCertificates] = useState<Source<Certificate[]>>(loadingSource);
	const [audit, setAudit] = useState<Source<AuditLogEntry[]>>(loadingSource);
	const [security, setSecurity] = useState<Source<SecurityChecks>>(loadingSource);
	const [ddos, setDdos] = useState<Source<DdosStatus>>(loadingSource);

	const adminRef = useRef(false);
	const lastSystemPollRef = useRef(0);
	const lastAdminPollRef = useRef(0);

	const loadSystem = useCallback(async () => {
		const result = await Promise.allSettled([api.getSystem()]);
		lastSystemPollRef.current = Date.now();
		setSystem((previous) => keepLastGood(previous, result[0]));
	}, []);

	const loadAdmin = useCallback(async () => {
		if (!adminRef.current) return;
		const [securityResult, ddosResult] = await Promise.allSettled([
			api.securityChecks(),
			api.ddosStatus(),
		]);
		lastAdminPollRef.current = Date.now();
		setSecurity((previous) => keepLastGood(previous, securityResult));
		setDdos((previous) => keepLastGood(previous, ddosResult));
	}, []);

	const loadDashboard = useCallback(
		async (showSkeleton: boolean) => {
			if (showSkeleton) setInitialLoading(true);
			else setRefreshing(true);
			try {
				const [
					meResult,
					dashboardResult,
					systemResult,
					historyResult,
					statsResult,
					hostsResult,
					certificatesResult,
					auditResult,
				] = await Promise.allSettled([
					api.me(),
					api.dashboard(),
					api.getSystem(),
					api.getSystemHistory(Number(netRangeRef.current)),
					api.getRequestLogStats(),
					proxyRes.list(),
					certRes.list(),
					auditRes.list(),
				]);

				const me: User | null = meResult.status === "fulfilled" ? meResult.value : null;
				const admin = me?.roles?.includes("admin") ?? false;
				adminRef.current = admin;
				setIsAdmin(admin);
				setDashboard(sourceFrom(dashboardResult));
				setSystem(sourceFrom(systemResult));
				setHistory(sourceFrom(historyResult));
				setRequestStats(sourceFrom(statsResult));
				setHosts(sourceFrom(hostsResult));
				setCertificates(sourceFrom(certificatesResult));
				setAudit(sourceFrom(auditResult));
				lastSystemPollRef.current = Date.now();
				setInitialLoading(false);

				if (admin) {
					setSecurity(loadingSource());
					setDdos(loadingSource());
					void loadAdmin();
				}
			} finally {
				setInitialLoading(false);
				setRefreshing(false);
			}
		},
		[loadAdmin],
	);

	useEffect(() => {
		void loadDashboard(true);
	}, [loadDashboard]);

	const loadHistory = useCallback(async () => {
		const result = await Promise.allSettled([api.getSystemHistory(Number(netRangeRef.current))]);
		setHistory((previous) => keepLastGood(previous, result[0]));
	}, []);

	useEffect(() => {
		void loadHistory();
		if (netRange !== "1" && netRange !== "5") return;
		const timer = window.setInterval(() => {
			if (!document.hidden) void loadHistory();
		}, 30_000);
		return () => window.clearInterval(timer);
	}, [netRange, loadHistory]);

	useEffect(() => {
		const systemTimer = window.setInterval(() => {
			if (!document.hidden) void loadSystem();
		}, 10_000);
		const adminTimer = window.setInterval(() => {
			if (!document.hidden && adminRef.current) void loadAdmin();
		}, 60_000);
		const onVisibilityChange = () => {
			if (document.hidden) return;
			const now = Date.now();
			if (now - lastSystemPollRef.current >= 10_000) void loadSystem();
			if (adminRef.current && now - lastAdminPollRef.current >= 60_000) void loadAdmin();
		};
		document.addEventListener("visibilitychange", onVisibilityChange);
		return () => {
			window.clearInterval(systemTimer);
			window.clearInterval(adminTimer);
			document.removeEventListener("visibilitychange", onVisibilityChange);
		};
	}, [loadAdmin, loadSystem]);

	const adminView = isAdmin === true;
	const hostList = hosts.data ?? [];
	const lbHosts = hostList.filter((host) => (host.upstreams?.length ?? 0) > 1).length;
	const geoHosts = hostList.filter((host) => (host.geo_rules?.length ?? 0) > 0).length;
	const expiringSoon =
		numericDashboardField(dashboard.data, "certificates_expiring_soon") ??
		(certificates.data?.filter((certificate) => {
			const days = daysUntil(certificate.expires_at);
			return days != null && days >= 0 && days <= 30;
		}).length ??
			0);
	const stats = requestStats.data;
	const errorRate = stats && stats.total > 0 ? (stats.s5xx / stats.total) * 100 : 0;
	const securitySummary = securityCounts(security.data);
	const securityScore =
		securitySummary.total > 0 ? (securitySummary.counts.pass / securitySummary.total) * 100 : null;
	const ddosBlocked = ddos.data ? ddos.data.counters.rate_limited_1h + ddos.data.counters.banned_1h : null;
	const systemData = system.data;

	const tiles = [
		{
			key: "hosts",
			label: t("totalProxy"),
			value: dashboard.data ? formatNumber(dashboard.data.proxy_hosts ?? hostList.length, intl) : "—",
			sub: `${t("dashLoadBalanced")} ${formatNumber(lbHosts, intl)} · ${t("dashGeoRouted")} ${formatNumber(geoHosts, intl)}`,
			icon: <IconRoute size={18} stroke={1.5} />,
			to: "/hosts/proxy",
		},
		{
			key: "certificates",
			label: t("totalCerts"),
			value: dashboard.data ? formatNumber(dashboard.data.certificates ?? certificates.data?.length ?? 0, intl) : "—",
			sub:
				expiringSoon > 0
					? `${formatNumber(expiringSoon, intl)} ${t("expiringSoon")}`
					: t("noneExpiring"),
			icon: <IconCertificate size={18} stroke={1.5} />,
			to: "/certificates",
			subClassName: expiringSoon > 0 ? "font-semibold text-warning-text" : "",
		},
		{
			key: "requests",
			label: t("requestsToday"),
			value: stats ? formatNumber(stats.today, intl) : "—",
			sub: `${t("avgLatency")} ${stats ? `${formatNumber(stats.avg_latency_ms, intl, 1)} ms` : "—"}`,
			icon: <IconActivity size={18} stroke={1.5} />,
			to: "/logs",
		},
		{
			key: "errors",
			label: t("dashErrorRate"),
			value: stats ? <PercentValue value={errorRate} intl={intl} digits={errorRate > 0 && errorRate < 1 ? 2 : 1} /> : "—",
			sub: stats
				? `${formatNumber(stats.s5xx, intl)} ${t("dashOfTotal")} ${formatNumber(stats.total, intl)}`
				: t("dashDataUnavailable"),
			icon: <IconAlertTriangle size={18} stroke={1.5} />,
			to: "/logs",
			valueClassName: errorRate >= 5 ? "text-destructive" : errorRate > 0 ? "text-warning-text" : "",
		},
		...(adminView
			? [
					{
						key: "ddos",
						label: t("dashDdosBlocked"),
						value: ddosBlocked == null ? "—" : formatNumber(ddosBlocked, intl),
						sub: ddos.data
							? `${formatNumber(ddos.data.active_bans.length, intl)} ${t("ddosActiveBans")} · ${t("dashBlockedLastHour")}`
							: t("dashDataUnavailable"),
						icon: <IconShield size={18} stroke={1.5} />,
						to: "/settings",
						valueClassName: ddos.data && ddos.data.active_bans.length > 0 ? "text-destructive" : "",
					},
					{
						key: "security",
						label: t("dashSecurityScore"),
						value: securityScore == null ? "—" : <PercentValue value={securityScore} intl={intl} />,
						sub: security.data
							? `${formatNumber(securitySummary.counts.fail, intl)} ${t("dashFailedChecks")} · ${formatNumber(securitySummary.counts.pass, intl)} ${t("dashPassedChecks")}`
							: t("dashDataUnavailable"),
						icon: <IconShieldCheck size={18} stroke={1.5} />,
						to: "/security",
						valueClassName:
							securitySummary.counts.fail > 0
								? "text-destructive"
								: securitySummary.counts.warn > 0
									? "text-warning-text"
									: "text-success",
					},
				]
			: []),
	];

	return (
		<div className="ppm-page">
			<PageHeader
				title={t("dashboard")}
				description={t("dashDesc")}
				icon={<IconDashboardIcon />}
				actions={
					<Button variant="outline" size="sm" className="max-md:min-h-9" disabled={initialLoading || refreshing} onClick={() => void loadDashboard(false)}>
						<IconRefresh size={16} stroke={1.5} className={refreshing ? "animate-spin" : ""} />
						{t("dashRefresh")}
					</Button>
				}
			/>
			<div className="ppm-page-body">
				{initialLoading ? (
					<DashboardSkeleton />
				) : (
					<>
						<section aria-label={t("dashLiveResources")} className="flex flex-col gap-[12px]">
							<div className="flex flex-wrap items-end justify-between gap-[9px]">
								<div>
									<h2 className="flex items-center gap-2 text-[15px] font-semibold">
										<IconGauge size={18} stroke={1.5} className="shrink-0 text-icon" />
										{t("dashLiveResources")}
									</h2>
									<p className="mt-[3px] text-xs text-muted-foreground">{t("dashLiveResourcesDesc")}</p>
								</div>
								{systemData ? (
									<div className="flex flex-wrap items-center gap-x-[18px] gap-y-[6px] text-xs text-muted-foreground">
										<span className="flex items-center gap-[6px]">
											<IconServer size={15} stroke={1.5} className="text-icon" />
											<span>{t("uptime")}:</span> <strong className="font-semibold text-foreground tabular-nums"><bdi>{formatUptime(systemData.host.uptime_seconds, intl)}</bdi></strong>
										</span>
										<span className="flex items-center gap-[6px]">
											<IconBolt size={15} stroke={1.5} className="text-icon" />
											<span>{t("version")}:</span> <strong className="font-semibold text-foreground" dir="ltr">{systemData.version || dashboard.data?.version || "—"}</strong>
										</span>
									</div>
								) : null}
							</div>

							{system.status === "error" || !systemData ? (
								<Card>
									<PanelError onRetry={() => void loadSystem()} />
								</Card>
							) : (
								<div className="grid grid-cols-2 items-stretch gap-3 md:gap-[18px] xl:grid-cols-4">
									<GaugeCard
										label={t("hostCpu")}
										value={systemData.host.cpu_percent}
										icon={<IconCpu size={17} stroke={1.5} />}
										intl={intl}
										sub={
											<>
												{formatNumber(systemData.host.cores, intl)} {t("cores")} · {t("loadAverage")}{" "}
												<span dir="ltr">{systemData.host.load.map((value) => formatNumber(value, intl, 2)).join(" / ")}</span>
											</>
										}
									/>
									<GaugeCard
										label={t("hostMemory")}
										value={systemData.host.mem_percent}
										icon={<IconMemory size={17} stroke={1.5} />}
										intl={intl}
										sub={
											<span dir="ltr">
												{formatBytes(systemData.host.mem_used_bytes, intl)} / {formatBytes(systemData.host.mem_total_bytes, intl)}
											</span>
										}
									/>
									<GaugeCard
										label={t("disk")}
										value={systemData.host.disk_percent}
										icon={<IconDatabase size={17} stroke={1.5} />}
										intl={intl}
										sub={
											<span dir="ltr">
												{formatBytes(systemData.host.disk_used_bytes, intl)} / {formatBytes(systemData.host.disk_total_bytes, intl)}
											</span>
										}
									/>
									<GaugeCard
										label={t("containerMemory")}
										value={systemData.container.mem_percent ?? systemData.container.mem_host_percent ?? null}
										icon={<IconStack2 size={17} stroke={1.5} />}
										intl={intl}
										sub={
											systemData.container.mem_limit_bytes ? (
												<span dir="ltr">
													{formatBytes(systemData.container.mem_rss_bytes, intl)} / {formatBytes(systemData.container.mem_limit_bytes, intl)}
												</span>
											) : (
												<>
													<span dir="ltr">{formatBytes(systemData.container.mem_current_bytes ?? systemData.container.mem_rss_bytes, intl)}</span> · {t("dashNoLimit")}
												</>
											)
										}
									/>
								</div>
							)}
						</section>

						<section
							aria-label={t("dashboard")}
							className={`grid grid-cols-2 items-stretch gap-3 md:gap-[18px] ${
								adminView ? "lg:grid-cols-3 xl:grid-cols-6" : "lg:grid-cols-2 xl:grid-cols-4"
							}`}
						>
							{tiles.map(({ key, ...tile }) => (
								<StatTile key={key} {...tile} />
							))}
						</section>

						<section
							className={`grid items-stretch gap-[18px] lg:grid-cols-2 ${
								adminView ? "xl:grid-cols-3" : "xl:grid-cols-2"
							}`}
						>
							<PanelShell
								title={t("networkTraffic")}
								description={t(
									netRange === "1"
										? "range1m"
										: netRange === "5"
											? "range5m"
											: netRange === "60"
												? "range1h"
												: "range1w",
								)}
								icon={<IconActivity size={18} stroke={1.5} />}
								action={<ViewAllLink to="/monitoring" />}
								state={history.status}
								onRetry={() => void loadHistory()}
							>
								{history.data ? (
									<NetworkChart history={history.data} intl={intl} range={netRange} onRangeChange={setNetRange} />
								) : null}
							</PanelShell>

							{adminView ? (
								<PanelShell
									title={t("dashSecuritySummary")}
									description={t("securityChecksDesc")}
									icon={<IconShieldCheck size={18} stroke={1.5} />}
									action={<ViewAllLink to="/security" />}
									state={security.status}
									onRetry={() => void loadAdmin()}
								>
									{security.data ? <SecurityPanel data={security.data} intl={intl} /> : null}
								</PanelShell>
							) : null}

							<PanelShell
								title={t("hostOverview")}
								description={`${formatNumber(hostList.length, intl)} ${t("totalProxy")}`}
								icon={<IconRoute size={18} stroke={1.5} />}
								action={<ViewAllLink to="/hosts/proxy" />}
								state={hosts.status}
								onRetry={() => void loadDashboard(false)}
								className={adminView ? "lg:col-span-2 xl:col-span-1" : ""}
							>
								<HostsPanel hosts={hostList} certificates={certificates.data} intl={intl} />
							</PanelShell>
						</section>

						<section
							className={`grid items-stretch gap-[18px] lg:grid-cols-2 ${
								adminView ? "xl:grid-cols-3" : "xl:grid-cols-2"
							}`}
						>
							<PanelShell
								title={t("dashRecentActivity")}
								description={t("descAuditLog")}
								icon={<IconHistory size={18} stroke={1.5} />}
								action={<ViewAllLink to="/audit-log" />}
								state={audit.status}
								onRetry={() => void loadDashboard(false)}
							>
								{audit.data ? <ActivityPanel entries={audit.data} intl={intl} /> : null}
							</PanelShell>

							{adminView ? (
								<PanelShell
									title={t("ddosProtection")}
									description={t("ddosRecentEvents")}
									icon={<IconShield size={18} stroke={1.5} />}
									action={<ViewAllLink to="/settings" />}
									state={ddos.status}
									onRetry={() => void loadAdmin()}
								>
									{ddos.data ? <DdosPanel data={ddos.data} intl={intl} /> : null}
								</PanelShell>
							) : null}

							<PanelShell
								title={t("dashQuickActions")}
								description={t("dashQuickActionsDesc")}
								icon={<IconBolt size={18} stroke={1.5} />}
								className={adminView ? "lg:col-span-2 xl:col-span-1" : ""}
							>
								<QuickActionsPanel isAdmin={adminView} />
							</PanelShell>
						</section>
					</>
				)}
			</div>
		</div>
	);
}

function IconDashboardIcon() {
	return <IconGauge size={20} stroke={1.5} />;
}
