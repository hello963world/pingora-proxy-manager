import { useCallback, useEffect, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import {
	IconAlertTriangle,
	IconArrowsShuffle,
	IconCertificate,
	IconDashboard,
	IconServer,
	IconUsers,
	IconWorld,
} from "@tabler/icons-react";
import { Alert, AlertAction, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardPanel, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Progress, ProgressIndicator, ProgressTrack } from "@/components/ui/progress";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableRow } from "@/components/ui/table";
import { api } from "../api/client";
import type { DashboardData, SystemInfo } from "../api/types";
import { ErrorState, PageHeader } from "../components/ui";
import { localeMeta, useLocale } from "../context/LocaleContext";

/** Numeric field the dashboard API returns but the shared DashboardData
    type does not declare (reachable through its index signature). */
function numField(data: DashboardData, key: string): number | undefined {
	const v = data[key];
	return typeof v === "number" ? v : undefined;
}

/** Stat card in the coss card-particle anatomy: muted label, large
    tabular value and a muted sub-line, with the icon in a muted tile
    at the end side. */
function StatCard({
	label,
	value,
	sub,
	icon,
}: {
	label: string;
	value: number;
	sub: string;
	icon: ReactNode;
}) {
	return (
		<Card>
			<CardPanel className="flex items-start justify-between gap-3 p-[18px]">
				<div className="flex min-w-0 flex-col gap-[3px]">
					<div className="ppm-stat-label">{label}</div>
					<div className="ppm-stat-value tabular-nums">{value}</div>
					<div className="ppm-stat-sub">{sub}</div>
				</div>
				<div className="ppm-state-icon shrink-0">{icon}</div>
			</CardPanel>
		</Card>
	);
}

/** Label/value rows as a coss Table (default variant) in the p-table-1
    mini composition: muted label at the start, semibold tabular value
    at the end, horizontal rules only. */
function RowsTable({ rows }: { rows: { label: string; value: ReactNode }[] }) {
	return (
		<Table className="text-[13px]">
			<TableBody>
				{rows.map((r) => (
					<TableRow key={r.label} className="hover:bg-transparent">
						<TableCell className="px-0 py-[9px] leading-normal whitespace-normal text-muted-foreground">
							{r.label}
						</TableCell>
						<TableCell className="px-0 py-[9px] text-end leading-normal font-semibold whitespace-normal tabular-nums">
							{r.value}
						</TableCell>
					</TableRow>
				))}
			</TableBody>
		</Table>
	);
}

/** Compact in-card empty state: the coss Empty composition with
    card-sized padding. */
function CardEmpty({ description }: { description: string }) {
	const { t } = useLocale();
	return (
		<Empty className="flex-1 px-[18px] py-6 md:py-6">
			<EmptyHeader>
				<EmptyMedia variant="icon">
					<IconServer size={18} stroke={1.5} />
				</EmptyMedia>
				<EmptyTitle className="text-[15px] font-semibold">{t("empty")}</EmptyTitle>
				<EmptyDescription>{description}</EmptyDescription>
			</EmptyHeader>
		</Empty>
	);
}

/** Loading state: coss Skeleton composition mirroring the final layout
    (four stat cards + the two overview cards), so nothing shifts when
    the data lands. */
function DashboardSkeleton() {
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
				{[6, 4].map((rowCount, ci) => (
					<Card key={ci}>
						<CardHeader className="border-b px-[18px] py-3">
							<Skeleton className="h-4 w-28" />
							<Skeleton className="h-3 w-20" />
						</CardHeader>
						<CardPanel className="p-[18px]">
							<div className="flex flex-col">
								{Array.from({ length: rowCount }, (_, ri) => (
									<div
										key={ri}
										className="flex items-center justify-between border-b py-[12px] last:border-0"
									>
										<Skeleton className="h-3 w-24" />
										<Skeleton className="h-3 w-8" />
									</div>
								))}
							</div>
						</CardPanel>
					</Card>
				))}
			</div>
		</>
	);
}

/* ---------- System resources (GET /api/system, polled) ---------- */

const clampPercent = (v: number) => Math.min(100, Math.max(0, Number.isFinite(v) ? v : 0));

function formatGB(bytes: number, intl: string): string {
	const nf = new Intl.NumberFormat(intl, { maximumFractionDigits: 1, minimumFractionDigits: 1 });
	return `${nf.format(bytes / 1024 ** 3)} GB`;
}

function formatPercent(v: number, intl: string): string {
	return new Intl.NumberFormat(intl, { style: "percent", maximumFractionDigits: 0 }).format(
		clampPercent(v) / 100,
	);
}

/** Humanized uptime: the two largest units, locale-formatted via Intl
    unit display (e.g. "3 d 4 h" / «۳ روز ۴ ساعت»). */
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

/** One resource row: muted label + semibold value on one line, the coss
    Progress bar under it, and an optional muted note. The bar fill turns
    warning at >=75% and destructive at >=90%. */
function ResourceBar({
	label,
	valueText,
	percent,
	note,
}: {
	label: string;
	valueText: string;
	percent: number;
	note?: string;
}) {
	const pct = clampPercent(percent);
	const fill = pct >= 90 ? "bg-destructive" : pct >= 75 ? "bg-warning" : "bg-primary";
	return (
		<div className="flex flex-col gap-[6px]">
			<div className="flex items-baseline justify-between gap-3">
				<span className="text-[12.5px] font-medium text-muted-foreground">{label}</span>
				<span className="text-[13px] font-semibold tabular-nums" dir="ltr">
					{valueText}
				</span>
			</div>
			<Progress value={pct} aria-label={label}>
				<ProgressTrack>
					<ProgressIndicator className={fill} />
				</ProgressTrack>
			</Progress>
			{note ? <div className="text-xs text-muted-foreground tabular-nums">{note}</div> : null}
		</div>
	);
}

function ResourcesSkeleton() {
	return (
		<div className="ppm-dash-grid">
			{[0, 1].map((i) => (
				<Card key={i}>
					<CardHeader className="border-b px-[18px] py-3">
						<Skeleton className="h-4 w-28" />
						<Skeleton className="h-3 w-20" />
					</CardHeader>
					<CardPanel className="flex flex-col gap-[18px] p-[18px]">
						{[0, 1, 2].map((r) => (
							<div key={r} className="flex flex-col gap-[6px]">
								<div className="flex items-center justify-between">
									<Skeleton className="h-3 w-16" />
									<Skeleton className="h-3 w-12" />
								</div>
								<Skeleton className="h-1.5 w-full rounded-full" />
							</div>
						))}
					</CardPanel>
				</Card>
			))}
		</div>
	);
}

/** Server + container resource cards. Polls /api/system every 5s,
    pauses while the tab is hidden, and keeps the last good payload on
    error so the numbers never flicker or blank out. */
function ResourcesSection() {
	const { t, lang } = useLocale();
	const intl = localeMeta(lang)?.intl ?? "en-US";
	const [sys, setSys] = useState<SystemInfo | null>(null);
	useEffect(() => {
		let alive = true;
		const fetchOnce = async () => {
			if (document.hidden) return;
			try {
				const data = await api.getSystem();
				if (alive) setSys(data);
			} catch {
				/* keep the last good payload */
			}
		};
		fetchOnce();
		const id = window.setInterval(fetchOnce, 5000);
		const onVisible = () => {
			if (!document.hidden) fetchOnce();
		};
		document.addEventListener("visibilitychange", onVisible);
		return () => {
			alive = false;
			window.clearInterval(id);
			document.removeEventListener("visibilitychange", onVisible);
		};
	}, []);
	if (!sys) return <ResourcesSkeleton />;
	const { host, container } = sys;
	const load = Array.isArray(host.load) ? host.load : [];
	const loadText = [0, 1, 2]
		.map((i) => new Intl.NumberFormat(intl, { minimumFractionDigits: 2, maximumFractionDigits: 2 }).format(load[i] ?? 0))
		.join(" · ");
	return (
		<div className="ppm-dash-grid">
			<Card>
				<CardHeader className="border-b px-[18px] py-3">
					<CardTitle className="text-[14px]">{t("resourcesServer")}</CardTitle>
					<CardDescription className="text-xs">
						<span className="tabular-nums">{host.cores}</span> {t("cores")}
					</CardDescription>
				</CardHeader>
				<CardPanel className="flex flex-col gap-[18px] p-[18px]">
					<ResourceBar
						label={t("cpu")}
						valueText={formatPercent(host.cpu_percent, intl)}
						percent={host.cpu_percent}
						note={`${host.cores} ${t("cores")}`}
					/>
					<ResourceBar
						label={t("memory")}
						valueText={formatPercent(host.mem_percent, intl)}
						percent={host.mem_percent}
						note={`${formatGB(host.mem_used_bytes, intl)} / ${formatGB(host.mem_total_bytes, intl)}`}
					/>
					<ResourceBar
						label={t("disk")}
						valueText={formatPercent(host.disk_percent, intl)}
						percent={host.disk_percent}
						note={`${formatGB(host.disk_used_bytes, intl)} / ${formatGB(host.disk_total_bytes, intl)}`}
					/>
					<RowsTable
						rows={[
							{ label: t("loadAverage"), value: <span dir="ltr">{loadText}</span> },
							{ label: t("uptime"), value: formatUptime(host.uptime_seconds, intl) },
						]}
					/>
				</CardPanel>
			</Card>
			<Card>
				<CardHeader className="border-b px-[18px] py-3">
					<CardTitle className="text-[14px]">{t("resourcesContainer")}</CardTitle>
					<CardDescription className="text-xs">
						{t("version")} <span dir="ltr">{sys.version}</span>
					</CardDescription>
				</CardHeader>
				<CardPanel className="flex flex-col gap-[18px] p-[18px]">
					<ResourceBar
						label={t("cpu")}
						valueText={formatPercent(container.cpu_percent, intl)}
						percent={container.cpu_percent}
					/>
					{container.mem_percent != null && container.mem_limit_bytes != null ? (
						<ResourceBar
							label={t("memory")}
							valueText={formatPercent(container.mem_percent, intl)}
							percent={container.mem_percent}
							note={`${formatGB(container.mem_rss_bytes, intl)} / ${formatGB(container.mem_limit_bytes, intl)}`}
						/>
					) : (
						<RowsTable
							rows={[
								{
									label: t("memory"),
									value: <span dir="ltr">{formatGB(container.mem_rss_bytes, intl)}</span>,
								},
							]}
						/>
					)}
					<RowsTable
						rows={[{ label: t("uptime"), value: formatUptime(container.uptime_seconds, intl) }]}
					/>
				</CardPanel>
			</Card>
		</div>
	);
}

export function DashboardPage() {
	const { t } = useLocale();
	const [data, setData] = useState<DashboardData | null>(null);
	const [state, setState] = useState<"loading" | "error" | "ready">("loading");
	const load = useCallback(async () => {
		setState("loading");
		try {
			setData(await api.dashboard());
			setState("ready");
		} catch {
			setState("error");
		}
	}, []);
	useEffect(() => {
		load();
	}, [load]);
	if (state === "loading")
		return (
			<div className="ppm-page">
				<PageHeader title={t("dashboard")} description={t("descDashboard")} icon={<IconDashboard size={20} />} />
				<div className="ppm-page-body">
					<DashboardSkeleton />
				</div>
			</div>
		);
	if (state === "error" || !data)
		return (
			<div className="ppm-page">
				<PageHeader title={t("dashboard")} description={t("descDashboard")} icon={<IconDashboard size={20} />} />
				<div className="ppm-page-body">
					<ErrorState onRetry={load} />
				</div>
			</div>
		);
	const totalHosts = (data.proxy_hosts ?? 0) + (data.redirection_hosts ?? 0) + (data.dead_hosts ?? 0);
	const proxyShare = totalHosts > 0 ? Math.round(((data.proxy_hosts ?? 0) / totalHosts) * 100) : 0;
	// Real payload fields only: the API returns an expiring-soon *count*
	// (certificates_expiring_soon) and an access-list count (access_lists);
	// neither is declared on DashboardData, both arrive via its index signature.
	const expiringSoon = numField(data, "certificates_expiring_soon") ?? 0;
	const accessLists = numField(data, "access_lists");
	const stats: { label: string; value: number; sub: string; icon: ReactNode }[] = [
		{
			label: t("totalProxy"),
			value: data.proxy_hosts ?? 0,
			sub: `${proxyShare}% ${t("ofAllHosts")}`,
			icon: <IconWorld size={18} stroke={1.5} />,
		},
		{
			label: t("totalCerts"),
			value: data.certificates ?? 0,
			sub: expiringSoon > 0 ? `${expiringSoon} ${t("expiringCount")}` : t("noneExpiring"),
			icon: <IconCertificate size={18} stroke={1.5} />,
		},
		{
			label: t("totalStreams"),
			value: data.streams ?? 0,
			sub: t("definedStreams"),
			icon: <IconArrowsShuffle size={18} stroke={1.5} />,
		},
		{
			label: t("totalUsers"),
			value: data.users ?? 0,
			sub: t("registeredUsers"),
			icon: <IconUsers size={18} stroke={1.5} />,
		},
	];
	const hostRows: { label: string; value: ReactNode }[] = [
		{ label: t("totalProxy"), value: data.proxy_hosts ?? 0 },
		{ label: t("totalRedirect"), value: data.redirection_hosts ?? 0 },
		{ label: t("totalDead"), value: data.dead_hosts ?? 0 },
		{ label: t("totalStreams"), value: data.streams ?? 0 },
		{ label: t("totalCerts"), value: data.certificates ?? 0 },
		{ label: t("totalUsers"), value: data.users ?? 0 },
	];
	const systemRows: { label: string; value: ReactNode }[] = [
		{ label: t("version"), value: <span dir="ltr">{data.version ?? "—"}</span> },
		{ label: t("totalHosts"), value: totalHosts },
		{ label: t("accessLists"), value: accessLists ?? 0 },
		{
			label: t("expiringSoon"),
			value:
				expiringSoon > 0 ? (
					<span className="text-warning-foreground">{expiringSoon}</span>
				) : (
					expiringSoon
				),
		},
	];
	const overviewEmpty = hostRows.every((r) => !r.value);
	return (
		<div className="ppm-page">
			<PageHeader title={t("dashboard")} description={t("descDashboard")} icon={<IconDashboard size={20} />} />
			<div className="ppm-page-body">
				<div className="ppm-stat-grid">
					{stats.map((c) => (
						<StatCard key={c.label} label={c.label} value={c.value} sub={c.sub} icon={c.icon} />
					))}
				</div>
				{expiringSoon > 0 && (
					<Alert variant="warning">
						<IconAlertTriangle size={16} stroke={1.5} />
						<AlertTitle>{t("expiringSoon")}</AlertTitle>
						<AlertDescription>
							<span className="tabular-nums">{expiringSoon}</span> {t("expiringCount")}
						</AlertDescription>
						<AlertAction>
							<Button variant="outline" size="sm" render={<Link to="/certificates" />}>
								{t("certificates")}
							</Button>
						</AlertAction>
					</Alert>
				)}
				{/* The two permanent cards always fill the grid row, so the
				    composition stays a symmetric two columns at equal height
				    for every data state — fresh-install zeros included. */}
				<div className="ppm-dash-grid">
					<Card>
						<CardHeader className="border-b px-[18px] py-3">
							<CardTitle className="text-[14px]">{t("hostOverview")}</CardTitle>
							<CardDescription className="text-xs">
								<span className="tabular-nums">{totalHosts}</span> {t("totalHosts")}
							</CardDescription>
						</CardHeader>
						{overviewEmpty ? (
							<CardEmpty description={t("emptyHint")} />
						) : (
							<CardPanel className="p-[18px]">
								<RowsTable rows={hostRows} />
							</CardPanel>
						)}
					</Card>
					<Card>
						<CardHeader className="border-b px-[18px] py-3">
							<CardTitle className="text-[14px]">{t("systemStatus")}</CardTitle>
							<CardDescription className="text-xs">
								{t("version")} <span dir="ltr">{data.version ?? "—"}</span>
							</CardDescription>
						</CardHeader>
						<CardPanel className="p-[18px]">
							<RowsTable rows={systemRows} />
						</CardPanel>
					</Card>
				</div>
				<ResourcesSection />
			</div>
		</div>
	);
}
