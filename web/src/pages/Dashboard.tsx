import { useCallback, useEffect, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import {
	IconAccessPoint,
	IconAlertTriangle,
	IconArrowsExchange,
	IconArrowsShuffle,
	IconBan,
	IconCertificate,
	IconClock,
	IconDashboard,
	IconListDetails,
	IconRoute,
	IconServer,
	IconTag,
	IconUsers,
	IconWorld,
} from "@tabler/icons-react";
import { Alert, AlertAction, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardPanel, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableRow } from "@/components/ui/table";
import { api } from "../api/client";
import type { DashboardData } from "../api/types";
import { ErrorState, PageHeader } from "../components/ui";
import { useLocale } from "../context/LocaleContext";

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
function RowsTable({ rows }: { rows: { label: ReactNode; value: ReactNode }[] }) {
	return (
		<Table className="text-[13px]">
			<TableBody>
				{rows.map((r, i) => (
					<TableRow key={i} className="hover:bg-transparent">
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
	const hostRows: { label: ReactNode; value: ReactNode }[] = [
		{
			label: (
				<span className="flex items-center gap-2">
					<IconRoute size={16} stroke={1.5} className="shrink-0 text-icon" />
					{t("totalProxy")}
				</span>
			),
			value: data.proxy_hosts ?? 0,
		},
		{
			label: (
				<span className="flex items-center gap-2">
					<IconArrowsExchange size={16} stroke={1.5} className="shrink-0 text-icon" />
					{t("totalRedirect")}
				</span>
			),
			value: data.redirection_hosts ?? 0,
		},
		{
			label: (
				<span className="flex items-center gap-2">
					<IconBan size={16} stroke={1.5} className="shrink-0 text-icon" />
					{t("totalDead")}
				</span>
			),
			value: data.dead_hosts ?? 0,
		},
		{
			label: (
				<span className="flex items-center gap-2">
					<IconAccessPoint size={16} stroke={1.5} className="shrink-0 text-icon" />
					{t("totalStreams")}
				</span>
			),
			value: data.streams ?? 0,
		},
		{
			label: (
				<span className="flex items-center gap-2">
					<IconCertificate size={16} stroke={1.5} className="shrink-0 text-icon" />
					{t("totalCerts")}
				</span>
			),
			value: data.certificates ?? 0,
		},
		{
			label: (
				<span className="flex items-center gap-2">
					<IconUsers size={16} stroke={1.5} className="shrink-0 text-icon" />
					{t("totalUsers")}
				</span>
			),
			value: data.users ?? 0,
		},
	];
	const systemRows: { label: ReactNode; value: ReactNode }[] = [
		{
			label: (
				<span className="flex items-center gap-2">
					<IconTag size={16} stroke={1.5} className="shrink-0 text-icon" />
					{t("version")}
				</span>
			),
			value: <span dir="ltr">{data.version ?? "—"}</span>,
		},
		{
			label: (
				<span className="flex items-center gap-2">
					<IconServer size={16} stroke={1.5} className="shrink-0 text-icon" />
					{t("totalHosts")}
				</span>
			),
			value: totalHosts,
		},
		{
			label: (
				<span className="flex items-center gap-2">
					<IconListDetails size={16} stroke={1.5} className="shrink-0 text-icon" />
					{t("accessLists")}
				</span>
			),
			value: accessLists ?? 0,
		},
		{
			label: (
				<span className="flex items-center gap-2">
					<IconClock size={16} stroke={1.5} className="shrink-0 text-icon" />
					{t("expiringSoon")}
				</span>
			),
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
						<AlertTitle className="flex items-center gap-2">
							<IconCertificate size={18} stroke={1.5} className="shrink-0 text-icon" />
							{t("expiringSoon")}
						</AlertTitle>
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
							<CardTitle className="flex items-center gap-2 text-[14px]">
								<IconRoute size={18} stroke={1.5} className="shrink-0 text-icon" />
								{t("hostOverview")}
							</CardTitle>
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
							<CardTitle className="flex items-center gap-2 text-[14px]">
								<IconServer size={18} stroke={1.5} className="shrink-0 text-icon" />
								{t("systemStatus")}
							</CardTitle>
							<CardDescription className="text-xs">
								{t("version")} <span dir="ltr">{data.version ?? "—"}</span>
							</CardDescription>
						</CardHeader>
						<CardPanel className="p-[18px]">
							<RowsTable rows={systemRows} />
						</CardPanel>
					</Card>
				</div>
			</div>
		</div>
	);
}
