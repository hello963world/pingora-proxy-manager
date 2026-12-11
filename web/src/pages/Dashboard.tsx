import { useCallback, useEffect, useState, type ReactNode } from "react";
import {
	IconArrowsShuffle,
	IconCertificate,
	IconServer,
	IconUsers,
	IconWorld,
} from "@tabler/icons-react";
import { Card, CardHeader, CardPanel, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Table, TableBody, TableCell, TableRow } from "@/components/ui/table";
import { api } from "../api/client";
import type { DashboardData } from "../api/types";
import { Badge, ErrorState, PageHeader, Spinner } from "../components/ui";
import { useLocale } from "../context/LocaleContext";

/** Numeric field the dashboard API returns but the shared DashboardData
    type does not declare (reachable through its index signature). */
function numField(data: DashboardData, key: string): number | undefined {
	const v = data[key];
	return typeof v === "number" ? v : undefined;
}

/** Compact in-card empty state: the coss Empty composition with
    card-sized padding. */
function CardEmpty({ description }: { description: string }) {
	const { t } = useLocale();
	return (
		<Empty className="px-[18px] py-6 md:py-6">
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
				<PageHeader title={t("dashboard")} description={t("descDashboard")} />
				<div className="ppm-page-body">
					<Spinner />
				</div>
			</div>
		);
	if (state === "error" || !data)
		return (
			<div className="ppm-page">
				<PageHeader title={t("dashboard")} description={t("descDashboard")} />
				<div className="ppm-page-body">
					<ErrorState onRetry={load} />
				</div>
			</div>
		);
	const totalHosts = (data.proxy_hosts ?? 0) + (data.redirection_hosts ?? 0) + (data.dead_hosts ?? 0);
	const proxyShare = totalHosts > 0 ? Math.round(((data.proxy_hosts ?? 0) / totalHosts) * 100) : 0;
	// Real payload fields: the API returns an expiring-soon *count*
	// (certificates_expiring_soon) and an access-list count (access_lists);
	// neither is declared on DashboardData, both arrive via its index signature.
	const expiringSoon =
		data.expiring_certificates?.length ?? numField(data, "certificates_expiring_soon") ?? 0;
	const accessLists = numField(data, "access_lists");
	const stats: { label: string; value: number | undefined; sub: string; icon: ReactNode }[] = [
		{
			label: t("totalProxy"),
			value: data.proxy_hosts,
			sub: `${proxyShare}% ${t("ofAllHosts")}`,
			icon: <IconWorld size={18} stroke={1.5} />,
		},
		{
			label: t("totalCerts"),
			value: data.certificates,
			sub: expiringSoon > 0 ? `${expiringSoon} ${t("expiringCount")}` : t("noneExpiring"),
			icon: <IconCertificate size={18} stroke={1.5} />,
		},
		{
			label: t("totalStreams"),
			value: data.streams,
			sub: t("definedStreams"),
			icon: <IconArrowsShuffle size={18} stroke={1.5} />,
		},
		{
			label: t("totalUsers"),
			value: data.users,
			sub: t("registeredUsers"),
			icon: <IconUsers size={18} stroke={1.5} />,
		},
	];
	const hostRows: { label: string; value: number | undefined }[] = [
		{ label: t("totalProxy"), value: data.proxy_hosts },
		{ label: t("totalRedirect"), value: data.redirection_hosts },
		{ label: t("totalDead"), value: data.dead_hosts },
		{ label: t("totalStreams"), value: data.streams },
		{ label: t("totalCerts"), value: data.certificates },
		{ label: t("totalUsers"), value: data.users },
	];
	const overviewEmpty = hostRows.every((r) => !r.value);
	return (
		<div className="ppm-page">
			<PageHeader title={t("dashboard")} description={t("descDashboard")} />
			<div className="ppm-page-body">
				<div className="ppm-stat-grid">
					{stats.map((c) => (
						<Card key={c.label} className="ppm-stat">
							<div className="flex items-start justify-between gap-3">
								<div className="flex min-w-0 flex-col gap-[3px]">
									<div className="ppm-stat-label">{c.label}</div>
									<div className="ppm-stat-value">{c.value ?? 0}</div>
									<div className="ppm-stat-sub">{c.sub}</div>
								</div>
								<div className="ppm-state-icon shrink-0">{c.icon}</div>
							</div>
						</Card>
					))}
				</div>
				{/* The two permanent cards always fill the first grid row, so the
				    composition stays a symmetric two columns for every data state;
				    the data-driven cards below join the same rhythm when present. */}
				<div className="ppm-dash-grid">
					<Card>
						<CardHeader className="border-b px-[18px] py-3">
							<CardTitle className="text-[14px]">{t("hostOverview")}</CardTitle>
						</CardHeader>
						{overviewEmpty ? (
							<CardEmpty description={t("emptyHint")} />
						) : (
							<CardPanel className="p-[18px]">
								<Table className="text-[13px]">
									<TableBody>
										{hostRows.map((r) => (
											<TableRow key={r.label} className="last:border-0 hover:bg-transparent">
												<TableCell className="px-0 py-[9px] leading-normal whitespace-normal text-muted-foreground">
													{r.label}
												</TableCell>
												<TableCell className="px-0 py-[9px] text-end leading-normal font-semibold whitespace-normal">
													{r.value ?? 0}
												</TableCell>
											</TableRow>
										))}
									</TableBody>
								</Table>
							</CardPanel>
						)}
					</Card>
					<Card>
						<CardHeader className="border-b px-[18px] py-3">
							<CardTitle className="text-[14px]">{t("systemStatus")}</CardTitle>
						</CardHeader>
						<CardPanel className="p-[18px]">
							<Table className="text-[13px]">
								<TableBody>
									<TableRow className="hover:bg-transparent">
										<TableCell className="px-0 py-[9px] leading-normal whitespace-normal text-muted-foreground">
											{t("version")}
										</TableCell>
										<TableCell className="px-0 py-[9px] text-end leading-normal font-semibold whitespace-normal">
											<span dir="ltr">{data.version ?? "—"}</span>
										</TableCell>
									</TableRow>
									<TableRow className="hover:bg-transparent">
										<TableCell className="px-0 py-[9px] leading-normal whitespace-normal text-muted-foreground">
											{t("totalHosts")}
										</TableCell>
										<TableCell className="px-0 py-[9px] text-end leading-normal font-semibold whitespace-normal">
											{totalHosts}
										</TableCell>
									</TableRow>
									<TableRow className="hover:bg-transparent">
										<TableCell className="px-0 py-[9px] leading-normal whitespace-normal text-muted-foreground">
											{t("accessLists")}
										</TableCell>
										<TableCell className="px-0 py-[9px] text-end leading-normal font-semibold whitespace-normal">
											{accessLists ?? 0}
										</TableCell>
									</TableRow>
									<TableRow className="last:border-0 hover:bg-transparent">
										<TableCell className="px-0 py-[9px] leading-normal whitespace-normal text-muted-foreground">
											{t("expiringSoon")}
										</TableCell>
										<TableCell className="px-0 py-[9px] text-end leading-normal font-semibold whitespace-normal">
											{expiringSoon > 0 ? (
												<span className="text-warning-foreground">{expiringSoon}</span>
											) : (
												expiringSoon
											)}
										</TableCell>
									</TableRow>
								</TableBody>
							</Table>
						</CardPanel>
					</Card>
					{Boolean(data.expiring_certificates?.length) && (
						<Card>
							<CardHeader className="border-b px-[18px] py-3">
								<CardTitle className="text-[14px]">{t("expiringSoon")}</CardTitle>
							</CardHeader>
							<Table>
								<TableBody>
									{data.expiring_certificates?.map((c) => (
										<TableRow key={c.id}>
											<TableCell className="leading-normal whitespace-normal">{c.nice_name}</TableCell>
											<TableCell dir="ltr" className="leading-normal whitespace-normal">
												{c.domain_names.join(", ")}
											</TableCell>
											<TableCell dir="ltr" className="leading-normal whitespace-normal">
												{c.expires_on ? new Date(c.expires_on).toLocaleDateString() : "—"}
											</TableCell>
										</TableRow>
									))}
								</TableBody>
							</Table>
						</Card>
					)}
					{Boolean(data.upstreams?.length) && (
						<Card>
							<CardHeader className="border-b px-[18px] py-3">
								<CardTitle className="text-[14px]">{t("upstreams")}</CardTitle>
							</CardHeader>
							<Table>
								<TableBody>
									{data.upstreams?.map((u) => (
										<TableRow key={u.host}>
											<TableCell dir="ltr" className="leading-normal whitespace-normal">
												{u.host}
											</TableCell>
											<TableCell className="leading-normal whitespace-normal">
												<Badge on={u.online} labelOn={t("online")} labelOff={t("offline")} />
											</TableCell>
										</TableRow>
									))}
								</TableBody>
							</Table>
						</Card>
					)}
				</div>
			</div>
		</div>
	);
}
