import { useCallback, useEffect, useState, type ReactNode } from "react";
import {
	IconArrowsShuffle,
	IconCertificate,
	IconServer,
	IconUsers,
	IconWorld,
} from "@tabler/icons-react";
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

/** Compact in-card empty state: same composition as EmptyState
    (icon tile + title + muted description) with card-sized padding. */
function CardEmpty({ description }: { description: string }) {
	const { t } = useLocale();
	return (
		<div className="flex flex-col items-center justify-center gap-[9px] px-[18px] py-6 text-center">
			<div className="ppm-state-icon">
				<IconServer size={18} stroke={1.5} />
			</div>
			<div className="ppm-state-title">{t("empty")}</div>
			<div className="ppm-state-desc">{description}</div>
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
						<div key={c.label} className="card ppm-stat">
							<div className="flex items-start justify-between gap-3">
								<div className="flex min-w-0 flex-col gap-[3px]">
									<div className="ppm-stat-label">{c.label}</div>
									<div className="ppm-stat-value">{c.value ?? 0}</div>
									<div className="ppm-stat-sub">{c.sub}</div>
								</div>
								<div className="ppm-state-icon shrink-0">{c.icon}</div>
							</div>
						</div>
					))}
				</div>
				{/* The two permanent cards always fill the first grid row, so the
				    composition stays a symmetric two columns for every data state;
				    the data-driven cards below join the same rhythm when present. */}
				<div className="ppm-dash-grid">
					<div className="card">
						<div className="card-header">
							<h3 className="card-title">{t("hostOverview")}</h3>
						</div>
						{overviewEmpty ? (
							<CardEmpty description={t("emptyHint")} />
						) : (
							<div className="card-body">
								<table className="ppm-mini-table">
									<tbody>
										{hostRows.map((r) => (
											<tr key={r.label}>
												<td className="text-muted-foreground">{r.label}</td>
												<td>{r.value ?? 0}</td>
											</tr>
										))}
									</tbody>
								</table>
							</div>
						)}
					</div>
					<div className="card">
						<div className="card-header">
							<h3 className="card-title">{t("systemStatus")}</h3>
						</div>
						<div className="card-body">
							<table className="ppm-mini-table">
								<tbody>
									<tr>
										<td className="text-muted-foreground">{t("version")}</td>
										<td>
											<span dir="ltr">{data.version ?? "—"}</span>
										</td>
									</tr>
									<tr>
										<td className="text-muted-foreground">{t("totalHosts")}</td>
										<td>{totalHosts}</td>
									</tr>
									<tr>
										<td className="text-muted-foreground">{t("accessLists")}</td>
										<td>{accessLists ?? 0}</td>
									</tr>
									<tr>
										<td className="text-muted-foreground">{t("expiringSoon")}</td>
										<td>
											{expiringSoon > 0 ? (
												<span className="text-warning-text">{expiringSoon}</span>
											) : (
												expiringSoon
											)}
										</td>
									</tr>
								</tbody>
							</table>
						</div>
					</div>
					{Boolean(data.expiring_certificates?.length) && (
						<div className="card">
							<div className="card-header">
								<h3 className="card-title">{t("expiringSoon")}</h3>
							</div>
							<div className="table-responsive">
								<table className="table table-vcenter">
									<tbody>
										{data.expiring_certificates?.map((c) => (
											<tr key={c.id}>
												<td>{c.nice_name}</td>
												<td dir="ltr">{c.domain_names.join(", ")}</td>
												<td dir="ltr">{c.expires_on ? new Date(c.expires_on).toLocaleDateString() : "—"}</td>
											</tr>
										))}
									</tbody>
								</table>
							</div>
						</div>
					)}
					{Boolean(data.upstreams?.length) && (
						<div className="card">
							<div className="card-header">
								<h3 className="card-title">{t("upstreams")}</h3>
							</div>
							<div className="table-responsive">
								<table className="table table-vcenter">
									<tbody>
										{data.upstreams?.map((u) => (
											<tr key={u.host}>
												<td dir="ltr">{u.host}</td>
												<td>
													<Badge on={u.online} labelOn={t("online")} labelOff={t("offline")} />
												</td>
											</tr>
										))}
									</tbody>
								</table>
							</div>
						</div>
					)}
				</div>
			</div>
		</div>
	);
}
