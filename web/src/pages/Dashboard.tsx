import { useCallback, useEffect, useState } from "react";
import { api } from "../api/client";
import type { DashboardData } from "../api/types";
import { Badge, EmptyState, ErrorState, PageHeader, Spinner } from "../components/ui";
import { useLocale } from "../context/LocaleContext";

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
	const expiringCount = data.expiring_certificates?.length ?? 0;
	const stats: { label: string; value: number | undefined; sub: string }[] = [
		{ label: t("totalProxy"), value: data.proxy_hosts, sub: `${proxyShare}% ${t("ofAllHosts")}` },
		{
			label: t("totalCerts"),
			value: data.certificates,
			sub: expiringCount > 0 ? `${expiringCount} ${t("expiringCount")}` : t("noneExpiring"),
		},
		{ label: t("totalStreams"), value: data.streams, sub: t("definedStreams") },
		{ label: t("totalUsers"), value: data.users, sub: t("registeredUsers") },
	];
	const hostRows: { label: string; value: number | undefined }[] = [
		{ label: t("totalProxy"), value: data.proxy_hosts },
		{ label: t("totalRedirect"), value: data.redirection_hosts },
		{ label: t("totalDead"), value: data.dead_hosts },
		{ label: t("totalStreams"), value: data.streams },
		{ label: t("totalCerts"), value: data.certificates },
		{ label: t("totalUsers"), value: data.users },
	];
	const empty =
		stats.every((c) => !c.value) && !data.expiring_certificates?.length && !data.upstreams?.length;
	return (
		<div className="ppm-page">
			<PageHeader title={t("dashboard")} description={t("descDashboard")} />
			<div className="ppm-page-body">
				<div className="ppm-stat-grid">
					{stats.map((c) => (
						<div key={c.label} className="card ppm-stat">
							<div className="ppm-stat-label">{c.label}</div>
							<div className="ppm-stat-value">{c.value ?? 0}</div>
							<div className="ppm-stat-sub">{c.sub}</div>
						</div>
					))}
				</div>
				{empty ? (
					<div className="card">
						<EmptyState description={t("emptyHint")} />
					</div>
				) : (
					<div className="ppm-dash-grid">
						<div className="card">
							<div className="card-header">
								<h3 className="card-title">{t("hostOverview")}</h3>
							</div>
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
								{data.version && (
									<p className="card-desc">
										{t("version")}: <span dir="ltr">{data.version}</span>
									</p>
								)}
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
				)}
			</div>
		</div>
	);
}
