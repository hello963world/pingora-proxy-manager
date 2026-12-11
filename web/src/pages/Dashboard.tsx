import { useCallback, useEffect, useState } from "react";
import { api } from "../api/client";
import type { DashboardData } from "../api/types";
import { Badge, EmptyState, ErrorState, Spinner } from "../components/ui";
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
	if (state === "loading") return <Spinner />;
	if (state === "error" || !data) return <ErrorState onRetry={load} />;
	const cards: { label: string; value: number | undefined }[] = [
		{ label: t("totalProxy"), value: data.proxy_hosts },
		{ label: t("totalRedirect"), value: data.redirection_hosts },
		{ label: t("totalDead"), value: data.dead_hosts },
		{ label: t("totalStreams"), value: data.streams },
		{ label: t("totalCerts"), value: data.certificates },
		{ label: t("totalUsers"), value: data.users },
	];
	const empty = cards.every((c) => !c.value) && !data.expiring_certificates?.length && !data.upstreams?.length;
	return (
		<div className="ppm-dashboard">
			<div className="ppm-stat-grid">
				{cards.map((c) => (
					<div key={c.label} className="card ppm-stat">
						<div className="ppm-stat-value">{c.value ?? 0}</div>
						<div className="text-muted-foreground text-[13px]">{c.label}</div>
					</div>
				))}
			</div>
			{data.version && (
				<div className="text-muted-foreground">
					{t("version")}: <span dir="ltr">{data.version}</span>
				</div>
			)}
			{empty ? (
				<EmptyState />
			) : (
				<>
					{Boolean(data.expiring_certificates?.length) && (
						<div className="card">
							<div className="card-header">
								<h3 className="card-title">{t("expiringSoon")}</h3>
							</div>
							<div className="table-responsive">
								<table className="table table-vcenter card-table">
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
								<table className="table table-vcenter card-table">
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
				</>
			)}
		</div>
	);
}
