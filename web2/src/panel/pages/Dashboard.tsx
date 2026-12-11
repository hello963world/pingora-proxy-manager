import { useCallback, useEffect, useState, type ReactNode } from "react";
import { api } from "../api/client";
import type { DashboardData } from "../api/types";
import { useLocale } from "../context/LocaleContext";
import { Link } from "../router";
import { Alert, Card, CardDescription, CardHeader, CardPanel, CardTitle, EmptyState, ErrorState, PageHeader, Skeleton } from "../ui";

/** Numeric field the dashboard API returns but the shared DashboardData
    type does not declare (reachable through its index signature). */
function numField(data: DashboardData, key: string): number | undefined {
	const v = data[key];
	return typeof v === "number" ? v : undefined;
}

/** Dash stat card: muted label, big tabular number, muted sub-line. */
function StatCard({ label, value, sub }: { label: string; value: number; sub: string }) {
	return (
		<Card>
			<CardPanel>
				<div className="cf-stat-label">{label}</div>
				<div className="cf-stat-value">{value}</div>
				<div className="cf-stat-sub">{sub}</div>
			</CardPanel>
		</Card>
	);
}

/** Label/value rows as a plain cf kv table inside a card. */
function RowsTable({ rows }: { rows: { label: string; value: ReactNode }[] }) {
	return (
		<table className="cf-kv-table">
			<tbody>
				{rows.map((r) => (
					<tr key={r.label}>
						<td>{r.label}</td>
						<td>{r.value}</td>
					</tr>
				))}
			</tbody>
		</table>
	);
}

function DashboardSkeleton() {
	return (
		<>
			<div className="cf-stat-grid">
				{[0, 1, 2, 3].map((i) => (
					<Card key={i}>
						<CardPanel>
							<Skeleton width={72} height={12} />
							<div style={{ marginTop: 8 }}>
								<Skeleton width={48} height={30} />
							</div>
							<div style={{ marginTop: 8 }}>
								<Skeleton width={96} height={12} />
							</div>
						</CardPanel>
					</Card>
				))}
			</div>
			<div className="cf-dash-grid">
				{[6, 4].map((rowCount, ci) => (
					<Card key={ci}>
						<CardHeader>
							<Skeleton width={112} height={16} />
							<div style={{ marginTop: 6 }}>
								<Skeleton width={80} height={12} />
							</div>
						</CardHeader>
						<CardPanel>
							{Array.from({ length: rowCount }, (_, ri) => (
								<div
									key={ri}
									style={{
										display: "flex",
										justifyContent: "space-between",
										padding: "10px 0",
										borderBottom: ri < rowCount - 1 ? "1px solid var(--cf-divider)" : undefined,
									}}
								>
									<Skeleton width={96} height={12} />
									<Skeleton width={32} height={12} />
								</div>
							))}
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
			<div className="cf-page">
				<PageHeader title={t("dashboard")} description={t("descDashboard")} />
				<DashboardSkeleton />
			</div>
		);
	if (state === "error" || !data)
		return (
			<div className="cf-page">
				<PageHeader title={t("dashboard")} description={t("descDashboard")} />
				<Card>
					<ErrorState onRetry={load} />
				</Card>
			</div>
		);
	const totalHosts = (data.proxy_hosts ?? 0) + (data.redirection_hosts ?? 0) + (data.dead_hosts ?? 0);
	const proxyShare = totalHosts > 0 ? Math.round(((data.proxy_hosts ?? 0) / totalHosts) * 100) : 0;
	// Real payload fields only: the API returns an expiring-soon *count*
	// (certificates_expiring_soon) and an access-list count (access_lists).
	const expiringSoon = numField(data, "certificates_expiring_soon") ?? 0;
	const accessLists = numField(data, "access_lists");
	const stats = [
		{ label: t("totalProxy"), value: data.proxy_hosts ?? 0, sub: `${proxyShare}% ${t("ofAllHosts")}` },
		{
			label: t("totalCerts"),
			value: data.certificates ?? 0,
			sub: expiringSoon > 0 ? `${expiringSoon} ${t("expiringCount")}` : t("noneExpiring"),
		},
		{ label: t("totalStreams"), value: data.streams ?? 0, sub: t("definedStreams") },
		{ label: t("totalUsers"), value: data.users ?? 0, sub: t("registeredUsers") },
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
			value: expiringSoon > 0 ? <span style={{ color: "var(--cf-warning)" }}>{expiringSoon}</span> : expiringSoon,
		},
	];
	const overviewEmpty = hostRows.every((r) => !r.value);
	return (
		<div className="cf-page">
			<PageHeader title={t("dashboard")} description={t("descDashboard")} />
			<div className="cf-stat-grid">
				{stats.map((c) => (
					<StatCard key={c.label} label={c.label} value={c.value} sub={c.sub} />
				))}
			</div>
			{expiringSoon > 0 && (
				<Alert variant="warning">
					<div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
						<span>
							<strong>{t("expiringSoon")}</strong> — <span className="cf-num">{expiringSoon}</span> {t("expiringCount")}
						</span>
						<span className="cf-alert-action">
							<Link to="/certificates" className="cf-btn cf-btn--secondary cf-btn--sm">
								{t("certificates")}
							</Link>
						</span>
					</div>
				</Alert>
			)}
			{/* The two permanent cards always fill the grid row, so the
			    composition stays two columns at every data state. */}
			<div className="cf-dash-grid">
				<Card>
					<CardHeader>
						<CardTitle>{t("hostOverview")}</CardTitle>
						<CardDescription>
							<span className="cf-num">{totalHosts}</span> {t("totalHosts")}
						</CardDescription>
					</CardHeader>
					{overviewEmpty ? (
						<div style={{ padding: "8px 0" }}>
							<EmptyState description={t("emptyHint")} />
						</div>
					) : (
						<CardPanel>
							<RowsTable rows={hostRows} />
						</CardPanel>
					)}
				</Card>
				<Card>
					<CardHeader>
						<CardTitle>{t("systemStatus")}</CardTitle>
						<CardDescription>
							{t("version")} <span dir="ltr">{data.version ?? "—"}</span>
						</CardDescription>
					</CardHeader>
					<CardPanel>
						<RowsTable rows={systemRows} />
					</CardPanel>
				</Card>
			</div>
		</div>
	);
}
