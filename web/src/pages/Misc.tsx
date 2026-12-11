import { useCallback, useEffect, useMemo, useState } from "react";
import { api, resource } from "../api/client";
import type { AuditLogEntry, ProxyHost, SettingsData } from "../api/types";
import { EmptyState, ErrorState, Spinner } from "../components/ui";
import { useLocale } from "../context/LocaleContext";
import { useToast } from "../context/ToastContext";

const auditRes = resource<AuditLogEntry>("audit-log");
const proxyRes = resource<ProxyHost>("proxy-hosts");

export function AuditLogPage() {
	const { t } = useLocale();
	const [rows, setRows] = useState<AuditLogEntry[]>([]);
	const [state, setState] = useState<"loading" | "error" | "ready">("loading");
	const [filter, setFilter] = useState("");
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
			`${r.user_name ?? ""} ${r.action} ${r.object_type} ${r.user_id}`.toLowerCase().includes(q),
		);
	}, [rows, filter]);
	return (
		<div className="card">
			<div className="card-header ppm-list-head">
				<h3 className="card-title">{t("auditLog")}</h3>
				<input
					className="form-control ppm-filter"
					type="search"
					placeholder={t("filter")}
					value={filter}
					onChange={(e) => setFilter(e.target.value)}
				/>
			</div>
			{state === "loading" ? (
				<Spinner />
			) : state === "error" ? (
				<ErrorState onRetry={load} />
			) : filtered.length === 0 ? (
				<EmptyState />
			) : (
				<div className="table-responsive">
					<table className="table table-vcenter card-table">
						<thead>
							<tr>
								<th>{t("user")}</th>
								<th>{t("action")}</th>
								<th>{t("object")}</th>
								<th>{t("time")}</th>
							</tr>
						</thead>
						<tbody>
							{filtered.map((r) => (
								<tr key={r.id}>
									<td>{r.user_name ?? r.user_id}</td>
									<td dir="ltr">{r.action}</td>
									<td dir="ltr">{`${r.object_type}${r.object_id ? ` #${r.object_id}` : ""}`}</td>
									<td dir="ltr">{new Date(r.created_on).toLocaleString()}</td>
								</tr>
							))}
						</tbody>
					</table>
				</div>
			)}
		</div>
	);
}

export function LogsPage() {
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
		<div className="card">
			<div className="card-header ppm-list-head">
				<h3 className="card-title">{t("logs")}</h3>
				<div className="ppm-list-tools">
					<select className="form-select" value={source} onChange={(e) => setSource(e.target.value)}>
						<option value="global">{t("globalLog")}</option>
						{hosts.map((h) => (
							<option key={h.id} value={String(h.id)}>
								{h.domain_names[0] ?? `#${h.id}`}
							</option>
						))}
					</select>
					<input
						className="form-control"
						type="search"
						placeholder={t("search")}
						value={query}
						onChange={(e) => setQuery(e.target.value)}
					/>
					<label className="form-check form-switch ppm-nowrap">
						<input type="checkbox" className="form-check-input" checked={auto} onChange={(e) => setAuto(e.target.checked)} />
						<span className="form-check-label">{t("autoRefresh")}</span>
					</label>
				</div>
			</div>
			{state === "loading" ? (
				<Spinner />
			) : shown.length === 0 ? (
				<EmptyState text={t("noLogs")} />
			) : (
				<pre className="ppm-log" dir="ltr">
					{shown.join("\n")}
				</pre>
			)}
		</div>
	);
}

export function SettingsPage() {
	const { t, lang, setLang } = useLocale();
	const toast = useToast();
	const [data, setData] = useState<SettingsData>({});
	const [state, setState] = useState<"loading" | "error" | "ready">("loading");
	const [serverError, setServerError] = useState("");
	const [submitting, setSubmitting] = useState(false);
	const load = useCallback(async () => {
		setState("loading");
		try {
			setData(await api.settings());
			setState("ready");
		} catch {
			setState("error");
		}
	}, []);
	useEffect(() => {
		load();
	}, [load]);
	const submit = async (e: React.FormEvent) => {
		e.preventDefault();
		setSubmitting(true);
		setServerError("");
		try {
			await api.updateSettings(data);
			toast.push("success", t("saved"));
		} catch {
			setServerError(t("serverError"));
		}
		setSubmitting(false);
	};
	if (state === "loading") return <Spinner />;
	if (state === "error") return <ErrorState onRetry={load} />;
	return (
		<div className="card">
			<div className="card-header">
				<h3 className="card-title">{t("settings")}</h3>
			</div>
			<form onSubmit={submit}>
				<div className="card-body ppm-form-grid">
					{serverError && (
						<div className="alert alert-danger" role="alert">
							{serverError}
						</div>
					)}
					<div className="ppm-field">
						<label className="form-label">{t("defaultHost")}</label>
						<select
							className="form-select"
							value={data.default_host ?? "404"}
							onChange={(e) => setData((p) => ({ ...p, default_host: e.target.value }))}
						>
							<option value="404">404</option>
							<option value="redirect">redirect</option>
							<option value="custom">custom</option>
						</select>
					</div>
					{data.default_host === "redirect" && (
						<div className="ppm-field">
							<label className="form-label">{t("forwardDomain")}</label>
							<input
								className="form-control"
								dir="ltr"
								value={data.default_redirect_url ?? ""}
								onChange={(e) => setData((p) => ({ ...p, default_redirect_url: e.target.value }))}
							/>
						</div>
					)}
					{data.default_host === "custom" && (
						<div className="ppm-field">
							<label className="form-label">{t("advancedConfig")}</label>
							<textarea
								className="form-control"
								rows={4}
								dir="ltr"
								value={data.default_custom_html ?? ""}
								onChange={(e) => setData((p) => ({ ...p, default_custom_html: e.target.value }))}
							/>
						</div>
					)}
					<label className="form-check form-switch ppm-field">
						<input
							type="checkbox"
							className="form-check-input"
							checked={Boolean(data.force_ssl_admin)}
							onChange={(e) => setData((p) => ({ ...p, force_ssl_admin: e.target.checked }))}
						/>
						<span className="form-check-label">{t("forceSslAdmin")}</span>
					</label>
					<div className="ppm-field">
						<label className="form-label">{t("sessionTimeout")}</label>
						<input
							className="form-control"
							dir="ltr"
							type="number"
							min={3}
							value={data.session_timeout_minutes ?? ""}
							onChange={(e) => setData((p) => ({ ...p, session_timeout_minutes: Number(e.target.value) }))}
						/>
					</div>
					<div className="ppm-field">
						<label className="form-label">{t("language")}</label>
						<select className="form-select" value={lang} onChange={(e) => setLang(e.target.value as "fa" | "en")}>
							<option value="fa">فارسی</option>
							<option value="en">English</option>
						</select>
					</div>
				</div>
				<div className="card-footer ppm-actions">
					<button type="submit" className="btn btn-primary" disabled={submitting}>
						{submitting ? t("loading") : t("save")}
					</button>
				</div>
			</form>
		</div>
	);
}
