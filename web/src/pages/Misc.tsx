import { useCallback, useEffect, useMemo, useState } from "react";
import { api, resource } from "../api/client";
import type { AuditLogEntry, ProxyHost, SettingsData } from "../api/types";
import { Alert, Button, FieldLabel, Input, SelectField, Switch, Textarea } from "../components/primitives";
import { EmptyState, ErrorState, PageHeader, Spinner } from "../components/ui";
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
		<div className="ppm-page">
			<PageHeader
				title={t("auditLog")}
				description={t("descAuditLog")}
				actions={
					<Input
						className="max-w-[270px]"
						type="search"
						placeholder={t("filter")}
						value={filter}
						onChange={(e) => setFilter(e.target.value)}
					/>
				}
			/>
			<div className="ppm-page-body">
				<div className="card">
					{state === "loading" ? (
						<Spinner />
					) : state === "error" ? (
						<ErrorState onRetry={load} />
					) : filtered.length === 0 ? (
						<EmptyState description={t("emptyHint")} />
					) : (
						<div className="table-responsive">
							<table className="table table-vcenter">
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
			</div>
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
		<div className="ppm-page">
			<PageHeader
				title={t("logs")}
				description={t("descLogs")}
				actions={
					<div className="ppm-list-tools">
						<SelectField
							className="min-w-[180px]"
							value={source}
							onChange={setSource}
							options={[
								{ value: "global", label: t("globalLog") },
								...hosts.map((h) => ({ value: String(h.id), label: h.domain_names[0] ?? `#${h.id}` })),
							]}
						/>
						<Input
							className="min-w-[180px]"
							type="search"
							placeholder={t("search")}
							value={query}
							onChange={(e) => setQuery(e.target.value)}
						/>
						<span className="ppm-nowrap">
							<Switch checked={auto} onChange={setAuto} label={t("autoRefresh")} />
						</span>
					</div>
				}
			/>
			<div className="ppm-page-body">
				<div className="card">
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
			</div>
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
	if (state === "loading")
		return (
			<div className="ppm-page">
				<PageHeader title={t("settings")} description={t("descSettings")} />
				<div className="ppm-page-body">
					<Spinner />
				</div>
			</div>
		);
	if (state === "error")
		return (
			<div className="ppm-page">
				<PageHeader title={t("settings")} description={t("descSettings")} />
				<div className="ppm-page-body">
					<ErrorState onRetry={load} />
				</div>
			</div>
		);
	return (
		<div className="ppm-page">
			<PageHeader title={t("settings")} description={t("descSettings")} />
			<div className="ppm-page-body">
				<div className="card">
					<form onSubmit={submit}>
						<div className="card-body ppm-form-grid">
							{serverError && (
								<div className="ppm-field-wide">
									<Alert>{serverError}</Alert>
								</div>
							)}
					<div className="ppm-field">
						<FieldLabel>{t("defaultHost")}</FieldLabel>
						<SelectField
							value={data.default_host ?? "404"}
							onChange={(v) => setData((p) => ({ ...p, default_host: v }))}
							options={[
								{ value: "404", label: "404" },
								{ value: "redirect", label: "redirect" },
								{ value: "custom", label: "custom" },
							]}
						/>
					</div>
					{data.default_host === "redirect" && (
						<div className="ppm-field">
							<FieldLabel>{t("forwardDomain")}</FieldLabel>
							<Input
								dir="ltr"
								value={data.default_redirect_url ?? ""}
								onChange={(e) => setData((p) => ({ ...p, default_redirect_url: e.target.value }))}
							/>
						</div>
					)}
					{data.default_host === "custom" && (
						<div className="ppm-field ppm-field-wide">
							<FieldLabel>{t("advancedConfig")}</FieldLabel>
							<Textarea
								rows={4}
								dir="ltr"
								value={data.default_custom_html ?? ""}
								onChange={(e) => setData((p) => ({ ...p, default_custom_html: e.target.value }))}
							/>
						</div>
					)}
					<div className="ppm-field">
						<Switch
							checked={Boolean(data.force_ssl_admin)}
							onChange={(c) => setData((p) => ({ ...p, force_ssl_admin: c }))}
							label={t("forceSslAdmin")}
						/>
					</div>
					<div className="ppm-field">
						<FieldLabel>{t("sessionTimeout")}</FieldLabel>
						<Input
							dir="ltr"
							type="number"
							min={3}
							value={data.session_timeout_minutes ?? ""}
							onChange={(e) => setData((p) => ({ ...p, session_timeout_minutes: Number(e.target.value) }))}
						/>
					</div>
					<div className="ppm-field">
						<FieldLabel>{t("language")}</FieldLabel>
						<SelectField
							value={lang}
							onChange={(v) => setLang(v as "fa" | "en")}
							options={[
								{ value: "fa", label: "فارسی" },
								{ value: "en", label: "English" },
							]}
						/>
					</div>
						</div>
						<div className="card-footer ppm-actions">
							<Button type="submit" variant="primary" disabled={submitting}>
								{submitting ? t("loading") : t("save")}
							</Button>
						</div>
					</form>
				</div>
			</div>
		</div>
	);
}
