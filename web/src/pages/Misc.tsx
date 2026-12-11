import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { api, resource } from "../api/client";
import type { AuditLogEntry, ProxyHost, SettingsData } from "../api/types";
import { Alert, Button, Input, SelectField, Switch, Textarea } from "../components/primitives";
import { EmptyState, ErrorState, PageHeader, Spinner } from "../components/ui";
import { useLocale } from "../context/LocaleContext";
import { useToast } from "../context/ToastContext";

const auditRes = resource<AuditLogEntry>("audit-log");
const proxyRes = resource<ProxyHost>("proxy-hosts");

/* ---------- Audit Log ---------- */

function ActionPill({ children }: { children: ReactNode }) {
	return (
		<span className="inline-flex items-center rounded-full bg-surface-muted px-[9px] py-[3px] text-[12px] font-medium leading-[1.45] whitespace-nowrap text-muted-foreground">
			{children}
		</span>
	);
}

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
											<td>
												<ActionPill>
													<span dir="ltr">{r.action}</span>
												</ActionPill>
											</td>
											<td>
												<div className="font-medium" dir="ltr">
													{r.object_type}
												</div>
												{r.object_id != null && (
													<div className="mt-[3px] text-[12px] text-muted-foreground tabular-nums" dir="ltr">
														#{r.object_id}
													</div>
												)}
											</td>
											<td>
												<span className="text-muted-foreground tabular-nums" dir="ltr">
													{new Date(r.created_on).toLocaleString()}
												</span>
											</td>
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

/* ---------- Logs ---------- */

/**
 * One access-log line. Backend lines are space-separated key=value pairs
 * (`ts= host= ip= method= uri= status= tls=`): keys and the timestamp are
 * muted, the HTTP status is colored by its class (2xx/3xx success,
 * 4xx warning, 5xx destructive). Lines that do not match the format are
 * rendered verbatim.
 */
function LogLine({ line }: { line: string }) {
	const pairs = line
		.trim()
		.split(/\s+/)
		.map((part) => {
			const i = part.indexOf("=");
			return i > 0 ? ([part.slice(0, i), part.slice(i + 1)] as const) : null;
		});
	if (pairs.some((p) => p === null) || !pairs.some((p) => p?.[0] === "ts")) {
		return <div className="whitespace-pre-wrap break-all">{line}</div>;
	}
	return (
		<div className="whitespace-pre-wrap break-all">
			{(pairs as (readonly [string, string])[]).map(([key, value], idx) => {
				let valueClass = "";
				if (key === "ts") valueClass = "opacity-60 tabular-nums";
				if (key === "status") {
					const n = Number(value);
					valueClass = n >= 500 ? "text-destructive" : n >= 400 ? "text-warning" : n >= 200 ? "text-success" : "";
				}
				return (
					<span key={idx}>
						<span className="opacity-55">{key}=</span>
						<span className={valueClass}>{value}</span>{" "}
					</span>
				);
			})}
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
						<div
							className="max-h-[540px] overflow-auto bg-code-bg p-[18px] font-mono text-[12.5px] leading-[1.8] text-code-text"
							dir="ltr"
						>
							{shown.map((line, i) => (
								<LogLine key={i} line={line} />
							))}
						</div>
					)}
				</div>
			</div>
		</div>
	);
}

/* ---------- Settings ---------- */

/** coss settings row: title + muted description at the start, control at the end. */
function SettingRow({ title, desc, children }: { title: string; desc?: string; children: ReactNode }) {
	return (
		<div className="flex items-center justify-between gap-[18px] py-[12px]">
			<div className="min-w-0">
				<div className="text-[13.5px] font-medium">{title}</div>
				{desc && <div className="mt-[3px] text-[12px] leading-[1.5] text-muted-foreground">{desc}</div>}
			</div>
			<div className="shrink-0">{children}</div>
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
				<form onSubmit={submit} className="flex flex-col gap-[18px]">
					<div className="card">
						<div className="card-header">
							<h2 className="card-title">{t("generalGroup")}</h2>
						</div>
						<div className="card-body">
							{serverError && (
								<div className="pb-[12px]">
									<Alert>{serverError}</Alert>
								</div>
							)}
							<div className="divide-y divide-border">
								<SettingRow title={t("defaultHost")} desc={t("defaultHostDesc")}>
									<SelectField
										className="w-[180px]"
										value={data.default_host ?? "404"}
										onChange={(v) => setData((p) => ({ ...p, default_host: v }))}
										options={[
											{ value: "404", label: "404" },
											{ value: "redirect", label: "redirect" },
											{ value: "custom", label: "custom" },
										]}
									/>
								</SettingRow>
								{data.default_host === "redirect" && (
									<SettingRow title={t("forwardDomain")}>
										<Input
											className="w-[270px] tabular-nums"
											dir="ltr"
											value={data.default_redirect_url ?? ""}
											onChange={(e) => setData((p) => ({ ...p, default_redirect_url: e.target.value }))}
										/>
									</SettingRow>
								)}
								{data.default_host === "custom" && (
									<div className="py-[12px]">
										<div className="text-[13.5px] font-medium">{t("advancedConfig")}</div>
										<div className="mt-[9px]">
											<Textarea
												rows={4}
												dir="ltr"
												value={data.default_custom_html ?? ""}
												onChange={(e) => setData((p) => ({ ...p, default_custom_html: e.target.value }))}
											/>
										</div>
									</div>
								)}
								<SettingRow title={t("language")} desc={t("languageDesc")}>
									<SelectField
										className="w-[180px]"
										value={lang}
										onChange={(v) => setLang(v as "fa" | "en")}
										options={[
											{ value: "fa", label: "فارسی" },
											{ value: "en", label: "English" },
										]}
									/>
								</SettingRow>
							</div>
						</div>
					</div>
					<div className="card">
						<div className="card-header">
							<h2 className="card-title">{t("settingsSecurity")}</h2>
						</div>
						<div className="card-body">
							<div className="divide-y divide-border">
								<SettingRow title={t("forceSslAdmin")} desc={t("forceSslAdminDesc")}>
									<Switch
										checked={Boolean(data.force_ssl_admin)}
										onChange={(c) => setData((p) => ({ ...p, force_ssl_admin: c }))}
									/>
								</SettingRow>
								<SettingRow title={t("allowPrivateUpstreams")} desc={t("allowPrivateUpstreamsDesc")}>
									<Switch
										checked={Boolean(data.allow_private_upstreams)}
										onChange={(c) => setData((p) => ({ ...p, allow_private_upstreams: c }))}
									/>
								</SettingRow>
								<SettingRow title={t("sessionTimeout")} desc={t("sessionTimeoutDesc")}>
									<Input
										className="w-[120px] tabular-nums"
										dir="ltr"
										type="number"
										min={3}
										value={data.session_timeout_minutes ?? ""}
										onChange={(e) => setData((p) => ({ ...p, session_timeout_minutes: Number(e.target.value) }))}
									/>
								</SettingRow>
							</div>
						</div>
						<div className="card-footer ppm-actions">
							<Button type="submit" variant="primary" disabled={submitting}>
								{submitting ? t("loading") : t("save")}
							</Button>
						</div>
					</div>
				</form>
			</div>
		</div>
	);
}
