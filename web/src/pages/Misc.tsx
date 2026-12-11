import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { Badge as CossBadge } from "@/components/ui/badge";
import { Card, CardFooter, CardHeader, CardPanel, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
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
		<CossBadge variant="secondary" className="rounded-full">
			{children}
		</CossBadge>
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
				{state === "loading" ? (
					<Spinner />
				) : state === "error" ? (
					<ErrorState onRetry={load} />
				) : filtered.length === 0 ? (
					<EmptyState description={t("emptyHint")} />
				) : (
					<Table variant="card">
						<TableHeader>
							<TableRow>
								<TableHead>{t("user")}</TableHead>
								<TableHead>{t("action")}</TableHead>
								<TableHead>{t("object")}</TableHead>
								<TableHead>{t("time")}</TableHead>
							</TableRow>
						</TableHeader>
						<TableBody>
							{filtered.map((r) => (
								<TableRow key={r.id}>
									<TableCell className="leading-normal whitespace-normal">{r.user_name ?? r.user_id}</TableCell>
									<TableCell className="leading-normal whitespace-normal">
										<ActionPill>
											<span dir="ltr">{r.action}</span>
										</ActionPill>
									</TableCell>
									<TableCell className="leading-normal whitespace-normal">
										<div className="font-medium" dir="ltr">
											{r.object_type}
										</div>
										{r.object_id != null && (
											<div className="mt-[3px] text-[12px] text-muted-foreground tabular-nums" dir="ltr">
												#{r.object_id}
											</div>
										)}
									</TableCell>
									<TableCell className="leading-normal whitespace-normal">
										<span className="text-muted-foreground tabular-nums" dir="ltr">
											{new Date(r.created_on).toLocaleString()}
										</span>
									</TableCell>
								</TableRow>
							))}
						</TableBody>
					</Table>
				)}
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
				{state === "loading" ? (
					<Spinner />
				) : shown.length === 0 ? (
					<EmptyState text={t("noLogs")} />
				) : (
					<Card className="overflow-hidden">
						<div
							className="max-h-[540px] overflow-auto bg-code p-[18px] font-mono text-[12.5px] leading-[1.8] text-code-foreground"
							dir="ltr"
						>
							{shown.map((line, i) => (
								<LogLine key={i} line={line} />
							))}
						</div>
					</Card>
				)}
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
					<Card>
						<CardHeader className="border-b px-[18px] py-3">
							<CardTitle className="text-[14px]">{t("generalGroup")}</CardTitle>
						</CardHeader>
						<CardPanel className="p-[18px]">
							{serverError && <Alert>{serverError}</Alert>}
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
						</CardPanel>
					</Card>
					<Card>
						<CardHeader className="border-b px-[18px] py-3">
							<CardTitle className="text-[14px]">{t("settingsSecurity")}</CardTitle>
						</CardHeader>
						<CardPanel className="p-[18px]">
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
						</CardPanel>
						<CardFooter className="justify-end gap-[9px] border-t px-[18px] py-3">
							<Button type="submit" variant="primary" loading={submitting} disabled={submitting}>
								{submitting ? t("loading") : t("save")}
							</Button>
						</CardFooter>
					</Card>
				</form>
			</div>
		</div>
	);
}
