import { IconFileText, IconHistory, IconSearch, IconSettings } from "@tabler/icons-react";
import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { api, resource } from "../api/client";
import type { AuditLogEntry, PanelDomain, ProxyHost, SettingsData } from "../api/types";
import {
	Alert,
	Button,
	EmptyState,
	ErrorState,
	Card,
	CardPanel,
	Frame,
	FrameDescription,
	FrameFooter,
	FrameHeader,
	FramePanel,
	FrameTitle,
	Input,
	Modal,
	ModalFooter,
	ModalPanel,
	PageHeader,
	Pill,
	SelectField,
	Spinner,
	Switch,
	Table,
	TableBody,
	TableCell,
	TableHead,
	TableHeader,
	TableRow,
	Textarea,
} from "../ui";
import { LOCALES, localeMeta, useLocale, type Lang } from "../context/LocaleContext";
import { useToast } from "../context/ToastContext";

const auditRes = resource<AuditLogEntry>("audit-log");
const proxyRes = resource<ProxyHost>("proxy-hosts");

/* ---------- Audit Log ---------- */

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
			`${r.user_name ?? ""} ${r.action} ${r.resource} ${r.user_id}`.toLowerCase().includes(q),
		);
	}, [rows, filter]);
	return (
		<div className="cf-page">
			<PageHeader
				title={t("auditLog")}
				description={t("descAuditLog")}
				icon={<IconHistory size={20} />}
				actions={
					<div className="cf-search">
						<IconSearch size={16} />
						<Input
							style={{ width: 270 }}
							type="search"
							placeholder={t("filter")}
							value={filter}
							onChange={(e) => setFilter(e.target.value)}
						/>
					</div>
				}
			/>
			<div className="cf-page-body">
				{state === "loading" ? (
					<Spinner />
				) : state === "error" ? (
					<ErrorState onRetry={load} />
				) : filtered.length === 0 ? (
					<EmptyState description={t("emptyHint")} />
				) : (
					<Card>
						<CardPanel flush>
					<Table>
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
									<TableCell>
										<div style={{ fontWeight: 500 }}>{r.user_name ?? `#${r.user_id}`}</div>
										{r.user_name && (
											<div className="cf-muted" style={{ marginTop: 3, fontSize: 12, fontVariantNumeric: "tabular-nums" }}>#{r.user_id}</div>
										)}
									</TableCell>
									<TableCell>
										<Pill tone="muted">
											<span dir="ltr">{r.action}</span>
										</Pill>
									</TableCell>
									<TableCell>
										<div style={{ fontWeight: 500 }} dir="ltr">
											{r.resource}
										</div>
										{r.resource_id != null && (
											<div className="cf-muted" style={{ marginTop: 3, fontSize: 12, fontVariantNumeric: "tabular-nums" }} dir="ltr">
												#{r.resource_id}
											</div>
										)}
									</TableCell>
									<TableCell>
										<span className="cf-muted" style={{ fontVariantNumeric: "tabular-nums" }} dir="ltr">
											{new Date(r.created_at * 1000).toLocaleString()}
										</span>
									</TableCell>
								</TableRow>
							))}
						</TableBody>
					</Table>
						</CardPanel>
					</Card>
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
		return <div style={{ whiteSpace: "pre-wrap", wordBreak: "break-all" }}>{line}</div>;
	}
	return (
		<div style={{ whiteSpace: "pre-wrap", wordBreak: "break-all" }}>
			{(pairs as (readonly [string, string])[]).map(([key, value], idx) => {
				let valueStyle: React.CSSProperties | undefined;
				if (key === "ts") valueStyle = { opacity: 0.6, fontVariantNumeric: "tabular-nums" };
				if (key === "status") {
					const n = Number(value);
					valueStyle = { color: n >= 500 ? "var(--cf-error-text)" : n >= 400 ? "var(--cf-warning-text)" : n >= 200 ? "var(--cf-success-text)" : undefined };
				}
				return (
					<span key={idx}>
						<span style={{ opacity: 0.55 }}>{key}=</span>
						<span style={valueStyle}>{value}</span>{" "}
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
		<div className="cf-page">
			<PageHeader title={t("logs")} description={t("descLogs")} icon={<IconFileText size={20} />} />
			<div className="cf-page-body">
				{/* Frame composition: toolbar zone on the frame's header band,
				    the code view inside the framed panel. */}
				<Frame>
					<FrameHeader>
						<div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 9 }}>
							<div style={{ minWidth: 180 }}>
								<SelectField
									value={source}
									onChange={setSource}
									options={[
										{ value: "global", label: t("globalLog") },
										...hosts.map((h) => ({ value: String(h.id), label: h.domain_names[0] ?? `#${h.id}` })),
									]}
								/>
							</div>
							<div style={{ minWidth: 180 }}>
								<Input
									type="search"
									placeholder={t("search")}
									value={query}
									onChange={(e) => setQuery(e.target.value)}
								/>
							</div>
							<span style={{ whiteSpace: "nowrap" }}>
								<Switch checked={auto} onChange={setAuto} label={t("autoRefresh")} />
							</span>
						</div>
					</FrameHeader>
					<FramePanel>
						{state === "loading" ? (
							<Spinner />
						) : shown.length === 0 ? (
							<EmptyState text={t("noLogs")} />
						) : (
							<div
								style={{
									maxHeight: 540,
									overflow: "auto",
									padding: 18,
									fontFamily: "var(--cf-font-mono, ui-monospace, monospace)",
									fontSize: 12.5,
									lineHeight: 1.8,
								}}
								dir="ltr"
							>
								{shown.map((line, i) => (
									<LogLine key={i} line={line} />
								))}
							</div>
						)}
					</FramePanel>
				</Frame>
			</div>
		</div>
	);
}

/* ---------- Settings ---------- */

/** Settings row: title + muted description at the start, control at the end. */
function SettingRow({ title, desc, children }: { title: string; desc?: string; children: ReactNode }) {
	return (
		<div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 18, padding: "12px 0" }}>
			<div style={{ minWidth: 0 }}>
				<div style={{ fontSize: 13.5, fontWeight: 500 }}>{title}</div>
				{desc && <div className="cf-muted" style={{ marginTop: 3, fontSize: 12, lineHeight: 1.5 }}>{desc}</div>}
			</div>
			<div style={{ flexShrink: 0 }}>{children}</div>
		</div>
	);
}

/* ---------- Panel domain ---------- */

/**
 * Dedicated domain for the panel itself: setting one makes the backend
 * create a proxy host + Let's Encrypt certificate for it automatically.
 * Self-contained frame (own load/poll lifecycle), outside the settings form.
 */
function PanelDomainFrame() {
	const { t, lang } = useLocale();
	const toast = useToast();
	const [pd, setPd] = useState<PanelDomain | null>(null);
	const [state, setState] = useState<"loading" | "error" | "ready">("loading");
	const [domain, setDomain] = useState("");
	const [serverError, setServerError] = useState("");
	const [saving, setSaving] = useState(false);
	const [removing, setRemoving] = useState(false);
	const [confirmRemove, setConfirmRemove] = useState(false);
	const load = useCallback(async (silent = false) => {
		if (!silent) setState("loading");
		try {
			const data = await api.getPanelDomain();
			setPd(data);
			setState("ready");
			return data;
		} catch {
			if (!silent) setState("error");
			return null;
		}
	}, []);
	useEffect(() => {
		load().then((data) => {
			if (data) setDomain(data.domain ?? "");
		});
	}, [load]);
	// While the certificate is being issued, poll until the status settles.
	useEffect(() => {
		if (pd?.status !== "pending") return;
		const id = setInterval(() => {
			load(true);
		}, 5000);
		return () => clearInterval(id);
	}, [pd?.status, load]);
	const save = async () => {
		setSaving(true);
		setServerError("");
		try {
			await api.setPanelDomain(domain.trim());
			toast.push("success", t("saved"));
			const data = await load(true);
			if (data) setDomain(data.domain ?? "");
		} catch {
			setServerError(t("serverError"));
		}
		setSaving(false);
	};
	const remove = async () => {
		setRemoving(true);
		setServerError("");
		try {
			await api.removePanelDomain();
			toast.push("success", t("saved"));
			setConfirmRemove(false);
			setDomain("");
			await load(true);
		} catch {
			setServerError(t("serverError"));
			setConfirmRemove(false);
		}
		setRemoving(false);
	};
	const statusTone =
		pd?.status === "active" ? "success" : pd?.status === "pending" ? "warning" : pd?.status === "failed" ? "destructive" : "muted";
	const statusText = t(
		pd?.status === "active"
			? "panelDomainActive"
			: pd?.status === "pending"
				? "panelDomainPending"
				: pd?.status === "failed"
					? "panelDomainFailed"
					: "panelDomainUnset",
	);
	const expiry =
		pd?.status === "active" && pd.expires_at != null && pd.expires_at > 0
			? new Intl.DateTimeFormat(localeMeta(lang)?.intl ?? "en-US", { dateStyle: "medium" }).format(
					new Date(pd.expires_at * 1000),
				)
			: null;
	return (
		<>
			<Frame>
				<FrameHeader>
					<FrameTitle>{t("panelDomain")}</FrameTitle>
					<FrameDescription>{t("panelDomainDesc")}</FrameDescription>
				</FrameHeader>
				<FramePanel>
					{state === "loading" ? (
						<Spinner />
					) : state === "error" || !pd ? (
						<ErrorState onRetry={() => load()} />
					) : (
						<div>
							{serverError && <Alert>{serverError}</Alert>}
							{pd.status === "failed" && pd.error && <Alert>{pd.error}</Alert>}
							<div
								style={{
									display: "flex",
									alignItems: "center",
									justifyContent: "space-between",
									gap: 18,
									padding: "12px 0",
								}}
							>
								<div style={{ display: "flex", alignItems: "center", gap: 9, minWidth: 0 }}>
									<Pill tone={statusTone}>{statusText}</Pill>
									{pd.domain && (
										<span
											dir="ltr"
											style={{
												fontFamily: "var(--cf-font-mono, ui-monospace, monospace)",
												fontSize: 13.5,
											}}
										>
											{pd.domain}
										</span>
									)}
								</div>
								{expiry && (
									<div className="cf-muted" style={{ fontSize: 12, flexShrink: 0 }}>
										{t("expires")}: <span dir="ltr">{expiry}</span>
									</div>
								)}
							</div>
							<div style={{ display: "flex", alignItems: "center", gap: 9, padding: "12px 0", flexWrap: "wrap" }}>
								<div style={{ flex: 1, minWidth: 210 }}>
									<Input
										dir="ltr"
										placeholder="panel.example.com"
										value={domain}
										onChange={(e) => setDomain(e.target.value)}
										onKeyDown={(e) => {
											if (e.key === "Enter" && !saving && domain.trim()) save();
										}}
									/>
								</div>
								<Button variant="primary" loading={saving} disabled={saving || !domain.trim()} onClick={save}>
									{t("panelDomainSave")}
								</Button>
								{pd.domain && (
									<Button onClick={() => setConfirmRemove(true)}>{t("panelDomainRemove")}</Button>
								)}
							</div>
						</div>
					)}
				</FramePanel>
			</Frame>
			{confirmRemove && (
				<Modal title={t("panelDomain")} onClose={() => setConfirmRemove(false)}>
					<ModalPanel>
						<p style={{ margin: 0, fontSize: 14 }}>{t("panelDomainRemoveConfirm")}</p>
					</ModalPanel>
					<ModalFooter>
						<Button onClick={() => setConfirmRemove(false)}>{t("cancel")}</Button>
						<Button variant="danger" loading={removing} disabled={removing} onClick={remove}>
							{t("panelDomainRemove")}
						</Button>
					</ModalFooter>
				</Modal>
			)}
		</>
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
			<div className="cf-page">
				<PageHeader title={t("settings")} description={t("descSettings")} icon={<IconSettings size={20} />} />
				<div className="cf-page-body">
					<Spinner />
				</div>
			</div>
		);
	if (state === "error")
		return (
			<div className="cf-page">
				<PageHeader title={t("settings")} description={t("descSettings")} icon={<IconSettings size={20} />} />
				<div className="cf-page-body">
					<ErrorState onRetry={load} />
				</div>
			</div>
		);
	return (
		<div className="cf-page">
			<PageHeader title={t("settings")} description={t("descSettings")} icon={<IconSettings size={20} />} />
			<div className="cf-page-body">
				{/* Framed settings: constrained 768px column, one Frame per
				    group (header + settings rows), save in the frame footer. */}
				<div
					style={{
						margin: "0 auto",
						width: "100%",
						maxWidth: 768,
						display: "flex",
						flexDirection: "column",
						gap: 18,
					}}
				>
					<form onSubmit={submit} style={{ display: "flex", flexDirection: "column", gap: 18 }}>
						<Frame>
							<FrameHeader>
								<FrameTitle>{t("generalGroup")}</FrameTitle>
							</FrameHeader>
							<FramePanel>
								{serverError && <Alert>{serverError}</Alert>}
								<div>
									<SettingRow title={t("defaultHost")} desc={t("defaultHostDesc")}>
										<div style={{ width: 180 }}>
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
									</SettingRow>
									{data.default_host === "redirect" && (
										<SettingRow title={t("forwardDomain")}>
											<Input
												style={{ width: 270, fontVariantNumeric: "tabular-nums" }}
												dir="ltr"
												value={data.default_redirect_url ?? ""}
												onChange={(e) => setData((p) => ({ ...p, default_redirect_url: e.target.value }))}
											/>
										</SettingRow>
									)}
									{data.default_host === "custom" && (
										<div style={{ padding: "12px 0" }}>
											<div style={{ fontSize: 13.5, fontWeight: 500 }}>{t("advancedConfig")}</div>
											<div style={{ marginTop: 9 }}>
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
										<div style={{ width: 180 }}>
											<SelectField
												value={lang}
												onChange={(v) => setLang(v as Lang)}
												options={LOCALES.map((l) => ({ value: l.code, label: l.nativeName }))}
											/>
										</div>
									</SettingRow>
								</div>
							</FramePanel>
						</Frame>
						<Frame>
							<FrameHeader>
								<FrameTitle>{t("settingsSecurity")}</FrameTitle>
							</FrameHeader>
							<FramePanel>
								<div>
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
											style={{ width: 120, fontVariantNumeric: "tabular-nums" }}
											dir="ltr"
											type="number"
											min={3}
											value={data.session_timeout_minutes ?? ""}
											onChange={(e) => setData((p) => ({ ...p, session_timeout_minutes: Number(e.target.value) }))}
										/>
									</SettingRow>
								</div>
							</FramePanel>
							<FrameFooter>
								<div style={{ display: "flex", justifyContent: "flex-end" }}>
									<Button type="submit" variant="primary" loading={submitting} disabled={submitting}>
										{submitting ? t("loading") : t("save")}
									</Button>
								</div>
							</FrameFooter>
						</Frame>
					</form>
					<PanelDomainFrame />
				</div>
			</div>
		</div>
	);
}
