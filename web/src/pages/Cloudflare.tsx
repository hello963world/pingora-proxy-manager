import {
	IconActivity,
	IconAlertTriangle,
	IconArrowsExchange,
	IconBolt,
	IconCertificate,
	IconCheck,
	IconClock,
	IconCloudOff,
	IconCopy,
	IconDatabase,
	IconEdit,
	IconFlame,
	IconGauge,
	IconLock,
	IconNetwork,
	IconPlus,
	IconSearch,
	IconSettings,
	IconShield,
	IconShieldLock,
	IconTrash,
	IconWorldWww,
} from "@tabler/icons-react";
import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { Badge as CossBadge } from "@/components/ui/badge";
import { DialogFooter, DialogPanel } from "@/components/ui/dialog";
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field";
import { Frame, FrameDescription, FrameHeader, FramePanel, FrameTitle } from "@/components/ui/frame";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import {
	ApiError,
	api,
	type CfCacheSettings,
	type CfDnsRecord,
	type CfOriginCertificate,
	type CfOriginCertificateCreated,
	type CfStatus,
	type CfZone,
	type CfZoneSettings,
} from "../api/client";
import { CfIcon } from "../components/CfIcon";
import {
	Alert,
	Button,
	ConfirmDialog,
	FieldHelp,
	FieldLabel as RowFieldLabel,
	Input,
	Segmented,
	SelectField,
	Switch,
	Textarea,
} from "../components/primitives";
import { ConfirmDelete, EmptyState, ErrorState, Modal, PageHeader, Spinner } from "../components/ui";
import { localeMeta, useLocale, type Dict } from "../context/LocaleContext";
import { useToast } from "../context/ToastContext";
import { sfx } from "../lib/sfx";

type LoadState = "loading" | "error" | "ready";
type Tab = "dns" | "settings" | "cache" | "origin";

/** coss settings row, same anatomy as the Settings page: title +
    muted description at the start, control at the end. */
function SettingRow({ title, desc, children }: { title: ReactNode; desc?: string; children: ReactNode }) {
	return (
		<div className="flex flex-col gap-[9px] py-[12px] sm:flex-row sm:items-center sm:justify-between sm:gap-[18px]">
			<div className="w-full min-w-0 sm:w-auto">
				<div className="break-words text-[13.5px] font-medium [&_span]:min-w-0">{title}</div>
				{desc && <div className="mt-[3px] text-[12px] leading-[1.5] text-muted-foreground">{desc}</div>}
			</div>
			<div className="w-full min-w-0 sm:w-auto sm:shrink-0 max-md:[&_[data-slot=segmented-control]]:w-full max-md:[&_[data-slot=segmented-control-item]]:min-h-9 max-md:[&_[data-slot=segmented-control-item]]:min-w-0 max-md:[&_[data-slot=segmented-control-item]]:shrink max-md:[&_[data-slot=segmented-control-item]]:flex-1 max-md:[&_[data-slot=segmented-control-item]]:px-1 max-md:[&_[data-slot=segmented-control-item]]:text-center max-md:[&_[data-slot=segmented-control-item]]:leading-[1.3] max-md:[&_[data-slot=segmented-control-item]]:whitespace-normal">{children}</div>
		</div>
	);
}

/** Row label with its 16px orange icon at the inline-start. */
function RowTitle({ icon, label }: { icon: ReactNode; label: string }) {
	return (
		<span className="flex items-start gap-2">
			{icon}
			<span className="min-w-0 break-words">{label}</span>
		</span>
	);
}

const rowIconProps = { size: 16, stroke: 1.5, className: "shrink-0 text-icon" } as const;

/** Localized text for a Cloudflare API failure: the panel's
    machine-readable codes (invalid_token, cloudflare_not_connected)
    map to dictionary entries; anything else — e.g. a "cloudflare: …"
    message relayed from the Cloudflare API itself — passes through
    verbatim, and non-API failures degrade to the generic server error. */
function cfErrorText(e: unknown, t: (key: keyof Dict) => string): string {
	if (e instanceof ApiError) {
		if (e.message === "invalid_token") return t("cfErrInvalidToken");
		if (e.message === "cloudflare_not_connected") return t("cfErrNotConnected");
		return e.message;
	}
	return t("serverError");
}

/* ================= Connect ================= */

function ConnectFrame({ onConnected }: { onConnected: (s: CfStatus) => void }) {
	const { t } = useLocale();
	const [token, setToken] = useState("");
	const [error, setError] = useState("");
	const [saving, setSaving] = useState(false);

	const connect = async () => {
		const value = token.trim();
		if (!value) {
			setError(t("validationRequired"));
			return;
		}
		setSaving(true);
		setError("");
		try {
			onConnected(await api.cfSetToken(value));
		} catch (e) {
			setError(cfErrorText(e, t));
			setSaving(false);
		}
	};

	return (
		<Frame>
			<FrameHeader>
				<FrameTitle className="flex items-center gap-2">
					<CfIcon name="cloud" size={18} className="shrink-0 text-icon" />
					{t("cfConnectTitle")}
				</FrameTitle>
			</FrameHeader>
			<FramePanel>
				{/* Wide screens: explanation and connect form side by side. */}
				<div className="grid grid-cols-1 gap-[18px] lg:grid-cols-2">
					<FrameDescription className="leading-relaxed">{t("cfConnectDesc")}</FrameDescription>
					<div>
						{error && <Alert>{error}</Alert>}
						<RowFieldLabel htmlFor="cf-token">{t("cfApiToken")}</RowFieldLabel>
						<div className="flex flex-col gap-2 sm:flex-row sm:items-center">
							<Input
								id="cf-token"
								type="password"
								dir="ltr"
								autoComplete="off"
								className="w-full min-w-0 flex-1"
								value={token}
								onChange={(e) => setToken(e.target.value)}
								onKeyDown={(e) => {
									if (e.key === "Enter") void connect();
								}}
							/>
							<Button variant="primary" className="max-md:min-h-9 max-sm:w-full" loading={saving} disabled={saving} onClick={() => void connect()}>
								{t("cfConnect")}
							</Button>
						</div>
					</div>
				</div>
			</FramePanel>
		</Frame>
	);
}

/* ================= DNS ================= */

const RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "TXT", "SRV", "CAA", "NS", "PTR"];
/** Cloudflare only proxies A / AAAA / CNAME records. */
const PROXYABLE_TYPES = ["A", "AAAA", "CNAME"];
const PRIORITY_TYPES = ["MX", "SRV"];

function DnsTab({ zoneId }: { zoneId: string }) {
	const { t } = useLocale();
	const toast = useToast();
	const [records, setRecords] = useState<CfDnsRecord[]>([]);
	const [state, setState] = useState<LoadState>("loading");
	const [query, setQuery] = useState("");
	const [typeFilter, setTypeFilter] = useState("all");
	const [creating, setCreating] = useState(false);
	const [editing, setEditing] = useState<CfDnsRecord | null>(null);
	const [deleting, setDeleting] = useState<CfDnsRecord | null>(null);

	const load = useCallback(async () => {
		setState("loading");
		try {
			setRecords(await api.cfDnsList(zoneId));
			setState("ready");
		} catch {
			setState("error");
		}
	}, [zoneId]);
	useEffect(() => {
		void load();
	}, [load]);

	const filtered = useMemo(
		() =>
			records.filter((r) => {
				if (typeFilter !== "all" && r.type !== typeFilter) return false;
				if (!query.trim()) return true;
				const q = query.trim().toLowerCase();
				return r.name.toLowerCase().includes(q) || r.content.toLowerCase().includes(q);
			}),
		[records, query, typeFilter],
	);

	const doDelete = async () => {
		if (!deleting) return;
		try {
			await api.cfDnsDelete(zoneId, deleting.id);
			toast.push("success", t("deleted"));
		} catch (e) {
			toast.push("error", cfErrorText(e, t));
		}
		setDeleting(null);
		await load();
	};

	const headerRow = (
		<TableRow>
			<TableHead>{t("recordType")}</TableHead>
			<TableHead>{t("cfRecordName")}</TableHead>
			<TableHead>{t("cfRecordContent")}</TableHead>
			<TableHead>{t("cfTtl")}</TableHead>
			<TableHead>{t("proxied")}</TableHead>
			<TableHead>{t("priority")}</TableHead>
			<TableHead>{t("actions")}</TableHead>
		</TableRow>
	);

	return (
		<>
			<div className="grid grid-cols-2 items-center gap-3 sm:flex sm:flex-wrap">
				<div className="relative col-span-2 w-full sm:w-auto sm:max-w-[300px] sm:flex-1">
					<IconSearch size={16} className="pointer-events-none absolute start-3 top-1/2 z-10 -translate-y-1/2 text-icon" />
					<Input
						className="ps-9"
						type="search"
						placeholder={t("search")}
						value={query}
						disabled={state === "loading"}
						onChange={(e) => setQuery(e.target.value)}
					/>
				</div>
				<div className="w-full min-w-0 sm:w-[144px]">
					<SelectField
						value={typeFilter}
						onChange={setTypeFilter}
						ariaLabel={t("recordType")}
						options={[
							{ value: "all", label: t("cfAllTypes") },
							...RECORD_TYPES.map((rt) => ({ value: rt, label: rt })),
						]}
					/>
				</div>
				<span className="flex items-center justify-end gap-3 sm:ms-auto">
					<span className="text-[13px] text-muted-foreground tabular-nums">
						{state === "loading" ? <Skeleton className="h-4 w-9" /> : filtered.length}
					</span>
					<Button variant="primary" className="max-md:min-h-9" onClick={() => setCreating(true)}>
						<IconPlus size={18} /> {t("create")}
					</Button>
				</span>
			</div>
			<Frame className="w-full">
				{state === "loading" ? (
					<Table variant="card">
						<TableHeader>{headerRow}</TableHeader>
						<TableBody>
							{Array.from({ length: 6 }, (_, r) => (
								<TableRow key={r}>
									{Array.from({ length: 7 }, (_, c) => (
										<TableCell key={c} data-label={[t("recordType"), t("cfRecordName"), t("cfRecordContent"), t("cfTtl"), t("proxied"), t("priority"), t("actions")][c]}>
											<Skeleton className={`h-4 ${["w-1/3", "w-3/4", "w-1/2", "w-1/4"][c % 4]}`} />
										</TableCell>
									))}
								</TableRow>
							))}
						</TableBody>
					</Table>
				) : state === "error" ? (
					<FramePanel className="p-0">
						<ErrorState onRetry={load} />
					</FramePanel>
				) : filtered.length === 0 ? (
					<FramePanel className="p-0">
						<EmptyState text={t("cfDnsEmpty")} />
					</FramePanel>
				) : (
					<Table variant="card">
						<TableHeader>{headerRow}</TableHeader>
						<TableBody>
							{filtered.map((r) => (
								<TableRow key={r.id}>
									<TableCell data-label={t("recordType")} className="min-w-0">
										<CossBadge variant="secondary" className="font-mono">
											{r.type}
										</CossBadge>
									</TableCell>
									<TableCell data-label={t("cfRecordName")} className="min-w-0">
										<span dir="ltr" className="break-all font-mono text-[13px]">
											{r.name}
										</span>
									</TableCell>
									<TableCell data-label={t("cfRecordContent")} className="min-w-0">
										<span dir="ltr" title={r.content} className="block max-w-full truncate font-mono text-[13px] md:max-w-[360px]">
											{r.content}
										</span>
									</TableCell>
									<TableCell data-label={t("cfTtl")} className="min-w-0">
										{r.ttl === 1 ? t("ttlAuto") : <span className="tabular-nums">{r.ttl}</span>}
									</TableCell>
									<TableCell data-label={t("proxied")} className="min-w-0">
										{r.proxied ? (
											<CfIcon name="cloud" size={18} className="text-icon" aria-label={t("proxied")} />
										) : (
											<CfIcon name="cloud" size={18} className="text-muted-foreground" />
										)}
									</TableCell>
									<TableCell data-label={t("priority")} className="min-w-0">
										<span className="tabular-nums">{r.priority != null ? r.priority : "—"}</span>
									</TableCell>
									<TableCell data-label={t("actions")} className="min-w-0">
										<div className="flex items-center gap-1 [&_button]:max-md:min-h-9 [&_button]:max-md:min-w-9">
											<Button variant="ghost" iconOnly title={t("edit")} onClick={() => setEditing(r)}>
												<IconEdit size={18} />
											</Button>
											<Button variant="ghost-danger" iconOnly title={t("delete")} onClick={() => setDeleting(r)}>
												<IconTrash size={18} />
											</Button>
										</div>
									</TableCell>
								</TableRow>
							))}
						</TableBody>
					</Table>
				)}
			</Frame>
			{(creating || editing) && (
				<DnsRecordForm
					zoneId={zoneId}
					record={editing}
					onClose={() => {
						setCreating(false);
						setEditing(null);
					}}
					onSaved={load}
				/>
			)}
			{deleting && (
				<ConfirmDelete name={deleting.name} onCancel={() => setDeleting(null)} onConfirm={doDelete} />
			)}
		</>
	);
}

/** Field error in the palette's error-text color (same fix as Form.tsx:
    the coss default paints with --destructive-foreground, white in both
    themes, which would be invisible on a light dialog). */
function DnsFormError({ children }: { children: ReactNode }) {
	return (
		<FieldError match className="text-destructive-text">
			{children}
		</FieldError>
	);
}

function RequiredMark() {
	return (
		<span aria-hidden="true" className="ms-1 text-primary">
			*
		</span>
	);
}

/**
 * DNS record create/edit dialog. Same composition as EntityForm
 * (Modal + coss Field stack + footer), written out longhand because
 * the field set is dynamic: the proxied switch disables for record
 * types Cloudflare cannot proxy and the priority field only exists
 * for MX / SRV.
 */
function DnsRecordForm({
	zoneId,
	record,
	onClose,
	onSaved,
}: {
	zoneId: string;
	record: CfDnsRecord | null;
	onClose: () => void;
	onSaved: () => Promise<void>;
}) {
	const { t } = useLocale();
	const toast = useToast();
	const [type, setType] = useState(record?.type ?? "A");
	const [name, setName] = useState(record?.name ?? "");
	const [content, setContent] = useState(record?.content ?? "");
	const [ttl, setTtl] = useState(String(record?.ttl ?? 1));
	const [proxied, setProxied] = useState(record?.proxied ?? false);
	const [priority, setPriority] = useState(String(record?.priority ?? 10));
	const [errors, setErrors] = useState<Record<string, string>>({});
	const [serverError, setServerError] = useState("");
	const [submitting, setSubmitting] = useState(false);

	const proxyable = PROXYABLE_TYPES.includes(type);
	const showPriority = PRIORITY_TYPES.includes(type);
	const initial = useMemo(
		() =>
			JSON.stringify({
				type: record?.type ?? "A",
				name: record?.name ?? "",
				content: record?.content ?? "",
				ttl: String(record?.ttl ?? 1),
				proxied: record?.proxied ?? false,
				priority: String(record?.priority ?? 10),
			}),
		[record],
	);
	const dirty = JSON.stringify({ type, name, content, ttl, proxied, priority }) !== initial;

	const submit = async (e: React.FormEvent) => {
		e.preventDefault();
		const errs: Record<string, string> = {};
		if (!name.trim()) errs.name = t("validationRequired");
		if (!content.trim()) errs.content = t("validationRequired");
		setErrors(errs);
		if (Object.keys(errs).length) return;
		setSubmitting(true);
		setServerError("");
		try {
			const body = {
				type,
				name: name.trim(),
				content: content.trim(),
				ttl: Number(ttl) || 1,
				proxied: proxyable ? proxied : false,
				...(showPriority ? { priority: Number(priority) || 0 } : {}),
			};
			if (record) {
				await api.cfDnsUpdate(zoneId, record.id, body);
				toast.push("success", t("saved"));
			} else {
				await api.cfDnsCreate(zoneId, body);
				toast.push("success", t("created"));
			}
			await onSaved();
			onClose();
		} catch (err) {
			setServerError(cfErrorText(err, t));
			setSubmitting(false);
		}
	};

	return (
		<Modal
			title={
				<span className="flex items-center gap-2">
					<CfIcon name="product-dns" size={18} className="shrink-0 text-icon" />
					{`${record ? t("edit") : t("create")} · ${t("cfTabDns")}`}
				</span>
			}
			onClose={onClose}
			dirty={dirty && !submitting}
		>
			<form onSubmit={submit} noValidate className="flex min-h-0 flex-col">
				<DialogPanel className="flex flex-col gap-[18px]">
					{serverError && (
						<Alert>
							{t("serverError")}: {serverError}
						</Alert>
					)}
					<div className="flex flex-col gap-3 sm:flex-row sm:flex-wrap">
						<div className="w-full min-w-0 sm:w-[144px] sm:shrink-0">
							<Field>
								<FieldLabel>{t("recordType")}</FieldLabel>
								<SelectField
									value={type}
									onChange={setType}
									options={RECORD_TYPES.map((rt) => ({ value: rt, label: rt }))}
								/>
							</Field>
						</div>
						<div className="w-full min-w-0 flex-1">
							<Field invalid={Boolean(errors.name)}>
								<FieldLabel>
									{t("cfRecordName")}
									<RequiredMark />
								</FieldLabel>
								<Input
									dir="ltr"
									value={name}
									invalid={Boolean(errors.name)}
									onChange={(e) => setName(e.target.value)}
								/>
								{errors.name && <DnsFormError>{errors.name}</DnsFormError>}
							</Field>
						</div>
					</div>
					<Field invalid={Boolean(errors.content)}>
						<FieldLabel>
							{t("cfRecordContent")}
							<RequiredMark />
						</FieldLabel>
						<Input
							dir="ltr"
							value={content}
							invalid={Boolean(errors.content)}
							onChange={(e) => setContent(e.target.value)}
						/>
						{errors.content && <DnsFormError>{errors.content}</DnsFormError>}
					</Field>
					<div className="flex flex-col gap-3 sm:flex-row sm:flex-wrap">
						<div className="w-full min-w-0 sm:w-[144px] sm:shrink-0">
							<Field>
								<FieldLabel>{t("cfTtl")}</FieldLabel>
								<Input
									dir="ltr"
									type="number"
									value={ttl}
									onChange={(e) => setTtl(e.target.value)}
								/>
								<FieldDescription>{`1 = ${t("ttlAuto")}`}</FieldDescription>
							</Field>
						</div>
						{showPriority && (
							<div className="w-full min-w-0 sm:w-[120px] sm:shrink-0">
								<Field>
									<FieldLabel>{t("priority")}</FieldLabel>
									<Input
										dir="ltr"
										type="number"
										value={priority}
										onChange={(e) => setPriority(e.target.value)}
									/>
								</Field>
							</div>
						)}
					</div>
					<Field>
						<div className="flex min-h-9 w-full items-center justify-between gap-3 py-1.5">
							<FieldLabel>{t("proxied")}</FieldLabel>
							<Switch checked={proxyable && proxied} onChange={setProxied} disabled={!proxyable} />
						</div>
					</Field>
				</DialogPanel>
				<DialogFooter>
					<Button onClick={onClose} disabled={submitting}>
						{t("cancel")}
					</Button>
					<Button type="submit" variant="primary" loading={submitting} disabled={submitting}>
						{submitting ? t("loading") : t("save")}
					</Button>
				</DialogFooter>
			</form>
		</Modal>
	);
}

/* ================= Zone settings ================= */

interface SettingDef {
	key: string;
	label: keyof Dict;
	icon: ReactNode;
	kind: "switch" | "select";
	options?: { value: string; label: string }[];
	/** Select values are numeric in the API (TTL seconds). */
	numeric?: boolean;
}

/** Zone settings whose change can leave stale content in the
    Cloudflare cache; with auto-purge on, a successful change to one
    of these purges the whole zone cache right after. */
const CACHE_AFFECTING_SETTINGS = new Set([
	"cache_level",
	"browser_cache_ttl",
	"development_mode",
	"always_online",
	"rocket_loader",
	"ssl",
	"always_use_https",
	"automatic_https_rewrites",
	"min_tls_version",
	"tls_1_3",
	"http3",
	"websockets",
]);

const AUTO_PURGE_KEY = "ppm-cf-auto-purge";

/** Cloudflare's own names for the SSL encryption modes; the API
    value for "Full (strict)" is "strict". */
const SSL_MODES: { value: string; label: string }[] = [
	{ value: "off", label: "Off" },
	{ value: "flexible", label: "Flexible" },
	{ value: "full", label: "Full" },
	{ value: "strict", label: "Full (strict)" },
];

function ZoneSettingsTab({ zoneId }: { zoneId: string }) {
	const { t } = useLocale();
	const toast = useToast();
	const [settings, setSettings] = useState<CfZoneSettings | null>(null);
	const [state, setState] = useState<LoadState>("loading");
	const [autoPurge, setAutoPurge] = useState<boolean>(() => {
		try {
			return localStorage.getItem(AUTO_PURGE_KEY) === "1";
		} catch {
			return false;
		}
	});

	const toggleAutoPurge = (on: boolean) => {
		setAutoPurge(on);
		try {
			localStorage.setItem(AUTO_PURGE_KEY, on ? "1" : "0");
		} catch {
			// storage unavailable: the toggle just does not persist
		}
	};

	const load = useCallback(async () => {
		setState("loading");
		try {
			setSettings(await api.cfZoneSettings(zoneId));
			setState("ready");
		} catch {
			setState("error");
		}
	}, [zoneId]);
	useEffect(() => {
		void load();
	}, [load]);

	const secondsOptions = (values: number[]) =>
		values.map((v) => ({ value: String(v), label: `${v} ${t("cfSeconds")}` }));

	const groups: { title: keyof Dict; icon: ReactNode; defs: SettingDef[] }[] = useMemo(
		() => [
			{
				title: "cfSslGroup",
				icon: <CfIcon name="product-ssl" size={18} className="shrink-0 text-icon" />,
				defs: [
					{
						key: "ssl",
						label: "cfSslMode",
						icon: <IconLock {...rowIconProps} />,
						kind: "select",
						options: ["off", "flexible", "full", "strict"].map((v) => ({ value: v, label: v })),
					},
					{
						key: "min_tls_version",
						label: "cfMinTls",
						icon: <IconShieldLock {...rowIconProps} />,
						kind: "select",
						options: ["1.0", "1.1", "1.2", "1.3"].map((v) => ({ value: v, label: v })),
					},
					{ key: "tls_1_3", label: "cfTls13", icon: <IconBolt {...rowIconProps} />, kind: "switch" },
					{
						key: "automatic_https_rewrites",
						label: "cfAutoHttpsRewrites",
						icon: <IconArrowsExchange {...rowIconProps} />,
						kind: "switch",
					},
					{
						key: "always_use_https",
						label: "cfAlwaysHttps",
						icon: <IconShield {...rowIconProps} />,
						kind: "switch",
					},
					{
						key: "opportunistic_encryption",
						label: "cfOpportunisticEncryption",
						icon: <IconLock {...rowIconProps} />,
						kind: "switch",
					},
				],
			},
			{
				title: "cfSecurityGroup",
				icon: <CfIcon name="product-waf" size={18} className="shrink-0 text-icon" />,
				defs: [
					{
						key: "security_level",
						label: "cfSecurityLevel",
						icon: <IconShieldLock {...rowIconProps} />,
						kind: "select",
						options: ["essentially_off", "low", "medium", "high", "under_attack"].map((v) => ({
							value: v,
							label: v,
						})),
					},
					{ key: "browser_check", label: "cfBrowserCheck", icon: <IconCheck {...rowIconProps} />, kind: "switch" },
					{
						key: "hotlink_protection",
						label: "cfHotlinkProtection",
						icon: <IconFlame {...rowIconProps} />,
						kind: "switch",
					},
					{
						key: "challenge_ttl",
						label: "cfChallengeTtl",
						icon: <IconClock {...rowIconProps} />,
						kind: "select",
						numeric: true,
						options: secondsOptions([900, 1800, 3600, 7200, 10800, 14400, 28800, 57600, 86400, 31536000]),
					},
				],
			},
			{
				title: "cfSpeedGroup",
				icon: <CfIcon name="product-speed" size={18} className="shrink-0 text-icon" />,
				defs: [
					{
						key: "cache_level",
						label: "cfCacheLevel",
						icon: <IconDatabase {...rowIconProps} />,
						kind: "select",
						options: ["aggressive", "basic", "simplified"].map((v) => ({ value: v, label: v })),
					},
					{
						key: "browser_cache_ttl",
						label: "cfBrowserCacheTtl",
						icon: <IconClock {...rowIconProps} />,
						kind: "select",
						numeric: true,
						options: secondsOptions([
							0, 300, 1200, 1800, 3600, 7200, 14400, 28800, 43200, 57600, 86400, 604800, 2592000, 31536000,
						]),
					},
					{
						key: "development_mode",
						label: "cfDevelopmentMode",
						icon: <IconActivity {...rowIconProps} />,
						kind: "switch",
					},
					{
						key: "always_online",
						label: "cfAlwaysOnline",
						icon: <IconWorldWww {...rowIconProps} />,
						kind: "switch",
					},
					{ key: "websockets", label: "cfWebsockets", icon: <IconNetwork {...rowIconProps} />, kind: "switch" },
					{ key: "http3", label: "cfHttp3", icon: <IconGauge {...rowIconProps} />, kind: "switch" },
					{ key: "rocket_loader", label: "cfRocketLoader", icon: <IconBolt {...rowIconProps} />, kind: "switch" },
				],
			},
		],
		[t],
	);

	/** Optimistic save: the control flips immediately, the PATCH
	    follows; a failure reverts the value and toasts the server text.
	    With auto-purge on, a cache-affecting change then purges the
	    whole zone cache; a purge failure keeps the saved setting and
	    reports itself separately. */
	const patch = async (def: SettingDef, value: string | number | boolean) => {
		const prev = settings;
		setSettings((s) => (s ? { ...s, [def.key]: value } : s));
		try {
			await api.cfPatchSetting(zoneId, def.key, value);
		} catch (e) {
			setSettings(prev);
			toast.push("error", cfErrorText(e, t));
			return;
		}
		if (autoPurge && CACHE_AFFECTING_SETTINGS.has(def.key)) {
			try {
				await api.cfPurge(zoneId, { everything: true });
				toast.push("success", t("cfAutoPurged"));
			} catch (e) {
				toast.push("error", `${t("cfAutoPurgeFailed")}: ${cfErrorText(e, t)}`);
			}
		} else {
			toast.push("success", t("saved"));
		}
	};

	if (state === "loading") return <Spinner />;
	if (state === "error" || !settings)
		return (
			<Frame>
				<FramePanel className="p-0">
					<ErrorState onRetry={load} />
				</FramePanel>
			</Frame>
		);

	const visibleGroups = groups
		.map((g) => ({ ...g, defs: g.defs.filter((d) => d.key in settings) }))
		.filter((g) => g.defs.length > 0);

	const sslMode = typeof settings.ssl === "string" ? settings.ssl : null;
	const sslModeLabel = SSL_MODES.find((m) => m.value === sslMode)?.label ?? sslMode;

	return (
		<div className="flex flex-col gap-[18px]">
			{/* Per-domain SSL quick card + auto-purge toggle. The card
			    always renders so the toggle stays reachable even on
			    plans whose settings payload omits the ssl key. */}
			<Frame>
				<FrameHeader>
					<FrameTitle className="flex items-center gap-2">
						<CfIcon name="product-ssl" size={18} className="shrink-0 text-icon" />
						{t("cfSslQuickTitle")}
					</FrameTitle>
				</FrameHeader>
				<FramePanel>
					<div className="flex flex-col gap-[12px]">
						{sslMode != null && (
							<div className="flex flex-col gap-[12px] sm:flex-row sm:flex-wrap sm:items-center sm:justify-between sm:gap-[18px]">
								<div className="min-w-0">
									<div dir="ltr" className="text-start text-2xl font-semibold leading-9">
										{sslModeLabel}
									</div>
									<div className="mt-[3px] text-[12px] leading-[1.5] text-muted-foreground">
										{t("cfSslQuickDesc")}
									</div>
								</div>
								<div className="max-md:w-full max-md:[&_[data-slot=segmented-control]]:w-full max-md:[&_[data-slot=segmented-control-item]]:min-h-9 max-md:[&_[data-slot=segmented-control-item]]:min-w-0 max-md:[&_[data-slot=segmented-control-item]]:shrink max-md:[&_[data-slot=segmented-control-item]]:flex-1 max-md:[&_[data-slot=segmented-control-item]]:px-1 max-md:[&_[data-slot=segmented-control-item]]:text-center max-md:[&_[data-slot=segmented-control-item]]:leading-[1.3] max-md:[&_[data-slot=segmented-control-item]]:whitespace-normal">
								<Segmented
									value={sslMode}
									onChange={(v) =>
										void patch(
											{ key: "ssl", label: "cfSslMode", icon: null, kind: "select" },
											v,
										)
									}
									ariaLabel={t("cfSslMode")}
									options={SSL_MODES}
								/>
								</div>
							</div>
						)}
						<div className="divide-y divide-border border-t border-border">
							<SettingRow
								title={
									<RowTitle
										icon={<CfIcon name="clock-refresh" size={16} className="shrink-0 text-icon" />}
										label={t("cfAutoPurge")}
									/>
								}
								desc={t("cfAutoPurgeDesc")}
							>
								<Switch checked={autoPurge} onChange={toggleAutoPurge} />
							</SettingRow>
						</div>
					</div>
				</FramePanel>
			</Frame>
			{visibleGroups.length === 0 && (
				<Frame>
					<FramePanel className="p-0">
						<EmptyState />
					</FramePanel>
				</Frame>
			)}
			{visibleGroups.map((g) => (
				<Frame key={g.title}>
					<FrameHeader>
						<FrameTitle className="flex items-center gap-2">
							{g.icon}
							{t(g.title)}
						</FrameTitle>
					</FrameHeader>
					<FramePanel>
						<div className="divide-y divide-border">
							{g.defs.map((def) => {
								const raw = settings[def.key];
								return (
									<SettingRow
										key={def.key}
										title={<RowTitle icon={def.icon} label={t(def.label)} />}
									>
										{def.kind === "switch" ? (
											<Switch
												checked={raw === true || raw === "on"}
												onChange={(c) =>
													void patch(def, typeof raw === "string" ? (c ? "on" : "off") : c)
												}
											/>
										) : (
											<div className="w-full sm:w-[180px]">
												<SelectField
													value={String(raw ?? "")}
													onChange={(v) => void patch(def, def.numeric ? Number(v) : v)}
													options={def.options ?? []}
													ariaLabel={t(def.label)}
												/>
											</div>
										)}
									</SettingRow>
								);
							})}
						</div>
					</FramePanel>
				</Frame>
			))}
		</div>
	);
}

/* ================= Cache ================= */

function CacheTab({ zoneId }: { zoneId: string }) {
	const { t } = useLocale();
	const toast = useToast();
	const [urls, setUrls] = useState("");
	const [purgingAll, setPurgingAll] = useState(false);
	const [purgingUrls, setPurgingUrls] = useState(false);
	const [confirmPurgeAll, setConfirmPurgeAll] = useState(false);
	const [cache, setCache] = useState<CfCacheSettings | null>(null);
	const [cacheState, setCacheState] = useState<LoadState>("loading");

	const loadCache = useCallback(async () => {
		setCacheState("loading");
		try {
			setCache(await api.cfCacheSettings(zoneId));
			setCacheState("ready");
		} catch {
			setCacheState("error");
		}
	}, [zoneId]);
	useEffect(() => {
		void loadCache();
	}, [loadCache]);

	const purgeAll = async () => {
		setConfirmPurgeAll(false);
		setPurgingAll(true);
		try {
			await api.cfPurge(zoneId, { everything: true });
			toast.push("success", t("cfPurged"));
		} catch (e) {
			toast.push("error", cfErrorText(e, t));
		}
		setPurgingAll(false);
	};

	const purgeUrls = async () => {
		const files = urls
			.split("\n")
			.map((s) => s.trim())
			.filter(Boolean);
		if (!files.length) return;
		setPurgingUrls(true);
		try {
			await api.cfPurge(zoneId, { files });
			setUrls("");
			toast.push("success", t("cfPurged"));
		} catch (e) {
			toast.push("error", cfErrorText(e, t));
		}
		setPurgingUrls(false);
	};

	const patchCache = async (body: { tiered_cache?: string; cache_reserve?: string }) => {
		const prev = cache;
		setCache((c) => (c ? { ...c, ...body } : c));
		try {
			setCache(await api.cfPatchCacheSettings(zoneId, body));
			toast.push("success", t("saved"));
		} catch (e) {
			setCache(prev);
			toast.push("error", cfErrorText(e, t));
		}
	};

	const onOffOptions = [
		{ value: "on", label: t("cfOn") },
		{ value: "off", label: t("cfOff") },
	];

	return (
		<div className="flex flex-col gap-[18px]">
			<Frame>
				<FrameHeader>
					<FrameTitle className="flex items-center gap-2">
						<CfIcon name="clock-refresh" size={18} className="shrink-0 text-icon" />
						{t("cfPurgeTitle")}
					</FrameTitle>
				</FrameHeader>
				<FramePanel>
					<div className="divide-y divide-border">
						<SettingRow
							title={
								<RowTitle
									icon={<CfIcon name="clock-refresh" size={16} className="shrink-0 text-icon" />}
									label={t("cfPurgeEverything")}
								/>
							}
						>
							<Button
								variant="outline-danger"
								size="sm"
								className="max-md:min-h-9 max-sm:w-full"
								loading={purgingAll}
								disabled={purgingAll}
								onClick={() => setConfirmPurgeAll(true)}
							>
								{t("cfPurgeEverything")}
							</Button>
						</SettingRow>
						<div className="py-[12px]">
							<RowFieldLabel htmlFor="cf-purge-urls">{t("cfPurgeUrls")}</RowFieldLabel>
							<Textarea
								id="cf-purge-urls"
								rows={5}
								dir="ltr"
								value={urls}
								onChange={(e) => setUrls(e.target.value)}
							/>
							<FieldHelp>{t("cfPurgeUrlsHint")}</FieldHelp>
							<div className="mt-3 flex justify-end max-sm:[&>button]:w-full [&>button]:max-md:min-h-9">
								<Button
									variant="primary"
									loading={purgingUrls}
									disabled={purgingUrls || !urls.trim()}
									onClick={() => void purgeUrls()}
								>
									{t("cfPurgeUrls")}
								</Button>
							</div>
						</div>
					</div>
				</FramePanel>
			</Frame>
			<Frame>
				<FrameHeader>
					<FrameTitle className="flex items-center gap-2">
						<CfIcon name="product-cache" size={18} className="shrink-0 text-icon" />
						{t("cfCacheSettingsTitle")}
					</FrameTitle>
				</FrameHeader>
				<FramePanel>
					{cacheState === "loading" ? (
						<Spinner />
					) : cacheState === "error" || !cache ? (
						<ErrorState onRetry={loadCache} />
					) : cache.tiered_cache == null && cache.cache_reserve == null ? (
						<EmptyState />
					) : (
						<div className="divide-y divide-border">
							{cache.tiered_cache != null && (
								<SettingRow
									title={<RowTitle icon={<IconNetwork {...rowIconProps} />} label={t("cfTieredCache")} />}
								>
									<div className="w-full sm:w-[180px]">
										<SelectField
											value={cache.tiered_cache}
											onChange={(v) => void patchCache({ tiered_cache: v })}
											options={onOffOptions}
											ariaLabel={t("cfTieredCache")}
										/>
									</div>
								</SettingRow>
							)}
							{cache.cache_reserve != null && (
								<SettingRow
									title={<RowTitle icon={<IconDatabase {...rowIconProps} />} label={t("cfCacheReserve")} />}
								>
									<div className="w-full sm:w-[180px]">
										<SelectField
											value={cache.cache_reserve}
											onChange={(v) => void patchCache({ cache_reserve: v })}
											options={onOffOptions}
											ariaLabel={t("cfCacheReserve")}
										/>
									</div>
								</SettingRow>
							)}
						</div>
					)}
				</FramePanel>
			</Frame>
			{confirmPurgeAll && (
				<ConfirmDialog
					open
					onCancel={() => setConfirmPurgeAll(false)}
					onConfirm={purgeAll}
					title={t("cfPurgeEverything")}
					body={t("cfPurgeConfirmBody")}
					confirmLabel={t("cfPurgeEverything")}
					cancelLabel={t("cancel")}
					icon={<IconTrash size={18} stroke={1.5} className="shrink-0 text-destructive" />}
				/>
			)}
		</div>
	);
}

/* ================= Origin certificates ================= */

const ORIGIN_VALIDITY_DAYS = [7, 30, 90, 365, 730, 1095, 5475];

/** Clipboard with a fallback for non-secure contexts (same approach
    as the Profile page copy button). */
async function copyText(text: string): Promise<boolean> {
	try {
		await navigator.clipboard.writeText(text);
		sfx.play("copy");
		return true;
	} catch {
		try {
			const ta = document.createElement("textarea");
			ta.value = text;
			ta.style.position = "fixed";
			ta.style.opacity = "0";
			document.body.appendChild(ta);
			ta.select();
			const ok = document.execCommand("copy");
			ta.remove();
			return ok;
		} catch {
			return false;
		}
	}
}

function CopyButton({ text, label }: { text: string; label: string }) {
	const { t } = useLocale();
	const [copied, setCopied] = useState(false);
	useEffect(() => {
		if (!copied) return;
		const id = setTimeout(() => setCopied(false), 1800);
		return () => clearTimeout(id);
	}, [copied]);
	return (
		<Button
			type="button"
			size="sm"
			className="shrink-0 max-md:min-h-9"
			aria-label={label}
			onClick={async () => {
				if (await copyText(text)) setCopied(true);
			}}
		>
			{copied ? <IconCheck size={16} stroke={1.5} /> : <IconCopy size={16} stroke={1.5} />}
			{copied ? t("copied") : t("copy")}
		</Button>
	);
}

function OriginTab({ zoneId }: { zoneId: string }) {
	const { lang, t } = useLocale();
	const toast = useToast();
	const [certs, setCerts] = useState<CfOriginCertificate[]>([]);
	const [state, setState] = useState<LoadState>("loading");
	const [creating, setCreating] = useState(false);
	const [revoking, setRevoking] = useState<CfOriginCertificate | null>(null);
	const [keyOnce, setKeyOnce] = useState<CfOriginCertificateCreated | null>(null);

	const load = useCallback(async () => {
		setState("loading");
		try {
			setCerts(await api.cfOriginCertificates(zoneId));
			setState("ready");
		} catch {
			setState("error");
		}
	}, [zoneId]);
	useEffect(() => {
		void load();
	}, [load]);

	const doRevoke = async () => {
		if (!revoking) return;
		try {
			await api.cfRevokeOriginCertificate(revoking.id);
			toast.push("success", t("cfOriginRevoked"));
		} catch (e) {
			toast.push("error", cfErrorText(e, t));
		}
		setRevoking(null);
		await load();
	};

	const formatExpiry = (raw: string) => {
		const date = new Date(raw);
		if (Number.isNaN(date.getTime())) return raw;
		return new Intl.DateTimeFormat(localeMeta(lang)?.intl, { dateStyle: "medium" }).format(date);
	};

	const headerRow = (
		<TableRow>
			<TableHead>{t("cfOriginHostnames")}</TableHead>
			<TableHead>{t("expires")}</TableHead>
			<TableHead>{t("cfOriginKeyType")}</TableHead>
			<TableHead>{t("actions")}</TableHead>
		</TableRow>
	);

	return (
		<div className="flex flex-col gap-[18px]">
			<Frame>
				<FrameHeader>
					<FrameTitle className="flex items-center gap-2">
						<CfIcon name="product-ssl" size={18} className="shrink-0 text-icon" />
						{t("cfTabOrigin")}
					</FrameTitle>
				</FrameHeader>
				<FramePanel>
					<FrameDescription className="leading-relaxed">{t("cfOriginDesc")}</FrameDescription>
				</FramePanel>
			</Frame>
			<div className="flex flex-wrap items-center gap-3">
				<span className="flex items-center gap-2 text-[13px] text-muted-foreground tabular-nums">
					<IconCertificate size={16} stroke={1.5} className="shrink-0 text-icon" />
					{state === "loading" ? <Skeleton className="h-4 w-9" /> : certs.length}
				</span>
				<span className="ms-auto max-sm:w-full">
					<Button variant="primary" className="max-md:min-h-9 max-sm:w-full" onClick={() => setCreating(true)}>
						<IconPlus size={18} /> {t("cfOriginCreate")}
					</Button>
				</span>
			</div>
			<Frame className="w-full">
				{state === "loading" ? (
					<Table variant="card">
						<TableHeader>{headerRow}</TableHeader>
						<TableBody>
							{Array.from({ length: 3 }, (_, r) => (
								<TableRow key={r}>
									{Array.from({ length: 4 }, (_, c) => (
										<TableCell key={c} data-label={[t("cfOriginHostnames"), t("expires"), t("cfOriginKeyType"), t("actions")][c]}>
											<Skeleton className={`h-4 ${["w-3/4", "w-1/3", "w-1/4", "w-1/4"][c % 4]}`} />
										</TableCell>
									))}
								</TableRow>
							))}
						</TableBody>
					</Table>
				) : state === "error" ? (
					<FramePanel className="p-0">
						<ErrorState onRetry={load} />
					</FramePanel>
				) : certs.length === 0 ? (
					<FramePanel className="p-0">
						<EmptyState text={t("cfOriginEmpty")} />
					</FramePanel>
				) : (
					<Table variant="card">
						<TableHeader>{headerRow}</TableHeader>
						<TableBody>
							{certs.map((c) => (
								<TableRow key={c.id}>
									<TableCell data-label={t("cfOriginHostnames")} className="min-w-0">
										<div className="flex flex-col gap-[3px]">
											{c.hostnames.map((h) => (
												<span key={h} dir="ltr" className="break-all text-start font-mono text-[13px]">
													{h}
												</span>
											))}
										</div>
									</TableCell>
									<TableCell data-label={t("expires")} className="min-w-0">
										<span className="tabular-nums">{formatExpiry(c.expires_on)}</span>
									</TableCell>
									<TableCell data-label={t("cfOriginKeyType")} className="min-w-0">
										<CossBadge variant="secondary" className="font-mono">
											{c.request_type}
										</CossBadge>
									</TableCell>
									<TableCell data-label={t("actions")} className="min-w-0">
										<Button
											variant="ghost-danger"
											iconOnly
											className="max-md:min-h-9 max-md:min-w-9" title={t("cfOriginRevoke")}
											aria-label={t("cfOriginRevoke")}
											onClick={() => setRevoking(c)}
										>
											<IconTrash size={18} />
										</Button>
									</TableCell>
								</TableRow>
							))}
						</TableBody>
					</Table>
				)}
			</Frame>
			{creating && (
				<OriginCreateForm
					zoneId={zoneId}
					onClose={() => setCreating(false)}
					onCreated={async (result) => {
						setCreating(false);
						if (result.installed) {
							toast.push("success", t("cfOriginInstalled"));
						} else if (result.cert_pem && result.key_pem) {
							setKeyOnce(result);
						} else {
							toast.push("success", t("created"));
						}
						await load();
					}}
				/>
			)}
			{keyOnce && <OriginKeyDialog result={keyOnce} onClose={() => setKeyOnce(null)} />}
			{revoking && (
				<ConfirmDialog
					open
					onCancel={() => setRevoking(null)}
					onConfirm={doRevoke}
					title={t("cfOriginRevoke")}
					body={`${revoking.hostnames.join(", ")} — ${t("cfOriginRevokeConfirm")}`}
					confirmLabel={t("cfOriginRevoke")}
					cancelLabel={t("cancel")}
					icon={<IconTrash size={18} stroke={1.5} className="shrink-0 text-destructive" />}
				/>
			)}
		</div>
	);
}

function OriginCreateForm({
	zoneId,
	onClose,
	onCreated,
}: {
	zoneId: string;
	onClose: () => void;
	onCreated: (result: CfOriginCertificateCreated) => Promise<void>;
}) {
	const { t } = useLocale();
	const [hostnames, setHostnames] = useState("");
	const [validity, setValidity] = useState("5475");
	const [keyType, setKeyType] = useState<"rsa" | "ecc">("rsa");
	const [install, setInstall] = useState(true);
	const [error, setError] = useState("");
	const [serverError, setServerError] = useState("");
	const [submitting, setSubmitting] = useState(false);

	const dirty = hostnames.trim() !== "" || validity !== "5475" || keyType !== "rsa" || !install;

	const submit = async (e: React.FormEvent) => {
		e.preventDefault();
		const names = hostnames
			.split("\n")
			.map((s) => s.trim())
			.filter(Boolean);
		if (!names.length) {
			setError(t("validationRequired"));
			return;
		}
		setError("");
		setSubmitting(true);
		setServerError("");
		try {
			const result = await api.cfCreateOriginCertificate(zoneId, {
				hostnames: names,
				validity_days: Number(validity),
				key_type: keyType,
				install,
			});
			await onCreated(result);
		} catch (err) {
			setServerError(cfErrorText(err, t));
			setSubmitting(false);
		}
	};

	return (
		<Modal
			title={
				<span className="flex items-center gap-2">
					<IconCertificate size={18} stroke={1.5} className="shrink-0 text-icon" />
					{t("cfOriginCreate")}
				</span>
			}
			onClose={onClose}
			dirty={dirty && !submitting}
		>
			<form onSubmit={submit} noValidate className="flex min-h-0 flex-col">
				<DialogPanel className="flex flex-col gap-[18px]">
					{serverError && (
						<Alert>
							{t("serverError")}: {serverError}
						</Alert>
					)}
					<Field invalid={Boolean(error)}>
						<FieldLabel>
							{t("cfOriginHostnames")}
							<RequiredMark />
						</FieldLabel>
						<Textarea
							rows={4}
							dir="ltr"
							value={hostnames}
							onChange={(e) => setHostnames(e.target.value)}
						/>
						<FieldDescription>{t("cfOriginHostnamesHint")}</FieldDescription>
						{error && <DnsFormError>{error}</DnsFormError>}
					</Field>
					<div className="flex flex-col gap-3 sm:flex-row sm:flex-wrap">
						<div className="w-full min-w-0 flex-1">
							<Field>
								<FieldLabel>{t("cfOriginValidity")}</FieldLabel>
								<SelectField
									value={validity}
									onChange={setValidity}
									ariaLabel={t("cfOriginValidity")}
									options={ORIGIN_VALIDITY_DAYS.map((d) => ({
										value: String(d),
										label: `${d} ${t("cfOriginDays")}`,
									}))}
								/>
							</Field>
						</div>
						<div className="w-full min-w-0 flex-1">
							<Field>
								<FieldLabel>{t("cfOriginKeyType")}</FieldLabel>
								<SelectField
									value={keyType}
									onChange={(v) => setKeyType(v === "ecc" ? "ecc" : "rsa")}
									ariaLabel={t("cfOriginKeyType")}
									options={[
										{ value: "rsa", label: "RSA" },
										{ value: "ecc", label: "ECC" },
									]}
								/>
							</Field>
						</div>
					</div>
					<Field>
						<div className="flex min-h-9 w-full items-center justify-between gap-3 py-1.5">
							<div className="min-w-0">
								<FieldLabel>{t("cfOriginInstall")}</FieldLabel>
								<FieldDescription>{t("cfOriginInstallDesc")}</FieldDescription>
							</div>
							<Switch checked={install} onChange={setInstall} />
						</div>
					</Field>
				</DialogPanel>
				<DialogFooter>
					<Button onClick={onClose} disabled={submitting}>
						{t("cancel")}
					</Button>
					<Button type="submit" variant="primary" loading={submitting} disabled={submitting}>
						{submitting ? t("loading") : t("create")}
					</Button>
				</DialogFooter>
			</form>
		</Modal>
	);
}

/** One-time PEM display for a certificate created without install:
    the private key exists only in this response, so the dialog warns
    before anything else and offers a copy button per block. */
function OriginKeyDialog({ result, onClose }: { result: CfOriginCertificateCreated; onClose: () => void }) {
	const { t } = useLocale();
	return (
		<Modal
			wide
			title={
				<span className="flex items-center gap-2">
					<IconCertificate size={18} stroke={1.5} className="shrink-0 text-icon" />
					{t("cfOriginKeyOnceTitle")}
				</span>
			}
			onClose={onClose}
		>
			<DialogPanel className="flex flex-col gap-[18px]">
				<Alert>
					<span className="flex items-start gap-2">
						<IconAlertTriangle size={16} stroke={1.5} className="mt-0.5 shrink-0" />
						{t("cfOriginKeyOnceWarning")}
					</span>
				</Alert>
				{result.hostnames.length > 0 && (
					<div dir="ltr" className="break-all text-start font-mono text-[13px] text-muted-foreground">
						{result.hostnames.join(", ")}
					</div>
				)}
				<Field>
					<div className="flex flex-wrap items-center justify-between gap-3">
						<FieldLabel>{t("cfOriginCertPem")}</FieldLabel>
						<CopyButton text={result.cert_pem ?? ""} label={t("cfOriginCertPem")} />
					</div>
					<Textarea rows={6} dir="ltr" readOnly value={result.cert_pem ?? ""} />
				</Field>
				<Field>
					<div className="flex flex-wrap items-center justify-between gap-3">
						<FieldLabel>{t("cfOriginKeyPem")}</FieldLabel>
						<CopyButton text={result.key_pem ?? ""} label={t("cfOriginKeyPem")} />
					</div>
					<Textarea rows={6} dir="ltr" readOnly value={result.key_pem ?? ""} />
				</Field>
			</DialogPanel>
			<DialogFooter>
				<Button variant="primary" onClick={onClose}>
					{t("cfOriginKeyOnceClose")}
				</Button>
			</DialogFooter>
		</Modal>
	);
}

/* ================= Page ================= */

export function CloudflarePage() {
	const { t } = useLocale();
	const toast = useToast();
	const [status, setStatus] = useState<CfStatus | null>(null);
	const [statusState, setStatusState] = useState<LoadState>("loading");
	const [confirmDisconnect, setConfirmDisconnect] = useState(false);
	const [zones, setZones] = useState<CfZone[]>([]);
	const [zonesState, setZonesState] = useState<LoadState>("loading");
	const [zoneId, setZoneId] = useState<string>(() => {
		try {
			return localStorage.getItem("ppm-cf-zone") ?? "";
		} catch {
			return "";
		}
	});
	const [tab, setTab] = useState<Tab>("dns");

	const loadStatus = useCallback(async () => {
		setStatusState("loading");
		try {
			setStatus(await api.cfStatus());
			setStatusState("ready");
		} catch {
			setStatusState("error");
		}
	}, []);
	useEffect(() => {
		void loadStatus();
	}, [loadStatus]);

	const connected = status?.connected === true;

	const loadZones = useCallback(async () => {
		setZonesState("loading");
		try {
			const out = await api.cfZones();
			setZones(out);
			setZonesState("ready");
			setZoneId((prev) => (prev && out.some((z) => z.id === prev) ? prev : (out[0]?.id ?? "")));
		} catch {
			setZonesState("error");
		}
	}, []);
	useEffect(() => {
		if (connected) void loadZones();
	}, [connected, loadZones]);

	useEffect(() => {
		if (!zoneId) return;
		try {
			localStorage.setItem("ppm-cf-zone", zoneId);
		} catch {
			// storage unavailable: the selection just does not persist
		}
	}, [zoneId]);

	const disconnect = async () => {
		setConfirmDisconnect(false);
		try {
			await api.cfDeleteToken();
			setStatus({ connected: false, token_masked: null, account_email: null });
			setZones([]);
			setZoneId("");
			toast.push("success", t("saved"));
		} catch (e) {
			toast.push("error", cfErrorText(e, t));
		}
	};

	const zone = zones.find((z) => z.id === zoneId) ?? null;

	return (
		<div className="ppm-page">
			<PageHeader
				title={t("cloudflare")}
				description={t("descCloudflare")}
				icon={<CfIcon name="cloudflare" width={30} height={14} />}
				actions={
					connected ? (
						<>
							{status?.account_email && (
								<span dir="ltr" className="min-w-0 break-all text-[13px] text-muted-foreground">
									{status.account_email}
								</span>
							)}
							{status?.token_masked && (
								<span dir="ltr" className="min-w-0 break-all font-mono text-[13px] text-muted-foreground">
									{status.token_masked}
								</span>
							)}
							<Button variant="outline-danger" size="sm" className="max-md:min-h-9" onClick={() => setConfirmDisconnect(true)}>
								{t("cfDisconnect")}
							</Button>
						</>
					) : undefined
				}
			/>
			<div className="ppm-page-body">
				{statusState === "loading" ? (
					<Spinner />
				) : statusState === "error" ? (
					<ErrorState onRetry={loadStatus} />
				) : !connected ? (
					<ConnectFrame onConnected={setStatus} />
				) : zonesState === "loading" ? (
					<Spinner />
				) : zonesState === "error" ? (
					<ErrorState onRetry={loadZones} />
				) : zones.length === 0 ? (
					<EmptyState text={t("cfNoZones")} />
				) : (
					<>
						<div className="flex flex-col gap-3 sm:flex-row sm:flex-wrap sm:items-center">
							<span className="flex items-center gap-2 text-[13.5px] font-medium">
								<CfIcon name="earth" size={16} className="shrink-0 text-icon" />
								{t("cfZones")}
							</span>
							<div className="w-full min-w-0 sm:w-[240px]">
								<SelectField
									value={zoneId}
									onChange={setZoneId}
									ariaLabel={t("cfZones")}
									options={zones.map((z) => ({ value: z.id, label: z.name }))}
								/>
							</div>
							{zone && (
								<span className="break-words text-[13px] text-muted-foreground">
									{zone.plan} · {zone.status}
								</span>
							)}
							<span className="block sm:ms-auto max-md:w-full max-md:[&_[data-slot=segmented-control]]:w-full max-md:[&_[data-slot=segmented-control-item]]:min-h-9 max-md:[&_[data-slot=segmented-control-item]]:min-w-0 max-md:[&_[data-slot=segmented-control-item]]:shrink max-md:[&_[data-slot=segmented-control-item]]:flex-1 max-md:[&_[data-slot=segmented-control-item]]:px-1 max-md:[&_[data-slot=segmented-control-item]]:text-center max-md:[&_[data-slot=segmented-control-item]]:leading-[1.3] max-md:[&_[data-slot=segmented-control-item]]:whitespace-normal">
								<Segmented
									value={tab}
									onChange={setTab}
									ariaLabel={t("cloudflare")}
									options={[
										{
											value: "dns",
											label: (
												<span className="flex items-center gap-1.5">
													<CfIcon name="product-dns" size={16} />
													{t("cfTabDns")}
												</span>
											),
										},
										{
											value: "settings",
											label: (
												<span className="flex items-center gap-1.5">
													<IconSettings size={16} stroke={1.5} />
													{t("cfTabSettings")}
												</span>
											),
										},
										{
											value: "cache",
											label: (
												<span className="flex items-center gap-1.5">
													<CfIcon name="product-cache" size={16} />
													{t("cfTabCache")}
												</span>
											),
										},
										{
											value: "origin",
											label: (
												<span className="flex items-center gap-1.5">
													<CfIcon name="product-ssl" size={16} />
													{t("cfTabOrigin")}
												</span>
											),
										},
									]}
								/>
							</span>
						</div>
						{zoneId && tab === "dns" && <DnsTab key={`dns-${zoneId}`} zoneId={zoneId} />}
						{zoneId && tab === "settings" && <ZoneSettingsTab key={`set-${zoneId}`} zoneId={zoneId} />}
						{zoneId && tab === "cache" && <CacheTab key={`cache-${zoneId}`} zoneId={zoneId} />}
						{zoneId && tab === "origin" && <OriginTab key={`origin-${zoneId}`} zoneId={zoneId} />}
					</>
				)}
			</div>
			{confirmDisconnect && (
				<ConfirmDialog
					open
					onCancel={() => setConfirmDisconnect(false)}
					onConfirm={disconnect}
					title={t("cfDisconnect")}
					body={t("cfDisconnectConfirm")}
					confirmLabel={t("cfDisconnect")}
					cancelLabel={t("cancel")}
					icon={<IconCloudOff size={18} stroke={1.5} className="shrink-0 text-destructive" />}
				/>
			)}
		</div>
	);
}
