import {
	IconActivity,
	IconAlertTriangle,
	IconArrowsExchange,
	IconArrowsShuffle,
	IconCheck,
	IconClock,
	IconDatabase,
	IconExternalLink,
	IconFileText,
	IconHeartbeat,
	IconPlus,
	IconRefresh,
	IconRoute,
	IconScale,
	IconSearch,
	IconServer,
	IconTrash,
	IconWeight,
	IconWorld,
	IconX,
} from "@tabler/icons-react";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Frame, FrameDescription, FrameHeader, FramePanel, FrameTitle } from "@/components/ui/frame";
import { api, resource, type GeoIpStatus, type Resource } from "../api/client";
import type {
	AccessList,
	Certificate,
	DeadHost,
	GeoRule,
	HealthCheck,
	LbAlgorithm,
	ProxyHost,
	ProxyUpstream,
	RedirectionHost,
	Stream,
} from "../api/types";
import { CfIcon } from "../components/CfIcon";
import { CrudPage, type Column } from "../components/CrudPage";
import type { FieldDef } from "../components/Form";
import { Button, Input, SelectField, Switch } from "../components/primitives";
import { Badge } from "../components/ui";
import { useLocale } from "../context/LocaleContext";
import { useToast } from "../context/ToastContext";

const proxyRes = resource<ProxyHost>("proxy-hosts");
const redirectRes = resource<RedirectionHost>("redirection-hosts");
const deadRes = resource<DeadHost>("dead-hosts");
const streamRes = resource<Stream>("streams");
const certRes = resource<Certificate>("certificates");
const accessRes = resource<AccessList>("access-lists");

function useSelectOptions() {
	const [certs, setCerts] = useState<Certificate[]>([]);
	const [lists, setLists] = useState<AccessList[]>([]);
	useEffect(() => {
		certRes.list().then(setCerts).catch(() => {});
		accessRes.list().then(setLists).catch(() => {});
	}, []);
	return { certs, lists };
}

function coerce<T>(res: Resource<T>, keys: string[]): Resource<T> {
	const fix = (b: Partial<T>) => {
		const out = { ...(b as Record<string, unknown>) };
		for (const k of keys) out[k] = out[k] === "" || out[k] === undefined || out[k] === null ? null : Number(out[k]);
		return out as Partial<T>;
	};
	return { ...res, create: (b) => res.create(fix(b)), update: (id, b) => res.update(id, fix(b)) };
}

const HOSTNAME_SHAPE = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/;

/** Domain names as links opening https://<domain> in a new tab.
 *  Wildcards link to their apex; values that are not valid hostnames
 *  (IPs, identifiers) stay plain text. */
function DomainLinks({ domains }: { domains: string[] }) {
	return (
		<span dir="ltr" className="break-all">
			{domains.map((d, i) => {
				const host = d.startsWith("*.") ? d.slice(2) : d;
				const linkable = HOSTNAME_SHAPE.test(host.toLowerCase());
				return (
					<span key={`${d}-${i}`}>
						{i > 0 && ", "}
						{linkable ? (
							<a
								href={`https://${host}`}
								target="_blank"
								rel="noopener noreferrer"
								onClick={(e) => e.stopPropagation()}
								className="group inline-flex max-w-full items-center gap-1 break-all text-primary hover:underline"
							>
								{d}
								<IconExternalLink size={12} stroke={1.5} className="shrink-0 opacity-0 transition-opacity group-hover:opacity-100" />
							</a>
						) : (
							d
						)}
					</span>
				);
			})}
		</span>
	);
}

const schemeOptions = [
	{ value: "http", label: "http" },
	{ value: "https", label: "https" },
];

/* ================= Load balancing + geo routing editors ================= */

const DEFAULT_HEALTH: HealthCheck = { enabled: false, path: "/health", interval_seconds: 30, expected_status: 200, timeout_seconds: 3, healthy_threshold: 1, unhealthy_threshold: 2, port: 0, expected_body: "", verify_tls: true };

const asUpstreams = (v: unknown): ProxyUpstream[] => (Array.isArray(v) ? (v as ProxyUpstream[]) : []);
const asGeoRules = (v: unknown): GeoRule[] => (Array.isArray(v) ? (v as GeoRule[]) : []);
const asHealth = (v: unknown): HealthCheck => ({ ...DEFAULT_HEALTH, ...((v as Partial<HealthCheck>) ?? {}) });

/** ISO 3166-1 alpha-2 country codes (249), names localized at runtime
    via Intl.DisplayNames. */
const COUNTRY_CODES =
	"AW AF AO AI AX AL AD AE AR AM AS AQ TF AG AU AT AZ BI BE BJ BQ BF BD BG BH BS BA BL BY BZ BM BO BR BB BN BT BV BW CF CA CC CH CL CN CI CM CD CG CK CO KM CV CR CU CW CX KY CY CZ DE DJ DM DK DO DZ EC EG ER EH ES EE ET FI FJ FK FR FO FM GA GB GE GG GH GI GN GP GM GW GQ GR GD GL GT GF GU GY HK HM HN HR HT HU ID IM IN IO IE IR IQ IS IL IT JM JE JO JP KZ KE KG KH KI KN KR KW LA LB LR LY LC LI LK LS LT LU LV MO MF MA MC MD MG MV MX MH MK ML MT MM ME MN MP MZ MR MS MQ MU MW MY YT NA NC NE NF NG NI NU NL NO NP NR NZ OM PK PA PN PE PH PW PG PL PR KP PT PY PS PF QA RE RO RU RW SA SD SN SG GS SH SJ SB SL SV SM SO PM RS SS ST SR SK SI SE SZ SX SC SY TC TD TG TH TJ TK TM TL TO TT TN TR TV TW TZ UG UA UM UY US UZ VA VC VE VG VI VN VU WF WS YE ZA ZM ZW".split(
		" ",
	);

function RowLabel({ icon, children }: { icon: ReactNode; children: ReactNode }) {
	return (
		<span className="mb-1.5 flex items-start gap-1.5 break-words text-[12.5px] font-medium leading-[1.4]">
			<span className="shrink-0 text-icon">{icon}</span>
			{children}
		</span>
	);
}

function CountryPicker({
	selected,
	onChange,
}: {
	selected: string[];
	onChange: (countries: string[]) => void;
}) {
	const { t, lang } = useLocale();
	const [open, setOpen] = useState(false);
	const [query, setQuery] = useState("");
	const names = useMemo(() => {
		const dn = new Intl.DisplayNames([lang === "fa" ? "fa" : "en"], { type: "region" });
		return COUNTRY_CODES.map((code) => {
			let name = code;
			try {
				name = dn.of(code) ?? code;
			} catch {
				/* keep the code */
			}
			return { code, name };
		}).sort((a, b) => a.name.localeCompare(b.name, lang === "fa" ? "fa" : "en"));
	}, [lang]);
	const nameOf = (code: string) => names.find((n) => n.code === code)?.name ?? code;
	const q = query.trim().toLowerCase();
	const filtered = q
		? names.filter((n) => n.code.toLowerCase().includes(q) || n.name.toLowerCase().includes(q))
		: names;
	const toggle = (code: string) =>
		onChange(selected.includes(code) ? selected.filter((c) => c !== code) : [...selected, code]);

	return (
		<div
			className="relative"
			onBlur={(e) => {
				if (!e.currentTarget.contains(e.relatedTarget as Node)) setOpen(false);
			}}
		>
			<RowLabel icon={<IconWorld size={16} stroke={1.5} />}>{t("geoCountries")}</RowLabel>
			{selected.length > 0 && (
				<div className="mb-2 flex flex-wrap gap-1.5">
					{selected.map((code) => (
						<span
							key={code}
							className="inline-flex min-h-9 items-center gap-1 rounded-full bg-icon-tile px-2 py-0.5 text-[12px] font-medium"
						>
							<span dir="ltr" className="font-mono text-[11px]">
								{code}
							</span>
							<span className="break-words">{nameOf(code)}</span>
							<button
								type="button"
								aria-label={`${t("delete")} ${code}`}
								className="-my-1 flex size-9 shrink-0 items-center justify-center text-icon hover:opacity-70"
								onClick={() => toggle(code)}
							>
								<IconX size={13} stroke={2} />
							</button>
						</span>
					))}
				</div>
			)}
			<div className="relative">
				<IconSearch
					size={16}
					className="pointer-events-none absolute start-3 top-1/2 z-10 -translate-y-1/2 text-icon"
				/>
				<Input
					className="ps-9"
					type="search"
					placeholder={t("geoSearchCountries")}
					aria-label={t("geoSearchCountries")}
					value={query}
					onFocus={() => setOpen(true)}
					onChange={(e) => {
						setQuery(e.target.value);
						setOpen(true);
					}}
				/>
			</div>
			{open && (
				<div className="absolute inset-x-0 top-full z-30 mt-1.5 max-h-56 overflow-y-auto rounded-[9px] border bg-popover p-1 shadow-lg">
					{filtered.length === 0 ? (
						<div className="px-2.5 py-2 text-[13px] text-muted-foreground">{t("empty")}</div>
					) : (
						filtered.map(({ code, name }) => {
							const active = selected.includes(code);
							return (
								<button
									key={code}
									type="button"
									aria-pressed={active}
									className={`flex min-h-9 w-full items-center gap-2 rounded-md px-2.5 py-1.5 text-start text-[13px] hover:bg-muted ${active ? "bg-icon-tile/60 font-medium" : ""}`}
									onMouseDown={(e) => e.preventDefault()}
									onClick={() => toggle(code)}
								>
									<span className="flex size-4 shrink-0 items-center justify-center text-icon">
										{active && <IconCheck size={14} stroke={2} />}
									</span>
									<span dir="ltr" className="w-7 shrink-0 font-mono text-[11.5px] text-muted-foreground">
										{code}
									</span>
									<span className="min-w-0 break-words" title={name}>{name}</span>
								</button>
							);
						})
					)}
				</div>
			)}
		</div>
	);
}

/**
 * Load-balancing + geo-routing section of the proxy host form. Writes
 * only the keys the user actually touches: a legacy host opened and
 * saved untouched sends no upstreams/lb/health/geo keys at all, while
 * opting into load balancing (>= 2 upstreams) materializes the
 * algorithm and health-check defaults so the payload is complete.
 */
function LbGeoSection({
	values,
	set,
}: {
	values: Record<string, unknown>;
	set: (key: string, value: unknown) => void;
}) {
	const { t, lang } = useLocale();
	const toast = useToast();
	const upstreams = asUpstreams(values.upstreams);
	const geoRules = asGeoRules(values.geo_rules);
	const health = asHealth(values.health_check);
	const algorithm = (values.lb_algorithm as LbAlgorithm) ?? "round_robin";

	const [geoStatus, setGeoStatus] = useState<GeoIpStatus | null | undefined>(undefined);
	const [geoBusy, setGeoBusy] = useState(false);
	useEffect(() => {
		let cancelled = false;
		api
			.geoipStatus()
			.then((s) => {
				if (!cancelled) setGeoStatus(s);
			})
			.catch(() => {
				if (!cancelled) setGeoStatus(null);
			});
		return () => {
			cancelled = true;
		};
	}, []);
	const updateGeoDb = async () => {
		if (geoBusy) return;
		setGeoBusy(true);
		try {
			setGeoStatus(await api.geoipUpdate());
			toast.push("success", t("geoDbUpdateOk"));
		} catch {
			toast.push("error", t("geoDbUpdateFailed"));
		} finally {
			setGeoBusy(false);
		}
	};

	const setUpstreams = (next: ProxyUpstream[]) => {
		set("upstreams", next);
		if (next.length >= 2) {
			if (values.lb_algorithm === undefined) set("lb_algorithm", "round_robin");
			if (values.health_check === undefined) set("health_check", { ...DEFAULT_HEALTH });
		}
	};
	const patchUpstream = (i: number, patch: Partial<ProxyUpstream>) =>
		setUpstreams(upstreams.map((u, j) => (j === i ? { ...u, ...patch } : u)));
	const patchRule = (i: number, patch: Partial<GeoRule>) =>
		set(
			"geo_rules",
			geoRules.map((r, j) => (j === i ? { ...r, ...patch } : r)),
		);
	const patchHealth = (patch: Partial<HealthCheck>) => set("health_check", { ...health, ...patch });

	const num = (v: string) => (v === "" ? 0 : Number(v));

	return (
		<div className="grid items-start gap-3 md:gap-[18px] lg:grid-cols-2">
			{/* ---------- Load balancing ---------- */}
			<Frame className="w-full">
				<FrameHeader>
					<FrameTitle className="flex items-center gap-2">
						<IconScale size={18} stroke={1.5} className="shrink-0 text-icon" />
						{t("loadBalancing")}
					</FrameTitle>
					<FrameDescription className="lg:min-h-[60px]">{t("loadBalancingDesc")}</FrameDescription>
				</FrameHeader>
				<FramePanel>
					<div className="flex flex-col gap-3">
						{upstreams.length === 0 && (
							<p className="text-[13px] leading-relaxed text-muted-foreground">{t("lbEmpty")}</p>
						)}
						{upstreams.length > 0 && (
							<div className="grid grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto_auto] items-end gap-1.5 sm:flex" aria-hidden="true">
								<span className="col-span-4 min-w-0 flex-1 sm:col-span-1">
									<RowLabel icon={<IconServer size={16} stroke={1.5} />}>{t("hostShort")}</RowLabel>
								</span>
								<span className="w-full min-w-0 sm:w-[60px] sm:shrink-0 [&_input]:[appearance:textfield] [&_input::-webkit-inner-spin-button]:appearance-none [&_input::-webkit-outer-spin-button]:appearance-none">
									<RowLabel icon={<IconRoute size={16} stroke={1.5} />}>{t("portShort")}</RowLabel>
								</span>
								<span className="w-full min-w-0 sm:w-[50px] sm:shrink-0 [&_input]:[appearance:textfield] [&_input::-webkit-inner-spin-button]:appearance-none [&_input::-webkit-outer-spin-button]:appearance-none">
									<RowLabel icon={<IconWeight size={16} stroke={1.5} />}>{t("upstreamWeight")}</RowLabel>
								</span>
								<span className="min-w-0 sm:w-[42px] sm:shrink-0">
									<RowLabel icon={<IconArrowsExchange size={16} stroke={1.5} />}>{t("lbDrain")}</RowLabel>
								</span>
								<span className="w-9 shrink-0" />
							</div>
						)}
						{upstreams.map((u, i) => (
							<div key={i} className="grid grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto_auto] items-center gap-1.5 sm:flex">
								<Input
									className="col-span-4 w-full min-w-0 flex-1 sm:col-span-1 sm:w-auto"
									dir="ltr"
									placeholder={t("forwardHost")}
									aria-label={`${t("forwardHost")} ${i + 1}`}
									value={u.host}
									onChange={(e) => patchUpstream(i, { host: e.target.value })}
								/>
								<Input
									className="w-full min-w-0 sm:w-[60px] sm:shrink-0 [&_input]:[appearance:textfield] [&_input::-webkit-inner-spin-button]:appearance-none [&_input::-webkit-outer-spin-button]:appearance-none"
									dir="ltr"
									type="number"
									min={1}
									max={65535}
									placeholder={t("forwardPort")}
									aria-label={`${t("forwardPort")} ${i + 1}`}
									value={u.port || ""}
									onChange={(e) => patchUpstream(i, { port: num(e.target.value) })}
								/>
								<Input
									className="w-full min-w-0 sm:w-[50px] sm:shrink-0 [&_input]:[appearance:textfield] [&_input::-webkit-inner-spin-button]:appearance-none [&_input::-webkit-outer-spin-button]:appearance-none"
									dir="ltr"
									type="number"
									min={1}
									placeholder={t("upstreamWeight")}
									aria-label={`${t("upstreamWeight")} ${i + 1}`}
									value={u.weight || ""}
									onChange={(e) => patchUpstream(i, { weight: num(e.target.value) })}
								/>
									<span className="shrink-0 max-md:min-h-9 max-md:min-w-9" title={t("lbDrainDesc")}>
										<Switch checked={Boolean(u.drain)} onChange={(c) => patchUpstream(i, { drain: c })} />
									</span>
									<Button
									variant="ghost-danger"
									iconOnly
									className="shrink-0 max-md:min-h-9 max-md:min-w-9"
									aria-label={t("delete")}
									onClick={() => setUpstreams(upstreams.filter((_, j) => j !== i))}
								>
									<IconTrash size={18} />
								</Button>
							</div>
						))}
						<Button
							className="w-full border-dashed max-md:min-h-9"
							onClick={() => setUpstreams([...upstreams, { host: "", port: 80, weight: 1 }])}
						>
							<IconPlus size={15} /> {t("addUpstream")}
						</Button>
						{upstreams.length === 1 && (
							<p className="flex items-center gap-1.5 text-[12.5px] text-muted-foreground">
								<IconAlertTriangle size={15} stroke={1.5} className="shrink-0 text-icon" />
								{t("lbSingleHint")}
							</p>
						)}
						{upstreams.length >= 2 && (
							<>
								<div>
									<RowLabel icon={<IconArrowsShuffle size={16} stroke={1.5} />}>{t("lbAlgorithm")}</RowLabel>
									<SelectField
										className="w-full"
									value={algorithm}
										ariaLabel={t("lbAlgorithm")}
										onChange={(v) => set("lb_algorithm", v)}
										options={[
											{ value: "round_robin", label: t("lbRoundRobin") },
											{ value: "least_connections", label: t("lbLeastConnections") },
											{ value: "weighted", label: t("lbWeighted") },
											{ value: "ip_hash", label: t("lbIpHash") },
											{ value: "ketama", label: t("lbKetama") },
											{ value: "random", label: "Random" },
											{ value: "fnv_hash", label: "FNV hash" },
										]}
									/>
								</div>
								<div className="rounded-xl border bg-muted p-3">
									<div className="flex items-center justify-between gap-3">
										<div className="min-w-0">
											<span className="flex items-center gap-1.5 text-[13.5px] font-medium">
												<IconHeartbeat size={16} stroke={1.5} className="shrink-0 text-icon" />
												{t("healthCheck")}
											</span>
											<span className="mt-0.5 block text-[12px] leading-normal text-muted-foreground">
												{t("healthCheckDesc")}
											</span>
										</div>
										<Switch checked={health.enabled} onChange={(c) => patchHealth({ enabled: c })} />
									</div>
									{health.enabled && (
										<div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-3">
											<div className="min-w-0">
												<RowLabel icon={<IconRoute size={16} stroke={1.5} />}>{t("path")}</RowLabel>
												<Input
													dir="ltr"
													aria-label={t("healthPath")}
													value={health.path}
													onChange={(e) => patchHealth({ path: e.target.value })}
												/>
											</div>
											<div className="min-w-0">
												<RowLabel icon={<IconClock size={16} stroke={1.5} />}>{t("healthIntervalShort")}</RowLabel>
												<Input
													className="[&_input]:[appearance:textfield] [&_input::-webkit-inner-spin-button]:appearance-none [&_input::-webkit-outer-spin-button]:appearance-none"
													dir="ltr"
													type="number"
													min={1}
													aria-label={t("healthInterval")}
													value={health.interval_seconds || ""}
													onChange={(e) => patchHealth({ interval_seconds: num(e.target.value) })}
												/>
											</div>
											<div className="min-w-0">
												<RowLabel icon={<IconActivity size={16} stroke={1.5} />}>
													{t("status")}
												</RowLabel>
												<Input
													className="[&_input]:[appearance:textfield] [&_input::-webkit-inner-spin-button]:appearance-none [&_input::-webkit-outer-spin-button]:appearance-none"
													dir="ltr"
													type="number"
													min={100}
													max={599}
													aria-label={t("healthExpectedStatus")}
													value={health.expected_status || ""}
													onChange={(e) => patchHealth({ expected_status: num(e.target.value) })}
												/>
											</div>
											<div className="min-w-0">
												<RowLabel icon={<IconClock size={16} stroke={1.5} />}>{t("healthTimeout")}</RowLabel>
												<Input
													className="[&_input]:[appearance:textfield] [&_input::-webkit-inner-spin-button]:appearance-none [&_input::-webkit-outer-spin-button]:appearance-none"
													dir="ltr"
													type="number"
													min={1}
													max={60}
													aria-label={t("healthTimeout")}
													value={health.timeout_seconds || ""}
													onChange={(e) => patchHealth({ timeout_seconds: num(e.target.value) })}
												/>
											</div>
											<div className="min-w-0">
												<RowLabel icon={<IconHeartbeat size={16} stroke={1.5} />}>{t("healthHealthyThreshold")}</RowLabel>
												<Input
													className="[&_input]:[appearance:textfield] [&_input::-webkit-inner-spin-button]:appearance-none [&_input::-webkit-outer-spin-button]:appearance-none"
													dir="ltr"
													type="number"
													min={1}
													aria-label={t("healthHealthyThreshold")}
													value={health.healthy_threshold || ""}
													onChange={(e) => patchHealth({ healthy_threshold: num(e.target.value) })}
												/>
											</div>
											<div className="min-w-0">
												<RowLabel icon={<IconAlertTriangle size={16} stroke={1.5} />}>{t("healthUnhealthyThreshold")}</RowLabel>
												<Input
													className="[&_input]:[appearance:textfield] [&_input::-webkit-inner-spin-button]:appearance-none [&_input::-webkit-outer-spin-button]:appearance-none"
													dir="ltr"
													type="number"
													min={1}
													aria-label={t("healthUnhealthyThreshold")}
													value={health.unhealthy_threshold || ""}
													onChange={(e) => patchHealth({ unhealthy_threshold: num(e.target.value) })}
												/>
											</div>
											<div className="min-w-0">
												<RowLabel icon={<IconRoute size={16} stroke={1.5} />}>{t("healthPort")}</RowLabel>
												<Input
													className="[&_input]:[appearance:textfield] [&_input::-webkit-inner-spin-button]:appearance-none [&_input::-webkit-outer-spin-button]:appearance-none"
													dir="ltr"
													type="number"
													min={0}
													max={65535}
													aria-label={t("healthPort")}
													value={health.port || ""}
													onChange={(e) => patchHealth({ port: num(e.target.value) })}
												/>
											</div>
											<div className="min-w-0 sm:col-span-2">
												<RowLabel icon={<IconFileText size={16} stroke={1.5} />}>{t("healthExpectedBody")}</RowLabel>
												<Input
													dir="ltr"
													aria-label={t("healthExpectedBody")}
													value={health.expected_body ?? ""}
													onChange={(e) => patchHealth({ expected_body: e.target.value })}
												/>
											</div>
											<div className="flex items-center justify-between gap-3 sm:col-span-3">
												<span className="min-w-0">
													<span className="block text-[13.5px] font-medium">{t("healthVerifyTls")}</span>
													<span className="mt-0.5 block text-[12px] leading-normal text-muted-foreground">{t("healthVerifyTlsDesc")}</span>
												</span>
												<Switch checked={health.verify_tls !== false} onChange={(c) => patchHealth({ verify_tls: c })} />
											</div>
										</div>
									)}
								</div>
							<div className="rounded-xl border bg-muted p-3">
								<div className="flex items-center justify-between gap-3">
									<div className="min-w-0">
										<span className="flex items-center gap-1.5 text-[13.5px] font-medium">
											<IconArrowsExchange size={16} stroke={1.5} className="shrink-0 text-icon" />
											{t("lbStickyCookie")}
										</span>
										<span className="mt-0.5 block text-[12px] leading-normal text-muted-foreground">{t("lbStickyCookieDesc")}</span>
									</div>
									<Switch checked={Boolean(values.lb_sticky_cookie)} onChange={(c) => set("lb_sticky_cookie", c)} />
								</div>
								<div className="mt-3">
									<RowLabel icon={<IconAlertTriangle size={16} stroke={1.5} />}>{t("lbPassiveMaxFails")}</RowLabel>
									<Input
										className="[&_input]:[appearance:textfield] [&_input::-webkit-inner-spin-button]:appearance-none [&_input::-webkit-outer-spin-button]:appearance-none"
										dir="ltr"
										type="number"
										min={1}
										aria-label={t("lbPassiveMaxFails")}
										value={(values.lb_passive_max_fails as number) || 1}
										onChange={(e) => set("lb_passive_max_fails", num(e.target.value))}
									/>
									<span className="mt-0.5 block text-[12px] leading-normal text-muted-foreground">{t("lbPassiveMaxFailsDesc")}</span>
								</div>
							</div>
							</>
						)}
					</div>
				</FramePanel>
			</Frame>

			{/* ---------- Geo routing ---------- */}
			<Frame className="w-full">
				<FrameHeader>
					<FrameTitle className="flex items-center gap-2">
						<IconWorld size={18} stroke={1.5} className="shrink-0 text-icon" />
						{t("geoRouting")}
					</FrameTitle>
					<FrameDescription className="lg:min-h-[60px]">{t("geoRoutingDesc")}</FrameDescription>
				</FrameHeader>
				<FramePanel>
					<div className="flex flex-col gap-3">
						<div className="flex flex-col items-stretch gap-2 rounded-xl border bg-muted p-3">
							<span className="flex items-start gap-2 text-[12.5px] leading-relaxed">
								<IconDatabase size={16} stroke={1.5} className="mt-0.5 shrink-0 text-icon" />
								<span className="min-w-0">
								{geoStatus?.loaded ? (
									<>
										{t("geoDbLoaded")}
										{geoStatus.updated_at != null && (
											<span className="text-muted-foreground">
												{" · "}
												{t("geoDbUpdated")}:{" "}
												{new Intl.DateTimeFormat(lang === "fa" ? "fa-IR" : "en-US", {
													dateStyle: "medium",
												}).format(new Date(geoStatus.updated_at * 1000))}
											</span>
										)}
										{geoStatus.attribution && (
											<span className="block break-all text-[11.5px] text-muted-foreground">{geoStatus.attribution}</span>
										)}
									</>
								) : (
									t("geoDbNotLoaded")
								)}
								</span>
							</span>
							<Button size="sm" className="max-md:min-h-9" disabled={geoBusy} onClick={() => void updateGeoDb()}>
								<IconRefresh size={15} className={geoBusy ? "animate-spin" : undefined} />
								{t("geoDbUpdate")}
							</Button>
						</div>
						{geoRules.length === 0 && (
							<p className="text-[13px] leading-relaxed text-muted-foreground">{t("geoEmpty")}</p>
						)}
						{geoRules.map((rule, i) => (
							<div key={i} className="flex flex-col gap-3 rounded-xl border bg-muted p-3">
								<CountryPicker
									selected={rule.countries}
									onChange={(countries) => patchRule(i, { countries })}
								/>
								<div className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-1.5 sm:flex">
									<Input
										className="col-span-2 w-full min-w-0 flex-1 sm:col-span-1 sm:w-auto"
										dir="ltr"
										placeholder={t("forwardHost")}
										aria-label={`${t("geoRouting")} ${t("forwardHost")} ${i + 1}`}
										value={rule.host}
										onChange={(e) => patchRule(i, { host: e.target.value })}
									/>
									<Input
										className="w-full min-w-0 sm:w-[60px] sm:shrink-0 [&_input]:[appearance:textfield] [&_input::-webkit-inner-spin-button]:appearance-none [&_input::-webkit-outer-spin-button]:appearance-none"
										dir="ltr"
										type="number"
										min={1}
										max={65535}
										placeholder={t("forwardPort")}
										aria-label={`${t("geoRouting")} ${t("forwardPort")} ${i + 1}`}
										value={rule.port || ""}
										onChange={(e) => patchRule(i, { port: num(e.target.value) })}
									/>
									<Button
										variant="ghost-danger"
										iconOnly
										className="shrink-0 max-md:min-h-9 max-md:min-w-9"
										aria-label={t("delete")}
										onClick={() => set("geo_rules", geoRules.filter((_, j) => j !== i))}
									>
										<IconTrash size={18} />
									</Button>
								</div>
							</div>
						))}
						<Button
							className="w-full border-dashed max-md:min-h-9"
							onClick={() => set("geo_rules", [...geoRules, { countries: [], host: "", port: 80 }])}
						>
							<IconPlus size={15} /> {t("geoAddRule")}
						</Button>
					</div>
				</FramePanel>
			</Frame>
		</div>
	);
}

export function ProxyHostsPage() {
	const { t } = useLocale();
	const toast = useToast();
	const [sslBusy, setSslBusy] = useState<number | null>(null);
	/** Live one-click SSL state per host id: queued/processing while
	    issuance runs, then the real done/failed outcome. */
	const [sslStates, setSslStates] = useState<
		Record<number, { status: string; detail?: string }>
	>({});
	const sslTimers = useRef(new Map<number, number>());
	const stopPoll = (hostId: number) => {
		const timer = sslTimers.current.get(hostId);
		if (timer !== undefined) {
			window.clearInterval(timer);
			sslTimers.current.delete(hostId);
		}
	};
	useEffect(
		() => () => {
			sslTimers.current.forEach((id) => window.clearInterval(id));
			sslTimers.current.clear();
		},
		[],
	);
	/** Poll the real host + request state. Success is declared only
	    when the certificate is actually attached and pending is
	    cleared — a "done" request alone proves nothing. One poll
	    per host, capped, cleaned up on unmount/finish. */
	const pollSsl = (
		hostId: number,
		certId: number,
		reload: () => void,
		attached: boolean,
		minRequestId: number,
	) => {
		if (sslTimers.current.has(hostId)) return;
		let attempts = 0;
		const finish = (status: string, detail?: string, toastKind?: "success" | "error", toastText?: string) => {
			stopPoll(hostId);
			setSslStates((p) => ({ ...p, [hostId]: { status, detail } }));
			if (toastKind && toastText) toast.push(toastKind, toastText);
			reload();
		};
		const timer = window.setInterval(() => {
			attempts += 1;
			void Promise.all([proxyRes.get(hostId), api.certAcmeStatus(certId)])
				.then(([host, res]) => {
					const req = res.request;
					const attachedReal =
						host.certificate_id === certId && !host.pending_certificate_id;
					if (host.pending_ssl_error) {
						finish(
							attachedReal ? "active" : "failed",
							host.pending_ssl_error,
							"error",
							`${t("requestSslFailed")}: ${host.pending_ssl_error}`,
						);
						return;
					}
					// Ignore a stale latest request from before this click,
					// unless the host itself shows the attach landed.
					if (req && req.id < minRequestId && !attachedReal) return;
					if (req?.status === "failed") {
						finish(
							attachedReal ? "active" : "failed",
							req.detail,
							"error",
							req.detail
								? `${t("requestSslFailed")}: ${req.detail}`
								: t("requestSslFailed"),
						);
					} else if (attachedReal && (req?.status === "done" || attached)) {
						finish("active", undefined, "success", t("requestSslSuccess"));
					} else if (req?.status === "done") {
						// Issued but not attached: never claim success.
						finish(
							"failed",
							req.detail,
							"error",
							req.detail
								? `${t("requestSslFailed")}: ${req.detail}`
								: t("requestSslFailed"),
						);
					} else if (attempts >= 100) {
						finish("failed", t("requestSslTimeout"), "error", t("requestSslTimeout"));
					} else {
						setSslStates((p) => ({
							...p,
							[hostId]: {
								status: attached ? "renewing" : (req?.status ?? "queued"),
								detail: req?.detail,
							},
						}));
					}
				})
				.catch(() => {
					if (attempts >= 100) {
						finish("failed", t("requestSslTimeout"), "error", t("requestSslTimeout"));
					}
				});
		}, 3000);
		sslTimers.current.set(hostId, timer);
	};
	// After a page reload, resume polling hosts whose one-click SSL
	// is still pending, from the real stored state.
	useEffect(() => {
		let cancelled = false;
		proxyRes
			.list()
			.then((hosts) => {
				if (cancelled) return;
				for (const host of hosts) {
					if (host.pending_certificate_id) {
						setSslStates((p) => ({
							...p,
							[host.id]: {
								status:
									host.certificate_id === host.pending_certificate_id
										? "renewing"
										: "queued",
							},
						}));
						pollSsl(
							host.id,
							host.pending_certificate_id,
							() => {},
							host.certificate_id === host.pending_certificate_id,
							0,
						);
					} else if (host.pending_ssl_error) {
						setSslStates((p) => ({
							...p,
							[host.id]: { status: "failed", detail: host.pending_ssl_error ?? undefined },
						}));
					}
				}
			})
			.catch(() => {});
		return () => {
			cancelled = true;
		};
		// eslint-disable-next-line react-hooks/exhaustive-deps
	}, []);
	const requestSsl = async (row: ProxyHost, reload: () => void) => {
		if (sslBusy !== null) return;
		setSslBusy(row.id);
		try {
			const res = await api.requestHostSsl(row.id, true);
			if (res.renewal_warning) {
				toast.push("error", `${t("requestSslRenewalWarning")}: ${res.renewal_warning}`);
			}
			if (res.status === "active") {
				setSslStates((p) => ({ ...p, [row.id]: { status: "active" } }));
				if (!res.renewal_warning) toast.push("success", t("requestSslActive"));
			} else {
				setSslStates((p) => ({
					...p,
					[row.id]: {
						status: res.attached ? "renewing" : (res.request?.status ?? "queued"),
					},
				}));
				toast.push(
					"success",
					t(res.attached ? "requestSslRenewing" : "requestSslPending"),
				);
				pollSsl(
					row.id,
					res.certificate_id,
					reload,
					res.attached,
					res.request?.id ?? 0,
				);
			}
			reload();
		} catch (e) {
			const message = e instanceof Error && e.message ? e.message : "";
			setSslStates((p) => ({
				...p,
				[row.id]: { status: "failed", detail: message },
			}));
			toast.push(
				"error",
				message ? `${t("requestSslFailed")}: ${message}` : t("requestSslFailed"),
			);
		} finally {
			setSslBusy(null);
		}
	};
	const { certs, lists } = useSelectOptions();
	const res = useMemo(() => {
		const base = coerce(proxyRes, ["certificate_id", "access_list_id", "forward_port", "upstream_client_cert_id", "client_cert_ca_id", "upstream_ca_cert_id"]);
		const strip = (b: Partial<ProxyHost>) => {
			const out = { ...(b as Record<string, unknown>) };
			delete out.__lb_geo;
			delete out.__request_ssl;
			if (Array.isArray(out.upstreams))
				out.upstreams = (out.upstreams as ProxyUpstream[]).map((u) => ({
					host: u.host.trim(),
					port: Number(u.port),
					weight: Number(u.weight),
					drain: Boolean(u.drain),
				}));
			if (Array.isArray(out.geo_rules))
				out.geo_rules = (out.geo_rules as GeoRule[]).map((r) => ({
					countries: [...r.countries],
					host: r.host.trim(),
					port: Number(r.port),
				}));
			if (out.health_check && typeof out.health_check === "object") {
				const h = out.health_check as HealthCheck;
				out.health_check = {
					enabled: Boolean(h.enabled),
					path: h.path,
					interval_seconds: Number(h.interval_seconds),
					expected_status: Number(h.expected_status),
					timeout_seconds: Number(h.timeout_seconds ?? 3),
					healthy_threshold: Number(h.healthy_threshold ?? 1),
					unhealthy_threshold: Number(h.unhealthy_threshold ?? 2),
					port: Number(h.port ?? 0),
					expected_body: h.expected_body ?? "",
					verify_tls: h.verify_tls !== false,
				};
			}
			return out as Partial<ProxyHost>;
		};
		const withSsl = async (host: ProxyHost, want: unknown, cert: unknown) => {
			if (want && !cert && host?.id) {
				try {
					await api.requestHostSsl(host.id, true);
					toast.push("success", t("requestSslPending"));
				} catch (e) {
					toast.push("error", e instanceof Error && e.message ? `${t("requestSslFailed")}: ${e.message}` : t("requestSslFailed"));
				}
			}
			return host;
		};
		return {
			...base,
			create: async (b: Partial<ProxyHost>) => withSsl(await base.create(strip(b)), (b as Record<string, unknown>).__request_ssl, b.certificate_id),
			update: async (id: number, b: Partial<ProxyHost>) => withSsl(await base.update(id, strip(b)), (b as Record<string, unknown>).__request_ssl, b.certificate_id),
		};
	}, [certs, lists]);
	const fields: FieldDef[] = [
		{ key: "domain_names", label: "domains", type: "domains", required: true },
		{ key: "forward_scheme", label: "scheme", type: "select", options: schemeOptions, row: "forward", width: 144 },
		{ key: "forward_host", label: "forwardHost", type: "text", required: true, row: "forward" },
		{ key: "forward_port", label: "forwardPort", type: "number", required: true, validate: "port", row: "forward", width: 120 },
		{
			key: "certificate_id",
			label: "certificate",
			type: "select",
			options: [{ value: "", label: t("none") }, ...certs.map((c) => ({ value: String(c.id), label: c.domain_names[0] ?? `#${c.id}` }))],
		},
		{ key: "__request_ssl", label: "requestSsl", type: "checkbox", help: "requestSslDesc", half: true },
		{ key: "ssl_forced", label: "forceSsl", type: "checkbox", help: "forceSslDesc", half: true },
		{ key: "http2_support", label: "http2", type: "checkbox", help: "http2Desc", half: true },
		{ key: "hsts_enabled", label: "hsts", type: "checkbox", help: "hstsDesc", half: true },
		{ key: "hsts_subdomains", label: "hstsSubdomains", type: "checkbox", help: "hstsSubdomainsDesc", half: true },
		{ key: "block_exploits", label: "blockExploits", type: "checkbox", help: "blockExploitsDesc", half: true },
		{ key: "websocket_support", label: "websocket", type: "checkbox", help: "websocketDesc", half: true },
		{ key: "error_pages", label: "errorPages", type: "checkbox", help: "errorPagesDesc", half: true },
		{ key: "bot_protection", label: "hostBotProtection", type: "checkbox", help: "hostBotProtectionDesc", half: true },
		{ key: "compression_enabled", label: "compression", type: "checkbox", help: "compressionDesc", half: true },
		{ key: "cache_headers_enabled", label: "cacheHeaders", type: "checkbox", help: "cacheHeadersDesc", half: true },
		{ key: "http_cache_enabled", label: "httpCache", type: "checkbox", help: "httpCacheDesc", half: true },
		{ key: "http_cache_ttl_secs", label: "httpCacheTtl", type: "number", help: "httpCacheTtlDesc", half: true },
		{ key: "http_cache_negative_enabled", label: "httpCacheNegative", type: "checkbox", help: "httpCacheNegativeDesc", half: true },
		{ key: "http_cache_negative_ttl_secs", label: "httpCacheNegativeTtl", type: "number", help: "httpCacheNegativeTtlDesc", half: true },
		{ key: "http_cache_max_mb", label: "httpCacheMaxMb", type: "number", help: "httpCacheMaxMbDesc", half: true },
		{ key: "http_cache_max_entries", label: "httpCacheMaxEntries", type: "number", help: "httpCacheMaxEntriesDesc", half: true },
		{
			key: "http_cache_admission",
			label: "httpCacheAdmission",
			type: "select",
			help: "httpCacheAdmissionDesc",
			half: true,
			options: [
				{ value: "always", label: t("httpCacheAdmissionAlways") },
				{ value: "min_uses_2", label: t("httpCacheAdmission2") },
				{ value: "min_uses_3", label: t("httpCacheAdmission3") },
			],
		},
		{ key: "http_cache_strip_query_params", label: "httpCacheStripParams", type: "text", help: "httpCacheStripParamsDesc", half: true, ltr: true },
		{ key: "http_cache_background_revalidate", label: "httpCacheBgRevalidate", type: "checkbox", help: "httpCacheBgRevalidateDesc", half: true },
		{ key: "http_cache_swr_secs", label: "httpCacheSwr", type: "number", help: "httpCacheSwrDesc", half: true },
		{ key: "upstream_http2", label: "upstreamHttp2", type: "checkbox", help: "upstreamHttp2Desc", half: true },
		{ key: "upstream_grpc", label: "upstreamGrpc", type: "checkbox", help: "upstreamGrpcDesc", half: true },
		{ key: "upstream_connect_timeout_secs", label: "upstreamConnectTimeout", type: "number", help: "upstreamConnectTimeoutDesc", half: true },
		{ key: "upstream_read_timeout_secs", label: "upstreamReadTimeout", type: "number", help: "upstreamReadTimeoutDesc", half: true },
		{ key: "upstream_idle_timeout_secs", label: "upstreamIdleTimeout", type: "number", help: "upstreamIdleTimeoutDesc", half: true },
		{ key: "upstream_tcp_keepalive_secs", label: "upstreamTcpKeepalive", type: "number", help: "upstreamTcpKeepaliveDesc", half: true },
		{ key: "upstream_pool_size", label: "upstreamPoolSize", type: "number", help: "upstreamPoolSizeDesc", half: true },
		{ key: "upstream_mtls_enabled", label: "upstreamMtls", type: "checkbox", help: "upstreamMtlsDesc", half: true },
		{
			key: "upstream_client_cert_id",
			label: "upstreamClientCert",
			type: "select",
			half: true,
			options: [{ value: "", label: t("none") }, ...certs.map((c) => ({ value: String(c.id), label: c.domain_names[0] ?? `#${c.id}` }))],
		},
		{ key: "client_cert_verify_enabled", label: "clientCertVerify", type: "checkbox", help: "clientCertVerifyDesc", half: true },
		{
			key: "client_cert_ca_id",
			label: "clientCertCa",
			type: "select",
			half: true,
			options: [{ value: "", label: t("none") }, ...certs.map((c) => ({ value: String(c.id), label: c.domain_names[0] ?? `#${c.id}` }))],
		},
		{ key: "max_request_body_bytes", label: "maxRequestBody", type: "number", help: "maxRequestBodyDesc", half: true },
		{ key: "max_request_header_bytes", label: "maxRequestHeader", type: "number", help: "maxRequestHeaderDesc", half: true },
		{ key: "exploit_block_strict", label: "exploitBlockStrict", type: "checkbox", help: "exploitBlockStrictDesc", half: true },
		{ key: "branding_enabled", label: "branding", type: "checkbox", help: "brandingDesc", half: true },
		{ key: "branding_title_from", label: "brandingTitleFrom", type: "text", half: true },
		{ key: "branding_title_to", label: "brandingTitleTo", type: "text", half: true },
		{ key: "enabled", label: "enabled", type: "checkbox", help: "enabledDesc", half: true },
		{
			key: "access_list_id",
			label: "accessList",
			type: "select",
			options: [{ value: "", label: t("none") }, ...lists.map((l) => ({ value: String(l.id), label: l.name }))],
		},
		{
			key: "__lb_geo",
			label: "loadBalancing",
			type: "custom",
			render: ({ values, set }) => <LbGeoSection values={values} set={set} />,
			validateValues: (values) => {
				const validPort = (p: unknown) => Number.isInteger(Number(p)) && Number(p) >= 1 && Number(p) <= 65535;
				for (const u of asUpstreams(values.upstreams))
					if (!u.host?.trim() || !validPort(u.port) || !(Number(u.weight) >= 1)) return t("lbValidation");
				const health = values.health_check as HealthCheck | undefined;
				if (
					health?.enabled &&
					(!health.path?.startsWith("/") ||
						!(Number(health.interval_seconds) >= 1) ||
						Number(health.expected_status) < 100 ||
						Number(health.expected_status) > 599)
				)
					return t("healthValidation");
				for (const r of asGeoRules(values.geo_rules))
					if (!r.countries?.length || !r.host?.trim() || !validPort(r.port)) return t("geoValidation");
				return undefined;
			},
		},
		{ key: "grpc_web_enabled", label: "grpcWebEnabled", type: "checkbox", half: true },
		{ key: "compression_zstd_enabled", label: "compressionZstdEnabled", type: "checkbox", half: true },
		{ key: "tls_min_version", label: "tlsMinVersion", type: "select", half: true, options: [{ value: "", label: t("none") }, { value: "1.2", label: "TLS 1.2" }, { value: "1.3", label: "TLS 1.3" }] },
		{ key: "tls_max_version", label: "tlsMaxVersion", type: "select", half: true, options: [{ value: "", label: t("none") }, { value: "1.2", label: "TLS 1.2" }, { value: "1.3", label: "TLS 1.3" }] },
		{ key: "tls_ciphers", label: "tlsCiphers", type: "text", half: true, ltr: true },
		{ key: "tls_curves", label: "tlsCurves", type: "text", half: true, ltr: true },
		{ key: "ocsp_stapling_enabled", label: "ocspStaplingEnabled", type: "checkbox", half: true },
		{ key: "upstream_alpn_mode", label: "upstreamAlpnMode", type: "select", half: true, options: [{ value: "", label: t("none") }, { value: "h1", label: "h1" }, { value: "h2", label: "h2" }, { value: "h2h1", label: "h2h1" }] },
		{ key: "upstream_sni_override", label: "upstreamSniOverride", type: "text", half: true, ltr: true },
		{ key: "upstream_tls_verify_enabled", label: "upstreamTlsVerifyEnabled", type: "checkbox", half: true },
		{ key: "upstream_verify_hostname", label: "upstreamVerifyHostname", type: "checkbox", half: true },
		{ key: "upstream_alternative_cn", label: "upstreamAlternativeCn", type: "text", half: true, ltr: true },
		{ key: "upstream_curves", label: "upstreamCurves", type: "text", half: true, ltr: true },
		{ key: "upstream_second_keyshare", label: "upstreamSecondKeyshare", type: "checkbox", half: true },
		{ key: "proxy_protocol_outbound_enabled", label: "proxyProtocolOutboundEnabled", type: "checkbox", half: true },
		{ key: "proxy_protocol_outbound_version", label: "proxyProtocolOutboundVersion", type: "number", half: true },
		{ key: "request_id_enabled", label: "requestIdEnabled", type: "checkbox", half: true },
		{ key: "timing_headers_enabled", label: "timingHeadersEnabled", type: "checkbox", half: true },
		{ key: "custom_request_headers", label: "customRequestHeaders", type: "textarea", ltr: true },
		{ key: "custom_response_headers", label: "customResponseHeaders", type: "textarea", ltr: true },
		{ key: "host_override", label: "hostOverride", type: "text", half: true, ltr: true },
		{ key: "rewrite_from", label: "rewriteFrom", type: "text", half: true, ltr: true },
		{ key: "rewrite_to", label: "rewriteTo", type: "text", half: true, ltr: true },
		{ key: "strip_prefix", label: "stripPrefix", type: "text", half: true, ltr: true },
		{ key: "redirect_rules", label: "redirectRules", type: "textarea", ltr: true },
		{ key: "cors_enabled", label: "corsEnabled", type: "checkbox", half: true },
		{ key: "cors_allow_origins", label: "corsAllowOrigins", type: "text", half: true, ltr: true },
		{ key: "cors_allow_methods", label: "corsAllowMethods", type: "text", half: true, ltr: true },
		{ key: "cors_allow_headers", label: "corsAllowHeaders", type: "text", half: true, ltr: true },
		{ key: "cors_expose_headers", label: "corsExposeHeaders", type: "text", half: true, ltr: true },
		{ key: "cors_allow_credentials", label: "corsAllowCredentials", type: "checkbox", half: true },
		{ key: "cors_max_age_secs", label: "corsMaxAgeSecs", type: "number", half: true },
		{ key: "forward_auth_url", label: "forwardAuthUrl", type: "text", half: true, ltr: true },
		{ key: "forward_auth_headers", label: "forwardAuthHeaders", type: "text", half: true, ltr: true },
		{ key: "forward_auth_timeout_secs", label: "forwardAuthTimeoutSecs", type: "number", half: true },
		{ key: "geo_block_countries", label: "geoBlockCountries", type: "text", half: true, ltr: true },
		{ key: "geo_allow_countries", label: "geoAllowCountries", type: "text", half: true, ltr: true },
		{ key: "waf_rules", label: "wafRules", type: "textarea", ltr: true },
		{ key: "upstream_write_timeout_secs", label: "upstreamWriteTimeoutSecs", type: "number", half: true },
		{ key: "upstream_total_connect_timeout_secs", label: "upstreamTotalConnectTimeoutSecs", type: "number", half: true },
		{ key: "upstream_bind_to", label: "upstreamBindTo", type: "text", half: true, ltr: true },
		{ key: "upstream_dscp", label: "upstreamDscp", type: "number", half: true },
		{ key: "upstream_tcp_fast_open", label: "upstreamTcpFastOpen", type: "checkbox", half: true },
		{ key: "upstream_tcp_recv_buf", label: "upstreamTcpRecvBuf", type: "number", half: true },
		{ key: "upstream_h2_stream_window", label: "upstreamH2StreamWindow", type: "number", half: true },
		{ key: "upstream_h2_connection_window", label: "upstreamH2ConnectionWindow", type: "number", half: true },
		{ key: "upstream_h2_ping_interval_secs", label: "upstreamH2PingIntervalSecs", type: "number", half: true },
		{ key: "upstream_extra_proxy_headers", label: "upstreamExtraProxyHeaders", type: "textarea", ltr: true },
		{ key: "upstream_connect_proxy_host", label: "upstreamConnectProxyHost", type: "text", half: true, ltr: true },
		{ key: "upstream_connect_proxy_port", label: "upstreamConnectProxyPort", type: "number", half: true },
		{ key: "websocket_ping_interval_secs", label: "websocketPingIntervalSecs", type: "number", half: true },
		{ key: "websocket_timeout_secs", label: "websocketTimeoutSecs", type: "number", half: true },
		{ key: "service_discovery_enabled", label: "serviceDiscoveryEnabled", type: "checkbox", half: true },
		{ key: "service_discovery_name", label: "serviceDiscoveryName", type: "text", half: true, ltr: true },
		{ key: "service_discovery_interval_secs", label: "serviceDiscoveryIntervalSecs", type: "number", half: true },
		{ key: "lb_hash_key_source", label: "lbHashKeySource", type: "select", half: true, options: [{ value: "", label: "ip" }, { value: "header", label: "header" }, { value: "cookie", label: "cookie" }, { value: "query", label: "query" }] },
		{ key: "lb_hash_key_name", label: "lbHashKeyName", type: "text", half: true, ltr: true },
		{ key: "circuit_breaker_enabled", label: "circuitBreakerEnabled", type: "checkbox", half: true },
		{ key: "circuit_breaker_threshold", label: "circuitBreakerThreshold", type: "number", half: true },
		{ key: "circuit_breaker_cooldown_secs", label: "circuitBreakerCooldownSecs", type: "number", half: true },
		{ key: "max_inflight_requests", label: "maxInflightRequests", type: "number", half: true },
		{ key: "hsts_max_age_secs", label: "hstsMaxAgeSecs", type: "number", half: true },
		{ key: "hsts_preload", label: "hstsPreload", type: "checkbox", half: true },
		{ key: "security_headers_enabled", label: "securityHeadersEnabled", type: "checkbox", half: true },
		{ key: "security_headers", label: "securityHeaders", type: "textarea", ltr: true },
		{ key: "tls_passthrough_enabled", label: "tlsPassthroughEnabled", type: "checkbox", half: true },
		{ key: "tls_passthrough_host", label: "tlsPassthroughHost", type: "text", half: true, ltr: true },
		{ key: "tls_passthrough_port", label: "tlsPassthroughPort", type: "number", half: true },
		{ key: "happy_eyeballs_enabled", label: "happyEyeballsEnabled", type: "checkbox", half: true },
		{ key: "dns_cache_ttl_secs", label: "dnsCacheTtlSecs", type: "number", half: true },
		{ key: "mirror_enabled", label: "mirrorEnabled", type: "checkbox", half: true },
		{ key: "mirror_host", label: "mirrorHost", type: "text", half: true, ltr: true },
		{ key: "mirror_port", label: "mirrorPort", type: "number", half: true },
		{ key: "mirror_percent", label: "mirrorPercent", type: "number", half: true },
		{ key: "mirror_methods", label: "mirrorMethods", type: "text", half: true, ltr: true },
		{ key: "upstream_ca_cert_id", label: "certificate", type: "select", half: true, options: [{ value: "", label: t("none") }, ...certs.map((c) => ({ value: String(c.id), label: c.domain_names[0] ?? `#${c.id}` }))] },
		{ key: "locations", label: "locations", type: "locations" },
		{ key: "advanced_config", label: "advancedConfig", type: "textarea" },
	];
	const columns: Column<ProxyHost>[] = [
		{ label: "domains", render: (r) => <DomainLinks domains={r.domain_names} /> },
		{
			label: "destination",
			render: (r) => (
				<span className="inline-flex flex-wrap items-center gap-2">
					<span dir="ltr" className="break-all">{`${r.forward_scheme}://${r.forward_host}:${r.forward_port}`}</span>
					{(r.upstreams?.length ?? 0) > 1 && (
						<span
							dir="ltr"
							className="inline-flex items-center gap-1 rounded-full bg-icon-tile px-2 py-0.5 text-[11px] font-semibold text-icon-active"
						>
							<IconScale size={12} stroke={1.5} />
							LB ×{r.upstreams!.length}
						</span>
					)}
					{(r.geo_rules?.length ?? 0) > 0 && (
						<span className="inline-flex items-center gap-1 text-[11.5px] font-medium text-muted-foreground">
							<IconWorld size={14} stroke={1.5} className="text-icon" />
							{r.geo_rules!.length}
						</span>
					)}
				</span>
			),
		},
		{
			label: "ssl",
			render: (r) => {
				const state = sslStates[r.id];
				if (state?.status === "active") {
					return <Badge on={r.ssl_forced} labelOn={t("forceSsl")} labelOff={t("ssl")} />;
				}
				if (state && state.status !== "active") {
					return (
						<span
							className="text-[11.5px] font-medium text-muted-foreground"
							title={state.detail || undefined}
						>
							{state.status === "failed"
								? t("requestSslFailed")
								: state.status === "renewing"
									? t("requestSslRenewing")
									: t("requestSslIssuing")}
						</span>
					);
				}
				if (r.pending_ssl_error) {
					return (
						<span
							className="text-[11.5px] font-medium text-muted-foreground"
							title={r.pending_ssl_error}
						>
							{t("requestSslFailed")}
						</span>
					);
				}
				if (r.pending_certificate_id) {
					return (
						<span className="text-[11.5px] font-medium text-muted-foreground">
							{t("requestSslIssuing")}
						</span>
					);
				}
				return r.certificate_id ? (
					<Badge on={r.ssl_forced} labelOn={t("forceSsl")} labelOff={t("ssl")} />
				) : (
					<span className="text-muted-foreground">{t("none")}</span>
				);
			},
		},
		{ label: "status", render: (r) => <Badge on={Boolean(r.enabled)} labelOn={t("enabled")} labelOff={t("disabled")} /> },
		{
			label: "online",
			render: (r) =>
				r.online === undefined ? (
					<span className="text-muted-foreground">—</span>
				) : (
					<Badge on={r.online} labelOn={t("online")} labelOff={t("offline")} />
				),
		},
	];
	return (
		<CrudPage<ProxyHost>
			title="proxyHosts"
			icon={<IconRoute size={20} />}
			description="descProxyHosts"
			resource={res}
			columns={columns}
			fields={fields}
			searchText={(r) =>
				`${r.domain_names.join(" ")} ${r.forward_host} ${(r.upstreams ?? []).map((u) => u.host).join(" ")} ${(r.geo_rules ?? []).flatMap((g) => g.countries).join(" ")}`
			}
			extraActions={(row, reload) => (
				<Button
					variant="ghost"
					iconOnly
					className="max-md:min-h-9 max-md:min-w-9"
					title={t("requestSsl")}
					disabled={sslBusy !== null}
					onClick={() => void requestSsl(row, reload)}
				>
					<CfIcon name="product-ssl" size={18} />
				</Button>
			)}
			defaults={{
				domain_names: [],
				forward_scheme: "http",
				forward_host: "",
				forward_port: 80,
				certificate_id: null,
				__request_ssl: true,
				ssl_forced: false,
				http2_support: false,
				hsts_enabled: false,
				hsts_subdomains: false,
				block_exploits: true,
				websocket_support: false,
				error_pages: true,
				bot_protection: false,
				compression_enabled: true,
				cache_headers_enabled: true,
				http_cache_enabled: false,
				http_cache_ttl_secs: 300,
				http_cache_negative_enabled: false,
				http_cache_negative_ttl_secs: 60,
				http_cache_max_mb: 0,
				http_cache_max_entries: 0,
				http_cache_admission: "always",
				http_cache_strip_query_params: "",
				http_cache_background_revalidate: false,
				http_cache_swr_secs: 60,
				upstream_http2: false,
				upstream_grpc: false,
				upstream_connect_timeout_secs: 0,
				upstream_read_timeout_secs: 0,
				upstream_idle_timeout_secs: 0,
				upstream_tcp_keepalive_secs: 0,
				upstream_pool_size: 0,
				upstream_mtls_enabled: false,
				upstream_client_cert_id: null,
				client_cert_verify_enabled: false,
				client_cert_ca_id: null,
				max_request_body_bytes: 0,
				max_request_header_bytes: 0,
				exploit_block_strict: false,
				branding_enabled: false,
				branding_title_from: "",
				branding_title_to: "",
				access_list_id: null,
				grpc_web_enabled: false,
				compression_zstd_enabled: false,
				tls_min_version: "",
				tls_max_version: "",
				tls_ciphers: "",
				tls_curves: "",
				ocsp_stapling_enabled: false,
				upstream_alpn_mode: "",
				upstream_sni_override: "",
				upstream_tls_verify_enabled: true,
				upstream_verify_hostname: true,
				upstream_alternative_cn: "",
				upstream_curves: "",
				upstream_second_keyshare: false,
				proxy_protocol_outbound_enabled: false,
				proxy_protocol_outbound_version: 0,
				request_id_enabled: false,
				timing_headers_enabled: false,
				custom_request_headers: "",
				custom_response_headers: "",
				host_override: "",
				rewrite_from: "",
				rewrite_to: "",
				strip_prefix: "",
				redirect_rules: "",
				cors_enabled: false,
				cors_allow_origins: "",
				cors_allow_methods: "",
				cors_allow_headers: "",
				cors_expose_headers: "",
				cors_allow_credentials: false,
				cors_max_age_secs: 0,
				forward_auth_url: "",
				forward_auth_headers: "",
				forward_auth_timeout_secs: 0,
				geo_block_countries: "",
				geo_allow_countries: "",
				waf_rules: "",
				upstream_write_timeout_secs: 0,
				upstream_total_connect_timeout_secs: 0,
				upstream_bind_to: "",
				upstream_dscp: 0,
				upstream_tcp_fast_open: false,
				upstream_tcp_recv_buf: 0,
				upstream_h2_stream_window: 0,
				upstream_h2_connection_window: 0,
				upstream_h2_ping_interval_secs: 0,
				upstream_extra_proxy_headers: "",
				upstream_connect_proxy_host: "",
				upstream_connect_proxy_port: 0,
				websocket_ping_interval_secs: 0,
				websocket_timeout_secs: 0,
				service_discovery_enabled: false,
				service_discovery_name: "",
				service_discovery_interval_secs: 0,
				lb_hash_key_source: "",
				lb_hash_key_name: "",
				circuit_breaker_enabled: false,
				circuit_breaker_threshold: 0,
				circuit_breaker_cooldown_secs: 0,
				max_inflight_requests: 0,
				hsts_max_age_secs: 0,
				hsts_preload: false,
				security_headers_enabled: false,
				security_headers: "",
				tls_passthrough_enabled: false,
				tls_passthrough_host: "",
				tls_passthrough_port: 0,
				happy_eyeballs_enabled: false,
				dns_cache_ttl_secs: 0,
				mirror_enabled: false,
				mirror_host: "",
				mirror_port: 0,
				mirror_percent: 0,
				mirror_methods: "",
				upstream_ca_cert_id: null,
				locations: [],
				advanced_config: "",
				enabled: true,
			}}
		/>
	);
}

export function RedirectionHostsPage() {
	const { t } = useLocale();
	const { certs } = useSelectOptions();
	const res = useMemo(() => coerce(redirectRes, ["certificate_id", "status_code"]), [certs]);
	const fields: FieldDef[] = [
		{ key: "domain_names", label: "domains", type: "domains", required: true },
		{ key: "forward_scheme", label: "scheme", type: "select", options: schemeOptions, row: "forward", width: 160 },
		{
			key: "status_code",
			label: "httpCode",
			type: "select",
			options: [301, 302, 307, 308].map((c) => ({ value: String(c), label: String(c) })),
			row: "forward",
			width: 120,
		},
		{ key: "forward_domain", label: "forwardDomain", type: "text", required: true },
		{
			key: "certificate_id",
			label: "certificate",
			type: "select",
			options: [{ value: "", label: t("none") }, ...certs.map((c) => ({ value: String(c.id), label: c.domain_names[0] ?? `#${c.id}` }))],
		},
		{ key: "preserve_path", label: "preservePath", type: "checkbox", help: "preservePathDesc", half: true },
		{ key: "ssl_forced", label: "forceSsl", type: "checkbox", help: "forceSslDesc", half: true },
		{ key: "http2_support", label: "http2", type: "checkbox", help: "http2Desc", half: true },
		{ key: "hsts_enabled", label: "hsts", type: "checkbox", help: "hstsDesc", half: true },
		{ key: "block_exploits", label: "blockExploits", type: "checkbox", help: "blockExploitsDesc", half: true },
		{ key: "enabled", label: "enabled", type: "checkbox", help: "enabledDesc", half: true },
	];
	const columns: Column<RedirectionHost>[] = [
		{ label: "domains", render: (r) => <DomainLinks domains={r.domain_names} /> },
		{ label: "destination", render: (r) => <span dir="ltr">{`${r.forward_scheme}://${r.forward_domain}`}</span> },
		{ label: "httpCode", render: (r) => r.status_code },
		{ label: "status", render: (r) => <Badge on={r.enabled} labelOn={t("enabled")} labelOff={t("disabled")} /> },
	];
	return (
		<CrudPage<RedirectionHost>
			title="redirectionHosts"
			icon={<IconArrowsExchange size={20} />}
			description="descRedirectionHosts"
			resource={res}
			columns={columns}
			fields={fields}
			searchText={(r) => `${r.domain_names.join(" ")} ${r.forward_domain}`}
			defaults={{
				domain_names: [],
				forward_scheme: "https",
				forward_domain: "",
				preserve_path: true,
				status_code: 302,
				certificate_id: null,
				ssl_forced: false,
				http2_support: false,
				hsts_enabled: false,
				block_exploits: true,
				enabled: true,
			}}
		/>
	);
}

export function DeadHostsPage() {
	const { t } = useLocale();
	const { certs } = useSelectOptions();
	const res = useMemo(() => coerce(deadRes, ["certificate_id"]), [certs]);
	const fields: FieldDef[] = [
		{ key: "domain_names", label: "domains", type: "domains", required: true },
		{
			key: "certificate_id",
			label: "certificate",
			type: "select",
			options: [{ value: "", label: t("none") }, ...certs.map((c) => ({ value: String(c.id), label: c.domain_names[0] ?? `#${c.id}` }))],
		},
		{ key: "ssl_forced", label: "forceSsl", type: "checkbox", help: "forceSslDesc", half: true },
		{ key: "http2_support", label: "http2", type: "checkbox", help: "http2Desc", half: true },
		{ key: "hsts_enabled", label: "hsts", type: "checkbox", help: "hstsDesc", half: true },
		{ key: "enabled", label: "enabled", type: "checkbox", help: "enabledDesc", half: true },
	];
	const columns: Column<DeadHost>[] = [
		{ label: "domains", render: (r) => <DomainLinks domains={r.domain_names} /> },
		{
			label: "ssl",
			render: (r) => <span className="text-muted-foreground">{r.certificate_id ? t("ssl") : t("none")}</span>,
		},
		{ label: "status", render: (r) => <Badge on={r.enabled} labelOn={t("enabled")} labelOff={t("disabled")} /> },
	];
	return (
		<CrudPage<DeadHost>
			title="deadHosts"
			icon={<IconFileText size={20} />}
			description="descDeadHosts"
			resource={res}
			columns={columns}
			fields={fields}
			searchText={(r) => r.domain_names.join(" ")}
			defaults={{ domain_names: [], certificate_id: null, ssl_forced: false, http2_support: false, hsts_enabled: false, enabled: true }}
		/>
	);
}

export function StreamsPage() {
	const { t } = useLocale();
	const { certs } = useSelectOptions();
	const res = useMemo(() => coerce(streamRes, ["certificate_id", "incoming_port", "forward_port"]), [certs]);
	const fields: FieldDef[] = [
		{ key: "incoming_port", label: "incomingPort", type: "number", required: true, validate: "port", half: true },
		{ key: "forward_host", label: "forwardHost", type: "text", required: true, row: "forward" },
		{ key: "forward_port", label: "forwardPort", type: "number", required: true, validate: "port", row: "forward", width: 120 },
		{
			key: "protocol",
			label: "protocol",
			type: "select",
			options: [
				{ value: "tcp", label: "TCP" },
				{ value: "udp", label: "UDP" },
			],
			half: true,
		},
		{
			key: "certificate_id",
			label: "certificate",
			type: "select",
			options: [{ value: "", label: t("none") }, ...certs.map((c) => ({ value: String(c.id), label: c.domain_names[0] ?? `#${c.id}` }))],
		},
		{ key: "ssl_enabled", label: "ssl", type: "checkbox", half: true },
		{ key: "upstream_tls_enabled", label: "streamUpstreamTls", type: "checkbox", half: true },
		{ key: "upstream_sni", label: "upstreamSni", type: "text", half: true, ltr: true },
		{ key: "proxy_protocol_inbound_enabled", label: "streamProxyIn", type: "checkbox", half: true },
		{ key: "proxy_protocol_outbound_enabled", label: "streamProxyOut", type: "checkbox", half: true },
		{ key: "reuseport_enabled", label: "reuseport", type: "checkbox", half: true },
		{ key: "tcp_fastopen_enabled", label: "tcpFastopen", type: "checkbox", half: true },
		{ key: "dscp", label: "dscp", type: "number", half: true },
		{ key: "enabled", label: "enabled", type: "checkbox", help: "enabledDesc", half: true },
	];
	const columns: Column<Stream>[] = [
		{ label: "incomingPort", render: (r) => r.incoming_port },
		{ label: "destination", render: (r) => <span dir="ltr" className="break-all">{`${r.forward_host}:${r.forward_port}`}</span> },
		{ label: "protocol", render: (r) => (r.protocol ? r.protocol.toUpperCase() : "TCP") },
		{ label: "status", render: (r) => <Badge on={r.enabled} labelOn={t("enabled")} labelOff={t("disabled")} /> },
	];
	return (
		<CrudPage<Stream>
			title="streams"
			icon={<CfIcon name="transmission-lte" size={20} />}
			description="descStreams"
			resource={res}
			columns={columns}
			fields={fields}
			searchText={(r) => `${r.incoming_port} ${r.forward_host}`}
			defaults={{
				incoming_port: 0,
				protocol: "tcp",
				forward_host: "",
				forward_port: 0,
				certificate_id: null,
				ssl_enabled: false,
				upstream_tls_enabled: false,
				upstream_sni: "",
				proxy_protocol_inbound_enabled: false,
				proxy_protocol_outbound_enabled: false,
				reuseport_enabled: false,
				tcp_fastopen_enabled: false,
				dscp: 0,
				enabled: true,
			}}
		/>
	);
}
