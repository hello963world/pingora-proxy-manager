import {
	IconDatabase,
	IconEdit,
	IconPlus,
	IconRefresh,
	IconRoute,
	IconWorld,
} from "@tabler/icons-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Frame, FrameDescription, FrameHeader, FramePanel, FrameTitle } from "@/components/ui/frame";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, resource, type GeoIpStatus } from "../api/client";
import type { ProxyHost } from "../api/types";
import { Button } from "../components/primitives";
import { EmptyState, ErrorState, PageHeader, Spinner } from "../components/ui";
import { localeMeta, useLocale } from "../context/LocaleContext";
import { useToast } from "../context/ToastContext";

const proxyRes = resource<ProxyHost>("proxy-hosts");

function SummaryCard({ label, value, icon }: { label: string; value: number; icon: React.ReactNode }) {
	return (
		<Frame>
			<FramePanel className="flex items-center gap-[12px]">
				<span className="flex size-10 shrink-0 items-center justify-center rounded-[9px] bg-icon-tile text-icon">
					{icon}
				</span>
				<span className="min-w-0">
					<span className="block text-[12px] text-muted-foreground">{label}</span>
					<span className="block text-[22px] font-semibold leading-tight tabular-nums" dir="ltr">
						{value}
					</span>
				</span>
			</FramePanel>
		</Frame>
	);
}

/**
 * GeoDNS overview. Country routing itself is configured per proxy host
 * (geo_rules in the host form); this page makes the whole setup visible
 * in one place: database state, coverage summary, every host's rules,
 * and a deep link into the exact host editor for adding a rule.
 */
export function GeodnsPage() {
	const { t, lang } = useLocale();
	const toast = useToast();
	const navigate = useNavigate();
	const [hosts, setHosts] = useState<ProxyHost[]>([]);
	const [geoStatus, setGeoStatus] = useState<GeoIpStatus | null>(null);
	const [state, setState] = useState<"loading" | "error" | "ready">("loading");
	const [updating, setUpdating] = useState(false);

	const load = useCallback(async () => {
		setState("loading");
		const [hostsResult, statusResult] = await Promise.allSettled([proxyRes.list(), api.geoipStatus()]);
		if (hostsResult.status === "rejected") {
			setState("error");
			return;
		}
		setHosts(hostsResult.value);
		setGeoStatus(statusResult.status === "fulfilled" ? statusResult.value : null);
		setState("ready");
	}, []);

	useEffect(() => {
		void load();
	}, [load]);

	const summary = useMemo(() => {
		const hostsWithRules = hosts.filter((host) => (host.geo_rules?.length ?? 0) > 0).length;
		const rules = hosts.reduce((sum, host) => sum + (host.geo_rules?.length ?? 0), 0);
		const countries = new Set(
			hosts.flatMap((host) => (host.geo_rules ?? []).flatMap((rule) => rule.countries)),
		);
		return { hostsWithRules, rules, countries: countries.size };
	}, [hosts]);

	const countryName = useCallback(
		(code: string) => {
			try {
				return new Intl.DisplayNames([localeMeta(lang)?.intl ?? "en-US"], { type: "region" }).of(code) ?? code;
			} catch {
				return code;
			}
		},
		[lang],
	);

	const updateDatabase = async () => {
		if (updating) return;
		setUpdating(true);
		try {
			setGeoStatus(await api.geoipUpdate());
			toast.push("success", t("geoDbUpdateOk"));
		} catch {
			toast.push("error", t("geoDbUpdateFailed"));
		} finally {
			setUpdating(false);
		}
	};

	/* Deep-link into the existing proxy-host editor. The CRUD page has
	   no query-param editor state, so after navigation we locate the
	   host row (filtering by its first domain when it is not on the
	   first page) and open its edit dialog, where the GeoDNS rule
	   editor already lives. The URL still carries ?edit=<id>. */
	const openHostEditor = (host: ProxyHost) => {
		const domain = host.domain_names?.[0] ?? "";
		navigate(`/hosts/proxy?edit=${host.id}`);
		if (!domain) return;
		let attempts = 0;
		let filtered = false;
		const timer = window.setInterval(() => {
			attempts += 1;
			const rows = Array.from(document.querySelectorAll("tbody tr"));
			const row = rows.find((candidate) =>
				Array.from(candidate.querySelectorAll("td")).some((cell) => cell.textContent?.trim() === domain),
			);
			const editButton = row?.querySelector<HTMLButtonElement>(`button[title="${t("edit")}"]`);
			if (editButton) {
				window.clearInterval(timer);
				editButton.click();
				return;
			}
			if (!filtered && attempts >= 8) {
				filtered = true;
				const search = document.querySelector<HTMLInputElement>(`input[placeholder="${t("search")}"]`);
				const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
				if (search && setter) {
					setter.call(search, domain);
					search.dispatchEvent(new Event("input", { bubbles: true }));
				}
			}
			if (attempts >= 40) window.clearInterval(timer);
		}, 100);
	};

	const updatedAt =
		geoStatus?.updated_at != null
			? new Intl.DateTimeFormat(localeMeta(lang)?.intl ?? "en-US", {
					dateStyle: "medium",
					timeStyle: "short",
				}).format(new Date(geoStatus.updated_at * 1000))
			: null;

	return (
		<div className="ppm-page">
			<PageHeader title={t("geoDns")} description={t("geoDnsDesc")} icon={<IconWorld size={20} />} />
			<div className="ppm-page-body">
				{state === "loading" ? (
					<div className="space-y-[18px]">
						<div className="grid grid-cols-1 gap-[18px] md:grid-cols-3">
							{[0, 1, 2].map((item) => (
								<Skeleton key={item} className="h-[86px] w-full" />
							))}
						</div>
						<Spinner />
					</div>
				) : state === "error" ? (
					<ErrorState onRetry={() => void load()} />
				) : (
					<div className="space-y-[18px]">
						<div className="grid grid-cols-1 gap-[18px] md:grid-cols-3">
							<SummaryCard
								label={t("geoDnsSummaryHosts")}
								value={summary.hostsWithRules}
								icon={<IconRoute size={20} stroke={1.5} />}
							/>
							<SummaryCard
								label={t("geoDnsSummaryRules")}
								value={summary.rules}
								icon={<IconWorld size={20} stroke={1.5} />}
							/>
							<SummaryCard
								label={t("geoDnsSummaryCountries")}
								value={summary.countries}
								icon={<IconDatabase size={20} stroke={1.5} />}
							/>
						</div>

						<Frame>
							<FrameHeader className="flex-row flex-wrap items-center justify-between gap-3">
								<div>
									<FrameTitle className="flex items-center gap-2">
										<IconDatabase size={18} stroke={1.5} className="shrink-0 text-icon" />
										{t("geoDnsDatabase")}
									</FrameTitle>
									<FrameDescription>
										{geoStatus?.loaded ? t("geoDbLoaded") : t("geoDbNotLoaded")}
									</FrameDescription>
								</div>
								<Button size="sm" disabled={updating} onClick={() => void updateDatabase()}>
									<IconRefresh size={15} className={updating ? "animate-spin" : undefined} />
									{t("geoDbUpdate")}
								</Button>
							</FrameHeader>
							<FramePanel>
								<div className="flex flex-wrap items-center gap-x-[18px] gap-y-[6px] text-[13px]">
									<span
										className={`inline-flex items-center gap-2 font-medium ${
											geoStatus?.loaded ? "text-success" : "text-warning-foreground"
										}`}
									>
										<span aria-hidden="true" className="size-2 rounded-full bg-current" />
										{geoStatus?.loaded ? t("enabled") : t("disabled")}
									</span>
									{updatedAt && (
										<span className="text-muted-foreground">
											{t("geoDbUpdated")}: <span className="tabular-nums">{updatedAt}</span>
										</span>
									)}
									{geoStatus?.source && (
										<span className="text-muted-foreground" dir="ltr">
											{geoStatus.source}
										</span>
									)}
									{geoStatus?.attribution && (
										<span className="text-[12px] text-muted-foreground" dir="ltr">
											{geoStatus.attribution}
										</span>
									)}
								</div>
							</FramePanel>
						</Frame>

						<Frame className="w-full">
							<FrameHeader>
								<FrameTitle className="flex items-center gap-2">
									<IconWorld size={18} stroke={1.5} className="shrink-0 text-icon" />
									{t("geoDnsHosts")}
								</FrameTitle>
								<FrameDescription>{t("geoRoutingDesc")}</FrameDescription>
							</FrameHeader>
							{hosts.length === 0 ? (
								<FramePanel className="p-0">
									<EmptyState description={t("emptyHint")} />
								</FramePanel>
							) : (
								<Table variant="card">
									<TableHeader>
										<TableRow>
											<TableHead>{t("domains")}</TableHead>
											<TableHead>{t("geoDnsRules")}</TableHead>
											<TableHead>{t("geoDnsDefaultRoute")}</TableHead>
											<TableHead>{t("status")}</TableHead>
											<TableHead>{t("actions")}</TableHead>
										</TableRow>
									</TableHeader>
									<TableBody>
										{hosts.map((host) => {
											const rules = host.geo_rules ?? [];
											return (
												<TableRow key={host.id}>
													<TableCell className="leading-normal whitespace-normal">
														<div className="space-y-1">
															{(host.domain_names ?? []).map((domain) => (
																<div key={domain} className="font-medium" dir="ltr">
																	{domain}
																</div>
															))}
														</div>
													</TableCell>
													<TableCell className="min-w-[270px] leading-normal whitespace-normal">
														{rules.length === 0 ? (
															<span className="text-muted-foreground">{t("geoDnsNoRules")}</span>
														) : (
															<div className="space-y-[9px]">
																{rules.map((rule, index) => (
																	<div key={`${host.id}-${index}`} className="flex flex-wrap items-center gap-[6px]">
																		{rule.countries.map((code) => (
																			<span
																				key={code}
																				title={countryName(code)}
																				className="inline-flex items-center gap-1 rounded-full bg-icon-tile px-2 py-0.5 text-[11.5px] font-medium text-icon-active"
																			>
																				<span dir="ltr" className="font-mono font-semibold">
																					{code}
																				</span>
																				<span>{countryName(code)}</span>
																			</span>
																		))}
																		<span aria-hidden="true" className="text-muted-foreground">
																			←
																		</span>
																		<span dir="ltr" className="font-mono text-[12.5px]">
																			{rule.host}:{rule.port}
																		</span>
																	</div>
																))}
															</div>
														)}
													</TableCell>
													<TableCell className="leading-normal whitespace-nowrap">
														<span dir="ltr" className="font-mono text-[12.5px]">
															{host.forward_scheme}://{host.forward_host}:{host.forward_port}
														</span>
													</TableCell>
													<TableCell className="leading-normal whitespace-nowrap">
														<span
															className={`inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[11.5px] font-medium ${
																host.enabled ? "bg-success-bg text-success-text" : "bg-muted text-muted-foreground"
															}`}
														>
															<span aria-hidden="true" className="size-1.5 rounded-full bg-current" />
															{host.enabled ? t("enabled") : t("disabled")}
														</span>
													</TableCell>
													<TableCell className="leading-normal whitespace-nowrap">
														<Button size="sm" onClick={() => openHostEditor(host)}>
															{rules.length === 0 ? <IconPlus size={15} /> : <IconEdit size={15} />}
															{rules.length === 0 ? t("geoDnsAddRule") : t("geoDnsEditHost")}
														</Button>
													</TableCell>
												</TableRow>
											);
										})}
									</TableBody>
								</Table>
							)}
						</Frame>
					</div>
				)}
			</div>
		</div>
	);
}
