import {
	IconActivity,
	IconAlertTriangle,
	IconBolt,
	IconChartBar,
	IconCircleCheck,
	IconClock,
	IconDatabase,
	IconGauge,
	IconHistory,
	IconPlayerPlay,
	IconRefresh,
	IconRoute,
	IconTarget,
	IconUsers,
	IconWorldWww,
} from "@tabler/icons-react";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Card, CardPanel } from "@/components/ui/card";
import { Frame, FrameDescription, FrameHeader, FramePanel, FrameTitle } from "@/components/ui/frame";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, resource, type PerfRun, type PerfTestResult } from "../api/client";
import type { ProxyHost } from "../api/types";
import { Button, FieldError, FieldHelp, FieldLabel, Input, Segmented, SelectField } from "../components/primitives";
import { EmptyState, ErrorState, PageHeader } from "../components/ui";
import { localeMeta, useLocale } from "../context/LocaleContext";
import { useToast } from "../context/ToastContext";

const proxyRes = resource<ProxyHost>("proxy-hosts");
const MAX_REQUESTS = 200;
const MAX_CONCURRENCY = 20;

type TargetMode = "host" | "url";

function parseDate(value: number | string): Date | null {
	const date = typeof value === "number" ? new Date(value < 10_000_000_000 ? value * 1000 : value) : new Date(value);
	return Number.isNaN(date.getTime()) ? null : date;
}

function StatTile({
	icon,
	label,
	value,
	sub,
}: {
	icon: ReactNode;
	label: string;
	value: string;
	sub?: string;
}) {
	return (
		<Card className="h-full min-w-0">
			<CardPanel className="flex h-full min-h-[104px] items-start justify-between gap-3 p-[18px]">
				<div className="flex min-w-0 flex-col gap-[3px]">
					<div className="ppm-stat-label flex items-center gap-1.5">
						<span className="shrink-0 text-icon">{icon}</span>
						<span className="min-w-0 break-words">{label}</span>
					</div>
					<div dir="ltr" className="ppm-stat-value truncate text-start tabular-nums">
						{value}
					</div>
					{sub && <div className="ppm-stat-sub break-words tabular-nums">{sub}</div>}
				</div>
				<div className="flex size-9 shrink-0 items-center justify-center rounded-[9px] bg-icon-tile text-icon max-sm:hidden">
					{icon}
				</div>
			</CardPanel>
		</Card>
	);
}

function FrameHeading({ icon, title, description }: { icon: ReactNode; title: string; description: string }) {
	return (
		<FrameHeader className="gap-[3px]">
			<FrameTitle className="flex items-center gap-2 text-[15px]">
				<span className="shrink-0 text-icon">{icon}</span>
				{title}
			</FrameTitle>
			<FrameDescription>{description}</FrameDescription>
		</FrameHeader>
	);
}

function PerformanceSkeleton() {
	return (
		<div className="grid items-start gap-[18px] xl:grid-cols-[minmax(360px,2fr)_minmax(0,3fr)]" aria-hidden="true">
			{[0, 1].map((frame) => (
				<Frame key={frame}>
					<FramePanel className="flex flex-col gap-[18px] p-[18px]">
						<Skeleton className="h-5 w-40" />
						<Skeleton className="h-9 w-full" />
						<Skeleton className="h-9 w-full" />
						<div className="grid grid-cols-2 gap-[18px]">
							<Skeleton className="h-9 w-full" />
							<Skeleton className="h-9 w-full" />
						</div>
						<Skeleton className="h-10 w-full" />
					</FramePanel>
				</Frame>
			))}
		</div>
	);
}

export function PerformancePage() {
	const { lang, t } = useLocale();
	const toast = useToast();
	const intl = localeMeta(lang)?.intl;
	const nf = useMemo(() => new Intl.NumberFormat(intl), [intl]);
	const decimal = useMemo(
		() => new Intl.NumberFormat(intl, { maximumFractionDigits: 2 }),
		[intl],
	);

	const [loading, setLoading] = useState(true);
	const [hosts, setHosts] = useState<ProxyHost[]>([]);
	const [hostsError, setHostsError] = useState(false);
	const [history, setHistory] = useState<PerfRun[]>([]);
	const [historyError, setHistoryError] = useState(false);
	const [historyLoading, setHistoryLoading] = useState(false);

	const [mode, setMode] = useState<TargetMode>("host");
	const [hostId, setHostId] = useState("");
	const [url, setUrl] = useState("");
	const [requests, setRequests] = useState("100");
	const [concurrency, setConcurrency] = useState("10");
	const [formError, setFormError] = useState("");
	const [running, setRunning] = useState(false);
	const [elapsedMs, setElapsedMs] = useState(0);
	const [result, setResult] = useState<PerfTestResult | null>(null);
	const startedAtRef = useRef(0);

	const loadHistory = useCallback(async () => {
		setHistoryLoading(true);
		try {
			setHistory(await api.perfRuns(20));
			setHistoryError(false);
		} catch {
			setHistoryError(true);
		} finally {
			setHistoryLoading(false);
		}
	}, []);

	const loadInitial = useCallback(async () => {
		setLoading(true);
		const [hostsResult, historyResult] = await Promise.allSettled([proxyRes.list(), api.perfRuns(20)]);
		if (hostsResult.status === "fulfilled") {
			setHosts(hostsResult.value);
			setHostsError(false);
			setHostId((current) =>
				current && hostsResult.value.some((host) => String(host.id) === current)
					? current
					: hostsResult.value[0]
						? String(hostsResult.value[0].id)
						: "",
			);
			if (hostsResult.value.length === 0) setMode("url");
		} else {
			setHosts([]);
			setHostsError(true);
			setMode("url");
		}
		if (historyResult.status === "fulfilled") {
			setHistory(historyResult.value);
			setHistoryError(false);
		} else {
			setHistory([]);
			setHistoryError(true);
		}
		setLoading(false);
	}, []);

	useEffect(() => {
		void loadInitial();
	}, [loadInitial]);

	useEffect(() => {
		if (!running) return;
		const timer = window.setInterval(() => setElapsedMs(Date.now() - startedAtRef.current), 100);
		return () => window.clearInterval(timer);
	}, [running]);

	const formatMs = useCallback(
		(value: number) => `${decimal.format(value)} ${t("perfMs")}`,
		[decimal, t],
	);
	const formatBytes = useCallback(
		(value: number) => {
			const units = ["B", "KB", "MB", "GB"];
			let amount = value;
			let unit = 0;
			while (amount >= 1024 && unit < units.length - 1) {
				amount /= 1024;
				unit++;
			}
			return `${decimal.format(amount)} ${units[unit]}`;
		},
		[decimal],
	);
	const formatDate = useCallback(
		(value: number | string) => {
			const date = parseDate(value);
			return date
				? new Intl.DateTimeFormat(intl, { dateStyle: "medium", timeStyle: "short" }).format(date)
				: "—";
		},
		[intl],
	);

	const runTest = async () => {
		const requestCount = Number(requests);
		const concurrencyCount = Number(concurrency);
		if (
			!Number.isInteger(requestCount) ||
			!Number.isInteger(concurrencyCount) ||
			requestCount < 1 ||
			requestCount > MAX_REQUESTS ||
			concurrencyCount < 1 ||
			concurrencyCount > MAX_CONCURRENCY ||
			concurrencyCount > requestCount
		) {
			setFormError(t("perfInvalidNumbers"));
			return;
		}

		let target: { kind: "host"; host_id: number } | { kind: "url"; url: string };
		if (mode === "host") {
			const id = Number(hostId);
			if (!Number.isInteger(id) || id <= 0) {
				setFormError(t("perfNoHosts"));
				return;
			}
			target = { kind: "host", host_id: id };
		} else {
			try {
				const parsed = new URL(url.trim());
				if (parsed.protocol !== "http:" && parsed.protocol !== "https:") throw new Error("protocol");
				target = { kind: "url", url: parsed.toString() };
			} catch {
				setFormError(t("perfInvalidUrl"));
				return;
			}
		}

		setFormError("");
		setElapsedMs(0);
		startedAtRef.current = Date.now();
		setRunning(true);
		try {
			const next = await api.perfTest({
				target,
				requests: requestCount,
				concurrency: concurrencyCount,
			});
			setResult(next);
			await loadHistory();
		} catch (error) {
			const detail = error instanceof Error && error.message ? `: ${error.message}` : "";
			toast.push("error", `${t("perfRunFailed")}${detail}`);
		} finally {
			setElapsedMs(Date.now() - startedAtRef.current);
			setRunning(false);
		}
	};

	const distribution = result
		? [
				{ label: "min", value: result.latency_ms.min },
				{ label: "p50", value: result.latency_ms.p50 },
				{ label: "p95", value: result.latency_ms.p95 },
				{ label: "p99", value: result.latency_ms.p99 },
				{ label: "max", value: result.latency_ms.max },
			]
		: [];
	const distributionMax = Math.max(...distribution.map((item) => item.value), 1);
	const successRate = result && result.requests > 0 ? (result.success / result.requests) * 100 : 0;
	const throughput =
		result && result.duration_ms > 0 ? result.requests / (result.duration_ms / 1000) : 0;
	const statusEntries = result
		? Object.entries(result.status_counts).sort(([a], [b]) => Number(a) - Number(b))
		: [];
	const progressLeft = `${((elapsedMs / 12) % 78).toFixed(1)}%`;

	return (
		<div className="ppm-page">
			<PageHeader
				title={t("performance")}
				description={t("performanceDesc")}
				icon={<IconGauge size={20} stroke={1.5} />}
			/>
			<div className="ppm-page-body">
				{loading ? (
					<PerformanceSkeleton />
				) : (
					<>
						<div className="grid items-start gap-[18px] xl:grid-cols-[minmax(360px,2fr)_minmax(0,3fr)]">
							<Frame>
								<FrameHeading
									icon={<IconTarget size={18} stroke={1.5} />}
									title={t("perfSetup")}
									description={t("perfSetupDesc")}
								/>
								<FramePanel className="flex flex-col gap-[18px] p-[18px]">
									<div>
										<FieldLabel>
											<span className="flex items-center gap-1.5">
												<IconTarget size={16} stroke={1.5} className="text-icon" />
												{t("perfTargetMode")}
											</span>
										</FieldLabel>
										<div className="max-md:w-full max-md:[&_[data-slot=segmented-control]]:w-full max-md:[&_[data-slot=segmented-control-item]]:min-h-9 max-md:[&_[data-slot=segmented-control-item]]:min-w-0 max-md:[&_[data-slot=segmented-control-item]]:shrink max-md:[&_[data-slot=segmented-control-item]]:flex-1 max-md:[&_[data-slot=segmented-control-item]]:px-1 max-md:[&_[data-slot=segmented-control-item]]:text-center max-md:[&_[data-slot=segmented-control-item]]:leading-[1.3] max-md:[&_[data-slot=segmented-control-item]]:whitespace-normal">
										<Segmented<TargetMode>
											value={mode}
											onChange={(next) => {
												setMode(next);
												setFormError("");
											}}
											ariaLabel={t("perfTargetMode")}
											options={[
												{
													value: "host",
													label: (
														<span className="flex items-center gap-1.5">
															<IconRoute size={16} stroke={1.5} className="text-icon" />
															{t("perfProxyHost")}
														</span>
													),
												},
												{
													value: "url",
													label: (
														<span className="flex items-center gap-1.5">
															<IconWorldWww size={16} stroke={1.5} className="text-icon" />
															{t("perfCustomUrl")}
														</span>
													),
												},
											]}
										/>
										</div>
									</div>

									{mode === "host" ? (
										<div>
											<FieldLabel htmlFor="perf-host">
												<span className="flex items-center gap-1.5">
													<IconRoute size={16} stroke={1.5} className="text-icon" />
													{t("perfSelectHost")}
												</span>
											</FieldLabel>
											{hosts.length > 0 ? (
												<SelectField
													value={hostId}
													onChange={setHostId}
													ariaLabel={t("perfSelectHost")}
													className="w-full"
													options={hosts.map((host) => ({
														value: String(host.id),
														label: host.domain_names.join(", ") || `#${host.id}`,
													}))}
												/>
											) : (
												<div className="flex items-center gap-2 rounded-[9px] bg-muted/60 px-3 py-[9px] text-sm text-muted-foreground">
													<IconAlertTriangle size={16} stroke={1.5} className="shrink-0 text-icon" />
													{hostsError ? t("perfRunFailed") : t("perfNoHosts")}
												</div>
											)}
										</div>
									) : (
										<div>
											<FieldLabel htmlFor="perf-url">
												<span className="flex items-center gap-1.5">
													<IconWorldWww size={16} stroke={1.5} className="text-icon" />
													{t("perfUrl")}
												</span>
											</FieldLabel>
											<Input
												id="perf-url"
												dir="ltr"
												type="url"
												inputMode="url"
												autoComplete="off"
												placeholder={t("perfUrlPlaceholder")}
												value={url}
												onChange={(event) => setUrl(event.target.value)}
												disabled={running}
											/>
										</div>
									)}

									<div className="grid grid-cols-2 items-stretch gap-3 md:gap-[18px]">
										<div>
											<FieldLabel htmlFor="perf-requests">
												<span className="flex items-center gap-1.5">
													<IconActivity size={16} stroke={1.5} className="text-icon" />
													{t("perfRequests")}
												</span>
											</FieldLabel>
											<Input
												id="perf-requests"
												dir="ltr"
												type="number"
												min={1}
												max={MAX_REQUESTS}
												step={1}
												value={requests}
												onChange={(event) => setRequests(event.target.value)}
												disabled={running}
											/>
											<FieldHelp>{t("perfRequestsDesc")}</FieldHelp>
										</div>
										<div>
											<FieldLabel htmlFor="perf-concurrency">
												<span className="flex items-center gap-1.5">
													<IconUsers size={16} stroke={1.5} className="text-icon" />
													{t("perfConcurrency")}
												</span>
											</FieldLabel>
											<Input
												id="perf-concurrency"
												dir="ltr"
												type="number"
												min={1}
												max={MAX_CONCURRENCY}
												step={1}
												value={concurrency}
												onChange={(event) => setConcurrency(event.target.value)}
												disabled={running}
											/>
											<FieldHelp>{t("perfConcurrencyDesc")}</FieldHelp>
										</div>
									</div>

									{formError && <FieldError>{formError}</FieldError>}

									<Button variant="primary" disabled={running} onClick={() => void runTest()}>
										{running ? (
											<IconRefresh size={16} stroke={1.5} className="animate-spin" />
										) : (
											<IconPlayerPlay size={16} stroke={1.5} />
										)}
										{running ? t("perfRunning") : t("perfRun")}
									</Button>

									{running && (
										<div className="flex flex-col gap-[9px]" role="status" aria-live="polite">
											<div className="flex items-center justify-between gap-3 text-sm">
												<span className="flex items-center gap-1.5 font-medium">
													<IconClock size={16} stroke={1.5} className="text-icon" />
													{t("perfElapsed")}
												</span>
												<span dir="ltr" className="tabular-nums text-muted-foreground">
													{decimal.format(elapsedMs / 1000)} {t("perfSeconds")}
												</span>
											</div>
											<div dir="ltr" className="relative h-[6px] overflow-hidden rounded-full bg-input">
												<div
													className="absolute top-0 h-full w-[22%] rounded-full bg-primary transition-[left] duration-100 ease-linear"
													style={{ left: progressLeft }}
												/>
											</div>
										</div>
									)}
								</FramePanel>
							</Frame>

							<Frame>
								<FrameHeading
									icon={<IconChartBar size={18} stroke={1.5} />}
									title={t("perfResults")}
									description={t("perfResultsDesc")}
								/>
								<FramePanel className="p-[18px]">
									{!result ? (
										<EmptyState text={t("perfNoResult")} description={t("perfNoResultDesc")} />
									) : (
										<div className="flex flex-col gap-[18px]">
											<div className="flex flex-col gap-3 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between">
												<div className="flex min-w-0 items-center gap-2">
													<IconTarget size={16} stroke={1.5} className="shrink-0 text-icon" />
													<span className="text-sm text-muted-foreground">{t("perfTarget")}</span>
													<span dir="ltr" title={result.target_label} className="min-w-0 break-all font-medium sm:truncate">
														{result.target_label}
													</span>
												</div>
												<div className="flex flex-wrap items-center gap-3 text-xs text-muted-foreground">
													<span className="flex items-center gap-1.5">
														<IconClock size={14} stroke={1.5} className="text-icon" />
														{t("perfDuration")}:{" "}
														<span dir="ltr" className="tabular-nums">
															{formatMs(result.duration_ms)}
														</span>
													</span>
													<span className="tabular-nums">{formatDate(result.started_at)}</span>
												</div>
											</div>

											<div className="grid grid-cols-2 items-stretch gap-3 md:gap-[18px] 2xl:grid-cols-4">
												<StatTile
													icon={<IconGauge size={18} stroke={1.5} />}
													label={t("perfLatencyAvg")}
													value={formatMs(result.latency_ms.avg)}
												/>
												<StatTile
													icon={<IconActivity size={18} stroke={1.5} />}
													label={t("perfLatencyP50")}
													value={formatMs(result.latency_ms.p50)}
												/>
												<StatTile
													icon={<IconChartBar size={18} stroke={1.5} />}
													label={t("perfLatencyP95")}
													value={formatMs(result.latency_ms.p95)}
												/>
												<StatTile
													icon={<IconAlertTriangle size={18} stroke={1.5} />}
													label={t("perfLatencyP99")}
													value={formatMs(result.latency_ms.p99)}
												/>
												<StatTile
													icon={<IconClock size={18} stroke={1.5} />}
													label={t("perfTtfb")}
													value={formatMs(result.ttfb_ms.avg)}
													sub={`p95 ${formatMs(result.ttfb_ms.p95)}`}
												/>
												<StatTile
													icon={<IconCircleCheck size={18} stroke={1.5} />}
													label={t("perfSuccessRate")}
													value={`${decimal.format(successRate)}%`}
													sub={`${nf.format(result.success)} ${t("perfSuccess")} · ${nf.format(result.failed)} ${t("perfFailed")}`}
												/>
												<StatTile
													icon={<IconBolt size={18} stroke={1.5} />}
													label={t("perfThroughput")}
													value={decimal.format(throughput)}
													sub={`${t("perfReqPerSecond")} · ${nf.format(result.requests)} ${t("perfRequests")} · ${nf.format(result.concurrency)} ${t("perfConcurrency")}`}
												/>
												<StatTile
													icon={<IconDatabase size={18} stroke={1.5} />}
													label={t("perfBytes")}
													value={formatBytes(result.bytes_total)}
												/>
											</div>

											<div className="grid gap-[18px] lg:grid-cols-2">
												<div className="flex flex-col gap-[9px]">
													<h2 className="flex items-center gap-2 text-[15px] font-semibold">
														<IconChartBar size={18} stroke={1.5} className="text-icon" />
														{t("perfDistribution")}
													</h2>
													<div dir="ltr" className="flex flex-col gap-[9px]">
														{distribution.map((item, index) => (
															<div key={item.label} className="grid grid-cols-[30px_minmax(0,1fr)_76px] items-center gap-2 sm:grid-cols-[36px_minmax(0,1fr)_92px]">
																<span className="text-xs font-medium text-muted-foreground">{item.label}</span>
																<div className="h-[9px] overflow-hidden rounded-full bg-input">
																	<div
																		className="h-full rounded-full bg-primary transition-[width] duration-500"
																		style={{
																			width: `${Math.max((item.value / distributionMax) * 100, item.value > 0 ? 2 : 0)}%`,
																			opacity: 0.45 + index * 0.1375,
																		}}
																	/>
																</div>
																<span className="break-all text-end text-xs tabular-nums">{formatMs(item.value)}</span>
															</div>
														))}
													</div>
												</div>

												<div className="flex flex-col gap-[9px]">
													<h2 className="flex items-center gap-2 text-[15px] font-semibold">
														<IconActivity size={18} stroke={1.5} className="text-icon" />
														{t("perfStatusCodes")}
													</h2>
													{statusEntries.length === 0 ? (
														<p className="text-sm text-muted-foreground">{t("empty")}</p>
													) : (
														<div className="flex flex-wrap gap-2">
															{statusEntries.map(([code, count]) => {
																const numericCode = Number(code);
																const tone =
																	numericCode >= 200 && numericCode < 300
																		? "bg-success-bg text-success-text"
																		: numericCode >= 300 && numericCode < 400
																			? "bg-info-bg text-info-foreground"
																			: numericCode >= 400 && numericCode < 500
																				? "bg-warning-bg text-warning-text"
																				: "bg-destructive-bg text-destructive-text";
																return (
																	<span
																		key={code}
																		dir="ltr"
																		className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium tabular-nums ${tone}`}
																	>
																		{code}
																		<span aria-hidden="true">×</span>
																		{nf.format(count)}
																	</span>
																);
															})}
														</div>
													)}
												</div>
											</div>
										</div>
									)}
								</FramePanel>
							</Frame>
						</div>

						<Frame>
							<FrameHeading
								icon={<IconHistory size={18} stroke={1.5} />}
								title={t("perfHistory")}
								description={t("perfHistoryDesc")}
							/>
							<FramePanel className="overflow-hidden p-0">
								{historyLoading && history.length === 0 ? (
									<div className="flex flex-col gap-[9px] p-[18px]" aria-hidden="true">
										{[0, 1, 2].map((row) => (
											<Skeleton key={row} className="h-9 w-full" />
										))}
									</div>
								) : historyError ? (
									<ErrorState onRetry={() => void loadHistory()} />
								) : history.length === 0 ? (
									<EmptyState text={t("perfHistoryEmpty")} description={t("perfHistoryEmptyDesc")} />
								) : (
									<Table>
										<TableHeader>
											<TableRow>
												<TableHead>{t("perfTarget")}</TableHead>
												<TableHead>{t("perfTime")}</TableHead>
												<TableHead>{t("perfRequests")}</TableHead>
												<TableHead>{t("perfConcurrency")}</TableHead>
												<TableHead>{t("perfLatencyAvg")}</TableHead>
												<TableHead>{t("perfLatencyP95")}</TableHead>
												<TableHead>{t("perfSuccess")}</TableHead>
											</TableRow>
										</TableHeader>
										<TableBody>
											{history.map((run) => (
												<TableRow key={run.id}>
													<TableCell data-label={t("perfTarget")} className="min-w-0">
														<span dir="ltr" title={run.target_label} className="block max-w-full truncate font-medium md:max-w-[360px]">
															{run.target_label}
														</span>
													</TableCell>
													<TableCell data-label={t("perfTime")} className="tabular-nums">{formatDate(run.created_at)}</TableCell>
													<TableCell data-label={t("perfRequests")} className="tabular-nums">{nf.format(run.requests)}</TableCell>
													<TableCell data-label={t("perfConcurrency")} className="tabular-nums">{nf.format(run.concurrency)}</TableCell>
													<TableCell data-label={t("perfLatencyAvg")} dir="ltr" className="text-start tabular-nums">
														{formatMs(run.avg_ms)}
													</TableCell>
													<TableCell data-label={t("perfLatencyP95")} dir="ltr" className="text-start tabular-nums">
														{formatMs(run.p95_ms)}
													</TableCell>
													<TableCell data-label={t("perfSuccess")} className="tabular-nums">
														{nf.format(run.success)}
														{run.failed > 0 && (
															<span className="text-muted-foreground">
																{" "}
																· {nf.format(run.failed)} {t("perfFailed")}
															</span>
														)}
													</TableCell>
												</TableRow>
											))}
										</TableBody>
									</Table>
								)}
							</FramePanel>
						</Frame>
					</>
				)}
			</div>
		</div>
	);
}
