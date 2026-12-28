import {
	IconAlertTriangle,
	IconCircleCheck,
	IconCircleX,
	IconInfoCircle,
	IconRefresh,
	IconShieldLock,
	IconTool,
} from "@tabler/icons-react";
import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { Card, CardPanel } from "@/components/ui/card";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { api, ApiError, type SecurityCheck, type SecurityCheckStatus, type SecurityChecks } from "../api/client";
import { Button, Segmented } from "../components/primitives";
import { EmptyState, ErrorState, PageHeader } from "../components/ui";
import { localeMeta, useLocale, type Dict } from "../context/LocaleContext";

type Filter = "all" | "problems";

const CHECK_TITLES: Record<string, keyof Dict> = {
	admin_2fa: "secCheckAdmin2fa",
	panel_https: "secCheckPanelHttps",
	private_upstreams: "secCheckPrivateUpstreams",
	ssl_forced: "secCheckSslForced",
	hsts: "secCheckHsts",
	cert_expiry: "secCheckCertExpiry",
	session_timeout: "secCheckSessionTimeout",
	secret_file_perms: "secCheckSecretFilePerms",
	acme_configured: "secCheckAcmeConfigured",
	login_limiter: "secCheckLoginLimiter",
	admin_count: "secCheckAdminCount",
	cloudflare_token: "secCheckCloudflareToken",
	block_exploits: "secCheckBlockExploits",
	streams_exposure: "secCheckStreamsExposure",
	access_list_protection: "secCheckAccessListProtection",
	certificate_key_perms: "secCheckCertificateKeyPerms",
	data_integrity: "secCheckDataIntegrity",
	security_headers: "secCheckSecurityHeaders",
	cert_key_strength: "secCheckCertKeyStrength",
	wildcard_certs: "secCheckWildcardCerts",
	cert_chain: "secCheckCertChain",
	password_age: "secCheckPasswordAge",
	disk_usage: "secCheckDiskUsage",
	memory_pressure: "secCheckMemoryPressure",
	backup_status: "secCheckBackupStatus",
	error_rate: "secCheckErrorRate",
	failed_logins: "secCheckFailedLogins",
	access_list_coverage: "secCheckAccessListCoverage",
	panel_direct_port: "secCheckPanelDirectPort",
	version_info: "secCheckVersionInfo",
};

const STATUS_ORDER: Record<SecurityCheckStatus, number> = {
	fail: 0,
	warn: 1,
	info: 2,
	pass: 3,
};

const STATUS_META: Record<
	SecurityCheckStatus,
	{ label: keyof Dict; icon: ReactNode; textClass: string; tileClass: string; pillClass: string }
> = {
	pass: {
		label: "securityPass",
		icon: <IconCircleCheck size={18} stroke={1.5} />,
		textClass: "text-success",
		tileClass: "bg-success-bg text-success",
		pillClass: "bg-success-bg text-success-text",
	},
	warn: {
		label: "securityWarn",
		icon: <IconAlertTriangle size={18} stroke={1.5} />,
		textClass: "text-warning",
		tileClass: "bg-warning-bg text-warning",
		pillClass: "bg-warning-bg text-warning-text",
	},
	fail: {
		label: "securityFail",
		icon: <IconCircleX size={18} stroke={1.5} />,
		textClass: "text-destructive",
		tileClass: "bg-destructive-bg text-destructive",
		pillClass: "bg-destructive-bg text-destructive-text",
	},
	info: {
		label: "securityInfo",
		icon: <IconInfoCircle size={18} stroke={1.5} />,
		textClass: "text-info",
		tileClass: "bg-info-bg text-info",
		pillClass: "bg-info-bg text-info-foreground",
	},
};

function SummaryCard({ status, count, total }: { status: SecurityCheckStatus; count: number; total: number }) {
	const { lang, t } = useLocale();
	const meta = STATUS_META[status];
	const nf = new Intl.NumberFormat(localeMeta(lang)?.intl);
	return (
		<Card className="h-full min-w-0">
			<CardPanel className="flex h-full items-start justify-between gap-3 p-[18px]">
				<div className="flex min-w-0 flex-col gap-[3px]">
					<div className="ppm-stat-label flex items-center gap-1.5">
						<span className={`shrink-0 ${meta.textClass}`}>{meta.icon}</span>
						<span className="min-w-0 break-words">{t(meta.label)}</span>
					</div>
					<div className="ppm-stat-value tabular-nums">{nf.format(count)}</div>
					<div className="ppm-stat-sub tabular-nums">
						{nf.format(total)} {t("securityChecks")}
					</div>
				</div>
				<div className={`flex size-9 shrink-0 items-center justify-center rounded-[9px] max-sm:hidden ${meta.tileClass}`}>
					{meta.icon}
				</div>
			</CardPanel>
		</Card>
	);
}

function CheckCard({ check }: { check: SecurityCheck }) {
	const { t } = useLocale();
	const meta = STATUS_META[check.status];
	const titleKey = CHECK_TITLES[check.id];
	const title = titleKey ? t(titleKey) : (check.title ?? check.id);
	return (
		<Card className="h-full">
			<CardPanel className="flex h-full items-start gap-3 p-[18px]">
				<div className={`flex size-9 shrink-0 items-center justify-center rounded-[9px] ${meta.tileClass}`}>
					{meta.icon}
				</div>
				<div className="flex min-w-0 flex-1 flex-col gap-[6px]">
					<div className="flex min-w-0 flex-wrap items-center gap-2">
						<h2 className="min-w-0 flex-1 break-words text-[15px] font-semibold leading-6">{title}</h2>
						<span
							className={`inline-flex shrink-0 items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium ${meta.pillClass}`}
						>
							{meta.icon}
							{t(meta.label)}
						</span>
					</div>
					{check.detail && (
						<p dir="auto" className="break-words text-sm leading-6 text-muted-foreground [unicode-bidi:plaintext]">
							{check.detail}
						</p>
					)}
					{check.remediation && (
						<div className="mt-[3px] flex items-start gap-2 rounded-[9px] bg-muted/60 px-3 py-[9px]">
							<IconTool size={16} stroke={1.5} className="mt-0.5 shrink-0 text-icon" />
							<div className="flex min-w-0 flex-1 flex-col gap-[3px]">
								<span className="text-sm font-medium leading-6">{t("securityRemediation")}</span>
								<p dir="auto" className="break-words text-sm leading-6 [unicode-bidi:plaintext]">
									{check.remediation}
								</p>
							</div>
						</div>
					)}
				</div>
			</CardPanel>
		</Card>
	);
}

function SecuritySkeleton() {
	return (
		<>
			<div className="ppm-stat-grid" aria-hidden="true">
				{[0, 1, 2, 3].map((i) => (
					<Card key={i}>
						<CardPanel className="flex items-start justify-between gap-3 p-[18px]">
							<div className="flex flex-col gap-[6px]">
								<Skeleton className="h-3 w-[72px]" />
								<Skeleton className="h-[30px] w-12" />
								<Skeleton className="h-3 w-24" />
							</div>
							<Skeleton className="size-9 shrink-0 rounded-[9px]" />
						</CardPanel>
					</Card>
				))}
			</div>
			<div className="grid gap-[18px] xl:grid-cols-2" aria-hidden="true">
				{[0, 1, 2, 3].map((i) => (
					<Card key={i}>
						<CardPanel className="flex items-start gap-3 p-[18px]">
							<Skeleton className="size-9 shrink-0 rounded-[9px]" />
							<div className="flex min-w-0 flex-1 flex-col gap-[9px]">
								<Skeleton className="h-4 w-2/5" />
								<Skeleton className="h-3 w-full" />
								<Skeleton className="h-3 w-3/4" />
							</div>
						</CardPanel>
					</Card>
				))}
			</div>
		</>
	);
}

export function SecurityPage() {
	const { lang, t } = useLocale();
	const [data, setData] = useState<SecurityChecks | null>(null);
	const [state, setState] = useState<"loading" | "ready" | "error" | "forbidden">("loading");
	const [refreshing, setRefreshing] = useState(false);
	const [filter, setFilter] = useState<Filter>("all");

	const load = useCallback(async (initial = false) => {
		if (initial) setState("loading");
		else setRefreshing(true);
		try {
			setData(await api.securityChecks());
			setState("ready");
		} catch (e) {
			// The endpoint is admin-only. A 403 is an expected answer for
			// other roles, so it gets its own calm state instead of the
			// generic load-failure treatment.
			setState(e instanceof ApiError && e.status === 403 ? "forbidden" : "error");
		} finally {
			setRefreshing(false);
		}
	}, []);

	useEffect(() => {
		void load(true);
	}, [load]);

	const checks = useMemo(
		() =>
			[...(data?.checks ?? [])].sort(
				(a, b) => STATUS_ORDER[a.status] - STATUS_ORDER[b.status],
			),
		[data],
	);
	const counts = useMemo(() => {
		const out: Record<SecurityCheckStatus, number> = { pass: 0, warn: 0, fail: 0, info: 0 };
		for (const check of checks) out[check.status]++;
		return out;
	}, [checks]);
	const visible = filter === "problems" ? checks.filter((c) => c.status === "fail" || c.status === "warn") : checks;

	const generatedAt = useMemo(() => {
		const raw = data?.generated_at;
		if (raw == null) return null;
		const date = typeof raw === "number" ? new Date(raw < 10_000_000_000 ? raw * 1000 : raw) : new Date(raw);
		if (Number.isNaN(date.getTime())) return null;
		return new Intl.DateTimeFormat(localeMeta(lang)?.intl, {
			dateStyle: "medium",
			timeStyle: "short",
		}).format(date);
	}, [data?.generated_at, lang]);

	return (
		<div className="ppm-page">
			<PageHeader
				title={t("securityChecks")}
				description={t("securityChecksDesc")}
				icon={<IconShieldLock size={20} stroke={1.5} />}
				actions={
					<Button
						variant="primary"
						size="sm"
						className="max-md:min-h-9"
						disabled={state === "loading" || refreshing}
						onClick={() => void load()}
					>
						<IconRefresh size={16} stroke={1.5} className={refreshing ? "animate-spin" : undefined} />
						{t("securityRerun")}
					</Button>
				}
			/>
			<div className="ppm-page-body">
				{state === "loading" ? (
					<SecuritySkeleton />
				) : state === "forbidden" ? (
					<Card>
						<Empty className="px-[18px] py-9 md:py-9">
							<EmptyHeader>
								<EmptyMedia variant="icon">
									<IconShieldLock size={18} stroke={1.5} className="text-icon" />
								</EmptyMedia>
								<EmptyTitle className="text-[15px] font-semibold">{t("securityAdminOnly")}</EmptyTitle>
								<EmptyDescription>{t("securityAdminOnlyDesc")}</EmptyDescription>
							</EmptyHeader>
							<EmptyContent>
								<Button variant="default" size="sm" onClick={() => void load(true)}>
									{t("retry")}
								</Button>
							</EmptyContent>
						</Empty>
					</Card>
				) : state === "error" || !data ? (
					<Card>
						<ErrorState onRetry={() => void load(true)} />
					</Card>
				) : (
					<>
						<div className="ppm-stat-grid">
							{(["pass", "warn", "fail", "info"] as SecurityCheckStatus[]).map((status) => (
								<SummaryCard key={status} status={status} count={counts[status]} total={checks.length} />
							))}
						</div>
						<div className="flex flex-col gap-3 sm:flex-row sm:flex-wrap sm:items-center sm:justify-between">
							<div className="max-md:w-full max-md:[&_[data-slot=segmented-control]]:w-full max-md:[&_[data-slot=segmented-control-item]]:min-h-9 max-md:[&_[data-slot=segmented-control-item]]:min-w-0 max-md:[&_[data-slot=segmented-control-item]]:shrink max-md:[&_[data-slot=segmented-control-item]]:flex-1 max-md:[&_[data-slot=segmented-control-item]]:px-1 max-md:[&_[data-slot=segmented-control-item]]:text-center max-md:[&_[data-slot=segmented-control-item]]:leading-[1.3] max-md:[&_[data-slot=segmented-control-item]]:whitespace-normal">
							<Segmented<Filter>
								value={filter}
								onChange={setFilter}
								ariaLabel={t("securityChecks")}
								options={[
									{ value: "all", label: t("securityAll") },
									{ value: "problems", label: t("securityProblems") },
								]}
							/>
							</div>
							{generatedAt && (
								<span className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
									<IconRefresh size={14} stroke={1.5} className="shrink-0 text-icon" />
									{t("securityLastRun")}: <span className="tabular-nums">{generatedAt}</span>
								</span>
							)}
						</div>
						{visible.length === 0 ? (
							<Card>
								<EmptyState text={t("securityNoProblems")} description={t("securityNoProblemsDesc")} />
							</Card>
						) : (
							<div className="grid items-stretch gap-[18px] xl:grid-cols-2">
								{visible.map((check, i) => (
									<CheckCard key={`${check.id}-${i}`} check={check} />
								))}
							</div>
						)}
					</>
				)}
			</div>
		</div>
	);
}
