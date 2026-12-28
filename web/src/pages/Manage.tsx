import { IconDownload, IconKey, IconShieldCheck, IconUsers, IconWorldWww } from "@tabler/icons-react";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Badge as CossBadge, type BadgeProps } from "@/components/ui/badge";
import { api, ApiError, resource, type Resource } from "../api/client";
import type { AccessList, Certificate, User } from "../api/types";
import { CfIcon } from "../components/CfIcon";
import { CrudPage, type Column } from "../components/CrudPage";
import type { FieldDef } from "../components/Form";
import { Button } from "../components/primitives";
import { Badge } from "../components/ui";
import { useLocale } from "../context/LocaleContext";
import { useToast } from "../context/ToastContext";

const certRes = resource<Certificate>("certificates");
const accessRes = resource<AccessList>("access-lists");
const userRes = resource<User>("users");

/* ---------- shared coss cell patterns ---------- */

type PillTone = "success" | "warning" | "destructive" | "primary" | "muted";

const pillTones: Record<PillTone, NonNullable<BadgeProps["variant"]>> = {
	success: "success",
	warning: "warning",
	destructive: "error",
	primary: "default",
	muted: "secondary",
};

function Pill({ tone, children }: { tone: PillTone; children: ReactNode }) {
	/* coss Badge exactly as shipped (variant + own shape), per p-table-1/2. */
	return (
		<CossBadge variant={pillTones[tone]} className="tabular-nums">
			{children}
		</CossBadge>
	);
}

/** Two-line table cell: title on the first line, muted sub-line below. */
function TwoLine({ title, sub }: { title: ReactNode; sub: ReactNode }) {
	return (
		<div className="min-w-0">
			<div className="break-words font-medium leading-5">{title}</div>
			<div className="mt-[3px] flex flex-wrap items-center gap-1.5 break-all text-[12px] leading-[1.4] text-muted-foreground">{sub}</div>
		</div>
	);
}

/* ---------- Certificates ---------- */

/** Whole calendar days from today until `iso` (negative = already past). */
function daysUntil(iso: string): number {
	const now = new Date();
	const startToday = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
	const d = new Date(iso);
	const startExpiry = new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
	return Math.round((startExpiry - startToday) / 86_400_000);
}

export function CertificatesPage() {
	const { t } = useLocale();
	const toast = useToast();
	const fields: FieldDef[] = [
		{
			key: "provider",
			label: "provider",
			type: "select",
			options: [
				{ value: "letsencrypt", label: t("letsencrypt") },
				{ value: "custom", label: t("customCert") },
			],
			row: "provider",
			width: 200,
		},
		{ key: "domain_names", label: "domains", type: "domains", required: true },
		{
			key: "acme_challenge_type",
			label: "acmeChallenge",
			type: "select",
			half: true,
			options: [
				{ value: "http-01", label: t("http01") },
				{ value: "dns-01", label: t("dns01") },
			],
		},
		{ key: "cert_pem", label: "certPem", type: "textarea" },
		{ key: "key_pem", label: "keyPem", type: "textarea" },
	];
	const run = (name: string) => async (row: Certificate) => {
		try {
			const out = await certRes.action(row.id, name);
			if (name === "download" && out && typeof out === "object") {
				const blob = new Blob([JSON.stringify(out, null, 3)], { type: "application/json" });
				const a = document.createElement("a");
				a.href = URL.createObjectURL(blob);
				a.download = `certificate-${row.id}.json`;
				a.click();
				URL.revokeObjectURL(a.href);
			}
			toast.push("success", t("saved"));
		} catch (e) {
			toast.push("error", e instanceof ApiError ? e.message : t("serverError"));
		}
	};
	const expiryCell = (r: Certificate) => {
		if (!r.expires_at) return <span className="text-muted-foreground">—</span>;
		const days = daysUntil(r.expires_at);
		const pill =
			days < 0 ? (
				<Pill tone="destructive">{t("expired")}</Pill>
			) : days === 0 ? (
				<Pill tone="warning">{t("expiresToday")}</Pill>
			) : (
				<Pill tone={days <= 30 ? "warning" : "success"}>
					{days} {t("daysLeft")}
				</Pill>
			);
		return (
			<div>
				<div>{pill}</div>
				<div className="mt-[3px] text-[12px] text-muted-foreground tabular-nums" dir="ltr">
					{new Date(r.expires_at).toLocaleDateString()}
				</div>
			</div>
		);
	};
	const columns: Column<Certificate>[] = [
		{
			label: "domains",
			render: (r) => (
				<TwoLine
					title={<span dir="ltr" className="break-all">{r.domain_names.join(", ")}</span>}
					sub={
						<>
							{r.provider === "letsencrypt" ? <CfIcon name="product-ssl" size={14} /> : <IconKey size={14} />}
							{r.provider === "letsencrypt" ? t("letsencrypt") : t("customCert")}
						</>
					}
				/>
			),
		},
		{ label: "expires", render: expiryCell },
	];
	return (
		<CrudPage<Certificate>
			title="certificates"
			icon={<CfIcon name="product-ssl" size={20} />}
			description="descCertificates"
			resource={certRes}
			columns={columns}
			fields={fields}
			searchText={(r) => r.domain_names.join(" ")}
			defaults={{ provider: "letsencrypt", domain_names: [], cert_pem: "", key_pem: "", auto_renew: true, acme_challenge_type: "http-01", acme_dns_provider: "cloudflare" }}
			canToggle={false}
			extraActions={(row) => (
				<>
					<Button variant="ghost" iconOnly className="max-md:min-h-9 max-md:min-w-9" title={t("renew")} onClick={() => run("renew")(row)}>
						<CfIcon name="clock-refresh" size={18} />
					</Button>
					<Button variant="ghost" iconOnly className="max-md:min-h-9 max-md:min-w-9" title={t("validate")} onClick={() => run("validate")(row)}>
						<IconShieldCheck size={18} />
					</Button>
					<Button variant="ghost" iconOnly className="max-md:min-h-9 max-md:min-w-9" title={t("testHttp")} onClick={() => run("test-http")(row)}>
						<IconWorldWww size={18} />
					</Button>
					<Button variant="ghost" iconOnly className="max-md:min-h-9 max-md:min-w-9" title={t("download")} onClick={() => run("download")(row)}>
						<IconDownload size={18} />
					</Button>
				</>
			)}
		/>
	);
}

/* ---------- Access Lists ---------- */

export function AccessListsPage() {
	const { t } = useLocale();
	const fields: FieldDef[] = [
		{ key: "name", label: "name", type: "text", required: true },
		{ key: "satisfy_any", label: "satisfyAny", type: "checkbox", half: true },
		{ key: "pass_auth", label: "passAuth", type: "checkbox", half: true },
		{ key: "items", label: "authItems", type: "authItems" },
		{ key: "clients", label: "clients", type: "clients" },
	];
	const columns: Column<AccessList>[] = [
		{
			label: "name",
			render: (r) => (
				<TwoLine
					title={r.name}
					sub={
						<span className="tabular-nums">
							{r.items?.length ?? 0} {t("authItems")} · {r.clients?.length ?? 0} {t("clients")}
						</span>
					}
				/>
			),
		},
		{
			label: "proxyHosts",
			render: (r) => <span className="tabular-nums">{r.proxy_host_count ?? "—"}</span>,
		},
	];
	return (
		<CrudPage<AccessList>
			title="accessLists"
			icon={<CfIcon name="product-access" size={20} />}
			description="descAccessLists"
			resource={accessRes}
			columns={columns}
			fields={fields}
			searchText={(r) => r.name}
			defaults={{ name: "", satisfy_any: true, pass_auth: false, items: [], clients: [] }}
			canToggle={false}
		/>
	);
}

/* ---------- Users ---------- */

export function UsersPage() {
	const { t } = useLocale();
	const [meId, setMeId] = useState<number | null>(null);
	useEffect(() => { api.me().then((me) => setMeId(me.id)).catch(() => setMeId(null)); }, []);
	const wrapped = useMemo<Resource<User>>(() => {
		const out = (b: Partial<User>) => {
			const o = { ...(b as Record<string, unknown>) };
			/* Roles stay a full array end to end — never truncated to
			   the first entry (a user may hold several roles). */
			o.roles = Array.isArray(o.roles) ? [...new Set(o.roles.map(String))] : o.roles ? [String(o.roles)] : ["user"];
			if (!o.password) delete o.password;
			return o as Partial<User>;
		};
		return {
			...userRes,
			create: async (b) => userRes.create(out(b)),
			update: async (id, b) => userRes.update(id, out(b)),
		};
	}, []);
	const fields: FieldDef[] = [
		{ key: "name", label: "name", type: "text", required: true },
		{ key: "email", label: "email", type: "email", required: true, validate: "email" },
		{ key: "password", label: "newPassword", type: "password", validate: "password" },
		{
			key: "roles",
			label: "roles",
			type: "multiselect",
			required: true,
			options: [
				{ value: "admin", label: t("roleAdmin") },
				{ value: "user", label: t("user") },
				{ value: "viewer", label: t("roleViewer") },
			],
		},
	];
	const rolePill = (role: string) => {
		if (role === "admin") return <Pill tone="primary">{t("roleAdmin")}</Pill>;
		if (role === "viewer") return <Pill tone="muted">{t("roleViewer")}</Pill>;
		if (role === "user") return <Pill tone="muted">{t("user")}</Pill>;
		return <Pill tone="muted">{role}</Pill>;
	};
	const columns: Column<User>[] = [
		{
			label: "name",
			render: (r) => (
				<TwoLine
					title={r.name}
					sub={<span dir="ltr" className="min-w-0 break-all">{r.email}</span>}
				/>
			),
		},
		{
			label: "roles",
			render: (r) => (
				<span className="inline-flex flex-wrap gap-1.5">
					{r.is_owner && <Pill tone="warning">{t("roleOwner")}</Pill>}
					{(Array.isArray(r.roles) ? r.roles : [String(r.roles)]).map((role) => (
						<span key={role}>{rolePill(role)}</span>
					))}
				</span>
			),
		},
		{ label: "status", render: (r) => <Badge on={r.enabled} labelOn={t("enabled")} labelOff={t("disabled")} /> },
	];
	return (
		<CrudPage<User>
			title="users"
			icon={<IconUsers size={20} />}
			description="descUsers"
			resource={wrapped}
			columns={columns}
			fields={fields}
			searchText={(r) => `${r.name} ${r.email}`}
			canDeleteRow={(r) => !r.is_owner}
			canToggleRow={(r) => !r.is_owner || r.id === meId}
			fieldsFor={(editing) =>
				editing && editing.id !== meId && (editing.is_owner || editing.roles?.includes("admin"))
					? fields.filter((f) => f.key !== "password")
					: fields
			}
			defaults={{ name: "", email: "", roles: ["user"], password: "", enabled: true }}
		/>
	);
}
