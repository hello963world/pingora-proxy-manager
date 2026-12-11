import { IconCertificate, IconDownload, IconKey, IconListCheck, IconRefresh, IconShieldCheck, IconUsers, IconWorldWww } from "@tabler/icons-react";
import { useMemo, type ReactNode } from "react";
import { ApiError, resource, type Resource } from "../api/client";
import type { AccessList, Certificate, User } from "../api/types";
import { CrudCf, type Column, type FieldDef } from "../CrudCf";
import { Badge, Button, Pill } from "../ui";
import { useLocale } from "../context/LocaleContext";
import { useToast } from "../context/ToastContext";

const certRes = resource<Certificate>("certificates");
const accessRes = resource<AccessList>("access-lists");
const userRes = resource<User>("users");

/* ---------- shared cell patterns ---------- */

/** Two-line table cell: title on the first line, muted sub-line below. */
function TwoLine({ title, sub }: { title: ReactNode; sub: ReactNode }) {
	return (
		<div>
			<div style={{ fontWeight: 500 }}>{title}</div>
			<div className="cf-muted" style={{ marginTop: 3, display: "flex", alignItems: "center", gap: 6, fontSize: 12 }}>
				{sub}
			</div>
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
		{ key: "nice_name", label: "niceName", type: "text", required: true },
		{
			key: "provider",
			label: "provider",
			type: "select",
			options: [
				{ value: "letsencrypt", label: t("letsencrypt") },
				{ value: "other", label: t("customCert") },
			],
			width: 200,
		},
		{ key: "domain_names", label: "domains", type: "domains", required: true },
		{ key: "certificate", label: "certPem", type: "textarea" },
		{ key: "certificate_key", label: "keyPem", type: "textarea" },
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
		if (!r.expires_on) return <span className="cf-muted">—</span>;
		const days = daysUntil(r.expires_on);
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
				<div className="cf-muted" style={{ marginTop: 3, fontSize: 12, fontVariantNumeric: "tabular-nums" }} dir="ltr">
					{new Date(r.expires_on).toLocaleDateString()}
				</div>
			</div>
		);
	};
	const columns: Column<Certificate>[] = [
		{
			label: "domains",
			render: (r) => (
				<TwoLine
					title={<span dir="ltr">{r.domain_names.join(", ")}</span>}
					sub={
						<>
							{r.provider === "letsencrypt" ? <IconCertificate size={14} /> : <IconKey size={14} />}
							{r.provider === "letsencrypt" ? t("letsencrypt") : t("customCert")}
						</>
					}
				/>
			),
		},
		{ label: "niceName", render: (r) => r.nice_name },
		{ label: "expires", render: expiryCell },
	];
	return (
		<CrudCf<Certificate>
			title="certificates"
			icon={<IconCertificate size={20} />}
			description="descCertificates"
			resource={certRes}
			columns={columns}
			fields={fields}
			searchText={(r) => `${r.nice_name} ${r.domain_names.join(" ")}`}
			defaults={{ nice_name: "", provider: "letsencrypt", domain_names: [], certificate: "", certificate_key: "" }}
			canToggle={false}
			extraActions={(row) => (
				<>
					<Button variant="ghost" iconOnly title={t("renew")} onClick={() => run("renew")(row)}>
						<IconRefresh size={18} />
					</Button>
					<Button variant="ghost" iconOnly title={t("validate")} onClick={() => run("validate")(row)}>
						<IconShieldCheck size={18} />
					</Button>
					<Button variant="ghost" iconOnly title={t("testHttp")} onClick={() => run("test-http")(row)}>
						<IconWorldWww size={18} />
					</Button>
					<Button variant="ghost" iconOnly title={t("download")} onClick={() => run("download")(row)}>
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
						<span style={{ fontVariantNumeric: "tabular-nums" }}>
							{r.items?.length ?? 0} {t("authItems")} · {r.clients?.length ?? 0} {t("clients")}
						</span>
					}
				/>
			),
		},
		{
			label: "proxyHosts",
			render: (r) => <span style={{ fontVariantNumeric: "tabular-nums" }}>{r.proxy_host_count ?? "—"}</span>,
		},
	];
	return (
		<CrudCf<AccessList>
			title="accessLists"
			icon={<IconListCheck size={20} />}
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
	const wrapped = useMemo<Resource<User>>(() => {
		const out = (b: Partial<User>) => {
			const o = { ...(b as Record<string, unknown>) };
			if (typeof o.roles === "string") o.roles = [o.roles];
			if (!o.password) delete o.password;
			return o as Partial<User>;
		};
		const into = (u: User) => ({ ...u, roles: (u.roles?.[0] ?? "user") as unknown as string[] });
		return {
			...userRes,
			list: async () => (await userRes.list()).map(into),
			create: async (b) => into(await userRes.create(out(b))),
			update: async (id, b) => into(await userRes.update(id, out(b))),
		};
	}, []);
	const fields: FieldDef[] = [
		{ key: "name", label: "name", type: "text", required: true },
		{ key: "nickname", label: "nickname", type: "text" },
		{ key: "email", label: "email", type: "email", required: true, validate: "email" },
		{
			key: "roles",
			label: "roles",
			type: "select",
			options: [
				{ value: "admin", label: "admin" },
				{ value: "user", label: "user" },
			],
			width: 200,
		},
		{ key: "password", label: "newPassword", type: "password", validate: "password" },
		{ key: "is_disabled", label: "disabled", type: "checkbox", half: true },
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
					sub={<span dir="ltr">{r.email}</span>}
				/>
			),
		},
		{
			label: "roles",
			render: (r) => (
				<span style={{ display: "inline-flex", flexWrap: "wrap", gap: 6 }}>
					{(Array.isArray(r.roles) ? r.roles : [String(r.roles)]).map((role) => (
						<span key={role}>{rolePill(role)}</span>
					))}
				</span>
			),
		},
		{ label: "status", render: (r) => <Badge on={!r.is_disabled} labelOn={t("enabled")} labelOff={t("disabled")} /> },
	];
	return (
		<CrudCf<User>
			title="users"
			icon={<IconUsers size={20} />}
			description="descUsers"
			resource={wrapped}
			columns={columns}
			fields={fields}
			searchText={(r) => `${r.name} ${r.email}`}
			defaults={{ name: "", nickname: "", email: "", roles: "user" as unknown as string[], password: "", is_disabled: false }}
		/>
	);
}
