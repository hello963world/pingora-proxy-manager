import { IconDownload, IconRefresh, IconShieldCheck, IconWorldWww } from "@tabler/icons-react";
import { useMemo } from "react";
import { ApiError, resource, type Resource } from "../api/client";
import type { AccessList, Certificate, User } from "../api/types";
import { CrudPage, type Column } from "../components/CrudPage";
import type { FieldDef } from "../components/Form";
import { Button } from "../components/primitives";
import { Badge } from "../components/ui";
import { useLocale } from "../context/LocaleContext";
import { useToast } from "../context/ToastContext";

const certRes = resource<Certificate>("certificates");
const accessRes = resource<AccessList>("access-lists");
const userRes = resource<User>("users");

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
	const columns: Column<Certificate>[] = [
		{ label: "niceName", render: (r) => r.nice_name },
		{ label: "domains", render: (r) => <span dir="ltr">{r.domain_names.join(", ")}</span> },
		{ label: "provider", render: (r) => (r.provider === "letsencrypt" ? t("letsencrypt") : t("customCert")) },
		{ label: "expires", render: (r) => (r.expires_on ? <span dir="ltr">{new Date(r.expires_on).toLocaleDateString()}</span> : "—") },
	];
	return (
		<CrudPage<Certificate>
			title="certificates"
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

export function AccessListsPage() {
	const { t } = useLocale();
	const fields: FieldDef[] = [
		{ key: "name", label: "name", type: "text", required: true },
		{ key: "satisfy_any", label: "satisfyAny", type: "checkbox" },
		{ key: "pass_auth", label: "passAuth", type: "checkbox" },
		{ key: "items", label: "authItems", type: "authItems" },
		{ key: "clients", label: "clients", type: "clients" },
	];
	const columns: Column<AccessList>[] = [
		{ label: "name", render: (r) => r.name },
		{ label: "authItems", render: (r) => r.items?.length ?? 0 },
		{ label: "clients", render: (r) => r.clients?.length ?? 0 },
		{ label: "proxyHosts", render: (r) => r.proxy_host_count ?? "—" },
	];
	return (
		<CrudPage<AccessList>
			title="accessLists"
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
		},
		{ key: "password", label: "newPassword", type: "password", validate: "password" },
		{ key: "is_disabled", label: "disabled", type: "checkbox" },
	];
	const columns: Column<User>[] = [
		{ label: "name", render: (r) => r.name },
		{ label: "email", render: (r) => <span dir="ltr">{r.email}</span> },
		{ label: "roles", render: (r) => (Array.isArray(r.roles) ? r.roles.join(", ") : String(r.roles)) },
		{ label: "status", render: (r) => <Badge on={!r.is_disabled} labelOn={t("enabled")} labelOff={t("disabled")} /> },
	];
	return (
		<CrudPage<User>
			title="users"
			description="descUsers"
			resource={wrapped}
			columns={columns}
			fields={fields}
			searchText={(r) => `${r.name} ${r.email}`}
			defaults={{ name: "", nickname: "", email: "", roles: "user" as unknown as string[], password: "", is_disabled: false }}
		/>
	);
}
