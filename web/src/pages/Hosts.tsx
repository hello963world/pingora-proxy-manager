import { IconArrowsExchange, IconExternalLink, IconFileText, IconRoute } from "@tabler/icons-react";
import { useEffect, useMemo, useState } from "react";
import { resource, type Resource } from "../api/client";
import type { AccessList, Certificate, DeadHost, ProxyHost, RedirectionHost, Stream } from "../api/types";
import { CfIcon } from "../components/CfIcon";
import { CrudPage, type Column } from "../components/CrudPage";
import type { FieldDef } from "../components/Form";
import { Badge } from "../components/ui";
import { useLocale } from "../context/LocaleContext";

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
		for (const k of keys) out[k] = out[k] === "" || out[k] === undefined ? null : Number(out[k]);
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
		<span dir="ltr">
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
								className="group inline-flex items-center gap-1 text-primary hover:underline"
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

export function ProxyHostsPage() {
	const { t } = useLocale();
	const { certs, lists } = useSelectOptions();
	const res = useMemo(() => coerce(proxyRes, ["certificate_id", "access_list_id", "forward_port"]), [certs, lists]);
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
		{ key: "ssl_forced", label: "forceSsl", type: "checkbox", help: "forceSslDesc", half: true },
		{ key: "http2_support", label: "http2", type: "checkbox", help: "http2Desc", half: true },
		{ key: "hsts_enabled", label: "hsts", type: "checkbox", help: "hstsDesc", half: true },
		{ key: "hsts_subdomains", label: "hstsSubdomains", type: "checkbox", help: "hstsSubdomainsDesc", half: true },
		{ key: "block_exploits", label: "blockExploits", type: "checkbox", help: "blockExploitsDesc", half: true },
		{ key: "websocket_support", label: "websocket", type: "checkbox", help: "websocketDesc", half: true },
		{ key: "error_pages", label: "errorPages", type: "checkbox", help: "errorPagesDesc", half: true },
		{ key: "enabled", label: "enabled", type: "checkbox", help: "enabledDesc", half: true },
		{
			key: "access_list_id",
			label: "accessList",
			type: "select",
			options: [{ value: "", label: t("none") }, ...lists.map((l) => ({ value: String(l.id), label: l.name }))],
		},
		{ key: "locations", label: "locations", type: "locations" },
		{ key: "advanced_config", label: "advancedConfig", type: "textarea" },
	];
	const columns: Column<ProxyHost>[] = [
		{ label: "domains", render: (r) => <DomainLinks domains={r.domain_names} /> },
		{ label: "destination", render: (r) => <span dir="ltr">{`${r.forward_scheme}://${r.forward_host}:${r.forward_port}`}</span> },
		{
			label: "ssl",
			render: (r) =>
				r.certificate_id ? (
					<Badge on={r.ssl_forced} labelOn={t("forceSsl")} labelOff={t("ssl")} />
				) : (
					<span className="text-muted-foreground">{t("none")}</span>
				),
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
			searchText={(r) => `${r.domain_names.join(" ")} ${r.forward_host}`}
			defaults={{
				domain_names: [],
				forward_scheme: "http",
				forward_host: "",
				forward_port: 80,
				certificate_id: null,
				ssl_forced: false,
				http2_support: false,
				hsts_enabled: false,
				hsts_subdomains: false,
				block_exploits: true,
				websocket_support: false,
				error_pages: true,
				access_list_id: null,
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
		{ key: "enabled", label: "enabled", type: "checkbox", help: "enabledDesc", half: true },
	];
	const columns: Column<Stream>[] = [
		{ label: "incomingPort", render: (r) => r.incoming_port },
		{ label: "destination", render: (r) => <span dir="ltr">{`${r.forward_host}:${r.forward_port}`}</span> },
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
				enabled: true,
			}}
		/>
	);
}
