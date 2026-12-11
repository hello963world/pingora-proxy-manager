import { IconArrowsExchange, IconFileText, IconRoute } from "@tabler/icons-react";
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
			options: [{ value: "", label: t("none") }, ...certs.map((c) => ({ value: String(c.id), label: c.nice_name }))],
		},
		{ key: "ssl_forced", label: "forceSsl", type: "checkbox", help: "forceSslDesc", half: true },
		{ key: "http2_support", label: "http2", type: "checkbox", help: "http2Desc", half: true },
		{ key: "hsts_enabled", label: "hsts", type: "checkbox", help: "hstsDesc", half: true },
		{ key: "hsts_subdomains", label: "hstsSubdomains", type: "checkbox", help: "hstsSubdomainsDesc", half: true },
		{ key: "block_exploits", label: "blockExploits", type: "checkbox", help: "blockExploitsDesc", half: true },
		{ key: "websocket_support", label: "websocket", type: "checkbox", help: "websocketDesc", half: true },
		{
			key: "access_list_id",
			label: "accessList",
			type: "select",
			options: [{ value: "", label: t("none") }, ...lists.map((l) => ({ value: String(l.id), label: l.name }))],
		},
		{ key: "locations", label: "locations", type: "locations" },
		{ key: "advanced_config", label: "advancedConfig", type: "textarea" },
		{ key: "enabled", label: "enabled", type: "checkbox", help: "enabledDesc" },
	];
	const columns: Column<ProxyHost>[] = [
		{ label: "domains", render: (r) => <span dir="ltr">{r.domain_names.join(", ")}</span> },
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
	const res = useMemo(() => coerce(redirectRes, ["certificate_id"]), [certs]);
	const fields: FieldDef[] = [
		{ key: "domain_names", label: "domains", type: "domains", required: true },
		{ key: "forward_scheme", label: "scheme", type: "select", options: schemeOptions, row: "forward", width: 160 },
		{
			key: "forward_http_code",
			label: "httpCode",
			type: "select",
			options: [301, 302, 307, 308].map((c) => ({ value: String(c), label: String(c) })),
			row: "forward",
			width: 120,
		},
		{ key: "forward_domain_name", label: "forwardDomain", type: "text", required: true },
		{
			key: "certificate_id",
			label: "certificate",
			type: "select",
			options: [{ value: "", label: t("none") }, ...certs.map((c) => ({ value: String(c.id), label: c.nice_name }))],
		},
		{ key: "preserve_path", label: "preservePath", type: "checkbox", help: "preservePathDesc", half: true },
		{ key: "ssl_forced", label: "forceSsl", type: "checkbox", help: "forceSslDesc", half: true },
		{ key: "http2_support", label: "http2", type: "checkbox", help: "http2Desc", half: true },
		{ key: "hsts_enabled", label: "hsts", type: "checkbox", help: "hstsDesc", half: true },
		{ key: "block_exploits", label: "blockExploits", type: "checkbox", help: "blockExploitsDesc", half: true },
		{ key: "enabled", label: "enabled", type: "checkbox", help: "enabledDesc", half: true },
	];
	const columns: Column<RedirectionHost>[] = [
		{ label: "domains", render: (r) => <span dir="ltr">{r.domain_names.join(", ")}</span> },
		{ label: "destination", render: (r) => <span dir="ltr">{`${r.forward_scheme}://${r.forward_domain_name}`}</span> },
		{ label: "httpCode", render: (r) => r.forward_http_code },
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
			searchText={(r) => `${r.domain_names.join(" ")} ${r.forward_domain_name}`}
			defaults={{
				domain_names: [],
				forward_scheme: "https",
				forward_domain_name: "",
				preserve_path: true,
				forward_http_code: 302,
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
			options: [{ value: "", label: t("none") }, ...certs.map((c) => ({ value: String(c.id), label: c.nice_name }))],
		},
		{ key: "ssl_forced", label: "forceSsl", type: "checkbox", help: "forceSslDesc", half: true },
		{ key: "http2_support", label: "http2", type: "checkbox", help: "http2Desc", half: true },
		{ key: "hsts_enabled", label: "hsts", type: "checkbox", help: "hstsDesc", half: true },
		{ key: "enabled", label: "enabled", type: "checkbox", help: "enabledDesc", half: true },
	];
	const columns: Column<DeadHost>[] = [
		{ label: "domains", render: (r) => <span dir="ltr">{r.domain_names.join(", ")}</span> },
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
	const res = useMemo(() => coerce(streamRes, ["certificate_id", "incoming_port", "forwarding_port"]), [certs]);
	const fields: FieldDef[] = [
		{ key: "incoming_port", label: "incomingPort", type: "number", required: true, validate: "port", half: true },
		{ key: "forwarding_host", label: "forwardHost", type: "text", required: true, row: "forward" },
		{ key: "forwarding_port", label: "forwardPort", type: "number", required: true, validate: "port", row: "forward", width: 120 },
		{ key: "tcp_forwarding", label: "tcp", type: "checkbox", help: "tcpDesc", half: true },
		{ key: "udp_forwarding", label: "udp", type: "checkbox", help: "udpDesc", half: true },
		{
			key: "certificate_id",
			label: "certificate",
			type: "select",
			options: [{ value: "", label: t("none") }, ...certs.map((c) => ({ value: String(c.id), label: c.nice_name }))],
		},
		{ key: "ssl_forced", label: "forceSsl", type: "checkbox", help: "forceSslDesc", half: true },
		{ key: "enabled", label: "enabled", type: "checkbox", help: "enabledDesc", half: true },
	];
	const columns: Column<Stream>[] = [
		{ label: "incomingPort", render: (r) => r.incoming_port },
		{ label: "destination", render: (r) => <span dir="ltr">{`${r.forwarding_host}:${r.forwarding_port}`}</span> },
		{
			label: "tcp",
			render: (r) =>
				[r.tcp_forwarding ? "TCP" : null, r.udp_forwarding ? "UDP" : null].filter(Boolean).join(" + ") || (
					<span className="text-muted-foreground">—</span>
				),
		},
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
			searchText={(r) => `${r.incoming_port} ${r.forwarding_host}`}
			defaults={{
				incoming_port: 0,
				forwarding_host: "",
				forwarding_port: 0,
				tcp_forwarding: true,
				udp_forwarding: false,
				certificate_id: null,
				ssl_forced: false,
				enabled: true,
			}}
		/>
	);
}
