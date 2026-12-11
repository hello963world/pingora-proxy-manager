import {
	IconAccessPoint,
	IconCertificate,
	IconDashboard,
	IconFileText,
	IconHistory,
	IconListCheck,
	IconLogout,
	IconRoute,
	IconSettings,
	IconUsers,
} from "@tabler/icons-react";
import { useEffect, useState, type ReactNode } from "react";
import { Link, Navigate, Route, Routes, useLocation, useNavigate } from "react-router-dom";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { api, ApiError, getToken, setToken } from "./api/client";
import type { User } from "./api/types";
import { Button } from "./components/primitives";
import { LangSwitch, Spinner, ThemeSwitch } from "./components/ui";
import { useLocale } from "./context/LocaleContext";
import { LoginPage, SetupPage } from "./pages/Auth";
import { DashboardPage } from "./pages/Dashboard";
import { AccessListsPage, CertificatesPage, UsersPage } from "./pages/Manage";
import { AuditLogPage, LogsPage, SettingsPage } from "./pages/Misc";
import { DeadHostsPage, ProxyHostsPage, RedirectionHostsPage, StreamsPage } from "./pages/Hosts";

type Gate = "checking" | "setup" | "login" | "ready";

function useGate(): Gate {
	const [gate, setGate] = useState<Gate>("checking");
	const location = useLocation();
	useEffect(() => {
		let alive = true;
		(async () => {
			try {
				const s = await api.setupStatus();
				if (!alive) return;
				if (s && typeof s === "object" && "setup" in s && s.setup === false) {
					setGate("setup");
					return;
				}
			} catch (e) {
				if (e instanceof ApiError && e.status === 409) {
					if (alive) setGate("setup");
					return;
				}
				// If the setup endpoint is unreachable, fall through to auth gate.
			}
			if (alive) setGate(getToken() ? "ready" : "login");
		})();
		return () => {
			alive = false;
		};
	}, [location.pathname]);
	return gate;
}

function NavItem({ to, icon, label }: { to: string; icon: ReactNode; label: string }) {
	const location = useLocation();
	const active = location.pathname === to;
	return (
		<Link to={to} className={`ppm-nav-item${active ? " active" : ""}`}>
			{icon}
			<span>{label}</span>
		</Link>
	);
}

function Layout({ children }: { children: ReactNode }) {
	const { t } = useLocale();
	const navigate = useNavigate();
	const [me, setMe] = useState<User | null>(null);
	const [version, setVersion] = useState("");
	useEffect(() => {
		api.me().then(setMe).catch(() => {});
		api
			.dashboard()
			.then((d) => setVersion(d.version ?? ""))
			.catch(() => {});
	}, []);
	const logout = () => {
		setToken(null);
		navigate("/login", { replace: true });
	};
	const groups: { label: string; items: { to: string; icon: ReactNode; label: string }[] }[] = [
		{
			label: t("navOverview"),
			items: [{ to: "/", icon: <IconDashboard size={16} />, label: t("dashboard") }],
		},
		{
			label: t("navHosts"),
			items: [
				{ to: "/hosts/proxy", icon: <IconRoute size={16} />, label: t("proxyHosts") },
				{ to: "/hosts/redirection", icon: <IconRoute size={16} />, label: t("redirectionHosts") },
				{ to: "/hosts/404", icon: <IconFileText size={16} />, label: t("deadHosts") },
				{ to: "/hosts/streams", icon: <IconAccessPoint size={16} />, label: t("streams") },
			],
		},
		{
			label: t("navSecurity"),
			items: [
				{ to: "/certificates", icon: <IconCertificate size={16} />, label: t("certificates") },
				{ to: "/access", icon: <IconListCheck size={16} />, label: t("accessLists") },
			],
		},
		{
			label: t("navSystem"),
			items: [
				{ to: "/users", icon: <IconUsers size={16} />, label: t("users") },
				{ to: "/audit-log", icon: <IconHistory size={16} />, label: t("auditLog") },
				{ to: "/logs", icon: <IconFileText size={16} />, label: t("logs") },
				{ to: "/settings", icon: <IconSettings size={16} />, label: t("settings") },
			],
		},
	];
	return (
		<div className="ppm-shell">
			<aside className="ppm-sidebar">
				<div className="ppm-brand">
					<img className="ppm-logo" src="/logo.svg" alt="" width="30" height="30" />
					<div className="ppm-brand-text">
						<span className="ppm-brand-name">{t("appName")}</span>
						{version && (
							<span className="ppm-brand-version">
								{t("version")} <span dir="ltr">{version}</span>
							</span>
						)}
					</div>
				</div>
				<nav className="ppm-nav">
					{groups.map((g) => (
						<div key={g.label} className="ppm-nav-group">
							<div className="ppm-nav-label">{g.label}</div>
							{g.items.map((item) => (
								<NavItem key={item.to} to={item.to} icon={item.icon} label={item.label} />
							))}
						</div>
					))}
				</nav>
				<div className="ppm-sidebar-foot">
					<LangSwitch />
					<ThemeSwitch />
					<div className="ppm-user-card">
						<Avatar className="size-[30px]">
							<AvatarFallback className="bg-[image:var(--brand-gradient)] font-bold text-primary-foreground">
								{(me?.name ?? "—").trim().charAt(0).toUpperCase()}
							</AvatarFallback>
						</Avatar>
						<div className="ppm-user-meta">
							<span className="ppm-user-name">{me?.name ?? "—"}</span>
							<span className="ppm-user-email" dir="ltr">
								{me?.email ?? ""}
							</span>
						</div>
						<Button variant="ghost-danger" iconOnly title={t("logout")} aria-label={t("logout")} onClick={logout}>
							<IconLogout size={16} />
						</Button>
					</div>
				</div>
			</aside>
			<main className="ppm-main">{children}</main>
		</div>
	);
}

function NotFoundPage() {
	const { t } = useLocale();
	return (
		<Empty>
			<EmptyHeader>
				<img className="ppm-auth-logo" src="/logo.svg" alt="" width="36" height="36" />
				<div className="ppm-notfound-code" dir="ltr">
					404
				</div>
				<EmptyTitle className="text-[15px] font-semibold">{t("notFoundTitle")}</EmptyTitle>
				<EmptyDescription>{t("notFoundBody")}</EmptyDescription>
			</EmptyHeader>
			<EmptyContent>
				<Button variant="primary" render={<Link to="/" />}>
					{t("backHome")}
				</Button>
			</EmptyContent>
		</Empty>
	);
}

export default function App() {
	const gate = useGate();
	const location = useLocation();
	if (gate === "checking") return <Spinner />;
	if (gate === "setup" && location.pathname !== "/setup") return <Navigate to="/setup" replace />;
	if (gate === "login" && location.pathname !== "/login") return <Navigate to="/login" replace />;
	if ((gate === "ready" || gate === "setup") && location.pathname === "/login" && getToken())
		return <Navigate to="/" replace />;

	if (location.pathname === "/setup" || location.pathname === "/login") {
		return (
			<Routes>
				<Route path="/setup" element={<SetupPage />} />
				<Route path="/login" element={<LoginPage />} />
			</Routes>
		);
	}
	return (
		<Layout>
			<Routes>
				<Route path="/" element={<DashboardPage />} />
				<Route path="/hosts/proxy" element={<ProxyHostsPage />} />
				<Route path="/hosts/redirection" element={<RedirectionHostsPage />} />
				<Route path="/hosts/404" element={<DeadHostsPage />} />
				<Route path="/hosts/streams" element={<StreamsPage />} />
				<Route path="/certificates" element={<CertificatesPage />} />
				<Route path="/access" element={<AccessListsPage />} />
				<Route path="/users" element={<UsersPage />} />
				<Route path="/audit-log" element={<AuditLogPage />} />
				<Route path="/logs" element={<LogsPage />} />
				<Route path="/settings" element={<SettingsPage />} />
				<Route path="*" element={<NotFoundPage />} />
			</Routes>
		</Layout>
	);
}
