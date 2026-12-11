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
import { api, ApiError, getToken, setToken } from "./api/client";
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
	const logout = () => {
		setToken(null);
		navigate("/login", { replace: true });
	};
	return (
		<div className="ppm-shell">
			<aside className="ppm-sidebar">
				<div className="ppm-brand">
					<img className="ppm-logo" src="/logo.svg" alt="" width="36" height="36" />
					<span>{t("appName")}</span>
				</div>
				<nav className="ppm-nav">
					<NavItem to="/" icon={<IconDashboard size={21} />} label={t("dashboard")} />
					<NavItem to="/hosts/proxy" icon={<IconRoute size={21} />} label={t("proxyHosts")} />
					<NavItem to="/hosts/redirection" icon={<IconRoute size={21} />} label={t("redirectionHosts")} />
					<NavItem to="/hosts/404" icon={<IconFileText size={21} />} label={t("deadHosts")} />
					<NavItem to="/hosts/streams" icon={<IconAccessPoint size={21} />} label={t("streams")} />
					<NavItem to="/certificates" icon={<IconCertificate size={21} />} label={t("certificates")} />
					<NavItem to="/access" icon={<IconListCheck size={21} />} label={t("accessLists")} />
					<NavItem to="/users" icon={<IconUsers size={21} />} label={t("users")} />
					<NavItem to="/audit-log" icon={<IconHistory size={21} />} label={t("auditLog")} />
					<NavItem to="/logs" icon={<IconFileText size={21} />} label={t("logs")} />
					<NavItem to="/settings" icon={<IconSettings size={21} />} label={t("settings")} />
				</nav>
				<div className="ppm-sidebar-foot">
					<LangSwitch />
					<ThemeSwitch />
					<Button variant="ghost-danger" className="w-full" onClick={logout}>
						<IconLogout size={18} /> {t("logout")}
					</Button>
					<div className="ppm-owner">© 2026 Pingora Proxy Manager</div>
				</div>
			</aside>
			<main className="ppm-main">{children}</main>
		</div>
	);
}

function NotFoundPage() {
	const { t } = useLocale();
	return (
		<div className="ppm-state ppm-notfound">
			<img className="ppm-logo-lg" src="/logo.svg" alt="" width="54" height="54" />
			<div className="ppm-notfound-code" dir="ltr">
				404
			</div>
			<h2 className="m-0 text-lg font-semibold text-foreground">{t("notFoundTitle")}</h2>
			<p className="text-muted-foreground">{t("notFoundBody")}</p>
			<Button variant="primary" render={<Link to="/" />}>
				{t("backHome")}
			</Button>
		</div>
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
