import {
	IconAccessPoint,
	IconCertificate,
	IconDashboard,
	IconFileText,
	IconHistory,
	IconListCheck,
	IconLogout,
	IconMenu2,
	IconRoute,
	IconSettings,
	IconUsers,
} from "@tabler/icons-react";
import { lazy, Suspense, useEffect, useState, type ReactNode } from "react";
import { api, ApiError, getToken, setToken } from "./api/client";
import type { User } from "./api/types";
import { useLocale } from "./context/LocaleContext";
import { Link, Navigate, Route, Routes, useLocation, useNavigate } from "./router";
import { Button, LangSwitch, Spinner, ThemeSwitch } from "./ui";
import { LoginPage, SetupPage } from "./pages/Auth";
import { DashboardPage } from "./pages/Dashboard";

// Non-landing pages are code-split out of the island's first paint:
// each page module loads on first navigation to it, behind the cf
// Spinner fallback (see the Suspense boundary in App below). Auth and
// Dashboard stay static — they are the gate and the landing route.
const ProxyHostsPage = lazy(() => import("./pages/Hosts").then((m) => ({ default: m.ProxyHostsPage })));
const RedirectionHostsPage = lazy(() => import("./pages/Hosts").then((m) => ({ default: m.RedirectionHostsPage })));
const DeadHostsPage = lazy(() => import("./pages/Hosts").then((m) => ({ default: m.DeadHostsPage })));
const StreamsPage = lazy(() => import("./pages/Hosts").then((m) => ({ default: m.StreamsPage })));
const CertificatesPage = lazy(() => import("./pages/Manage").then((m) => ({ default: m.CertificatesPage })));
const AccessListsPage = lazy(() => import("./pages/Manage").then((m) => ({ default: m.AccessListsPage })));
const UsersPage = lazy(() => import("./pages/Manage").then((m) => ({ default: m.UsersPage })));
const AuditLogPage = lazy(() => import("./pages/Misc").then((m) => ({ default: m.AuditLogPage })));
const LogsPage = lazy(() => import("./pages/Misc").then((m) => ({ default: m.LogsPage })));
const SettingsPage = lazy(() => import("./pages/Misc").then((m) => ({ default: m.SettingsPage })));
const ProfilePage = lazy(() => import("./pages/Profile").then((m) => ({ default: m.ProfilePage })));

type Gate = "checking" | "setup" | "login" | "ready";

// Boot-once setup check: GET /api/setup runs exactly once per island
// boot and the definitive answer is cached at module level. Later
// route changes only re-derive the gate from the cached result plus
// the current token — navigation never re-hits the endpoint. A null
// result means the endpoint was unreachable; it is not cached, so the
// next route change retries, mirroring the old fall-through behavior.
let setupDoneCache: boolean | null = null;
let setupInflight: Promise<boolean | null> | null = null;

function fetchSetupDone(): Promise<boolean | null> {
	if (setupDoneCache !== null) return Promise.resolve(setupDoneCache);
	if (!setupInflight) {
		setupInflight = (async () => {
			try {
				const s = await api.setupStatus();
				setupDoneCache = !(s && typeof s === "object" && "setup" in s && s.setup === false);
			} catch (e) {
				if (e instanceof ApiError && e.status === 409) setupDoneCache = false;
				// If the setup endpoint is unreachable, fall through to auth gate.
			}
			setupInflight = null;
			return setupDoneCache;
		})();
	}
	return setupInflight;
}

function useGate(): Gate {
	const [gate, setGate] = useState<Gate>("checking");
	const location = useLocation();
	useEffect(() => {
		let alive = true;
		(async () => {
			const setupDone = await fetchSetupDone();
			if (!alive) return;
			// A token can only exist once setup has completed (login and
			// the setup flow both issue one), so a token also releases
			// the first-run gate without a refetch.
			if (setupDone === false && !getToken()) {
				setGate("setup");
				return;
			}
			setGate(getToken() ? "ready" : "login");
		})();
		return () => {
			alive = false;
		};
	}, [location.pathname]);
	return gate;
}

/**
 * Dash shell: a 56px white top bar (brand at the start, panel name,
 * language/theme at the end) over a 240px sidebar + content row.
 * The sidebar is the first flex child, so in RTL it lands on the
 * right automatically. The user card sits in the sidebar footer.
 */
function Layout({ children }: { children: ReactNode }) {
	const { t } = useLocale();
	const navigate = useNavigate();
	const location = useLocation();
	const [me, setMe] = useState<User | null>(null);
	const [version, setVersion] = useState("");
	const [navOpen, setNavOpen] = useState(false);
	useEffect(() => {
		const loadMe = () => api.me().then(setMe).catch(() => {});
		loadMe();
		// The profile page announces identity changes (name/email/2FA)
		// so the sidebar user card stays current without a reload.
		window.addEventListener("ppm:me-changed", loadMe);
		api
			.dashboard()
			.then((d) => setVersion(d.version ?? ""))
			.catch(() => {});
		return () => window.removeEventListener("ppm:me-changed", loadMe);
	}, []);
	useEffect(() => {
		setNavOpen(false);
	}, [location.pathname]);
	const logout = () => {
		setToken(null);
		navigate("/login", { replace: true });
	};
	const groups: { label: string; items: { to: string; icon: ReactNode; label: string }[] }[] = [
		{
			label: t("navOverview"),
			items: [{ to: "/", icon: <IconDashboard size={18} />, label: t("dashboard") }],
		},
		{
			label: t("navHosts"),
			items: [
				{ to: "/hosts/proxy", icon: <IconRoute size={18} />, label: t("proxyHosts") },
				{ to: "/hosts/redirection", icon: <IconRoute size={18} />, label: t("redirectionHosts") },
				{ to: "/hosts/404", icon: <IconFileText size={18} />, label: t("deadHosts") },
				{ to: "/hosts/streams", icon: <IconAccessPoint size={18} />, label: t("streams") },
			],
		},
		{
			label: t("navSecurity"),
			items: [
				{ to: "/certificates", icon: <IconCertificate size={18} />, label: t("certificates") },
				{ to: "/access", icon: <IconListCheck size={18} />, label: t("accessLists") },
			],
		},
		{
			label: t("navSystem"),
			items: [
				{ to: "/users", icon: <IconUsers size={18} />, label: t("users") },
				{ to: "/audit-log", icon: <IconHistory size={18} />, label: t("auditLog") },
				{ to: "/logs", icon: <IconFileText size={18} />, label: t("logs") },
				{ to: "/settings", icon: <IconSettings size={18} />, label: t("settings") },
			],
		},
	];
	return (
		<div className="cf-app">
			<header className="cf-topbar">
				<button
					type="button"
					className="cf-icon-btn cf-nav-toggle"
					aria-label="Menu"
					onClick={() => setNavOpen((v) => !v)}
				>
					<IconMenu2 size={20} />
				</button>
				<Link to="/" className="cf-topbar-brand">
					<img src="/logo.svg" alt="" width={28} height={28} />
					<span className="cf-brand-name">{t("appName")}</span>
				</Link>
				<div className="cf-topbar-end">
					<LangSwitch />
					<ThemeSwitch />
				</div>
			</header>
			<div className="cf-shell">
				<aside className={`cf-sidebar${navOpen ? " is-open" : ""}`}>
					{groups.map((g) => (
						<nav key={g.label} className="cf-nav-group" aria-label={g.label}>
							<div className="cf-nav-group-label">{g.label}</div>
							{g.items.map((item) => (
								<Link
									key={item.to}
									to={item.to}
									className={`cf-nav-item${location.pathname === item.to ? " is-active" : ""}`}
								>
									{item.icon}
									<span>{item.label}</span>
								</Link>
							))}
						</nav>
					))}
					<div className="cf-sidebar-footer">
						<div className="cf-user-card">
							<Link to="/profile" className="cf-user-link">
								<span className="cf-avatar" aria-hidden="true">
									{(me?.name ?? "—").trim().charAt(0).toUpperCase()}
								</span>
								<span className="cf-user-meta">
									<span className="cf-user-name">{me?.name ?? "—"}</span>
									<span className="cf-user-email" dir="ltr">
										{me?.email ?? ""}
									</span>
								</span>
							</Link>
							<Button variant="ghost-danger" iconOnly title={t("logout")} aria-label={t("logout")} onClick={logout}>
								<IconLogout size={16} />
							</Button>
						</div>
						{version && (
							<div style={{ padding: "4px 10px 0", fontSize: 12, color: "var(--cf-text-3)" }}>
								{t("version")} <span dir="ltr">{version}</span>
							</div>
						)}
					</div>
				</aside>
				<main className="cf-main">{children}</main>
			</div>
		</div>
	);
}

function NotFoundPage() {
	const { t } = useLocale();
	return (
		<div className="cf-page">
			<div className="cf-notfound">
				<img src="/logo.svg" alt="" width={36} height={36} style={{ borderRadius: 9 }} />
				<div className="cf-notfound-code" dir="ltr">
					404
				</div>
				<div style={{ fontSize: 15, fontWeight: 600, marginTop: 6 }}>{t("notFoundTitle")}</div>
				<p style={{ color: "var(--cf-text-2)", margin: "4px 0 18px" }}>{t("notFoundBody")}</p>
				<Link to="/" className="cf-btn cf-btn--primary">
					{t("backHome")}
				</Link>
			</div>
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
			<Suspense fallback={<Spinner />}>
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
					<Route path="/profile" element={<ProfilePage />} />
					<Route path="*" element={<NotFoundPage />} />
				</Routes>
			</Suspense>
		</Layout>
	);
}
