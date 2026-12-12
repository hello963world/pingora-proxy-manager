import {
	IconDashboard,
	IconFileText,
	IconGauge,
	IconHistory,
	IconListCheck,
	IconLogout,
	IconRobot,
	IconArrowsExchange,
	IconRoute,
	IconSettings,
	IconShieldLock,
	IconUsers,
	IconWorld,
} from "@tabler/icons-react";
import { lazy, Suspense, useCallback, useEffect, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { Link, Navigate, Route, Routes, useLocation, useNavigate } from "react-router-dom";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import {
	Breadcrumb,
	BreadcrumbItem,
	BreadcrumbList,
	BreadcrumbPage,
	BreadcrumbSeparator,
} from "@/components/ui/breadcrumb";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import {
	Sidebar,
	SidebarContent,
	SidebarFooter,
	SidebarGroup,
	SidebarGroupContent,
	SidebarGroupLabel,
	SidebarHeader,
	SidebarInset,
	SidebarMenu,
	SidebarMenuButton,
	SidebarMenuItem,
	SidebarProvider,
	SidebarSeparator,
	SidebarTrigger,
	useSidebar,
} from "@/components/ui/sidebar";
import { api, ApiError, assetUrl, getToken, setToken } from "./api/client";
import type { User } from "./api/types";
import { AppBackground } from "./components/AppBackground";
import { CfIcon } from "./components/CfIcon";
import { Button } from "./components/primitives";
import { NotificationsBell, SearchPalette } from "./components/HeaderExtras";
import { StepUpModal } from "./components/StepUpModal";
import { FullPageSpinner, GitHubButton, LangSwitch, PageSpinner, ThemeSwitch } from "./components/ui";
import { localeMeta, useLocale } from "./context/LocaleContext";
import { LoginPage, SetupPage } from "./pages/Auth";
import { DashboardPage } from "./pages/Dashboard";

/* Route-level code splitting: the shell, auth pages and the dashboard
   ship in the initial chunk; every other page loads on first visit. */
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
const MonitoringPage = lazy(() => import("./pages/Monitoring").then((m) => ({ default: m.MonitoringPage })));
const CloudflarePage = lazy(() => import("./pages/Cloudflare").then((m) => ({ default: m.CloudflarePage })));
const SecurityPage = lazy(() => import("./pages/Security").then((m) => ({ default: m.SecurityPage })));
const PerformancePage = lazy(() => import("./pages/Performance").then((m) => ({ default: m.PerformancePage })));
const AssistantPage = lazy(() => import("./pages/Assistant").then((m) => ({ default: m.AssistantPage })));
const GeodnsPage = lazy(() => import("./pages/Geodns").then((m) => ({ default: m.GeodnsPage })));
const ChecklistsPage = lazy(() => import("./pages/Checklists").then((m) => ({ default: m.ChecklistsPage })));
const AssistantWidget = lazy(() =>
	import("./components/AssistantWidget").then((m) => ({ default: m.AssistantWidget })),
);

type Gate = "checking" | "setup" | "login" | "ready";

function useGate(): Gate {
	const [gate, setGate] = useState<Gate>("checking");
	// Last known setup state (null = not yet known). GET /api/setup runs
	// once at boot and again only when the auth state changes — setToken
	// dispatches "ppm:auth-changed" on login / setup / logout / 401 —
	// never on plain navigation.
	const setupKnown = useRef<boolean | null>(null);
	const check = useCallback(async () => {
		try {
			const s = await api.setupStatus();
			if (s && typeof s === "object" && "setup" in s && s.setup === false) {
				setupKnown.current = false;
				setGate("setup");
				return;
			}
			setupKnown.current = true;
		} catch (e) {
			if (e instanceof ApiError && e.status === 409) {
				setupKnown.current = false;
				setGate("setup");
				return;
			}
			// If the setup endpoint is unreachable, fall through to auth gate.
		}
		setGate(getToken() ? "ready" : "login");
	}, []);
	useEffect(() => {
		void check();
	}, [check]);
	useEffect(() => {
		const onAuthChanged = () => {
			// Resolve the auth side immediately so a login/setup/logout
			// never bounces through a stale redirect, then refresh the
			// setup flag in the background (check() corrects if needed).
			if (getToken()) setGate("ready");
			else if (setupKnown.current === false) setGate("setup");
			else setGate("login");
			void check();
		};
		window.addEventListener("ppm:auth-changed", onAuthChanged);
		return () => window.removeEventListener("ppm:auth-changed", onAuthChanged);
	}, [check]);
	return gate;
}

function NavItem({ to, icon, label }: { to: string; icon: ReactNode; label: string }) {
	const location = useLocation();
	const active = location.pathname === to;
	return (
		<SidebarMenuItem>
			<SidebarMenuButton isActive={active} render={<Link to={to} />}>
				{icon}
				<span>{label}</span>
			</SidebarMenuButton>
		</SidebarMenuItem>
	);
}

function Layout({ children }: { children: ReactNode }) {
	const { lang } = useLocale();
	const [me, setMe] = useState<User | null>(null);
	const [version, setVersion] = useState("");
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
	return (
		<>
			{/* Glyph-field background layer for the whole shell; auth
			    screens never reach Layout and keep the hero instance. */}
			<AppBackground />
			<SidebarProvider style={{ "--sidebar-width": "15rem" } as CSSProperties}>
				<Shell me={me} version={version} side={localeMeta(lang)?.dir === "rtl" ? "right" : "left"}>
					{children}
				</Shell>
			</SidebarProvider>
			<StepUpModal />
			<Suspense fallback={null}>
				<AssistantWidget isAdmin={me?.roles?.includes("admin") ?? false} />
			</Suspense>
		</>
	);
}

/**
 * App shell on the real coss Sidebar: brand in SidebarHeader, grouped
 * navigation in SidebarContent, the user card in SidebarFooter, pages
 * inside SidebarInset under a TeamPlus-style sticky top bar
 * (SidebarTrigger + Breadcrumb + language/theme switches at the end).
 * On mobile the shipped Sidebar renders itself as a Sheet and the top
 * bar carries its trigger. In RTL the sidebar sits at the inline
 * start (right) via side="right".
 */
function Shell({
	me,
	version,
	side,
	children,
}: {
	me: User | null;
	version: string;
	side: "left" | "right";
	children: ReactNode;
}) {
	const { t } = useLocale();
	const navigate = useNavigate();
	const location = useLocation();
	const { setOpenMobile } = useSidebar();
	useEffect(() => {
		setOpenMobile(false);
	}, [location.pathname, setOpenMobile]);
	const logout = () => {
		setToken(null);
		navigate("/login", { replace: true });
	};
	const groups: { label: string; items: { to: string; icon: ReactNode; label: string }[] }[] = [
		{
			label: t("navOverview"),
			items: [
				{ to: "/", icon: <IconDashboard size={16} />, label: t("dashboard") },
				{ to: "/monitoring", icon: <IconGauge size={16} />, label: t("monitoring") },
			],
		},
		{
			label: t("navHosts"),
			items: [
				{ to: "/hosts/proxy", icon: <IconRoute size={16} />, label: t("proxyHosts") },
				{ to: "/hosts/redirection", icon: <IconArrowsExchange size={16} />, label: t("redirectionHosts") },
				{ to: "/hosts/404", icon: <IconFileText size={16} />, label: t("deadHosts") },
				{ to: "/hosts/streams", icon: <CfIcon name="transmission-lte" size={16} />, label: t("streams") },
				{
					to: "/geodns",
					icon: <IconWorld size={16} stroke={1.5} className="text-icon" />,
					label: t("geoDns"),
				},
			],
		},
		{
			label: t("navSecurity"),
			items: [
				{ to: "/certificates", icon: <CfIcon name="product-ssl" size={16} />, label: t("certificates") },
				{ to: "/access", icon: <CfIcon name="product-access" size={16} />, label: t("accessLists") },
			],
		},
		{
			label: t("navSystem"),
			items: [
				{ to: "/users", icon: <IconUsers size={16} />, label: t("users") },
				{ to: "/audit-log", icon: <IconHistory size={16} />, label: t("auditLog") },
				{ to: "/logs", icon: <IconFileText size={16} />, label: t("logs") },
				{
					to: "/performance",
					icon: <IconGauge size={16} stroke={1.5} className="text-icon" />,
					label: t("performance"),
				},
				{ to: "/settings", icon: <IconSettings size={16} />, label: t("settings") },
				{
					to: "/security",
					icon: <IconShieldLock size={16} stroke={1.5} className="text-icon" />,
					label: t("securityChecks"),
				},
				{
					to: "/checklists",
					icon: <IconListCheck size={16} stroke={1.5} className="text-icon" />,
					label: t("checklists"),
				},
				{ to: "/cloudflare", icon: <CfIcon name="cloud" size={16} />, label: t("cloudflare") },
				{ to: "/assistant", icon: <IconRobot size={16} stroke={1.5} className="text-icon" />, label: t("assistant") },
			],
		},
	];
	/* Flat page list for the global search palette — same NAV structure,
	   single source, localized labels included. */
	const searchPages = groups.flatMap((g) => g.items.map((i) => ({ to: i.to, label: i.label, icon: i.icon })));
	/* Breadcrumb for the top bar, derived from the same NAV structure
	   (single source — no duplicated strings): the dashboard carries no
	   group, every other page shows group › page. */
	const crumb = (() => {
		for (const g of groups) {
			const item = g.items.find((i) => i.to === location.pathname);
			if (item) return { group: item.to === "/" ? null : g.label, label: item.label };
		}
		return null;
	})();
	return (
		<>
			<Sidebar side={side}>
				<SidebarHeader>
					<div className="flex items-center gap-[9px] px-[9px] py-[6px]">
						<img src={assetUrl("/logo.svg")} alt="" width="30" height="30" className="size-[30px] shrink-0 rounded-[9px]" />
						<div className="flex min-w-0 flex-col leading-[1.35]">
							<span className="truncate text-sm font-semibold">{t("appName")}</span>
							{version && (
								<span className="text-xs text-muted-foreground">
									{t("version")} <span dir="ltr">{version}</span>
								</span>
							)}
						</div>
					</div>
				</SidebarHeader>
				<SidebarContent>
					{groups.map((g) => (
						<SidebarGroup key={g.label}>
							<SidebarGroupLabel>{g.label}</SidebarGroupLabel>
							<SidebarGroupContent>
								<SidebarMenu>
									{g.items.map((item) => (
										<NavItem key={item.to} to={item.to} icon={item.icon} label={item.label} />
									))}
								</SidebarMenu>
							</SidebarGroupContent>
						</SidebarGroup>
					))}
				</SidebarContent>
				<SidebarSeparator />
				<SidebarFooter>
					<div className="flex items-center gap-[9px] px-[9px] py-[6px]">
						<Link
							to="/profile"
							className="flex min-w-0 flex-1 items-center gap-[9px] rounded-[9px] transition-colors hover:bg-sidebar-accent"
						>
							<Avatar className="size-[30px] shrink-0">
								<AvatarFallback className="bg-[image:var(--brand-gradient)] font-bold text-primary-foreground">
									{(me?.name ?? "—").trim().charAt(0).toUpperCase()}
								</AvatarFallback>
							</Avatar>
							<div className="flex min-w-0 flex-1 flex-col leading-[1.35]">
								<span className="truncate text-[13px] font-medium">{me?.name ?? "—"}</span>
								<span className="truncate text-xs text-muted-foreground" dir="ltr">
									{me?.email ?? ""}
								</span>
							</div>
						</Link>
						<Button variant="ghost-danger" iconOnly title={t("logout")} aria-label={t("logout")} onClick={logout}>
							<IconLogout size={16} />
						</Button>
					</div>
				</SidebarFooter>
			</Sidebar>
			<SidebarInset>
				<header className="sticky top-0 z-40 flex h-14 shrink-0 items-center gap-2 border-b bg-background px-3 sm:px-4">
					<SidebarTrigger className="min-[800px]:hidden" />
					{crumb && (
						<Breadcrumb className="min-w-0 max-sm:hidden">
							<BreadcrumbList className="flex-nowrap">
								{crumb.group && (
									<>
										<BreadcrumbItem className="shrink-0">{crumb.group}</BreadcrumbItem>
										<BreadcrumbSeparator />
									</>
								)}
								<BreadcrumbItem className="min-w-0">
									<BreadcrumbPage className="truncate">{crumb.label}</BreadcrumbPage>
								</BreadcrumbItem>
							</BreadcrumbList>
						</Breadcrumb>
					)}
					<div className="ms-auto flex items-center gap-[9px]">
						<SearchPalette pages={searchPages} />
						<NotificationsBell />
						<LangSwitch />
						<ThemeSwitch />
						<GitHubButton />
					</div>
				</header>
				{children}
			</SidebarInset>
		</>
	);
}

function NotFoundPage() {
	const { t } = useLocale();
	return (
		<Empty>
			<EmptyHeader>
				<img className="ppm-auth-logo" src={assetUrl("/logo.svg")} alt="" width="36" height="36" />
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
	if (gate === "checking") return <FullPageSpinner />;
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
			<Suspense fallback={<PageSpinner />}>
				<Routes>
					<Route path="/" element={<DashboardPage />} />
					<Route path="/monitoring" element={<MonitoringPage />} />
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
					<Route path="/security" element={<SecurityPage />} />
					<Route path="/performance" element={<PerformancePage />} />
					<Route path="/cloudflare" element={<CloudflarePage />} />
					<Route path="/assistant" element={<AssistantPage />} />
					<Route path="/geodns" element={<GeodnsPage />} />
					<Route path="/checklists" element={<ChecklistsPage />} />
					<Route path="/profile" element={<ProfilePage />} />
					<Route path="*" element={<NotFoundPage />} />
				</Routes>
			</Suspense>
		</Layout>
	);
}
