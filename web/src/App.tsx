import { lazy, Suspense, useCallback, useEffect, useRef, useState } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import { api, ApiError, getToken, safeReturnTo } from "./api/client";
import { FullPageSpinner } from "./components/header-controls";
import { LoginPage, SetupPage } from "./pages/Auth";

/* The authenticated shell (sidebar, header extras, every page) is a
   separate chunk: the login/setup first paint must not download it.
   It starts loading as soon as the gate resolves to "ready". */
const PanelShell = lazy(() => import("./Shell"));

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


export default function App() {
	const gate = useGate();
	const location = useLocation();
	if (gate === "checking") return <FullPageSpinner />;
	if (gate === "setup" && location.pathname !== "/setup") return <Navigate to="/setup" replace />;
	if (gate === "login" && location.pathname !== "/login") {
		const here = safeReturnTo(`${location.pathname}${location.search}${location.hash}`);
		return <Navigate to={`/login${here ? `?next=${encodeURIComponent(here)}` : ""}`} replace />;
	}
	if ((gate === "ready" || gate === "setup") && location.pathname === "/login" && getToken())
		return <Navigate to={safeReturnTo(new URLSearchParams(location.search).get("next")) ?? "/"} replace />;

	if (location.pathname === "/setup" || location.pathname === "/login") {
		return (
			<Routes>
				<Route path="/setup" element={<SetupPage />} />
				<Route path="/login" element={<LoginPage />} />
			</Routes>
		);
	}
	return (
		<Suspense fallback={<FullPageSpinner />}>
			<PanelShell />
		</Suspense>
	);
}
