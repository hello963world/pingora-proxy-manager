import {
	createContext,
	useCallback,
	useContext,
	useEffect,
	useMemo,
	useState,
	type MouseEvent,
	type ReactNode,
} from "react";

/**
 * Minimal history router for the panel island — deliberately NOT
 * react-router (web2's dependency list is astro + react + tabler
 * only). It exposes the small API surface the panel uses, with the
 * same names/shapes as react-router so page code reads identically:
 * RouterProvider, Routes/Route (path + element, "*" fallback),
 * Link, Navigate, useLocation, useNavigate.
 */

interface LocationState {
	pathname: string;
}

const RouterCtx = createContext<{
	location: LocationState;
	navigate: (to: string, opts?: { replace?: boolean }) => void;
}>({ location: { pathname: "/" }, navigate: () => {} });

export function RouterProvider({ children }: { children: ReactNode }) {
	const [pathname, setPathname] = useState(() => window.location.pathname);
	useEffect(() => {
		const onPop = () => setPathname(window.location.pathname);
		window.addEventListener("popstate", onPop);
		return () => window.removeEventListener("popstate", onPop);
	}, []);
	const navigate = useCallback((to: string, opts?: { replace?: boolean }) => {
		if (opts?.replace) window.history.replaceState(null, "", to);
		else window.history.pushState(null, "", to);
		setPathname(to);
	}, []);
	const value = useMemo(() => ({ location: { pathname }, navigate }), [pathname, navigate]);
	return <RouterCtx.Provider value={value}>{children}</RouterCtx.Provider>;
}

export const useLocation = () => useContext(RouterCtx).location;
export const useNavigate = () => useContext(RouterCtx).navigate;

export function Routes({ children }: { children: ReactNode }) {
	const { pathname } = useLocation();
	const routes = (Array.isArray(children) ? children : [children]) as React.ReactElement<RouteProps>[];
	const match = routes.find((r) => r.props.path === pathname) ?? routes.find((r) => r.props.path === "*");
	return <>{match?.props.element ?? null}</>;
}

interface RouteProps {
	path: string;
	element: ReactNode;
}

export function Route(_props: RouteProps) {
	return null;
}

export function Link({
	to,
	className,
	children,
	onClick,
	title,
}: {
	to: string;
	className?: string;
	children: ReactNode;
	onClick?: () => void;
	title?: string;
}) {
	const navigate = useNavigate();
	const handle = (e: MouseEvent) => {
		if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
		e.preventDefault();
		onClick?.();
		navigate(to);
	};
	return (
		<a href={to} className={className} onClick={handle} title={title}>
			{children}
		</a>
	);
}

export function Navigate({ to, replace }: { to: string; replace?: boolean }) {
	const navigate = useNavigate();
	useEffect(() => {
		navigate(to, { replace });
	}, [navigate, to, replace]);
	return null;
}
