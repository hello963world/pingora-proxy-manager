const TOKEN_KEY = "ppm_token";

export const getToken = () => localStorage.getItem(TOKEN_KEY);
export const setToken = (t: string | null) => {
	if (t) localStorage.setItem(TOKEN_KEY, t);
	else localStorage.removeItem(TOKEN_KEY);
};

export class ApiError extends Error {
	status: number;
	body: unknown;
	constructor(status: number, message: string, body?: unknown) {
		super(message);
		this.status = status;
		this.body = body;
	}
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
	const headers: Record<string, string> = {
		"Content-Type": "application/json",
		...((options.headers as Record<string, string>) || {}),
	};
	const token = getToken();
	if (token) headers.Authorization = `Bearer ${token}`;
	let res: Response;
	try {
		res = await fetch(`/api${path}`, { ...options, headers });
	} catch {
		throw new ApiError(0, "network");
	}
	const text = await res.text();
	let data: unknown = null;
	try {
		data = text ? JSON.parse(text) : null;
	} catch {
		data = text;
	}
	if (!res.ok) {
		const msg =
			(data && typeof data === "object" && "error" in (data as Record<string, unknown>)
				? String((data as Record<string, unknown>).error)
				: "") ||
			(data && typeof data === "object" && "message" in (data as Record<string, unknown>)
				? String((data as Record<string, unknown>).message)
				: "") ||
			`HTTP ${res.status}`;
		if (res.status === 401 && !path.startsWith("/auth/login")) {
			setToken(null);
			if (location.pathname !== "/login") location.assign("/login");
		}
		throw new ApiError(res.status, msg, data);
	}
	return data as T;
}

export interface Resource<T> {
	list: (query?: string) => Promise<T[]>;
	get: (id: number) => Promise<T>;
	create: (body: Partial<T>) => Promise<T>;
	update: (id: number, body: Partial<T>) => Promise<T>;
	remove: (id: number) => Promise<void>;
	toggle: (id: number) => Promise<T>;
	action: (id: number, name: string, body?: unknown) => Promise<unknown>;
}

export function resource<T>(name: string): Resource<T> {
	return {
		list: (query = "") => request<T[]>(`/${name}${query}`),
		get: (id) => request<T>(`/${name}/${id}`),
		create: (body) => request<T>(`/${name}`, { method: "POST", body: JSON.stringify(body) }),
		update: (id, body) => request<T>(`/${name}/${id}`, { method: "PUT", body: JSON.stringify(body) }),
		remove: async (id) => {
			await request(`/${name}/${id}`, { method: "DELETE" });
		},
		toggle: (id) => request<T>(`/${name}/${id}/toggle`, { method: "POST" }),
		action: (id, name2, body) =>
			request(`/${name}/${id}/${name2}`, { method: "POST", body: body ? JSON.stringify(body) : undefined }),
	};
}

export const api = {
	setupStatus: () => request<{ setup: boolean }>("/setup"),
	setup: (body: { name: string; email: string; password: string }) =>
		request<{ token?: string }>("/setup", { method: "POST", body: JSON.stringify(body) }),
	login: (email: string, password: string) =>
		request<{ token: string }>("/auth/login", { method: "POST", body: JSON.stringify({ identity: email, secret: password }) }),
	me: () => request<import("./types").User>("/auth/me"),
	dashboard: () => request<import("./types").DashboardData>("/dashboard"),
	settings: () => request<import("./types").SettingsData>("/settings"),
	updateSettings: (body: import("./types").SettingsData) =>
		request<import("./types").SettingsData>("/settings", { method: "PUT", body: JSON.stringify(body) }),
	logs: (source: string) => request<{ lines: string[] } | string[]>(`/logs?source=${encodeURIComponent(source)}`),
	proxyHostLogs: (id: number) => request<{ lines: string[] } | string[]>(`/proxy-hosts/${id}/logs`),
};
