import { PPM_BASE } from "../api/client";

/**
 * Panel version watch: detects a server update from the open panel
 * and refreshes it onto the new build without the user hunting for
 * a hard reload.
 *
 * The server version comes from GET /api/health ({ status, version },
 * no auth). It is checked on load, every 60s, and whenever the tab
 * regains focus/visibility. The last seen version is kept in
 * localStorage under "ppm-panel-version":
 *
 * - No stored version yet (first run of this build): the current
 *   version is recorded as the baseline and nothing else happens.
 * - Stored version differs from the server's: the panel's client
 *   caches are cleared (Cache Storage + the safe-to-drop state keys
 *   below), the new version is recorded, and the page reloads once.
 *   Recording before the reload is what prevents a reload loop —
 *   after the reload the stored and server versions match.
 * - Health unreachable, non-OK, or without a usable version string:
 *   nothing happens; the next scheduled check retries.
 *
 * The auth token, language and theme are never touched.
 * Test hook: ?ppm-version-interval-ms=NNN (>=1000), same pattern as
 * the bell's health/DDOS poll hooks.
 */

export const PANEL_VERSION_KEY = "ppm-panel-version";

/* Client-side state that is safe to drop on a cache clear:
   notification read/dismissed state and the remembered Cloudflare
   zone. Shared by the manual clear-cache header button and the
   automatic version-change refresh. */
const SAFE_STATE_KEYS = ["ppm-notif-read", "ppm-notif-dismissed", "ppm-cf-zone"] as const;

/**
 * Clears Cache Storage and the safe-to-drop panel state keys, then
 * notifies listeners ("ppm:cache-cleared", e.g. the notifications
 * bell mirroring the wiped read/dismissed maps). Every failure is
 * swallowed: unavailable storage must never break the caller.
 * Does NOT reload and does NOT touch the auth token, language,
 * theme, or the stored panel version.
 */
export async function clearPanelClientCaches(): Promise<void> {
	try {
		for (const key of SAFE_STATE_KEYS) localStorage.removeItem(key);
	} catch {
		/* storage unavailable */
	}
	if ("caches" in window) {
		try {
			const names = await caches.keys();
			await Promise.all(names.map((n) => caches.delete(n)));
		} catch {
			/* Cache Storage unavailable */
		}
	}
	window.dispatchEvent(new Event("ppm:cache-cleared"));
}

let started = false;

/** Starts the version watch. Idempotent; call once from main.tsx. */
export function startPanelVersionWatch(): void {
	if (started) return;
	started = true;

	const param = Number(new URLSearchParams(window.location.search).get("ppm-version-interval-ms"));
	const intervalMs = Number.isFinite(param) && param >= 1000 ? param : 60_000;

	let checking = false;
	/* Latched once a version change is being acted on, so overlapping
	   interval/focus checks can never clear twice or reload twice. */
	let refreshing = false;

	const check = async (): Promise<void> => {
		if (checking || refreshing || document.hidden) return;
		checking = true;
		try {
			const res = await fetch(`${PPM_BASE}/api/health`, { cache: "no-store" });
			if (!res.ok) return;
			const body = (await res.json().catch(() => null)) as { version?: unknown } | null;
			const version = typeof body?.version === "string" ? body.version.trim() : "";
			if (!version) return;

			let stored: string | null;
			try {
				stored = localStorage.getItem(PANEL_VERSION_KEY);
			} catch {
				/* Without storage we cannot record the new version, and
				   reloading without recording would loop — do nothing. */
				return;
			}
			if (stored === version) return;
			if (stored === null) {
				/* First run: baseline only, never reload. */
				try {
					localStorage.setItem(PANEL_VERSION_KEY, version);
				} catch {
					/* storage unavailable */
				}
				return;
			}

			/* Server version changed under this open panel: clear the
			   client caches, record the new version, reload once. */
			refreshing = true;
			await clearPanelClientCaches();
			try {
				localStorage.setItem(PANEL_VERSION_KEY, version);
			} catch {
				/* Could not record the new version: skip the reload
				   rather than risk a reload loop. The latch stays set,
				   so this page load makes no further attempt. */
				return;
			}
			window.location.reload();
		} catch {
			/* Health unavailable (offline, server restarting mid-update):
			   do nothing; the next check retries. */
		} finally {
			checking = false;
		}
	};

	void check();
	window.setInterval(() => void check(), intervalMs);
	window.addEventListener("focus", () => void check());
	document.addEventListener("visibilitychange", () => {
		if (!document.hidden) void check();
	});
}
