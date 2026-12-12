import { useEffect } from "react";

/**
 * SmoothScroll — Lenis-powered smooth scrolling on the window scroller.
 *
 * The app scrolls on the document (the coss sidebar inset does not scroll
 * itself), so a single window-level Lenis instance covers every page.
 * Nested scroll areas (sidebar, select lists, menus, dialogs, sheets) keep
 * native behavior via the `prevent` callback, and while a modal overlay is
 * in the DOM the page scroll is stopped entirely.
 *
 * With prefers-reduced-motion the instance is never created and the page
 * keeps plain native scrolling.
 */

/* Scroll areas that must always keep native wheel/touch behavior: the
   explicit opt-out attribute, the sidebar, and the portal surfaces whose
   lists scroll (coss/Base UI slot names as used in this codebase, plus the
   generic *-content names from the brief). */
const PREVENT_ALWAYS = [
	"[data-lenis-prevent]",
	'[data-slot="sidebar-content"]',
	'[data-slot="select-content"]',
	'[data-slot="dropdown-menu-content"]',
	'[data-slot="dialog-content"]',
	'[data-slot="sheet-content"]',
	'[data-slot="select-list"]',
	'[data-slot="scroll-area-content"]',
].join(", ");

function shouldPrevent(node: HTMLElement): boolean {
	if (node.closest(PREVENT_ALWAYS)) return true;
	/* Any other *-content element only opts out when it is a real scroll
	   container — layout wrappers like card/empty content must not block
	   page smoothing. */
	const content = node.closest<HTMLElement>('[data-slot$="-content"]');
	if (content && content.scrollHeight > content.clientHeight) {
		const overflowY = getComputedStyle(content).overflowY;
		if (overflowY === "auto" || overflowY === "scroll" || overflowY === "overlay") {
			return true;
		}
	}
	return false;
}

/* Modal overlays: the brief's slot names plus the backdrop names this
   codebase's coss components actually render. */
const MODAL_OPEN_SELECTOR = [
	'[data-slot="dialog-overlay"]',
	'[data-slot="sheet-overlay"]',
	'[data-slot="dialog-backdrop"]',
	'[data-slot="sheet-backdrop"]',
	'[data-slot="alert-dialog-backdrop"]',
].join(", ");

export default function SmoothScroll() {
	useEffect(() => {
		if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
			return;
		}
		/* Lenis is deferred out of the initial chunk: smooth scrolling
		   is an enhancement, never a first-paint dependency. */
		let cancelled = false;
		let cleanup: (() => void) | undefined;
		const start = () => {
			void Promise.all([import("lenis"), import("lenis/dist/lenis.css")]).then(([{ default: Lenis }]) => {
				if (cancelled) return;
				cleanup = init(Lenis);
			});
		};
		const idle = window.requestIdleCallback?.(start, { timeout: 2000 });
		const timer = idle === undefined ? window.setTimeout(start, 300) : undefined;
		return () => {
			cancelled = true;
			if (idle !== undefined) window.cancelIdleCallback?.(idle);
			if (timer !== undefined) window.clearTimeout(timer);
			cleanup?.();
		};
	}, []);
	return null;
}

function init(Lenis: typeof import("lenis").default): () => void {

		const root = document.documentElement;
		/* Lenis drives programmatic scrolls itself; the CSS
		   `scroll-behavior: smooth` in app.css would fight it, so it is
		   neutralized inline while Lenis runs (app.css is not edited) and
		   restored on cleanup. */
		const previousScrollBehavior = root.style.scrollBehavior;
		root.style.scrollBehavior = "auto";
		/* Marker class for "Lenis is running". It must NOT start with
		   `lenis-`: Lenis's own class sync strips every `lenis-*` class it
		   does not own from the root element. */
		root.classList.add("ppm-lenis-active");

		const lenis = new Lenis({
			lerp: 0.1,
			smoothWheel: true,
			prevent: shouldPrevent,
		});

		let rafId = 0;
		const raf = (time: number) => {
			lenis.raf(time);
			rafId = requestAnimationFrame(raf);
		};
		rafId = requestAnimationFrame(raf);

		let modalOpen = false;
		const syncModalState = () => {
			const open = document.querySelector(MODAL_OPEN_SELECTOR) !== null;
			if (open === modalOpen) return;
			modalOpen = open;
			if (open) {
				lenis.stop();
			} else {
				lenis.start();
			}
		};
		syncModalState();
		const observer = new MutationObserver(syncModalState);
		observer.observe(document.body, { childList: true, subtree: true });

		return () => {
			observer.disconnect();
			cancelAnimationFrame(rafId);
			lenis.destroy();
			root.classList.remove("ppm-lenis-active");
			root.style.scrollBehavior = previousScrollBehavior;
		};
}
