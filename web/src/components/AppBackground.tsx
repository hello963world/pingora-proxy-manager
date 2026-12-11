/**
 * AppBackground — the AsciiCloud glyph field as a fixed background
 * layer for the authenticated shell (the login hero keeps its own
 * instance; auth screens never mount this layer).
 *
 * The layer is position: fixed inset-0 at z-index 0 and
 * pointer-events: none; the sidebar wrapper paints above it
 * (position: relative, z-index 1 in app.css) with the sidebar itself
 * opaque and the page inset transparent, so the field shows through
 * the open areas of every page, behind the cards. Pointer ripples
 * track at window level. The cloud anchor is centered over the main
 * content region (past the sidebar) at the same 50% / 35% focal the
 * canvas mask uses.
 *
 * Light theme raises the resting glyph alphas slightly (0.5 / 0.09):
 * the extracted dark-tuned values (0.42 / 0.055) nearly vanish on
 * white. Dark theme keeps the extracted values exact. The outline
 * pass runs at 0.45 alpha here (hero: full) — behind content, the
 * full-alpha anchor squares read as stray marks where the outline
 * peeks between cards; the glyph field itself is unchanged.
 */
import { useRef } from "react";
import { useTheme } from "../hooks/use-theme";
import { AsciiCloud } from "./AsciiCloud";

export function AppBackground() {
	const layerRef = useRef<HTMLDivElement | null>(null);
	const anchorRef = useRef<HTMLDivElement | null>(null);
	const light = useTheme() === "light";
	return (
		<div ref={layerRef} className="ppm-app-bg" aria-hidden="true">
			<AsciiCloud
				containerRef={layerRef}
				anchorRef={anchorRef}
				listenTarget="window"
				insideAlpha={light ? 0.5 : 0.42}
				outsideAlpha={light ? 0.09 : 0.055}
				outlineAlpha={0.45}
			/>
			<div className="ppm-app-bg-anchor-zone">
				<div ref={anchorRef} className="ppm-cloud-anchor" />
			</div>
		</div>
	);
}
