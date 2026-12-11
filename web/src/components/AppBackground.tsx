/**
 * AppBackground — the AsciiCloud glyph field as a fixed background
 * layer for the authenticated shell (the login hero keeps its own
 * full instance, cloud included; auth screens never mount this layer).
 *
 * Field mode only (owner order): NO cloud silhouette, no outline, no
 * anchor squares, no woven words — just the animated glyph field
 * across the whole viewport, with pointer ripples still brightening
 * cells as the mouse moves. The layer is position: fixed inset-0 at
 * z-index 0 and pointer-events: none; the sidebar wrapper paints
 * above it (position: relative, z-index 1 in app.css) with the
 * sidebar itself opaque and the page inset transparent, so the field
 * shows through the open areas of every page, behind the cards.
 * Pointer ripples track at window level.
 *
 * Every cell rests at the background (outside) alpha — light 0.09 /
 * dark 0.055: the extracted dark value nearly vanishes on white, so
 * light is raised slightly, as in the hero.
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
				shape={false}
				insideAlpha={light ? 0.09 : 0.055}
				outsideAlpha={light ? 0.09 : 0.055}
			/>
		</div>
	);
}
