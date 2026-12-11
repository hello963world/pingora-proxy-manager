import { useId } from "react";

/**
 * Wireframe-cloud hero artwork (original geometry): a cloud contour
 * drawn like a vector-editor selection — thin orange stroke, square
 * anchor nodes, a dashed inner contour that slowly marches, a faint
 * diagonal hatch fill and a soft breathing glow behind it, with a few
 * mono code glyphs scattered around. All motion lives in cf.css under
 * prefers-reduced-motion: no-preference.
 */
const CLOUD_PATH =
	"M96 292 L544 292 C560 292 566 262 552 240 C576 206 566 160 524 148 C516 100 462 78 420 96 C368 66 286 84 262 128 C210 120 160 150 150 200 C110 208 84 240 96 292 Z";

const NODES: Array<[number, number]> = [
	[96, 292],
	[150, 200],
	[262, 128],
	[344, 82],
	[420, 96],
	[524, 148],
	[552, 240],
	[544, 292],
];

const GLYPHS: Array<{ x: number; y: number; s: string }> = [
	{ x: 52, y: 84, s: "/" },
	{ x: 330, y: 38, s: "0" },
	{ x: 592, y: 96, s: "{ }" },
	{ x: 36, y: 190, s: "1" },
	{ x: 596, y: 210, s: "0" },
	{ x: 66, y: 336, s: "{ }" },
	{ x: 528, y: 330, s: "/" },
	{ x: 300, y: 344, s: "1" },
];

export function CloudHero({ compact = false }: { compact?: boolean }) {
	const hatchId = `cf-hatch-${useId().replace(/[^a-zA-Z0-9]/g, "")}`;
	return (
		<div className={compact ? "cf-hero cf-hero--compact" : "cf-hero"} aria-hidden="true">
			<div className="cf-hero-glow" />
			<svg className="cf-hero-svg" viewBox="0 0 640 360" focusable="false">
				<defs>
					<pattern
						id={hatchId}
						width="9"
						height="9"
						patternUnits="userSpaceOnUse"
						patternTransform="rotate(45)"
					>
						<path d="M0 0 V9" stroke="#f6821f" strokeOpacity=".18" strokeWidth="1.5" />
					</pattern>
				</defs>
				{GLYPHS.map((g, i) => (
					<text key={i} className="cf-hero-glyph" x={g.x} y={g.y}>
						{g.s}
					</text>
				))}
				<path d={CLOUD_PATH} fill="rgba(246, 130, 31, .05)" />
				<path d={CLOUD_PATH} fill={`url(#${hatchId})`} />
				<path
					className="cf-hero-dash"
					d={CLOUD_PATH}
					transform="translate(320 190) scale(.86) translate(-320 -190)"
					fill="none"
					stroke="#f6821f"
					strokeOpacity=".55"
					strokeWidth="1.5"
					strokeDasharray="5 7"
				/>
				<path d={CLOUD_PATH} fill="none" stroke="#f6821f" strokeWidth="2" />
				{NODES.map(([x, y], i) => (
					<rect
						key={i}
						x={x - 4}
						y={y - 4}
						width="8"
						height="8"
						fill="#f6821f"
						stroke="#141414"
						strokeWidth="1.5"
					/>
				))}
			</svg>
		</div>
	);
}
