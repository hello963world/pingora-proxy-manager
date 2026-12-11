/**
 * Wireframe cloud hero for the auth screen — an original recreation of
 * the vector-editor look: a thin orange cloud contour with square
 * anchor nodes, a dashed inner contour, faint diagonal hatching and a
 * soft breathing glow, on the dark hero panel. All geometry is drawn
 * for this project; styling/animation live in app.css (.ppm-hero-*).
 */

const CLOUD_PATH =
	"M96 292 L544 292 C560 292 566 262 552 240 C576 206 566 160 524 148 C516 100 462 78 420 96 C368 66 286 84 262 128 C210 120 160 150 150 200 C110 208 84 240 96 292 Z";

/** Anchor-node centers on the contour (vector-editor square handles). */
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

/** Small plus/cross marks scattered around the cloud. */
const CROSSES: Array<[number, number]> = [
	[64, 108],
	[586, 316],
	[478, 52],
];

export function CloudHero() {
	return (
		<svg className="ppm-hero-svg" viewBox="0 0 640 360" fill="none" aria-hidden="true" focusable="false">
			<defs>
				<pattern id="ppm-hero-hatch" width="9" height="9" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
					<line x1="0" y1="0" x2="0" y2="9" stroke="#f6821f" strokeOpacity="0.18" strokeWidth="1.5" />
				</pattern>
				<radialGradient id="ppm-hero-glow" cx="50%" cy="50%" r="50%">
					<stop offset="0%" stopColor="#f6821f" stopOpacity="0.18" />
					<stop offset="100%" stopColor="#f6821f" stopOpacity="0" />
				</radialGradient>
			</defs>

			{/* Soft glow behind the cloud (breathing, see app.css). */}
			<ellipse className="ppm-hero-glow-el" cx="320" cy="185" rx="275" ry="142" fill="url(#ppm-hero-glow)" />

			{/* Cloud body: faint solid tint + diagonal hatch. */}
			<path d={CLOUD_PATH} fill="#f6821f" fillOpacity="0.05" />
			<path d={CLOUD_PATH} fill="url(#ppm-hero-hatch)" />

			{/* Inner dashed contour (slow dash drift, see app.css). */}
			<path
				className="ppm-hero-dash"
				d={CLOUD_PATH}
				transform="translate(320 190) scale(0.86) translate(-320 -190)"
				stroke="#f6821f"
				strokeOpacity="0.55"
				strokeWidth="1.5"
				strokeDasharray="5 7"
			/>

			{/* Main contour. */}
			<path className="ppm-hero-outline" d={CLOUD_PATH} strokeWidth="2" />

			{/* Scattered mono glyphs + plus marks (static decoration). */}
			<g className="ppm-hero-glyphs" fill="#f6821f" opacity="0.25">
				<text x="102" y="88">/</text>
				<text x="566" y="104">0</text>
				<text x="592" y="216">1</text>
				<text x="48" y="252">{"{ }"}</text>
				<text x="492" y="330">{"</>"}</text>
			</g>
			<g stroke="#f6821f" strokeWidth="1.5" opacity="0.4">
				{CROSSES.map(([x, y]) => (
					<path key={`${x}-${y}`} d={`M${x - 6} ${y} H${x + 6} M${x} ${y - 6} V${y + 6}`} />
				))}
			</g>

			{/* Anchor nodes on the contour. */}
			<g fill="#f6821f" stroke="#141414" strokeWidth="1">
				{NODES.map(([x, y]) => (
					<rect key={`${x}-${y}`} x={x - 4} y={y - 4} width="8" height="8" />
				))}
			</g>
		</svg>
	);
}
