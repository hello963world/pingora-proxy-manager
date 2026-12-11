import { useEffect, useRef } from "react";

/**
 * AsciiCloud — faithful port of the canvas ASCII-cloud renderer used
 * on cloudflare.com's Agents hero: a field of mono glyphs fills the
 * hero panel; the cloud silhouette (drawn from the real extracted
 * 196x92 path) raises the glyph alpha inside, hidden word layers sit
 * in the field, pointer ripples brighten cells, scramble fast-moving
 * glyphs and reveal a pattern layer, and the cloud outline glows on
 * hover. Rendering is vanilla canvas in a useEffect; the loop stops
 * when idle and reduced-motion users get one static frame.
 *
 * Layout contract: the canvas is absolutely positioned inside its
 * host (the hero panel or the compact strip), which also contains a
 * `.cf-ascii-anchor` element whose box the cloud is fitted into.
 */

const CLOUD_D =
	"M157.554 40.8141C156.9 40.8141 156.255 40.8379 155.611 40.8587C155.506 40.8645 155.404 40.8886 155.308 40.93C155.138 40.9892 154.985 41.0892 154.863 41.2213C154.74 41.3534 154.652 41.5135 154.606 41.6875L151.843 51.3399C150.652 55.4903 151.095 59.3227 153.097 62.1362C154.933 64.7387 157.987 66.2657 161.695 66.4439L176.683 67.353C177.01 67.3627 177.323 67.492 177.561 67.7165C177.799 67.941 177.946 68.2451 177.975 68.5711C178.001 68.7947 177.976 69.0212 177.901 69.2336C177.78 69.5784 177.563 69.8811 177.275 70.1055C176.987 70.33 176.64 70.4666 176.276 70.4992L160.703 71.4083C152.242 71.8005 143.139 78.7048 139.945 87.1243L138.822 90.0952C138.774 90.2183 138.756 90.3512 138.769 90.4829C138.782 90.6145 138.827 90.7411 138.899 90.852C138.971 90.963 139.068 91.0552 139.183 91.1209C139.298 91.1867 139.427 91.2241 139.559 91.2301H193.195C193.507 91.2313 193.811 91.1303 194.06 90.9425C194.309 90.7547 194.489 90.4905 194.574 90.1902C195.524 86.7648 196.006 83.2265 196 79.6733C196 58.2235 178.798 40.8379 157.577 40.8379Z M134.14 89.9823L135.132 86.4915C136.327 82.3412 135.884 78.5087 133.884 75.6953C132.043 73.0928 128.991 71.5658 125.281 71.3875L54.9748 70.4784C54.7562 70.4737 54.5418 70.4178 54.3488 70.3151C54.1558 70.2124 53.9896 70.0658 53.8636 69.8872C53.7419 69.698 53.6648 69.4836 53.638 69.2603C53.6113 69.0369 53.6356 68.8104 53.7091 68.5978C53.8309 68.2509 54.0506 67.9467 54.3416 67.7221C54.6327 67.4975 54.9826 67.3621 55.3491 67.3322L126.312 66.4231C134.737 66.034 143.84 59.1266 147.034 50.7071L151.08 40.012C151.247 39.559 151.288 39.0693 151.199 38.5948C146.588 17.7333 128.145 2.10938 106.095 2.10938C85.768 2.10938 68.522 15.3655 62.3336 33.7939C58.1673 30.6255 52.9493 29.1656 47.7436 29.7119C37.9991 30.6923 30.156 38.6305 29.1874 48.482C28.9398 50.9425 29.1208 53.4273 29.7222 55.826C13.7983 56.3013 1.02344 69.4861 1.02344 85.6893C1.02344 87.155 1.12841 88.5939 1.33835 90.0061C1.38033 90.3363 1.54144 90.6399 1.79144 90.8598C2.04143 91.0798 2.3631 91.2008 2.69605 91.2003H132.536C132.901 91.1943 133.255 91.0701 133.544 90.8463C133.834 90.6224 134.043 90.311 134.14 89.9585Z";

const ANCHORS: Array<[number, number]> = [
	[27, 54],
	[33, 34],
	[-1, 88],
	[61, 31],
	[103, 0],
	[149, 37],
	[130, 62],
	[53, 66],
	[126, 70],
	[176, 68],
	[192, 88],
	[154, 39],
	[130, 88],
	[137, 88],
];

const GLYPHS = ["/", ">", "<", "|", "_", ":", ".", "0", "1", "{", "}"];
const CELL_W = 11;
const CELL_H = 14;
const COLOR = "#FF500A";
const FONT = `10px "Geist Mono", ui-monospace, monospace`;
const PATH_W = 196;
const PATH_H = 92;

const BASE_WORDS = ["pingora", "proxy"];
const BASE_STRIDE = 36;
const BASE_OFFSET = 7;
const PATTERN_TEXT = "pingora proxy";
const PATTERN_STRIDE = 22;
const PATTERN_OFFSET = 11;
const ROTATING_WORDS = ["rust", "edge", "https", "tls", "acme", "proxy", "global", "fast", "1.1", "404"];
const WORD_SWITCH_MS = 18000;
const FADE_RATE = 0.045;

const ALPHA_IN = 0.42;
const ALPHA_OUT = 0.055;
const ALPHA_BOOST = 0.92;

const RIPPLE_RADIUS = 110;
const RIPPLE_LIFE = 80;
const RIPPLE_MAX = 60;
const RIPPLE_SPAWN_DIST2 = 36;

function hashGlyph(i: number): string {
	let h = (i + 1) * 2654435761;
	h = (h ^ (h >>> 13)) * 1274126177;
	return GLYPHS[((h ^ (h >>> 16)) >>> 0) % GLYPHS.length];
}

interface Ripple {
	x: number;
	y: number;
	age: number;
}

export function AsciiCloud() {
	const canvasRef = useRef<HTMLCanvasElement>(null);

	useEffect(() => {
		const canvas = canvasRef.current;
		if (!canvas) return;
		const host = canvas.parentElement;
		if (!host) return;
		const ctx = canvas.getContext("2d");
		if (!ctx) return;
		const anchor = host.querySelector<HTMLElement>(".cf-ascii-anchor");
		const path = new Path2D(CLOUD_D);
		const testCtx = document.createElement("canvas").getContext("2d");
		const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

		let cssW = 0;
		let cssH = 0;
		let cols = 0;
		let rows = 0;
		let total = 0;
		let inside: boolean[] = [];
		let staticGlyphs: string[] = [];
		let baseMap = new Map<number, string>();
		let patternMap = new Map<number, string>();
		/* Word instances: groups of cell indices sharing one fade value. */
		let instances: number[][] = [];
		let instanceOf = new Map<number, number>();
		let instancePos = new Map<number, number>();
		let fades: number[] = [];
		let targets: number[] = [];
		let wordIndex = 0;
		let ox = 0;
		let oy = 0;
		let scale = 1;

		let ripples: Ripple[] = [];
		let lastSpawn: { x: number; y: number } | null = null;
		let hover = 0;
		let hoverTarget = 0;
		let frame = 0;
		let rafId = 0;
		let running = false;
		let disposed = false;

		function buildLayers() {
			baseMap = new Map();
			patternMap = new Map();
			instances = [];
			instanceOf = new Map();
			instancePos = new Map();
			let pos = BASE_OFFSET;
			let w = 0;
			while (pos < total) {
				const word = BASE_WORDS[w % BASE_WORDS.length];
				const cells: number[] = [];
				for (let k = 0; k < word.length && pos + k < total; k++) {
					baseMap.set(pos + k, word[k]);
					instanceOf.set(pos + k, instances.length);
					instancePos.set(pos + k, k);
					cells.push(pos + k);
				}
				if (cells.length) instances.push(cells);
				pos += BASE_STRIDE;
				w++;
			}
			pos = PATTERN_OFFSET;
			while (pos < total) {
				for (let k = 0; k < PATTERN_TEXT.length && pos + k < total; k++) {
					patternMap.set(pos + k, PATTERN_TEXT[k]);
				}
				pos += PATTERN_STRIDE;
			}
			fades = instances.map(() => 0);
			targets = instances.map(() => 0);
		}

		function init() {
			const rect = host.getBoundingClientRect();
			cssW = Math.max(0, Math.floor(rect.width));
			cssH = Math.max(0, Math.floor(rect.height));
			if (cssW === 0 || cssH === 0) return;
			const dpr = Math.min(window.devicePixelRatio || 1, 2);
			canvas.width = Math.round(cssW * dpr);
			canvas.height = Math.round(cssH * dpr);
			cols = Math.ceil(cssW / CELL_W);
			rows = Math.ceil(cssH / CELL_H);
			total = cols * rows;
			/* Fit the 196x92 path into the anchor box (meet, centered). */
			let ax = cssW / 2 - 98;
			let ay = cssH / 2 - 46;
			let aw = PATH_W;
			let ah = PATH_H;
			if (anchor) {
				const hr = host.getBoundingClientRect();
				const ar = anchor.getBoundingClientRect();
				ax = ar.left - hr.left;
				ay = ar.top - hr.top;
				aw = ar.width;
				ah = ar.height;
			}
			scale = Math.min(aw / PATH_W, ah / PATH_H);
			ox = ax + (aw - PATH_W * scale) / 2;
			oy = ay + (ah - PATH_H * scale) / 2;
			inside = new Array(total);
			staticGlyphs = new Array(total);
			for (let r = 0; r < rows; r++) {
				for (let c = 0; c < cols; c++) {
					const i = r * cols + c;
					const cx = c * CELL_W + CELL_W / 2;
					const cy = r * CELL_H + CELL_H / 2;
					const px = (cx - ox) / scale;
					const py = (cy - oy) / scale;
					inside[i] = testCtx ? testCtx.isPointInPath(path, px, py) : false;
					staticGlyphs[i] = hashGlyph(i);
				}
			}
			buildLayers();
			applyWordTargets();
		}

		function applyWordTargets() {
			const single = targets.length > 0 && singleMode;
			for (let j = 0; j < targets.length; j++) {
				targets[j] = single ? (j === 0 ? 1 : 0) : 1;
			}
		}

		let singleMode = false;

		function influenceAt(x: number, y: number): number {
			let sum = 0;
			for (const rp of ripples) {
				const dx = x - rp.x;
				if (dx > RIPPLE_RADIUS || dx < -RIPPLE_RADIUS) continue;
				const dy = y - rp.y;
				if (dy > RIPPLE_RADIUS || dy < -RIPPLE_RADIUS) continue;
				const d = Math.sqrt(dx * dx + dy * dy);
				if (d >= RIPPLE_RADIUS) continue;
				const p = rp.age / RIPPLE_LIFE;
				sum += Math.pow(1 - d / RIPPLE_RADIUS, 1 + p * 5) * (1 - p * p);
			}
			return sum > 1 ? 1 : sum;
		}

		function draw() {
			if (cssW === 0 || cssH === 0) return;
			const dpr = Math.min(window.devicePixelRatio || 1, 2);
			ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
			ctx.clearRect(0, 0, cssW, cssH);
			ctx.font = FONT;
			ctx.textAlign = "center";
			ctx.textBaseline = "middle";
			ctx.fillStyle = COLOR;
			const word = ROTATING_WORDS[wordIndex];
			for (let r = 0; r < rows; r++) {
				const cy = r * CELL_H + CELL_H / 2;
				for (let c = 0; c < cols; c++) {
					const i = r * cols + c;
					const cx = c * CELL_W + CELL_W / 2;
					const infl = ripples.length ? influenceAt(cx, cy) : 0;
					const base = inside[i] ? ALPHA_IN : ALPHA_OUT;
					const alpha = infl > 0 ? base + infl * (ALPHA_BOOST - base) : base;
					if (infl > 0.25) {
						ctx.globalAlpha = alpha;
						ctx.fillText(GLYPHS[(((i * 7 + frame * 3) % 11) + 11) % 11], cx, cy);
						continue;
					}
					if (infl > 0.03 && patternMap.has(i)) {
						const pch = patternMap.get(i)!;
						if (pch !== " ") {
							ctx.globalAlpha = alpha;
							ctx.fillText(pch, cx, cy);
						}
						continue;
					}
					const inst = instanceOf.get(i);
					if (inst !== undefined) {
						const o = fades[inst];
						const baseCh = baseMap.get(i)!;
						if (o > 0.03) {
							const rotCh = word[instancePos.get(i)! % word.length];
							if (o >= 0.97) {
								ctx.globalAlpha = alpha;
								ctx.fillText(rotCh, cx, cy);
							} else {
								ctx.globalAlpha = alpha * (1 - o);
								ctx.fillText(baseCh, cx, cy);
								ctx.globalAlpha = alpha * o;
								ctx.fillText(rotCh, cx, cy);
							}
							continue;
						}
						ctx.globalAlpha = alpha;
						ctx.fillText(baseCh, cx, cy);
						continue;
					}
					ctx.globalAlpha = alpha;
					ctx.fillText(staticGlyphs[i], cx, cy);
				}
			}
			/* Cloud outline: hover glow, crisp stroke, anchors. */
			ctx.setTransform(dpr * scale, 0, 0, dpr * scale, dpr * ox, dpr * oy);
			if (hover > 0.003) {
				ctx.save();
				ctx.shadowColor = "rgba(255, 80, 10, 0.9)";
				ctx.shadowBlur = 10 * hover * (1 + Math.sin(frame * 0.02) * 0.1);
				ctx.strokeStyle = `rgba(255, 80, 10, ${0.1 * hover})`;
				ctx.lineWidth = 4;
				ctx.stroke(path);
				ctx.stroke(path);
				ctx.restore();
				ctx.fillStyle = `rgba(255, 80, 10, ${0.06 * hover})`;
				ctx.fill(path);
			}
			ctx.strokeStyle = "rgba(255, 80, 10, 0.4)";
			ctx.lineWidth = 1.25;
			ctx.stroke(path);
			ctx.globalAlpha = 1;
			ctx.fillStyle = COLOR;
			for (const [ax2, ay2] of ANCHORS) {
				ctx.fillRect(ax2 - 2, ay2 - 2, 4, 4);
			}
			ctx.globalAlpha = 1;
		}

		function step() {
			frame++;
			ripples = ripples.filter((rp) => ++rp.age < RIPPLE_LIFE);
			hover += (hoverTarget - hover) * (hoverTarget > hover ? 0.04 : 0.025);
			if (Math.abs(hoverTarget - hover) < 0.002) hover = hoverTarget;
			let fading = false;
			for (let j = 0; j < fades.length; j++) {
				const diff = targets[j] - fades[j];
				if (Math.abs(diff) > 0.002) {
					fades[j] += diff * FADE_RATE;
					fading = true;
				} else if (fades[j] !== targets[j]) {
					fades[j] = targets[j];
				}
			}
			draw();
			const active = ripples.length > 0 || hover !== hoverTarget || fading;
			if (active && !disposed) {
				rafId = requestAnimationFrame(step);
			} else {
				running = false;
			}
		}

		function kick() {
			if (reduced || disposed) return;
			if (!running) {
				running = true;
				rafId = requestAnimationFrame(step);
			}
		}

		function onPointerMove(e: PointerEvent) {
			const rect = host.getBoundingClientRect();
			const x = e.clientX - rect.left;
			const y = e.clientY - rect.top;
			hoverTarget = 1;
			if (!lastSpawn || (x - lastSpawn.x) ** 2 + (y - lastSpawn.y) ** 2 > RIPPLE_SPAWN_DIST2) {
				ripples.push({ x, y, age: 0 });
				if (ripples.length > RIPPLE_MAX) ripples.splice(0, ripples.length - RIPPLE_MAX);
				lastSpawn = { x, y };
			}
			kick();
		}
		function onPointerEnter() {
			hoverTarget = 1;
			kick();
		}
		function onPointerLeave() {
			hoverTarget = 0;
			lastSpawn = null;
			kick();
		}

		init();
		draw();
		if (document.fonts?.ready) {
			document.fonts.ready.then(() => {
				if (!disposed) draw();
			});
		}

		let wordTimer = 0;
		if (!reduced) {
			host.addEventListener("pointermove", onPointerMove);
			host.addEventListener("pointerenter", onPointerEnter);
			host.addEventListener("pointerleave", onPointerLeave);
			wordTimer = window.setInterval(() => {
				let next = wordIndex;
				while (next === wordIndex && ROTATING_WORDS.length > 1) {
					next = Math.floor(Math.random() * ROTATING_WORDS.length);
				}
				wordIndex = next;
				singleMode = Math.random() < 0.3;
				applyWordTargets();
				kick();
			}, WORD_SWITCH_MS);
		}

		const ro = new ResizeObserver(() => {
			init();
			draw();
			kick();
		});
		ro.observe(host);

		return () => {
			disposed = true;
			running = false;
			cancelAnimationFrame(rafId);
			ro.disconnect();
			if (wordTimer) window.clearInterval(wordTimer);
			host.removeEventListener("pointermove", onPointerMove);
			host.removeEventListener("pointerenter", onPointerEnter);
			host.removeEventListener("pointerleave", onPointerLeave);
		};
	}, []);

	return (
		<>
			<canvas ref={canvasRef} className="cf-ascii-canvas" aria-hidden="true" />
			<div className="cf-ascii-glow" aria-hidden="true" />
		</>
	);
}
