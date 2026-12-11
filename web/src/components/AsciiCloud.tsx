/**
 * AsciiCloud — faithful port of the canvas renderer extracted from
 * cloudflare.com's own bundle (the "agents" hero): a field of mono
 * glyphs on an 11x14 grid, woven word layers, pointer ripples that
 * brighten cells and reveal a hidden pattern layer, and the cloud
 * outline + anchor squares stroked over the field in cloud space.
 * Glyph ink is Cloudflare orange #FF500A. The canvas fills its hero
 * panel (absolute inset-0, pointer-events none); pointer listeners
 * attach to the panel itself, and the outline is anchored to the
 * invisible anchor div (196x92 aspect) in the content column.
 */
import { useEffect, useRef, type RefObject } from "react";

const CLOUD_W = 196;
const CLOUD_H = 92;

/* Cloud outline in 196x92 space (extracted Path2D geometry). */
const CLOUD_D =
	"M157.554 40.8141C156.9 40.8141 156.255 40.8379 155.611 40.8587C155.506 40.8645 155.404 40.8886 155.308 40.93C155.138 40.9892 154.985 41.0892 154.863 41.2213C154.74 41.3534 154.652 41.5135 154.606 41.6875L151.843 51.3399C150.652 55.4903 151.095 59.3227 153.097 62.1362C154.933 64.7387 157.987 66.2657 161.695 66.4439L176.683 67.353C177.01 67.3627 177.323 67.492 177.561 67.7165C177.799 67.941 177.946 68.2451 177.975 68.5711C178.001 68.7947 177.976 69.0212 177.901 69.2336C177.78 69.5784 177.563 69.8811 177.275 70.1055C176.987 70.33 176.64 70.4666 176.276 70.4992L160.703 71.4083C152.242 71.8005 143.139 78.7048 139.945 87.1243L138.822 90.0952C138.774 90.2183 138.756 90.3512 138.769 90.4829C138.782 90.6145 138.827 90.7411 138.899 90.852C138.971 90.963 139.068 91.0552 139.183 91.1209C139.298 91.1867 139.427 91.2241 139.559 91.2301H193.195C193.507 91.2313 193.811 91.1303 194.06 90.9425C194.309 90.7547 194.489 90.4905 194.574 90.1902C195.524 86.7648 196.006 83.2265 196 79.6733C196 58.2235 178.798 40.8379 157.577 40.8379Z M134.14 89.9823L135.132 86.4915C136.327 82.3412 135.884 78.5087 133.884 75.6953C132.043 73.0928 128.991 71.5658 125.281 71.3875L54.9748 70.4784C54.7562 70.4737 54.5418 70.4178 54.3488 70.3151C54.1558 70.2124 53.9896 70.0658 53.8636 69.8872C53.7419 69.698 53.6648 69.4836 53.638 69.2603C53.6113 69.0369 53.6356 68.8104 53.7091 68.5978C53.8309 68.2509 54.0506 67.9467 54.3416 67.7221C54.6327 67.4975 54.9826 67.3621 55.3491 67.3322L126.312 66.4231C134.737 66.034 143.84 59.1266 147.034 50.7071L151.08 40.012C151.247 39.559 151.288 39.0693 151.199 38.5948C146.588 17.7333 128.145 2.10938 106.095 2.10938C85.768 2.10938 68.522 15.3655 62.3336 33.7939C58.1673 30.6255 52.9493 29.1656 47.7436 29.7119C37.9991 30.6923 30.156 38.6305 29.1874 48.482C28.9398 50.9425 29.1208 53.4273 29.7222 55.826C13.7983 56.3013 1.02344 69.4861 1.02344 85.6893C1.02344 87.155 1.12841 88.5939 1.33835 90.0061C1.38033 90.3363 1.54144 90.6399 1.79144 90.8598C2.04143 91.0798 2.3631 91.2008 2.69605 91.2003H132.536C132.901 91.1943 133.255 91.0701 133.544 90.8463C133.834 90.6224 134.043 90.311 134.14 89.9585Z";

/** Anchor squares (x, y in 196x92 space, drawn as 4x4 fillRect). */
const ANCHORS: ReadonlyArray<readonly [number, number]> = [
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

/** Random-glyph alphabet of the field. */
const GLYPHS = ["/", ">", "<", "|", "_", ":", ".", "0", "1", "{", "}", " "];

const CELL_W = 11;
const CELL_H = 14;
const INK = "#FF500A";
const FONT = '10px "Geist Mono", ui-monospace, monospace';

/* Word layers (mechanism identical to the original; copy adapted). */
const BASE_WORDS = ["pingora", "proxy"];
const ROTATING_WORDS = ["rust", "edge", "https", "tls", "acme", "proxy", "global", "fast", "1.1", "404"];
const PATTERN_TEXT = "pingora proxy";

/** Base layer tile: word 1 at col 0, word 2 at col 18, 36-char stride. */
function pairTile(): string {
	const a = new Array<string>(36).fill(" ");
	const put = (w: string, at: number) => {
		for (let i = 0; i < w.length && at + i < 36; i++) a[at + i] = w[i];
	};
	put(BASE_WORDS[0], 0);
	put(BASE_WORDS[1], 18);
	return a.join("");
}

/** Single-word tile: the word repeated across the 36-char stride. */
function singleTile(word: string): string {
	let s = "";
	while (s.length < 36) s += word + "  ";
	return s.slice(0, 36);
}

/** Pattern layer tile: "pingora proxy" padded to a 22-char stride. */
const PATTERN_TILE = (() => {
	let s = PATTERN_TEXT;
	while (s.length < 22) s += " ";
	return s.slice(0, 22);
})();

interface Ripple {
	x: number;
	y: number;
	age: number;
}

interface Cell {
	x: number;
	y: number;
	col: number;
	row: number;
	glyph: number;
	/** Per-cell dissolve threshold for the word layer. */
	u: number;
	inside: boolean;
	word: string;
	pat: string;
}

export function AsciiCloud({
	containerRef,
	anchorRef,
	insideAlpha = 0.42,
	outsideAlpha = 0.055,
	outlineAlpha = 1,
	listenTarget = "container",
	shape = true,
}: {
	containerRef: RefObject<HTMLElement | null>;
	anchorRef: RefObject<HTMLDivElement | null>;
	/** When false, render ONLY the animated glyph field: no cloud
	 *  outline, no anchor squares, no woven word layers — every cell
	 *  rests at outsideAlpha and pointer ripples still brighten and
	 *  cycle glyphs. The anchor ref is unused in this mode (the app
	 *  background layer). The hero keeps the default (true). */
	shape?: boolean;
	/** Resting glyph alpha inside the cloud (extracted value: 0.42). */
	insideAlpha?: number;
	/** Resting glyph alpha outside the cloud (extracted value: 0.055). */
	outsideAlpha?: number;
	/** Multiplier on the outline pass (stroke, anchors, hover glow).
	 *  1 = extracted values (hero). The app-background instance uses
	 *  a lower value so outline fragments peeking between cards stay
	 *  subordinate to the content; the glyph field is unaffected. */
	outlineAlpha?: number;
	/** Where pointer ripples are tracked: the container element itself
	 *  (hero panel) or the whole window (fixed app background layer,
	 *  whose element is pointer-events: none). */
	listenTarget?: "container" | "window";
}) {
	const canvasRef = useRef<HTMLCanvasElement | null>(null);

	useEffect(() => {
		const canvas0 = canvasRef.current;
		const container0 = containerRef.current;
		const anchor0 = anchorRef.current;
		/* The anchor is only required in shape mode (hero); the field
		   mode has no outline to anchor. */
		if (!canvas0 || !container0 || (shape && !anchor0)) return;
		const ctx0 = canvas0.getContext("2d");
		if (!ctx0) return;
		/* Non-null aliases (narrowing does not persist into closures). */
		const canvas: HTMLCanvasElement = canvas0;
		const container: HTMLElement = container0;
		const anchor: HTMLDivElement | null = anchor0;
		const ctx: CanvasRenderingContext2D = ctx0;
		const hit = document.createElement("canvas").getContext("2d");
		const path = new Path2D(CLOUD_D);
		const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

		let W = 0;
		let H = 0;
		let cells: Cell[] = [];
		/* Anchor rect in container coordinates. */
		let ax = 0;
		let ay = 0;
		let aw = 0;
		let ah = 0;

		let tile = pairTile();
		let mode: "pair" | "single" = "pair";
		let singleWord = "";
		/* Word-layer visibility (eases toward 1 at .045/frame). */
		let V = reduced ? 1 : 0;
		const VT = 1;
		/* Hover glow around the outline (in at .04, out at .025). */
		let O = 0;
		let ripples: Ripple[] = [];
		let pointer: { x: number; y: number } | null = null;
		let lastSpawn: { x: number; y: number } | null = null;
		let frameNo = 0;
		let raf = 0;
		let running = false;
		let disposed = false;

		function refreshWords() {
			for (const cell of cells) cell.word = tile[(cell.col + cell.row * 7) % 36];
		}

		function buildGrid() {
			const cr = container.getBoundingClientRect();
			let sx = 1;
			let sy = 1;
			if (shape && anchor) {
				const ar = anchor.getBoundingClientRect();
				ax = ar.left - cr.left;
				ay = ar.top - cr.top;
				aw = ar.width;
				ah = ar.height;
				sx = aw / CLOUD_W;
				sy = ah / CLOUD_H;
			}
			cells = [];
			const cols = Math.ceil(W / CELL_W);
			const rows = Math.ceil(H / CELL_H);
			for (let r = 0; r < rows; r++) {
				for (let c = 0; c < cols; c++) {
					const x = c * CELL_W + CELL_W / 2;
					const y = r * CELL_H + CELL_H / 2;
					const inside = shape && hit ? hit.isPointInPath(path, (x - ax) / sx, (y - ay) / sy) : false;
					cells.push({
						x,
						y,
						col: c,
						row: r,
						glyph: (Math.random() * GLYPHS.length) | 0,
						u: Math.random(),
						inside,
						word: tile[(c + r * 7) % 36],
						pat: PATTERN_TILE[(c + r * 11) % 22],
					});
				}
			}
		}

		function init() {
			const cr = container.getBoundingClientRect();
			const dpr = Math.min(window.devicePixelRatio || 1, 2);
			W = cr.width;
			H = cr.height;
			canvas.width = Math.max(1, Math.round(W * dpr));
			canvas.height = Math.max(1, Math.round(H * dpr));
			ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
			buildGrid();
		}

		function influenceAt(x: number, y: number): number {
			let m = 0;
			for (const p of ripples) {
				const dx = x - p.x;
				if (dx > 110 || dx < -110) continue;
				const dy = y - p.y;
				if (dy > 110 || dy < -110) continue;
				const d = Math.sqrt(dx * dx + dy * dy);
				if (d >= 110) continue;
				const a = p.age / 80;
				const v = Math.pow(1 - d / 110, 1 + a * 5) * (1 - a * a);
				if (v > m) m = v;
			}
			return m;
		}

		function draw() {
			ctx.clearRect(0, 0, W, H);
			ctx.font = FONT;
			ctx.textAlign = "center";
			ctx.textBaseline = "middle";
			ctx.fillStyle = INK;
			for (const cell of cells) {
				const inf = ripples.length ? influenceAt(cell.x, cell.y) : 0;
				let ch = GLYPHS[cell.glyph];
				if (shape && cell.word !== " " && cell.u < V) ch = cell.word;
				if (inf > 0.25) {
					/* Inside a fresh ripple the glyphs cycle fast. */
					ch = GLYPHS[(Math.random() * GLYPHS.length) | 0];
				} else if (shape && inf > 0.03 && cell.pat !== " ") {
					/* Ripples reveal the hidden pattern layer. */
					ch = cell.pat;
				} else if (Math.random() < 0.005) {
					cell.glyph = (Math.random() * GLYPHS.length) | 0;
					ch = GLYPHS[cell.glyph];
				}
				if (ch === " ") continue;
				const base = cell.inside ? insideAlpha : outsideAlpha;
				ctx.globalAlpha = base + (0.92 - base) * inf;
				ctx.fillText(ch, cell.x, cell.y);
			}
			/* Outline pass, in cloud-anchor coordinates (shape mode
			   only — the field mode draws glyphs and nothing else). */
			if (shape) {
				const sx = aw / CLOUD_W;
				const sy = ah / CLOUD_H;
				ctx.save();
				ctx.translate(ax, ay);
				ctx.scale(sx, sy);
				ctx.strokeStyle = INK;
				ctx.fillStyle = INK;
				if (O > 0.005) {
					const blur = 10 * O * (1 + Math.sin(frameNo * 0.02) * 0.1);
					ctx.filter = `blur(${blur.toFixed(2)}px)`;
					ctx.globalAlpha = 0.1 * O * outlineAlpha;
					ctx.lineWidth = 4;
					ctx.stroke(path);
					ctx.globalAlpha = 0.06 * O * outlineAlpha;
					ctx.fill(path);
					ctx.filter = "none";
				}
				ctx.globalAlpha = 0.4 * outlineAlpha;
				ctx.lineWidth = 1.25;
				ctx.stroke(path);
				ctx.globalAlpha = outlineAlpha;
				for (const [x, y] of ANCHORS) ctx.fillRect(x, y, 4, 4);
				ctx.restore();
			}
			ctx.globalAlpha = 1;
		}

		function hoverTarget(): number {
			if (!shape || !pointer) return 0;
			return pointer.x >= ax - 40 && pointer.x <= ax + aw + 40 && pointer.y >= ay - 40 && pointer.y <= ay + ah + 40 ? 1 : 0;
		}

		function needsWork(): boolean {
			if (!shape) return ripples.length > 0;
			return ripples.length > 0 || Math.abs(VT - V) > 0.002 || Math.abs(hoverTarget() - O) > 0.002;
		}

		function step() {
			frameNo++;
			for (const p of ripples) p.age++;
			if (ripples.length) ripples = ripples.filter((p) => p.age <= 80);
			V += (VT - V) * 0.045;
			const j = hoverTarget();
			O += (j - O) * (j > O ? 0.04 : 0.025);
		}

		function loop() {
			step();
			draw();
			if (needsWork()) {
				raf = requestAnimationFrame(loop);
			} else {
				running = false;
			}
		}

		function kick() {
			if (reduced || running || disposed) return;
			running = true;
			raf = requestAnimationFrame(loop);
		}

		function onMove(e: PointerEvent) {
			const cr = container.getBoundingClientRect();
			const x = e.clientX - cr.left;
			const y = e.clientY - cr.top;
			pointer = { x, y };
			if (!lastSpawn || (x - lastSpawn.x) ** 2 + (y - lastSpawn.y) ** 2 > 36) {
				ripples.push({ x, y, age: 0 });
				if (ripples.length > 60) ripples.splice(0, ripples.length - 60);
				lastSpawn = { x, y };
			}
			kick();
		}

		function onLeave() {
			pointer = null;
			lastSpawn = null;
			kick();
		}

		/* Rotating words: every 18s a 30% chance the base layer
		   switches to a single rotating word (otherwise back to the
		   base pair); the word layer fades out and back in via V. */
		const wordTimer =
			reduced || !shape
				? 0
				: window.setInterval(() => {
					if (Math.random() < 0.3) {
						let w = singleWord;
						while (!w || w === singleWord) w = ROTATING_WORDS[(Math.random() * ROTATING_WORDS.length) | 0];
						singleWord = w;
						mode = "single";
						tile = singleTile(w);
					} else if (mode === "single") {
						mode = "pair";
						tile = pairTile();
					} else {
						return;
					}
					refreshWords();
					V = 0;
					kick();
				}, 18000);

		const ro = new ResizeObserver(() => {
			init();
			if (reduced) draw();
			else kick();
		});
		ro.observe(container);

		/* Window mode (fixed background layer): the layer itself is
		   pointer-events: none, so ripples track the pointer at window
		   level; leaving the window (pointerout to nowhere, or a blur)
		   clears the hover state. Coordinates stay container-relative
		   via the container rect, as in the original. */
		function onPointerOut(e: PointerEvent) {
			if (!e.relatedTarget) onLeave();
		}
		if (!reduced) {
			if (listenTarget === "window") {
				window.addEventListener("pointermove", onMove);
				window.addEventListener("pointerout", onPointerOut);
				window.addEventListener("blur", onLeave);
			} else {
				container.addEventListener("pointermove", onMove);
				container.addEventListener("pointerleave", onLeave);
			}
		}

		init();
		/* Initial frame: drawn once via requestAnimationFrame; in
		   animated mode the loop then takes over (word fade-in). */
		raf = requestAnimationFrame(() => {
			draw();
			kick();
		});
		/* Redraw once the mono webfont lands so glyphs use it. */
		if (document.fonts?.ready) {
			void document.fonts.ready.then(() => {
				if (!disposed) draw();
			});
		}

		return () => {
			disposed = true;
			cancelAnimationFrame(raf);
			if (wordTimer) window.clearInterval(wordTimer);
			ro.disconnect();
			if (listenTarget === "window") {
				window.removeEventListener("pointermove", onMove);
				window.removeEventListener("pointerout", onPointerOut);
				window.removeEventListener("blur", onLeave);
			} else {
				container.removeEventListener("pointermove", onMove);
				container.removeEventListener("pointerleave", onLeave);
			}
		};
	}, [containerRef, anchorRef, insideAlpha, outsideAlpha, outlineAlpha, listenTarget, shape]);

	return (
		<canvas
			ref={canvasRef}
			className={shape ? "ppm-ascii-canvas" : "ppm-ascii-canvas ppm-ascii-field"}
			aria-hidden="true"
		/>
	);
}
