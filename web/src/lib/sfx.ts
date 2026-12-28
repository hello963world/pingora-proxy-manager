import { getToken } from "@/api/client";

/**
 * UI sound effects — fully synthesized with WebAudio, no audio assets.
 *
 * The AudioContext is created lazily (first play attempt, warmed up on
 * the first user gesture) because browsers refuse to start one before
 * interaction. The master gain is deliberately low: these are tactile
 * ticks, not notifications. Every failure path is a silent no-op — a
 * sound must never break the action it accompanies.
 *
 * The enabled flag is a LOCAL preference (localStorage "ppm-sfx",
 * default ON); it is not part of the server settings payload.
 */

export type SfxName = "unlock" | "lock" | "error" | "success" | "delete" | "copy" | "alert" | "notice" | "healthAlert";

const STORAGE_KEY = "ppm-sfx";
const MASTER_GAIN = 0.12;
const VOLUME_KEY = "ppm-sound-volume";

/** Volume 0-100 (default 40), shared with lib/sound.ts settings. */
function volume(): number {
	try {
		const raw = Number(localStorage.getItem(VOLUME_KEY));
		return Number.isFinite(raw) && localStorage.getItem(VOLUME_KEY) !== null
			? Math.min(100, Math.max(0, raw))
			: 40;
	} catch {
		return 40;
	}
}

let actx: AudioContext | null = null;
let master: GainNode | null = null;
let noiseBuffer: AudioBuffer | null = null;
/* Autoplay policy gate, mirroring lib/sound.ts: the context is
   created/resumed ONLY after the first user gesture. Notification
   and auth sounds can fire from polling before any interaction;
   creating a context then makes the browser log "An AudioContext
   was prevented from starting automatically" on every attempt.
   Before the first gesture play() is a silent no-op. */
let interacted = false;

function enabled(): boolean {
	try {
		return localStorage.getItem(STORAGE_KEY) !== "0";
	} catch {
		return true;
	}
}

function setEnabled(on: boolean) {
	try {
		localStorage.setItem(STORAGE_KEY, on ? "1" : "0");
	} catch {
		/* preference just won't persist */
	}
}

function ensureContext(): AudioContext | null {
	if (!interacted) return null;
	try {
		if (!actx) {
			const AC =
				window.AudioContext ??
				(window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
			if (!AC) return null;
			actx = new AC();
			master = actx.createGain();
			master.gain.value = MASTER_GAIN * (volume() / 40);
			master.connect(actx.destination);
		}
		if (actx.state === "suspended") void actx.resume().catch(() => {});
		return actx;
	} catch {
		return null;
	}
}

/** Test instrumentation: with window.__sfxDebug set (or localStorage
    "ppm-sfx-debug" = "1"), every rendered preset name is pushed to
    window.__sfxPlayed so headless checks can assert on sounds. */
function recordPlayed(name: SfxName) {
	try {
		const w = window as unknown as { __sfxDebug?: boolean; __sfxPlayed?: string[] };
		if (w.__sfxDebug || localStorage.getItem("ppm-sfx-debug") === "1") {
			(w.__sfxPlayed ??= []).push(name);
		}
	} catch {
		/* instrumentation must never throw */
	}
}

interface ToneOpts {
	freq: number;
	/** Glide target (exponential ramp over the tone's duration). */
	freqEnd?: number;
	type?: OscillatorType;
	/** Start offset in seconds from now. */
	at?: number;
	dur?: number;
	/** Peak gain before the master gain. */
	gain?: number;
	lowpass?: number;
}

function tone(o: ToneOpts) {
	const ac = ensureContext();
	if (!ac || !master) return;
	const t0 = ac.currentTime + (o.at ?? 0);
	const dur = o.dur ?? 0.15;
	const osc = ac.createOscillator();
	osc.type = o.type ?? "sine";
	osc.frequency.setValueAtTime(Math.max(1, o.freq), t0);
	if (o.freqEnd) osc.frequency.exponentialRampToValueAtTime(Math.max(1, o.freqEnd), t0 + dur);
	const g = ac.createGain();
	const peak = o.gain ?? 0.45;
	g.gain.setValueAtTime(0.0001, t0);
	g.gain.exponentialRampToValueAtTime(peak, t0 + 0.008);
	g.gain.exponentialRampToValueAtTime(0.0001, t0 + dur);
	let head: AudioNode = osc;
	if (o.lowpass) {
		const f = ac.createBiquadFilter();
		f.type = "lowpass";
		f.frequency.value = o.lowpass;
		osc.connect(f);
		head = f;
	}
	head.connect(g);
	g.connect(master);
	osc.start(t0);
	osc.stop(t0 + dur + 0.05);
}

/** Short filtered noise burst — the mechanical "click" of a lock. */
function noiseBurst(o: { at?: number; dur?: number; gain?: number; freq?: number }) {
	const ac = ensureContext();
	if (!ac || !master) return;
	if (!noiseBuffer) {
		const len = Math.max(1, Math.floor(ac.sampleRate * 0.25));
		noiseBuffer = ac.createBuffer(1, len, ac.sampleRate);
		const d = noiseBuffer.getChannelData(0);
		for (let i = 0; i < len; i++) d[i] = Math.random() * 2 - 1;
	}
	const t0 = ac.currentTime + (o.at ?? 0);
	const dur = o.dur ?? 0.03;
	const src = ac.createBufferSource();
	src.buffer = noiseBuffer;
	const f = ac.createBiquadFilter();
	f.type = "bandpass";
	f.frequency.value = o.freq ?? 2600;
	f.Q.value = 1.1;
	const g = ac.createGain();
	const peak = o.gain ?? 0.55;
	g.gain.setValueAtTime(0.0001, t0);
	g.gain.exponentialRampToValueAtTime(peak, t0 + 0.004);
	g.gain.exponentialRampToValueAtTime(0.0001, t0 + dur);
	src.connect(f);
	f.connect(g);
	g.connect(master);
	src.start(t0);
	src.stop(t0 + dur + 0.05);
}

const presets: Record<SfxName, () => void> = {
	/* Digital lock opening: bolt click, then two rising tones (E5 → A5). */
	unlock() {
		noiseBurst({ dur: 0.03, freq: 2800 });
		tone({ freq: 659.25, at: 0.03, dur: 0.09 });
		tone({ freq: 880, at: 0.1, dur: 0.17 });
	},
	/* Lock closing: the same shape in reverse, click last. */
	lock() {
		tone({ freq: 880, dur: 0.08, gain: 0.4 });
		tone({ freq: 659.25, at: 0.07, dur: 0.12, gain: 0.4 });
		noiseBurst({ at: 0.17, dur: 0.03, freq: 2200, gain: 0.5 });
	},
	/* Wrong password / failed action: low square, slight downward glide. */
	error() {
		tone({ freq: 140, freqEnd: 108, type: "square", dur: 0.18, gain: 0.3, lowpass: 520 });
	},
	/* Save/create confirmed: one soft rising blip (660 → 880). */
	success() {
		tone({ freq: 660, freqEnd: 880, dur: 0.13, gain: 0.42 });
	},
	/* Delete confirmed: descending sweep. */
	delete() {
		tone({ freq: 400, freqEnd: 180, type: "triangle", dur: 0.15 });
	},
	/* Copy to clipboard: a tiny tick. */
	copy() {
		tone({ freq: 1200, dur: 0.04, gain: 0.3 });
	},
	/* Important (danger) notification arrived: an insistent two-tone
	   call (A5 -> D6, struck twice) — deliberately unlike the success
	   blip and the error buzz so it reads as "look at the bell". */
	alert() {
		tone({ freq: 880, type: "triangle", dur: 0.14, gain: 0.5 });
		tone({ freq: 1174.66, type: "triangle", at: 0.16, dur: 0.2, gain: 0.5 });
		tone({ freq: 880, type: "triangle", at: 0.42, dur: 0.14, gain: 0.42 });
		tone({ freq: 1174.66, type: "triangle", at: 0.58, dur: 0.24, gain: 0.42 });
	},
	/* Warning-level notification arrived: one soft high tick. */
	notice() {
		tone({ freq: 987.77, dur: 0.16, gain: 0.26 });
	},
	/* Panel health check found a new problem: a low alternating
	   two-tone siren (D5 <-> A4, three cycles, square-ish edge) —
	   deliberately unlike the rising "alert" call and every UI tick,
	   so it reads as "the panel itself needs attention". */
	healthAlert() {
		for (let i = 0; i < 3; i++) {
			tone({ freq: 587.33, type: "square", at: i * 0.36, dur: 0.17, gain: 0.22, lowpass: 2400 });
			tone({ freq: 440, type: "square", at: i * 0.36 + 0.18, dur: 0.17, gain: 0.22, lowpass: 2400 });
		}
	},
};

function play(name: SfxName) {
	if (!enabled() || volume() === 0) return;
	if (master) master.gain.value = MASTER_GAIN * (volume() / 40);
	if (!ensureContext()) return;
	recordPlayed(name);
	try {
		presets[name]();
	} catch {
		/* a failed sound is silent by design */
	}
}

export const sfx = { play, setEnabled, enabled };

/* Auth wiring: client.setToken() updates storage BEFORE dispatching
   "ppm:auth-changed", so the token's presence in this handler is the
   new state — appeared = login (or setup), gone = logout / 401. */
if (typeof window !== "undefined") {
	window.addEventListener("ppm:auth-changed", () => {
		play(getToken() ? "unlock" : "lock");
	});
	/* Warm the context on the first gesture so the sound for the action
	   that gesture triggers (e.g. the login submit) is not lost to the
	   browser's autoplay policy. */
	const warm = () => {
		interacted = true;
		ensureContext();
	};
	window.addEventListener("pointerdown", warm, { once: true });
	window.addEventListener("keydown", warm, { once: true });
	window.addEventListener("touchstart", warm, { once: true, passive: true });
}
