/**
 * Interface sounds — fully synthesized with WebAudio, no audio assets.
 *
 * Five short, soft, professional cues: success, error, warning,
 * confirm and incomplete (a form submitted with missing/invalid
 * fields). Toasts play theirs by kind (see context/ToastContext);
 * the form layer plays incomplete/error (see components/Form).
 *
 * Preferences are LOCAL (localStorage), not part of the server
 * settings payload:
 *   - enabled: key "ppm-sfx" ("1"/"0", default ON). This is the same
 *     key lib/sfx.ts already uses, so the existing Settings toggle
 *     and any new one silence BOTH sound modules together.
 *   - volume: key "ppm-sound-volume", integer 0-100, default 40
 *     (deliberately gentle). 0 is silent even when enabled.
 * The settings page reads/writes them through getSoundEnabled /
 * setSoundEnabled / getSoundVolume / setSoundVolume below (or the
 * `sound` object), and can live-update via onSoundSettingsChange.
 *
 * Autoplay policy: the AudioContext is created/resumed ONLY after
 * the first user gesture (pointerdown/keydown/touchstart warm-up
 * listeners below). playSound() before any interaction is a silent
 * no-op — a sound is never forced on a user who has not interacted.
 * Every failure path is likewise a silent no-op: a sound must never
 * break the action it accompanies.
 */

export type SoundName = "success" | "error" | "warning" | "confirm" | "incomplete";

export const SOUND_ENABLED_KEY = "ppm-sfx";
export const SOUND_VOLUME_KEY = "ppm-sound-volume";
export const SOUND_DEFAULT_VOLUME = 40;
/** Dispatched on window whenever enabled/volume change in this tab. */
export const SOUND_SETTINGS_EVENT = "ppm:sound-settings";

export interface SoundSettings {
	enabled: boolean;
	/** 0-100 */
	volume: number;
}

export function getSoundEnabled(): boolean {
	try {
		return localStorage.getItem(SOUND_ENABLED_KEY) !== "0";
	} catch {
		return true;
	}
}

export function getSoundVolume(): number {
	try {
		const raw = localStorage.getItem(SOUND_VOLUME_KEY);
		if (raw == null) return SOUND_DEFAULT_VOLUME;
		const n = Number(raw);
		if (!Number.isFinite(n)) return SOUND_DEFAULT_VOLUME;
		return Math.min(100, Math.max(0, Math.round(n)));
	} catch {
		return SOUND_DEFAULT_VOLUME;
	}
}

export function getSoundSettings(): SoundSettings {
	return { enabled: getSoundEnabled(), volume: getSoundVolume() };
}

function announceSettings() {
	try {
		window.dispatchEvent(new CustomEvent(SOUND_SETTINGS_EVENT, { detail: getSoundSettings() }));
	} catch {
		/* listeners are best-effort */
	}
}

export function setSoundEnabled(on: boolean): void {
	try {
		localStorage.setItem(SOUND_ENABLED_KEY, on ? "1" : "0");
	} catch {
		/* preference just won't persist */
	}
	announceSettings();
}

/** Volume is clamped to an integer 0-100 and applied immediately. */
export function setSoundVolume(volume: number): void {
	const v = Math.min(100, Math.max(0, Math.round(Number.isFinite(volume) ? volume : SOUND_DEFAULT_VOLUME)));
	try {
		localStorage.setItem(SOUND_VOLUME_KEY, String(v));
	} catch {
		/* preference just won't persist */
	}
	applyVolume();
	announceSettings();
}

/**
 * Subscribe to enabled/volume changes (this tab via the custom
 * event, other tabs via the storage event). Returns an unsubscribe
 * function. For the settings page UI.
 */
export function onSoundSettingsChange(cb: (s: SoundSettings) => void): () => void {
	const onCustom = () => cb(getSoundSettings());
	const onStorage = (e: StorageEvent) => {
		if (e.key === SOUND_ENABLED_KEY || e.key === SOUND_VOLUME_KEY) cb(getSoundSettings());
	};
	window.addEventListener(SOUND_SETTINGS_EVENT, onCustom);
	window.addEventListener("storage", onStorage);
	return () => {
		window.removeEventListener(SOUND_SETTINGS_EVENT, onCustom);
		window.removeEventListener("storage", onStorage);
	};
}

/* ---------- synthesis ---------- */

let actx: AudioContext | null = null;
let master: GainNode | null = null;
let interacted = false;

/** Perceptual curve: default 40 lands near the sfx module's gentle
    master level; 100 stays well below clipping with preset gains. */
function masterGainFor(volume: number): number {
	return Math.pow(volume / 100, 1.5) * 0.5;
}

function applyVolume() {
	if (actx && master) {
		master.gain.setTargetAtTime(masterGainFor(getSoundVolume()), actx.currentTime, 0.01);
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
			master.gain.value = masterGainFor(getSoundVolume());
			master.connect(actx.destination);
		}
		if (actx.state === "suspended") void actx.resume().catch(() => {});
		return actx;
	} catch {
		return null;
	}
}

/** Test instrumentation, mirroring lib/sfx.ts: with window.__sfxDebug
    set (or localStorage "ppm-sfx-debug" = "1"), every played cue name
    is pushed to window.__sfxPlayed (shared with sfx, so existing
    headless checks keep seeing toast sounds) and window.__soundPlayed. */
function recordPlayed(name: SoundName) {
	try {
		const w = window as unknown as { __sfxDebug?: boolean; __sfxPlayed?: string[]; __soundPlayed?: string[] };
		if (w.__sfxDebug || localStorage.getItem("ppm-sfx-debug") === "1") {
			(w.__sfxPlayed ??= []).push(name);
			(w.__soundPlayed ??= []).push(name);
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
	/** Add a quiet octave-up harmonic for a warmer, less synthetic tone. */
	harmonic?: boolean;
}

function tone(o: ToneOpts) {
	const ac = ensureContext();
	if (!ac || !master) return;
	const t0 = ac.currentTime + (o.at ?? 0);
	const dur = o.dur ?? 0.15;
	const peak = o.gain ?? 0.35;
	const g = ac.createGain();
	g.gain.setValueAtTime(0.0001, t0);
	g.gain.exponentialRampToValueAtTime(peak, t0 + 0.01);
	g.gain.exponentialRampToValueAtTime(0.0001, t0 + dur);
	let head: AudioNode = g;
	if (o.lowpass) {
		const f = ac.createBiquadFilter();
		f.type = "lowpass";
		f.frequency.value = o.lowpass;
		f.connect(g);
		head = f;
	}
	g.connect(master);
	const voice = (freq: number, freqEnd: number | undefined, gainScale: number) => {
		const osc = ac.createOscillator();
		osc.type = o.type ?? "sine";
		osc.frequency.setValueAtTime(Math.max(1, freq), t0);
		if (freqEnd) osc.frequency.exponentialRampToValueAtTime(Math.max(1, freqEnd), t0 + dur);
		if (gainScale === 1) {
			osc.connect(head);
		} else {
			const hg = ac.createGain();
			hg.gain.value = gainScale;
			osc.connect(hg);
			hg.connect(head);
		}
		osc.start(t0);
		osc.stop(t0 + dur + 0.05);
	};
	voice(o.freq, o.freqEnd, 1);
	if (o.harmonic) voice(o.freq * 2, o.freqEnd ? o.freqEnd * 2 : undefined, 0.22);
}

const presets: Record<SoundName, () => void> = {
	/* Done: two soft rising notes (G5 → C6) with a warm harmonic. */
	success() {
		tone({ freq: 783.99, dur: 0.11, gain: 0.32, harmonic: true });
		tone({ freq: 1046.5, at: 0.09, dur: 0.19, gain: 0.3, harmonic: true });
	},
	/* Acknowledged (confirm action): one short upward glide. */
	confirm() {
		tone({ freq: 587.33, freqEnd: 880, dur: 0.1, gain: 0.3, harmonic: true });
	},
	/* Attention: the same mid note struck twice, gently (D5, D5). */
	warning() {
		tone({ freq: 587.33, type: "triangle", dur: 0.13, gain: 0.34, lowpass: 2400 });
		tone({ freq: 587.33, type: "triangle", at: 0.17, dur: 0.16, gain: 0.3, lowpass: 2400 });
	},
	/* Failed: one low, soft downward tone — firm, not harsh. */
	error() {
		tone({ freq: 196, freqEnd: 146.83, type: "triangle", dur: 0.24, gain: 0.42, lowpass: 750 });
	},
	/* Form incomplete: two descending notes that feel unfinished
	   (A4 → F4), higher and lighter than the error tone. */
	incomplete() {
		tone({ freq: 440, dur: 0.11, gain: 0.3, harmonic: true });
		tone({ freq: 349.23, at: 0.12, dur: 0.17, gain: 0.28, harmonic: true });
	},
};

/**
 * Play one interface cue. Silent no-op when disabled, volume is 0,
 * or the user has not interacted with the page yet.
 */
export function playSound(name: SoundName): void {
	if (!getSoundEnabled() || getSoundVolume() === 0) return;
	if (!ensureContext()) return;
	recordPlayed(name);
	try {
		presets[name]();
	} catch {
		/* a failed sound is silent by design */
	}
}

/** Object facade mirroring lib/sfx.ts's `sfx` shape, for call sites
    that prefer it (settings page included). */
export const sound = {
	play: playSound,
	enabled: getSoundEnabled,
	setEnabled: setSoundEnabled,
	volume: getSoundVolume,
	setVolume: setSoundVolume,
	settings: getSoundSettings,
	onChange: onSoundSettingsChange,
};

/* First-gesture warm-up: only now may the AudioContext be created /
   resumed, so the cue for the action that gesture triggers (submit,
   delete confirm, ...) is not lost to the autoplay policy. */
if (typeof window !== "undefined") {
	const warm = () => {
		interacted = true;
		ensureContext();
	};
	window.addEventListener("pointerdown", warm, { once: true });
	window.addEventListener("keydown", warm, { once: true });
	window.addEventListener("touchstart", warm, { once: true, passive: true });
}
