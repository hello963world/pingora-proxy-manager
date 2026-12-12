import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { fa, type Dict } from "../i18n/fa";

export type { Dict };

/**
 * Supported locales. Native names are static data (each language names
 * itself); flags are the ISO 3166-1 alpha-2 codes of the /flags/1x1
 * SVGs; dir: fa is RTL; intl: the BCP 47 tag for dates/numbers.
 * Adding a language = one entry here + its catalog in src/i18n/<code>.ts
 * + one entry in `dicts` below.
 */
export const LOCALES = [
	{ code: "fa", flag: "ir", dir: "rtl", intl: "fa-IR", nativeName: "فارسی" },
	{ code: "en", flag: "us", dir: "ltr", intl: "en-US", nativeName: "English" },
] as const;

export type LocaleMeta = (typeof LOCALES)[number];
export type Lang = LocaleMeta["code"];

export function localeMeta(code: string): LocaleMeta | undefined {
	return LOCALES.find((l) => l.code === code);
}

export function isLang(value: string | null): value is Lang {
	return LOCALES.some((l) => l.code === value);
}

/* fa ships in the initial chunk (default language); en loads on
   demand so the login first paint does not download both catalogs. */
const dicts: Partial<Record<Lang, Dict>> = { fa };
let enLoading: Promise<Dict> | null = null;
function loadEn(): Promise<Dict> {
	enLoading ??= import("../i18n/en").then((m) => {
		dicts.en = m.en;
		return m.en;
	});
	return enLoading;
}

interface Ctx {
	lang: Lang;
	setLang: (l: Lang) => void;
	t: (k: keyof Dict) => string;
}

const LocaleCtx = createContext<Ctx>({ lang: "fa", setLang: () => {}, t: (k) => String(k) });

export function LocaleProvider({ children }: { children: ReactNode }) {
	const [lang, setLangState] = useState<Lang>(() => {
		const stored = localStorage.getItem("ppm_lang");
		return isLang(stored) ? stored : "fa";
	});
	const [, setDictTick] = useState(0);
	useEffect(() => {
		if (lang === "en" && !dicts.en) {
			void loadEn().then(() => setDictTick((n) => n + 1));
		}
	}, [lang]);
	const setLang = (l: Lang) => {
		localStorage.setItem("ppm_lang", l);
		if (l === "en" && !dicts.en) {
			void loadEn().then(() => setLangState(l));
		} else {
			setLangState(l);
		}
	};
	useEffect(() => {
		document.documentElement.lang = lang;
		document.documentElement.dir = localeMeta(lang)?.dir ?? "ltr";
	}, [lang]);
	return (
		<LocaleCtx.Provider value={{ lang, setLang, t: (k) => dicts[lang]?.[k] ?? fa[k] ?? String(k) }}>
			{children}
		</LocaleCtx.Provider>
	);
}

export const useLocale = () => useContext(LocaleCtx);
