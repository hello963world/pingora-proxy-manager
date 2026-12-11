import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { ar } from "../i18n/ar";
import { de } from "../i18n/de";
import { en } from "../i18n/en";
import { es } from "../i18n/es";
import { fa, type Dict } from "../i18n/fa";
import { fr } from "../i18n/fr";
import { hi } from "../i18n/hi";
import { pt } from "../i18n/pt";
import { ru } from "../i18n/ru";
import { zh } from "../i18n/zh";

export type { Dict };

/**
 * Supported locales. Native names are static data (each language names
 * itself); flags are the ISO 3166-1 alpha-2 codes of the /flags/1x1
 * SVGs; dir: fa/ar are RTL; intl: the BCP 47 tag for dates/numbers.
 * Adding a language = one entry here + its catalog in src/i18n/<code>.ts
 * + one entry in `dicts` below.
 */
export const LOCALES = [
	{ code: "fa", flag: "ir", dir: "rtl", intl: "fa-IR", nativeName: "فارسی" },
	{ code: "en", flag: "us", dir: "ltr", intl: "en-US", nativeName: "English" },
	{ code: "zh", flag: "cn", dir: "ltr", intl: "zh-CN", nativeName: "中文" },
	{ code: "hi", flag: "in", dir: "ltr", intl: "hi-IN", nativeName: "हिन्दी" },
	{ code: "es", flag: "es", dir: "ltr", intl: "es-ES", nativeName: "Español" },
	{ code: "fr", flag: "fr", dir: "ltr", intl: "fr-FR", nativeName: "Français" },
	{ code: "ar", flag: "sa", dir: "rtl", intl: "ar-SA", nativeName: "العربية" },
	{ code: "pt", flag: "pt", dir: "ltr", intl: "pt-PT", nativeName: "Português" },
	{ code: "ru", flag: "ru", dir: "ltr", intl: "ru-RU", nativeName: "Русский" },
	{ code: "de", flag: "de", dir: "ltr", intl: "de-DE", nativeName: "Deutsch" },
] as const;

export type LocaleMeta = (typeof LOCALES)[number];
export type Lang = LocaleMeta["code"];

export function localeMeta(code: string): LocaleMeta | undefined {
	return LOCALES.find((l) => l.code === code);
}

export function isLang(value: string | null): value is Lang {
	return LOCALES.some((l) => l.code === value);
}

const dicts: Record<Lang, Dict> = { fa, en, zh, hi, es, fr, ar, pt, ru, de };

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
	const setLang = (l: Lang) => {
		localStorage.setItem("ppm_lang", l);
		setLangState(l);
	};
	useEffect(() => {
		document.documentElement.lang = lang;
		document.documentElement.dir = localeMeta(lang)?.dir ?? "ltr";
	}, [lang]);
	return (
		<LocaleCtx.Provider value={{ lang, setLang, t: (k) => dicts[lang][k] ?? String(k) }}>
			{children}
		</LocaleCtx.Provider>
	);
}

export const useLocale = () => useContext(LocaleCtx);
