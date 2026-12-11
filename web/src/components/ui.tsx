import { IconAlertTriangle, IconLoader2, IconMoon, IconSun, IconX } from "@tabler/icons-react";
import { useEffect, useState, type ReactNode } from "react";
import { useLocale } from "../context/LocaleContext";

export function Spinner() {
	return (
		<div className="ppm-state">
			<IconLoader2 className="ppm-spin" size={36} stroke={1.5} />
		</div>
	);
}

export function EmptyArt() {
	return (
		<svg className="ppm-empty-art" width="72" height="72" viewBox="0 0 72 72" fill="none" aria-hidden="true">
			<g fill="currentColor">
				<circle cx="36" cy="27" r="10" />
				<circle cx="25" cy="34" r="7" />
				<circle cx="47" cy="34" r="7" />
				<rect x="18" y="34" width="36" height="8" rx="4" />
			</g>
			<path
				d="M24 54 H48 M29 49 L24 54 L29 59 M43 49 L48 54 L43 59"
				stroke="#F6821F"
				strokeWidth="3"
				strokeLinecap="round"
				strokeLinejoin="round"
			/>
		</svg>
	);
}

export function EmptyState({ text }: { text?: string }) {
	const { t } = useLocale();
	return (
		<div className="ppm-state">
			<EmptyArt />
			<div>{text ?? t("empty")}</div>
		</div>
	);
}

type Theme = "light" | "dark";

export function ThemeSwitch() {
	const [theme, setTheme] = useState<Theme>(() =>
		typeof document !== "undefined" && document.documentElement.dataset.theme === "dark" ? "dark" : "light",
	);
	const apply = (next: Theme) => {
		setTheme(next);
		document.documentElement.dataset.theme = next;
		try {
			localStorage.setItem("ppm_theme", next);
		} catch {
			// storage unavailable: theme still applies for this session
		}
	};
	return (
		<div className="ppm-segmented" role="group" aria-label="Theme">
			<button
				type="button"
				className={theme === "light" ? "active" : ""}
				aria-label="Light"
				aria-pressed={theme === "light"}
				onClick={() => apply("light")}
			>
				<IconSun size={15} />
			</button>
			<button
				type="button"
				className={theme === "dark" ? "active" : ""}
				aria-label="Dark"
				aria-pressed={theme === "dark"}
				onClick={() => apply("dark")}
			>
				<IconMoon size={15} />
			</button>
		</div>
	);
}

export function LangSwitch() {
	const { t, lang, setLang } = useLocale();
	return (
		<div className="ppm-segmented" role="group" aria-label={t("language")}>
			<button type="button" className={lang === "fa" ? "active" : ""} aria-pressed={lang === "fa"} onClick={() => setLang("fa")}>
				فارسی
			</button>
			<button type="button" className={lang === "en" ? "active" : ""} aria-pressed={lang === "en"} onClick={() => setLang("en")}>
				English
			</button>
		</div>
	);
}

export function ErrorState({ onRetry }: { onRetry: () => void }) {
	const { t } = useLocale();
	return (
		<div className="ppm-state">
			<IconAlertTriangle size={36} stroke={1.5} />
			<div>{t("errorLoad")}</div>
			<button type="button" className="btn btn-outline-danger btn-sm" onClick={onRetry}>
				{t("retry")}
			</button>
		</div>
	);
}

export function Modal({
	title,
	onClose,
	children,
	dirty,
}: {
	title: string;
	onClose: () => void;
	children: ReactNode;
	dirty?: boolean;
}) {
	const { t } = useLocale();
	const [confirming, setConfirming] = useState(false);
	const tryClose = () => {
		if (dirty) setConfirming(true);
		else onClose();
	};
	useEffect(() => {
		const h = (e: KeyboardEvent) => {
			if (e.key === "Escape") tryClose();
		};
		document.addEventListener("keydown", h);
		return () => document.removeEventListener("keydown", h);
	});
	return (
		<div className="ppm-modal-backdrop" role="dialog" aria-modal="true">
			<div className="ppm-modal card">
				<div className="card-header">
					<h3 className="card-title">{title}</h3>
					<button type="button" className="btn-close" aria-label={t("cancel")} onClick={tryClose}>
						<IconX size={18} />
					</button>
				</div>
				{confirming ? (
					<div className="card-body">
						<p>{t("confirmCloseDirty")}</p>
						<div className="ppm-actions">
							<button type="button" className="btn btn-danger" onClick={onClose}>
								{t("confirm")}
							</button>
							<button type="button" className="btn" onClick={() => setConfirming(false)}>
								{t("cancel")}
							</button>
						</div>
					</div>
				) : (
					children
				)}
			</div>
		</div>
	);
}

export function ConfirmDelete({ onCancel, onConfirm }: { onCancel: () => void; onConfirm: () => void }) {
	const { t } = useLocale();
	return (
		<Modal title={t("delete")} onClose={onCancel}>
			<div className="card-body">
				<p>{t("confirmDelete")}</p>
				<div className="ppm-actions">
					<button type="button" className="btn btn-danger" onClick={onConfirm}>
						{t("delete")}
					</button>
					<button type="button" className="btn" onClick={onCancel}>
						{t("cancel")}
					</button>
				</div>
			</div>
		</Modal>
	);
}

export function Badge({ on, labelOn, labelOff }: { on: boolean; labelOn: string; labelOff: string }) {
	return <span className={`badge ${on ? "bg-green text-white" : "bg-secondary text-white"}`}>{on ? labelOn : labelOff}</span>;
}
