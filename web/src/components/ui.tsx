import { IconAlertTriangle, IconInbox, IconLoader2, IconMoon, IconSun } from "@tabler/icons-react";
import { useState, type ReactNode } from "react";
import { useLocale } from "../context/LocaleContext";
import { BadgePill, Button, ConfirmDialog, ModalDialog, Segmented } from "./primitives";

/**
 * Shared coss page header: sticky zone at the top of main with the
 * page title (20/600), a one-line muted description and the primary
 * actions aligned to the end.
 */
export function PageHeader({
	title,
	description,
	actions,
}: {
	title: string;
	description?: string;
	actions?: ReactNode;
}) {
	return (
		<header className="ppm-page-header">
			<div className="ppm-page-heading">
				<h1 className="ppm-page-title">{title}</h1>
				{description && <p className="ppm-page-desc">{description}</p>}
			</div>
			{actions && <div className="ppm-page-actions">{actions}</div>}
		</header>
	);
}

export function Spinner() {
	const { t } = useLocale();
	return (
		<div className="ppm-state">
			<div className="ppm-state-icon">
				<IconLoader2 className="ppm-spin" size={18} stroke={1.5} />
			</div>
			<div className="ppm-state-desc">{t("loading")}</div>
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

export function EmptyState({ text, description }: { text?: string; description?: string }) {
	const { t } = useLocale();
	return (
		<div className="ppm-state">
			<div className="ppm-state-icon">
				<IconInbox size={18} stroke={1.5} />
			</div>
			<div className="ppm-state-title">{text ?? t("empty")}</div>
			{description && <div className="ppm-state-desc">{description}</div>}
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
		<Segmented<Theme>
			ariaLabel="Theme"
			value={theme}
			onChange={apply}
			options={[
				{ value: "light", ariaLabel: "Light", label: <IconSun size={15} /> },
				{ value: "dark", ariaLabel: "Dark", label: <IconMoon size={15} /> },
			]}
		/>
	);
}

export function LangSwitch() {
	const { t, lang, setLang } = useLocale();
	return (
		<Segmented
			ariaLabel={t("language")}
			value={lang}
			onChange={setLang}
			options={[
				{ value: "fa", label: "فارسی" },
				{ value: "en", label: "English" },
			]}
		/>
	);
}

export function ErrorState({ onRetry }: { onRetry: () => void }) {
	const { t } = useLocale();
	return (
		<div className="ppm-state">
			<div className="ppm-state-icon ppm-state-icon-danger">
				<IconAlertTriangle size={18} stroke={1.5} />
			</div>
			<div className="ppm-state-title">{t("errorLoad")}</div>
			<div className="ppm-actions">
				<Button variant="outline-danger" size="sm" onClick={onRetry}>
					{t("retry")}
				</Button>
			</div>
		</div>
	);
}

/**
 * Dialog shell on Base UI (replaces the hand-rolled modal). With
 * `dirty`, a close attempt (X, backdrop, Escape) first asks for
 * confirmation inside the same dialog, exactly as before.
 */
export function Modal({
	title,
	description,
	onClose,
	children,
	dirty,
	wide,
}: {
	title: string;
	description?: string;
	onClose: () => void;
	children: ReactNode;
	dirty?: boolean;
	wide?: boolean;
}) {
	const { t } = useLocale();
	const [confirming, setConfirming] = useState(false);
	const tryClose = () => {
		if (dirty) setConfirming(true);
		else onClose();
	};
	return (
		<ModalDialog open onClose={tryClose} title={title} description={description} wide={wide} closeLabel={t("cancel")}>
			{confirming ? (
				<div className="card-body">
					<p>{t("confirmCloseDirty")}</p>
					<div className="ppm-actions">
						<Button variant="danger" onClick={onClose}>
							{t("confirm")}
						</Button>
						<Button onClick={() => setConfirming(false)}>{t("cancel")}</Button>
					</div>
				</div>
			) : (
				children
			)}
		</ModalDialog>
	);
}

export function ConfirmDelete({
	onCancel,
	onConfirm,
	name,
}: {
	onCancel: () => void;
	onConfirm: () => void;
	name?: string;
}) {
	const { t } = useLocale();
	return (
		<ConfirmDialog
			open
			onCancel={onCancel}
			onConfirm={onConfirm}
			title={t("delete")}
			body={name ? t("confirmDeleteNamed").replace("{name}", name) : t("confirmDelete")}
			confirmLabel={t("delete")}
			cancelLabel={t("cancel")}
		/>
	);
}

export function Badge({ on, labelOn, labelOff }: { on: boolean; labelOn: string; labelOff: string }) {
	return <BadgePill on={on} labelOn={labelOn} labelOff={labelOff} />;
}
