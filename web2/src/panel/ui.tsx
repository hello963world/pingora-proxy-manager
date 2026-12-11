import {
	IconAlertTriangle,
	IconCheck,
	IconChevronDown,
	IconMoon,
	IconSun,
	IconX,
} from "@tabler/icons-react";
import {
	cloneElement,
	useEffect,
	useRef,
	useState,
	type ButtonHTMLAttributes,
	type InputHTMLAttributes,
	type ReactElement,
	type ReactNode,
	type SelectHTMLAttributes,
	type TextareaHTMLAttributes,
} from "react";
import { LOCALES, localeMeta, useLocale, type Lang } from "./context/LocaleContext";

/**
 * cf component library — hand-written Cloudflare Dashboard look.
 * Prop spirit mirrors web/'s primitives/ui so page code ports 1:1:
 * Button variants primary/secondary/outline/ghost/danger/
 * ghost-danger, Input/Textarea/SelectField/Switch, Field anatomy,
 * Card anatomy, PageHeader, Modal, ConfirmDelete, LangSwitch…
 */

/* ---------- Button ---------- */
export type ButtonVariant = "primary" | "secondary" | "outline" | "ghost" | "danger" | "ghost-danger";

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
	variant?: ButtonVariant;
	size?: "sm" | "md";
	loading?: boolean;
	iconOnly?: boolean;
	/** Base-UI-style composition used by a few web/ call sites:
	    render the button's classes/handlers onto a child element
	    (e.g. a router Link). */
	render?: ReactElement;
}

const BTN_CLASS: Record<ButtonVariant, string> = {
	primary: "cf-btn cf-btn--primary",
	secondary: "cf-btn cf-btn--secondary",
	outline: "cf-btn cf-btn--secondary",
	ghost: "cf-btn cf-btn--ghost",
	danger: "cf-btn cf-btn--danger",
	"ghost-danger": "cf-btn cf-btn--ghost-danger",
};

export function Button({
	variant,
	size,
	loading,
	iconOnly,
	render,
	className,
	children,
	disabled,
	onClick,
	type,
	...rest
}: ButtonProps) {
	if (iconOnly) {
		const cls = `cf-icon-btn${variant === "ghost-danger" ? " cf-icon-btn--danger" : ""}${className ? ` ${className}` : ""}`;
		if (render) {
			return cloneElement(render as ReactElement<Record<string, unknown>>, {
				className: cls,
				onClick,
				title: rest.title,
				"aria-label": rest["aria-label"],
			});
		}
		return (
			<button type={type ?? "button"} className={cls} disabled={disabled || loading} onClick={onClick} {...rest}>
				{loading ? <span className="cf-spinner" style={{ width: 14, height: 14, borderWidth: 2 }} /> : children}
			</button>
		);
	}
	const cls = `${BTN_CLASS[variant ?? "secondary"]}${size === "sm" ? " cf-btn--sm" : ""}${className ? ` ${className}` : ""}`;
	if (render) {
		return cloneElement(render as ReactElement<Record<string, unknown>>, {
			className: cls,
			onClick,
		});
	}
	return (
		<button type={type ?? "button"} className={cls} disabled={disabled || loading} onClick={onClick} {...rest}>
			{loading && <span className="cf-spinner" />}
			{children}
		</button>
	);
}

/* ---------- Inputs ---------- */
export interface InputProps extends InputHTMLAttributes<HTMLInputElement> {
	invalid?: boolean;
}

export function Input({ invalid, className, ...rest }: InputProps) {
	return <input className={`cf-input${invalid ? " is-invalid" : ""}${className ? ` ${className}` : ""}`} {...rest} />;
}

export interface TextareaProps extends TextareaHTMLAttributes<HTMLTextAreaElement> {
	invalid?: boolean;
}

export function Textarea({ invalid, className, ...rest }: TextareaProps) {
	return (
		<textarea className={`cf-textarea${invalid ? " is-invalid" : ""}${className ? ` ${className}` : ""}`} {...rest} />
	);
}

export interface SelectFieldProps extends Omit<SelectHTMLAttributes<HTMLSelectElement>, "onChange" | "value"> {
	value: string;
	onChange: (value: string) => void;
	options: { value: string; label: string }[];
	invalid?: boolean;
	ariaLabel?: string;
}

export function SelectField({ value, onChange, options, invalid, ariaLabel, className, ...rest }: SelectFieldProps) {
	return (
		<select
			className={`cf-select${invalid ? " is-invalid" : ""}${className ? ` ${className}` : ""}`}
			value={value}
			aria-label={ariaLabel}
			onChange={(e) => onChange(e.target.value)}
			{...rest}
		>
			{options.map((o) => (
				<option key={o.value} value={o.value}>
					{o.label}
				</option>
			))}
		</select>
	);
}

export function Switch({
	checked,
	onChange,
	disabled,
	label,
}: {
	checked: boolean;
	onChange: (value: boolean) => void;
	disabled?: boolean;
	/** Optional visible text label rendered after the toggle. */
	label?: string;
}) {
	const toggle = (
		<label className="cf-switch">
			<input type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
			<span className="cf-switch-track" />
		</label>
	);
	if (!label) return toggle;
	return (
		<span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
			{toggle}
			<span style={{ fontSize: 13.5 }}>{label}</span>
		</span>
	);
}

/* ---------- Field anatomy (label above, help/error below) ---------- */
export function Field({ children, className }: { invalid?: boolean; children: ReactNode; className?: string }) {
	return <div className={`cf-field${className ? ` ${className}` : ""}`}>{children}</div>;
}

export function FieldLabel({ children }: { children: ReactNode }) {
	return (
		<div className="cf-field-label">
			{children}
		</div>
	);
}

export function FieldDescription({ children }: { children: ReactNode }) {
	return <div className="cf-field-help">{children}</div>;
}

export function FieldError({ children }: { match?: boolean; children: ReactNode }) {
	return <div className="cf-field-error">{children}</div>;
}

/** Required asterisk (blue, dash style). */
export function RequiredMark() {
	return (
		<span aria-hidden="true" className="cf-required">
			*
		</span>
	);
}

/* ---------- Alert ---------- */
export function Alert({
	variant,
	children,
}: {
	variant?: "warning" | "danger" | "default";
	children: ReactNode;
}) {
	return (
		<div className={`cf-alert${variant === "warning" ? " cf-alert--warning" : ""}${variant === "danger" ? " cf-alert--danger" : ""}`} role="alert">
			<IconAlertTriangle size={16} />
			<div className="cf-alert-body">{children}</div>
		</div>
	);
}

/* ---------- Badge ---------- */
export function Badge({ on, labelOn, labelOff }: { on: boolean; labelOn: string; labelOff: string }) {
	return <span className={`cf-badge ${on ? "cf-badge--success" : "cf-badge--muted"}`}>{on ? labelOn : labelOff}</span>;
}

export function CfBadge({
	variant = "muted",
	plain,
	children,
}: {
	variant?: "success" | "muted" | "warning" | "danger" | "info";
	plain?: boolean;
	children: ReactNode;
}) {
	return <span className={`cf-badge cf-badge--${variant}${plain ? " cf-badge--plain" : ""}`}>{children}</span>;
}

/* ---------- Card ---------- */
export function Card({ children, className }: { children: ReactNode; className?: string }) {
	return <div className={`cf-card${className ? ` ${className}` : ""}`}>{children}</div>;
}
export function CardHeader({ children }: { children: ReactNode }) {
	return <div className="cf-card-header">{children}</div>;
}
export function CardTitle({ children }: { children: ReactNode }) {
	return <div className="cf-card-title">{children}</div>;
}
export function CardDescription({ children }: { children: ReactNode }) {
	return <div className="cf-card-desc">{children}</div>;
}
export function CardPanel({ children, flush }: { children: ReactNode; flush?: boolean }) {
	return <div className={`cf-card-panel${flush ? " cf-card-panel--flush" : ""}`}>{children}</div>;
}
export function CardFooter({ children }: { children: ReactNode }) {
	return <div className="cf-card-footer">{children}</div>;
}

/* ---------- Page furniture ---------- */
export function PageHeader({
	title,
	description,
	actions,
}: {
	title: string;
	description?: string;
	/** Accepted for web/ API parity; the dash header has no icon tile. */
	icon?: ReactNode;
	actions?: ReactNode;
}) {
	return (
		<div className="cf-page-head">
			<div>
				<h1 className="cf-page-title">{title}</h1>
				{description && <p className="cf-page-desc">{description}</p>}
			</div>
			{actions && <div className="cf-page-actions">{actions}</div>}
		</div>
	);
}

export function Spinner() {
	return (
		<div className="cf-spinner-page">
			<span className="cf-spinner" />
		</div>
	);
}

export function Skeleton({ width, height, style }: { width?: number | string; height?: number | string; style?: React.CSSProperties }) {
	return <span className="cf-skeleton" style={{ width: width ?? "100%", height: height ?? 14, ...style }} />;
}

export function EmptyState({ text, description }: { text?: string; description?: string }) {
	const { t } = useLocale();
	return (
		<div className="cf-empty">
			<div className="cf-empty-title">{text ?? t("empty")}</div>
			{description && <div className="cf-empty-desc">{description}</div>}
		</div>
	);
}

export function ErrorState({ onRetry }: { onRetry: () => void }) {
	const { t } = useLocale();
	return (
		<div className="cf-empty">
			<div className="cf-empty-title">{t("serverError")}</div>
			<Button size="sm" onClick={onRetry}>
				{t("retry")}
			</Button>
		</div>
	);
}

/* ---------- Modal ---------- */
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
	useEffect(() => {
		const onKey = (e: KeyboardEvent) => {
			if (e.key === "Escape") tryClose();
		};
		document.addEventListener("keydown", onKey);
		return () => document.removeEventListener("keydown", onKey);
	});
	return (
		<div
			className="cf-modal-backdrop"
			onMouseDown={(e) => {
				if (e.target === e.currentTarget) tryClose();
			}}
		>
			<div className={`cf-modal${wide ? " cf-modal--wide" : ""}`} role="dialog" aria-modal="true" aria-label={title}>
				<div className="cf-modal-header">
					<div style={{ flex: 1, minWidth: 0 }}>
						<div className="cf-modal-title">{title}</div>
						{description && <div className="cf-modal-desc">{description}</div>}
					</div>
					<button type="button" className="cf-icon-btn" aria-label={t("cancel")} onClick={tryClose}>
						<IconX size={18} />
					</button>
				</div>
				{confirming ? (
					<>
						<ModalPanel>
							<p style={{ margin: 0, fontSize: 13.5 }}>{t("confirmCloseDirty")}</p>
						</ModalPanel>
						<ModalFooter>
							<Button onClick={() => setConfirming(false)}>{t("cancel")}</Button>
							<Button variant="danger" onClick={onClose}>
								{t("confirm")}
							</Button>
						</ModalFooter>
					</>
				) : (
					children
				)}
			</div>
		</div>
	);
}

export function ModalPanel({ children }: { children: ReactNode }) {
	return <div className="cf-modal-panel">{children}</div>;
}
export function ModalFooter({ children }: { children: ReactNode }) {
	return <div className="cf-modal-footer">{children}</div>;
}
/** Aliases matching web/'s dialog anatomy names. */
export const DialogPanel = ModalPanel;
export const DialogFooter = ModalFooter;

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
		<Modal title={t("delete")} onClose={onCancel}>
			<ModalPanel>
				<p style={{ margin: 0, fontSize: 14 }}>
					{name ? t("confirmDeleteNamed").replace("{name}", name) : t("confirmDelete")}
				</p>
			</ModalPanel>
			<ModalFooter>
				<Button onClick={onCancel}>{t("cancel")}</Button>
				<Button variant="danger" onClick={onConfirm}>
					{t("delete")}
				</Button>
			</ModalFooter>
		</Modal>
	);
}

/* ---------- Flags, language & theme switches ---------- */
export function CountryFlag({ iso2, size = 16 }: { iso2: string; size?: 16 | 18 }) {
	return (
		<img
			className={`cf-flag${size === 16 ? " cf-flag--sm" : ""}`}
			src={`/flags/1x1/${iso2.toLowerCase()}.svg`}
			alt=""
			aria-hidden="true"
			width={size}
			height={size}
		/>
	);
}

export function LangSwitch() {
	const { lang, setLang, t } = useLocale();
	const [open, setOpen] = useState(false);
	const ref = useRef<HTMLDivElement>(null);
	useEffect(() => {
		if (!open) return;
		const onDoc = (e: globalThis.MouseEvent) => {
			if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false);
		};
		document.addEventListener("mousedown", onDoc);
		return () => document.removeEventListener("mousedown", onDoc);
	}, [open ]);
	const current = localeMeta(lang);
	const pick = (code: Lang) => {
		setLang(code);
		setOpen(false);
	};
	return (
		<div className="cf-menu" ref={ref}>
			<button type="button" className="cf-lang-btn" aria-label={t("language")} aria-expanded={open} onClick={() => setOpen((v) => !v)}>
				{current && <CountryFlag iso2={current.flag} size={16} />}
				<span>{current?.nativeName}</span>
				<IconChevronDown size={14} />
			</button>
			{open && (
				<div className="cf-menu-popup" role="menu">
					{LOCALES.map((item) => (
						<button key={item.code} type="button" className="cf-menu-item" role="menuitem" onClick={() => pick(item.code)}>
							<CountryFlag iso2={item.flag} size={18} />
							<span>{item.nativeName}</span>
							{item.code === lang && <IconCheck size={15} className="cf-menu-check" />}
						</button>
					))}
				</div>
			)}
		</div>
	);
}

type Theme = "light" | "dark";

export function ThemeSwitch() {
	const [theme, setTheme] = useState<Theme>(() =>
		typeof document !== "undefined" && document.documentElement.dataset.theme === "dark" ? "dark" : "light",
	);
	const toggle = () => {
		const next: Theme = theme === "dark" ? "light" : "dark";
		document.documentElement.dataset.theme = next;
		try {
			localStorage.setItem("ppm_theme", next);
		} catch {
			/* storage unavailable */
		}
		setTheme(next);
	};
	return (
		<button
			type="button"
			className="cf-icon-btn"
			onClick={toggle}
			aria-label={theme === "dark" ? "Light" : "Dark"}
			title={theme === "dark" ? "Light" : "Dark"}
			style={{ border: "1px solid var(--cf-border)", width: 32, height: 32 }}
		>
			{theme === "dark" ? <IconSun size={16} /> : <IconMoon size={16} />}
		</button>
	);
}

/* ---------- Frame aliases (coss Frame anatomy = cf Card) ---------- */
export const Frame = Card;
export const FrameHeader = CardHeader;
export const FrameTitle = CardTitle;
export const FrameDescription = CardDescription;
export const FramePanel = CardPanel;
export const FrameFooter = CardFooter;

/* ---------- Pill (tone badge, no status dot) ---------- */
export function Pill({
	tone = "muted",
	children,
}: {
	tone?: "primary" | "muted" | "success" | "warning" | "destructive";
	children: ReactNode;
}) {
	const variant =
		tone === "primary" ? "info" : tone === "destructive" ? "danger" : tone;
	return (
		<span className={`cf-badge cf-badge--${variant} cf-badge--plain`}>{children}</span>
	);
}

/* ---------- Avatar ---------- */
export function Avatar({
	children,
	className,
	style,
}: {
	children: ReactNode;
	className?: string;
	style?: React.CSSProperties;
}) {
	return (
		<span className={`cf-avatar-wrap${className ? ` ${className}` : ""}`} style={style}>
			{children}
		</span>
	);
}

export function AvatarFallback({
	children,
	className,
	style,
}: {
	children: ReactNode;
	className?: string;
	style?: React.CSSProperties;
}) {
	return (
		<span className={`cf-avatar-fallback${className ? ` ${className}` : ""}`} style={style}>
			{children}
		</span>
	);
}

/* ---------- Table (semantic table on cf-table styles) ---------- */
export function Table({ children, className }: { children: ReactNode; className?: string }) {
	return (
		<div className="cf-table-wrap">
			<table className={`cf-table${className ? ` ${className}` : ""}`}>{children}</table>
		</div>
	);
}
export function TableHeader({ children }: { children: ReactNode }) {
	return <thead>{children}</thead>;
}
export function TableBody({ children }: { children: ReactNode }) {
	return <tbody>{children}</tbody>;
}
export function TableRow({ children }: { children: ReactNode }) {
	return <tr>{children}</tr>;
}
export function TableHead({ children, className }: { children?: ReactNode; className?: string }) {
	return <th className={className}>{children}</th>;
}
export function TableCell({ children, className }: { children?: ReactNode; className?: string }) {
	return <td className={className}>{children}</td>;
}
