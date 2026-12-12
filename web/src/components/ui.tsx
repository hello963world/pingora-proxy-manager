import { IconAlertTriangle, IconInbox, IconMoon, IconSun, IconTrash } from "@tabler/icons-react";
import { useState, type CSSProperties, type ReactNode } from "react";
import { Avatar, AvatarImage } from "@/components/ui/avatar";
import { buttonVariants } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { DialogFooter, DialogPanel } from "@/components/ui/dialog";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Menu, MenuItem, MenuPopup, MenuTrigger } from "@/components/ui/menu";
import { LOCALES, localeMeta, useLocale } from "../context/LocaleContext";
import { BadgePill, Button, ConfirmDialog, ModalDialog } from "./primitives";
import { assetUrl } from "../api/client";

/**
 * Page header with the TeamPlus anatomy: an optional 40px icon tile
 * (muted, rounded-xl, 20px icon), the page's single h1 (text-2xl,
 * semibold, tracking-tight) with a muted one-line description under
 * it, and the actions row at the end. Not sticky — the shell's top
 * bar (breadcrumb + switches) is the sticky element.
 */
export function PageHeader({
	title,
	description,
	actions,
	icon,
}: {
	title: string;
	description?: string;
	actions?: ReactNode;
	icon?: ReactNode;
}) {
	return (
		<header className="flex flex-wrap items-center justify-between gap-4 px-6 pt-6 max-[900px]:px-[18px] min-[1280px]:px-9">
			<div className="flex min-w-0 items-center gap-3">
				{icon && (
					<span className="flex size-10 shrink-0 items-center justify-center rounded-xl bg-icon-tile text-icon">
						{icon}
					</span>
				)}
				<div className="flex min-w-0 flex-col gap-0.5">
					<h1 className="truncate text-2xl font-semibold tracking-tight" title={title}>
						{title}
					</h1>
					{description && <p className="truncate text-sm text-muted-foreground">{description}</p>}
				</div>
			</div>
			{actions && <div className="flex min-w-0 flex-wrap items-center gap-2">{actions}</div>}
		</header>
	);
}

/* Panel loading indicator: the Cloudflare logo tile from the login
   page, upright and centered, with a rotating accent ring around it
   and a gentle pulse. The logo itself never rotates. (The previous
   coss EmptyMedia icon tile sits on a decorative -rotate-10 back
   tile, which read as crooked.) */
export function Spinner() {
	const { t } = useLocale();
	return (
		<div className="flex flex-col items-center gap-[18px] px-[18px] py-9" role="status" aria-label={t("loading")}>
			<div className="ppm-loading-logo-wrap">
				<span className="ppm-loading-ring" aria-hidden="true" />
				<img className="ppm-loading-logo" src={assetUrl("/logo.svg")} alt="" width="54" height="54" />
			</div>
			<p className="text-sm text-muted-foreground">{t("loading")}</p>
		</div>
	);
}

/* Full-viewport loading overlay for the auth gate: fixed positioning
   centers the spinner on the viewport from the very first frame —
   the bare Spinner block has no sized parent at the app root and
   would sit at the top of the page. The background matches the boot
   paint in index.html, so there is no flash frame. */
export function FullPageSpinner() {
	return (
		<div className="fixed inset-0 z-50 grid place-items-center bg-background">
			<Spinner />
		</div>
	);
}

/* In-layout loading fallback (Suspense): centers the spinner in the
   content region below the 56px (h-14) sticky header, filling the
   remaining viewport height regardless of page content, so its
   position is constant for the whole loading episode. */
export function PageSpinner() {
	return (
		<div className="grid min-h-[calc(100dvh-3.5rem)] place-items-center">
			<Spinner />
		</div>
	);
}

export function EmptyState({ text, description }: { text?: string; description?: string }) {
	const { t } = useLocale();
	return (
		<Empty className="px-[18px] py-9 md:py-9">
			<EmptyHeader>
				<EmptyMedia variant="icon">
					<IconInbox size={18} stroke={1.5} />
				</EmptyMedia>
				<EmptyTitle className="text-[15px] font-semibold">{text ?? t("empty")}</EmptyTitle>
				{description && <EmptyDescription>{description}</EmptyDescription>}
			</EmptyHeader>
		</Empty>
	);
}

type Theme = "light" | "dark";

/**
 * The one 36px square box shared by the whole header/auth control
 * family (LangSwitch trigger, the ThemeSwitch toggle, the GitHub,
 * search and bell buttons): fixed size-9, radius 9px, no padding, never stretches to
 * its container (owner order — every control the exact same box).
 * Always composed over the coss outline button variant, which
 * supplies the border + surface treatment.
 */
const controlBoxClass = "size-9 shrink-0 self-center rounded-[9px] p-0 sm:size-9";

/**
 * Theme switch as ONE square toggle button in the shared control
 * box (owner order): the icon names the theme a click switches TO —
 * moon in light theme (click → dark), sun in dark theme (click →
 * light) — and the aria-label follows the same target. The icon
 * uses the family icon token (--icon orange, the text-icon class),
 * like the other header icons.
 */
export function ThemeSwitch() {
	const [theme, setTheme] = useState<Theme>(() =>
		typeof document !== "undefined" && document.documentElement.dataset.theme === "dark" ? "dark" : "light",
	);
	const toggle = () => {
		const next: Theme = theme === "dark" ? "light" : "dark";
		setTheme(next);
		document.documentElement.dataset.theme = next;
		try {
			localStorage.setItem("ppm_theme", next);
		} catch {
			// storage unavailable: theme still applies for this session
		}
	};
	const dark = theme === "dark";
	return (
		<button
			type="button"
			aria-label={dark ? "Light" : "Dark"}
			title={dark ? "Light" : "Dark"}
			onClick={toggle}
			className={cn(buttonVariants({ variant: "outline" }), controlBoxClass, "text-icon")}
		>
			{dark ? (
				<IconSun size={20} stroke={1.5} className="size-5 opacity-100" />
			) : (
				<IconMoon size={20} stroke={1.5} className="size-5 opacity-100" />
			)}
		</button>
	);
}

/**
 * GitHub button in the shared 36px control box, linking to the
 * project repository. The mark is the official simple-icons GitHub
 * path (fill, currentColor, 20px); its color follows the theme
 * buttons — muted at rest, foreground on hover.
 */
export function GitHubButton() {
	return (
		<a
			href="https://github.com/hello963world/pingora-proxy-manager"
			target="_blank"
			rel="noreferrer"
			aria-label="GitHub"
			title="GitHub"
			className={cn(
				buttonVariants({ variant: "outline" }),
				controlBoxClass,
				"text-muted-foreground hover:text-foreground",
			)}
		>
			<svg
				viewBox="0 0 24 24"
				width="20"
				height="20"
				fill="currentColor"
				aria-hidden="true"
				className="size-5 opacity-100"
			>
				<path d="M12 .297c-6.63 0-12 5.373-12 12c0 5.303 3.438 9.8 8.205 11.385c.6.113.82-.258.82-.577c0-.285-.01-1.04-.015-2.04c-3.338.724-4.042-1.61-4.042-1.61C4.422 18.07 3.633 17.7 3.633 17.7c-1.087-.744.084-.729.084-.729c1.205.084 1.838 1.236 1.838 1.236c1.07 1.835 2.809 1.305 3.495.998c.108-.776.417-1.305.76-1.605c-2.665-.3-5.466-1.332-5.466-5.93c0-1.31.465-2.38 1.235-3.22c-.135-.303-.54-1.523.105-3.176c0 0 1.005-.322 3.3 1.23c.96-.267 1.98-.399 3-.405c1.02.006 2.04.138 3 .405c2.28-1.552 3.285-1.23 3.285-1.23c.645 1.653.24 2.873.12 3.176c.765.84 1.23 1.91 1.23 3.22c0 4.61-2.805 5.625-5.475 5.92c.42.36.81 1.096.81 2.22c0 1.606-.015 2.896-.015 3.286c0 .315.21.69.825.57C20.565 22.092 24 17.592 24 12.297c0-6.627-5.373-12-12-12" />
			</svg>
		</a>
	);
}

/**
 * Circular country flag on the coss Avatar primitive (rounded-full,
 * overflow-hidden, sized by --avatar-size) — TeamPlus's CountryFlag
 * approach. Decorative: the surrounding label carries the meaning.
 * Ladder sizes only: 16 (compact inline), 18, 20 (switcher trigger
 * and menu rows).
 */
export function CountryFlag({ iso2, size = 16 }: { iso2: string; size?: 16 | 18 | 20 }) {
	return (
		<Avatar
			aria-hidden="true"
			className="shrink-0 ring-1 ring-border"
			style={{ "--avatar-size": `${size}px` } as CSSProperties}
		>
			<AvatarImage src={assetUrl(`/flags/1x1/${iso2.toLowerCase()}.svg`)} alt="" />
		</Avatar>
	);
}

/**
 * Language switcher on the real coss Menu (TeamPlus pattern): the
 * trigger is a compact 36px square outline button showing ONLY the
 * current locale's circular flag (owner order — no name text, no
 * chevron anywhere in the switcher UI; names survive only as
 * accessible labels / tooltips). The trigger carries its own fixed
 * size so it can never stretch to its container. The dropdown is a
 * compact flag picker: each item is only a flag, and the current
 * locale's item is marked by the icon-tile tint background.
 */
export function LangSwitch() {
	const { lang, setLang } = useLocale();
	const current = localeMeta(lang);
	return (
		<Menu>
			<MenuTrigger
				render={
					<button
						type="button"
						className={cn(buttonVariants({ variant: "outline" }), controlBoxClass)}
						aria-label={current?.nativeName}
						title={current?.nativeName}
					/>
				}
			>
				{current && <CountryFlag iso2={current.flag} size={20} />}
			</MenuTrigger>
			<MenuPopup align="end" className="min-w-[52px]!">
				{LOCALES.map((item) => (
					<MenuItem
						key={item.code}
						aria-label={item.nativeName}
						title={item.nativeName}
						className={cn("justify-center px-2", item.code === lang && "bg-icon-tile")}
						onClick={() => {
							if (item.code !== lang) setLang(item.code);
						}}
					>
						<CountryFlag iso2={item.flag} size={20} />
					</MenuItem>
				))}
			</MenuPopup>
		</Menu>
	);
}

export function ErrorState({ onRetry }: { onRetry: () => void }) {
	const { t } = useLocale();
	return (
		<Empty className="px-[18px] py-9 md:py-9">
			<EmptyHeader>
				<EmptyMedia variant="icon">
					<IconAlertTriangle size={18} stroke={1.5} className="text-destructive" />
				</EmptyMedia>
				<EmptyTitle className="text-[15px] font-semibold">{t("errorLoad")}</EmptyTitle>
			</EmptyHeader>
			<EmptyContent>
				<Button variant="outline-danger" size="sm" onClick={onRetry}>
					{t("retry")}
				</Button>
			</EmptyContent>
		</Empty>
	);
}

/**
 * Dialog shell on the real coss Dialog (via the ModalDialog adapter).
 * With `dirty`, a close attempt (X, backdrop, Escape) first asks for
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
	title: ReactNode;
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
				<>
					<DialogPanel>
						<p className="text-[13.5px]">{t("confirmCloseDirty")}</p>
					</DialogPanel>
					<DialogFooter>
						<Button onClick={() => setConfirming(false)}>{t("cancel")}</Button>
						<Button variant="danger" onClick={onClose}>
							{t("confirm")}
						</Button>
					</DialogFooter>
				</>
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
			icon={<IconTrash size={18} stroke={1.5} className="shrink-0 text-destructive" />}
			body={name ? t("confirmDeleteNamed").replace("{name}", name) : t("confirmDelete")}
			confirmLabel={t("delete")}
			cancelLabel={t("cancel")}
		/>
	);
}

export function Badge({ on, labelOn, labelOff }: { on: boolean; labelOn: string; labelOff: string }) {
	return <BadgePill on={on} labelOn={labelOn} labelOff={labelOff} />;
}
