import { IconAlertTriangle, IconInbox, IconMoon, IconSun } from "@tabler/icons-react";
import { useState, type CSSProperties, type ReactNode } from "react";
import { Avatar, AvatarImage } from "@/components/ui/avatar";
import { buttonVariants } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { DialogFooter, DialogPanel } from "@/components/ui/dialog";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Menu, MenuItem, MenuPopup, MenuTrigger } from "@/components/ui/menu";
import { Spinner as CossSpinner } from "@/components/ui/spinner";
import { LOCALES, localeMeta, useLocale } from "../context/LocaleContext";
import { BadgePill, Button, ConfirmDialog, ModalDialog } from "./primitives";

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

export function Spinner() {
	const { t } = useLocale();
	return (
		<Empty className="px-[18px] py-9 md:py-9">
			<EmptyHeader>
				<EmptyMedia variant="icon">
					<CossSpinner />
				</EmptyMedia>
				<EmptyDescription>{t("loading")}</EmptyDescription>
			</EmptyHeader>
		</Empty>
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
 * family (LangSwitch trigger, both ThemeSwitch buttons, the GitHub
 * button): fixed size-9, radius 9px, no padding, never stretches to
 * its container (owner order — every control the exact same box).
 * Always composed over the coss outline button variant, which
 * supplies the border + surface treatment.
 */
const controlBoxClass = "size-9 shrink-0 self-center rounded-[9px] p-0 sm:size-9";

/**
 * Theme switch as two square buttons in the shared control box —
 * the same 36x36 LangSwitch box, not a segmented pill (owner
 * order). The active theme takes the icon-tile tint surface with a
 * foreground icon; the inactive one is a plain muted icon. Both
 * icons render at full opacity in the exact theme tokens
 * (--muted-foreground / --foreground).
 */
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
	const options: { value: Theme; ariaLabel: string; icon: ReactNode }[] = [
		{ value: "light", ariaLabel: "Light", icon: <IconSun size={20} stroke={1.5} className="size-5 opacity-100" /> },
		{ value: "dark", ariaLabel: "Dark", icon: <IconMoon size={20} stroke={1.5} className="size-5 opacity-100" /> },
	];
	return (
		<div className="flex items-center gap-[9px]" role="group" aria-label="Theme">
			{options.map((o) => {
				const active = theme === o.value;
				return (
					<button
						key={o.value}
						type="button"
						aria-label={o.ariaLabel}
						aria-pressed={active}
						onClick={() => apply(o.value)}
						className={cn(
							buttonVariants({ variant: "outline" }),
							controlBoxClass,
							active
								? "bg-icon-tile text-foreground hover:bg-icon-tile"
								: "text-muted-foreground hover:text-foreground",
						)}
					>
						{o.icon}
					</button>
				);
			})}
		</div>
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
			<AvatarImage src={`/flags/1x1/${iso2.toLowerCase()}.svg`} alt="" />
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
			body={name ? t("confirmDeleteNamed").replace("{name}", name) : t("confirmDelete")}
			confirmLabel={t("delete")}
			cancelLabel={t("cancel")}
		/>
	);
}

export function Badge({ on, labelOn, labelOff }: { on: boolean; labelOn: string; labelOff: string }) {
	return <BadgePill on={on} labelOn={labelOn} labelOff={labelOff} />;
}
