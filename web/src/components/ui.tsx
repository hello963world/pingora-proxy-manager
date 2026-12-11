import { IconAlertTriangle, IconInbox, IconMoon, IconSun } from "@tabler/icons-react";
import { useState, type CSSProperties, type ReactNode } from "react";
import { Avatar, AvatarImage } from "@/components/ui/avatar";
import { buttonVariants } from "@/components/ui/button";
import { SegmentedControl, SegmentedControlItem } from "@/components/ui/segmented-control";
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
		{ value: "light", ariaLabel: "Light", icon: <IconSun size={15} className="opacity-100" /> },
		{ value: "dark", ariaLabel: "Dark", icon: <IconMoon size={15} className="opacity-100" /> },
	];
	return (
		<SegmentedControl aria-label="Theme" className="h-9">
			{options.map((o) => (
				<SegmentedControlItem
					key={o.value}
					aria-label={o.ariaLabel}
					data-pressed={theme === o.value || undefined}
					onClick={() => apply(o.value)}
					className="h-8 text-muted-foreground hover:text-foreground data-pressed:border-border sm:h-8"
				>
					{o.icon}
				</SegmentedControlItem>
			))}
		</SegmentedControl>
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
						className={cn(
							buttonVariants({ variant: "outline" }),
							"size-9 shrink-0 self-center rounded-[9px] p-0 sm:size-9",
						)}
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
