import { IconAlertTriangle, IconInbox, IconTrash } from "@tabler/icons-react";
import { useState, type ReactNode } from "react";
import { cn } from "@/lib/utils";
import { DialogFooter, DialogPanel } from "@/components/ui/dialog";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { useLocale } from "../context/LocaleContext";
import { BadgePill, Button, ConfirmDialog, ModalDialog } from "./primitives";

/**
 * Page header with the TeamPlus anatomy: an optional 40px icon tile
 * (muted, rounded-xl, 20px icon), the page's single h1 (text-2xl,
 * semibold, tracking-tight) with a muted one-line description under
 * it, and the actions row at the end. Not sticky — the shell's top
 * bar (breadcrumb + switches) is the sticky element. At ≤720px the
 * title/description wrap without truncation and the actions move to
 * their own full-width row of equal-width controls.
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
		<header className="ppm-page-header flex flex-wrap items-center justify-between gap-4 px-6 pt-6 max-[900px]:px-[18px] max-[720px]:flex-col max-[720px]:items-stretch max-[720px]:gap-[12px] max-[720px]:px-[12px] max-[720px]:pt-[18px] min-[1280px]:px-9">
			<div className="flex min-w-0 items-center gap-3 max-[720px]:items-start max-[720px]:gap-[12px]">
				{icon && (
					<span className="flex size-10 shrink-0 items-center justify-center rounded-xl bg-icon-tile text-icon">
						{icon}
					</span>
				)}
				<div className="flex min-w-0 flex-col gap-0.5 max-[720px]:gap-[3px]">
					{/* Mobile: title/description wrap in full, never truncate. */}
					<h1
						className="truncate text-2xl font-semibold tracking-tight max-[720px]:overflow-visible max-[720px]:whitespace-normal max-[720px]:break-words"
						title={title}
					>
						{title}
					</h1>
					{description && (
						<p className="truncate text-sm text-muted-foreground max-[720px]:overflow-visible max-[720px]:leading-[1.65] max-[720px]:whitespace-normal max-[720px]:break-words">
							{description}
						</p>
					)}
				</div>
			</div>
			{/* Mobile: actions take their own full-width row; the equal
			    widths / 36px targets are finished in app.css
			    (.ppm-page-header-actions) so wrapped button groups and
			    search inputs stretch the same way. */}
			{actions && (
				<div className="ppm-page-header-actions flex min-w-0 flex-wrap items-center gap-2 max-[720px]:w-full max-[720px]:gap-[9px]">
					{actions}
				</div>
			)}
		</header>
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
	busy,
}: {
	onCancel: () => void;
	onConfirm: () => void;
	name?: string;
	busy?: boolean;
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
			busy={busy}
		/>
	);
}

export function Badge({ on, labelOn, labelOff }: { on: boolean; labelOn: string; labelOff: string }) {
	return <BadgePill on={on} labelOn={labelOn} labelOff={labelOff} />;
}

export { CountryFlag, FullPageSpinner, GitHubButton, LangSwitch, PageSpinner, Spinner, ThemeSwitch } from "./header-controls";
