import type { ReactNode } from "react";
import {
	AlertDialog,
	AlertDialogClose,
	AlertDialogDescription,
	AlertDialogFooter,
	AlertDialogHeader,
	AlertDialogPopup,
	AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Alert as CossAlert } from "@/components/ui/alert";
import { Badge as CossBadge } from "@/components/ui/badge";
import { Button as CossButton, type ButtonProps as CossButtonProps } from "@/components/ui/button";
import { Checkbox as CossCheckbox } from "@/components/ui/checkbox";
import {
	Dialog,
	DialogDescription,
	DialogHeader,
	DialogPopup,
	DialogTitle,
} from "@/components/ui/dialog";
import { Input as CossInput, type InputProps as CossInputProps } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
	Select as SelectRoot,
	SelectItem,
	SelectPopup,
	SelectTrigger,
	SelectValue,
} from "@/components/ui/select";
import { SegmentedControl, SegmentedControlItem } from "@/components/ui/segmented-control";
import { Switch as CossSwitch } from "@/components/ui/switch";
import { Textarea as CossTextarea, type TextareaProps as CossTextareaProps } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";

/* ============================================================
   Panel adapters over the REAL coss ui components
   (src/components/ui/*, installed verbatim from the official
   coss registry). This file only maps the panel's long-standing
   prop APIs onto the coss components; all rendered markup and
   classes are coss's own. Colors/radii come from the coss token
   structure in app.css with the owner's values (Cloudflare
   palette). Page icons stay @tabler/icons-react; coss-internal
   icons are lucide, as shipped.
   ============================================================ */

/* ---------- Button ---------- */

export type ButtonVariant =
	| "primary"
	| "default"
	| "danger"
	| "outline-primary"
	| "outline-danger"
	| "ghost"
	| "ghost-danger";

type CossButtonVariant = NonNullable<CossButtonProps["variant"]>;

const buttonVariantMap: Record<ButtonVariant, { variant: CossButtonVariant; className?: string }> = {
	primary: { variant: "default" },
	default: { variant: "outline" },
	danger: { variant: "destructive" },
	"outline-primary": {
		variant: "outline",
		className: "border-primary/48 text-primary-active hover:bg-primary/8 hover:text-primary-active",
	},
	"outline-danger": { variant: "destructive-outline" },
	ghost: { variant: "ghost", className: "text-muted-foreground hover:text-foreground" },
	"ghost-danger": { variant: "ghost", className: "text-destructive hover:text-destructive" },
};

export interface ButtonProps extends Omit<CossButtonProps, "variant" | "size"> {
	variant?: ButtonVariant;
	size?: "default" | "sm";
	iconOnly?: boolean;
}

export function Button({ variant = "default", size = "default", iconOnly, className, ...props }: ButtonProps) {
	const mapped = buttonVariantMap[variant];
	const cossSize = iconOnly ? (size === "sm" ? "icon-sm" : "icon") : size;
	return (
		<CossButton variant={mapped.variant} size={cossSize} className={cn(mapped.className, className)} {...props} />
	);
}

/* ---------- Input / Textarea ---------- */

export interface InputProps extends Omit<CossInputProps, "size"> {
	invalid?: boolean;
}

export function Input({ invalid, ...props }: InputProps) {
	return <CossInput aria-invalid={invalid || undefined} {...props} />;
}

export interface TextareaProps extends CossTextareaProps {
	invalid?: boolean;
}

export function Textarea({ invalid, className, ...props }: TextareaProps) {
	return (
		<CossTextarea
			aria-invalid={invalid || undefined}
			className={cn("font-mono [&_textarea]:text-[12.5px]", className)}
			{...props}
		/>
	);
}

/* ---------- Field label / help / error ---------- */

export function FieldLabel({
	children,
	htmlFor,
	required,
}: {
	children: ReactNode;
	htmlFor?: string;
	required?: boolean;
}) {
	return (
		<Label htmlFor={htmlFor} className="mb-1.5 flex text-[12.5px]/4.5">
			{children}
			{required && (
				<span aria-hidden="true" className="ms-1 text-primary">
					*
				</span>
			)}
		</Label>
	);
}

/* FieldHelp / FieldError stay local typographic helpers: the coss
   FieldDescription / FieldError parts render only inside a Base UI
   Field.Root validity context, while this panel validates manually
   and passes plain strings. */
export function FieldHelp({ children }: { children: ReactNode }) {
	return <div className="mt-1.5 text-[12px] leading-normal text-muted-foreground">{children}</div>;
}

export function FieldError({ children }: { children: ReactNode }) {
	return <div className="mt-1.5 block text-[12px] text-destructive-text">{children}</div>;
}

/* ---------- Select ---------- */

export interface SelectOption {
	value: string;
	label: string;
}

export function SelectField({
	value,
	onChange,
	options,
	ariaLabel,
	className,
	invalid,
}: {
	value: string;
	onChange: (value: string) => void;
	options: SelectOption[];
	ariaLabel?: string;
	className?: string;
	invalid?: boolean;
}) {
	return (
		<SelectRoot
			value={value}
			items={options.map((o) => ({ label: o.label, value: o.value }))}
			onValueChange={(v) => onChange(String(v ?? ""))}
		>
			<SelectTrigger aria-label={ariaLabel} aria-invalid={invalid || undefined} className={className}>
				<SelectValue />
			</SelectTrigger>
			<SelectPopup>
				{options.map((o) => (
					<SelectItem key={o.value} value={o.value}>
						{o.label}
					</SelectItem>
				))}
			</SelectPopup>
		</SelectRoot>
	);
}

/* ---------- Switch ---------- */

export function Switch({
	checked,
	onChange,
	label,
	disabled,
}: {
	checked: boolean;
	onChange: (checked: boolean) => void;
	label?: ReactNode;
	disabled?: boolean;
}) {
	const sw = <CossSwitch checked={checked} onCheckedChange={(c) => onChange(c)} disabled={disabled} />;
	if (!label) return sw;
	return (
		<label className="inline-flex cursor-pointer items-center gap-[9px]">
			{sw}
			<span className="text-[13.5px]">{label}</span>
		</label>
	);
}

/* ---------- Checkbox ---------- */

export function Checkbox({
	checked,
	onChange,
	label,
}: {
	checked: boolean;
	onChange: (checked: boolean) => void;
	label?: ReactNode;
}) {
	const box = <CossCheckbox checked={checked} onCheckedChange={(c) => onChange(c === true)} />;
	if (!label) return box;
	return (
		<label className="inline-flex cursor-pointer items-center gap-[9px]">
			{box}
			<span className="text-[13.5px]">{label}</span>
		</label>
	);
}

/* ---------- Segmented control ---------- */

export function Segmented<T extends string>({
	value,
	onChange,
	options,
	ariaLabel,
}: {
	value: T;
	onChange: (value: T) => void;
	options: { value: T; label: ReactNode; ariaLabel?: string }[];
	ariaLabel?: string;
}) {
	return (
		<SegmentedControl aria-label={ariaLabel}>
			{options.map((o) => (
				<SegmentedControlItem
					key={o.value}
					aria-label={o.ariaLabel}
					data-pressed={value === o.value || undefined}
					onClick={() => onChange(o.value)}
				>
					{o.label}
				</SegmentedControlItem>
			))}
		</SegmentedControl>
	);
}

/* ---------- Dialog ---------- */

export function ModalDialog({
	open,
	onClose,
	title,
	description,
	closeLabel,
	wide,
	children,
}: {
	open: boolean;
	onClose: () => void;
	title: ReactNode;
	description?: string;
	closeLabel: string;
	wide?: boolean;
	children: ReactNode;
}) {
	return (
		<Dialog
			open={open}
			onOpenChange={(next) => {
				if (!next) onClose();
			}}
		>
			<DialogPopup
				className={wide ? "sm:max-w-[720px]" : "sm:max-w-[540px]"}
				closeProps={{ "aria-label": closeLabel }}
			>
				<DialogHeader>
					<DialogTitle>{title}</DialogTitle>
					{description && <DialogDescription>{description}</DialogDescription>}
				</DialogHeader>
				{children}
			</DialogPopup>
		</Dialog>
	);
}

/* ---------- Confirm dialog ---------- */

export function ConfirmDialog({
	open,
	onCancel,
	onConfirm,
	title,
	body,
	confirmLabel,
	cancelLabel,
	icon,
}: {
	open: boolean;
	onCancel: () => void;
	onConfirm: () => void;
	title: string;
	body: string;
	confirmLabel: string;
	cancelLabel: string;
	icon?: ReactNode;
}) {
	return (
		<AlertDialog
			open={open}
			onOpenChange={(next) => {
				if (!next) onCancel();
			}}
		>
			<AlertDialogPopup>
				<AlertDialogHeader>
					<AlertDialogTitle className={icon ? "flex items-center gap-2" : undefined}>
						{icon}
						{title}
					</AlertDialogTitle>
					<AlertDialogDescription>{body}</AlertDialogDescription>
				</AlertDialogHeader>
				<AlertDialogFooter>
					<AlertDialogClose render={<Button />}>{cancelLabel}</AlertDialogClose>
					<Button variant="danger" onClick={onConfirm}>
						{confirmLabel}
					</Button>
				</AlertDialogFooter>
			</AlertDialogPopup>
		</AlertDialog>
	);
}

/* ---------- Alert ---------- */

export function Alert({ children }: { children: ReactNode }) {
	return (
		<CossAlert variant="error" className="mb-3">
			{children}
		</CossAlert>
	);
}

/* ---------- Badge ---------- */

export function BadgePill({ on, labelOn, labelOff }: { on: boolean; labelOn: string; labelOff: string }) {
	return (
		<CossBadge variant={on ? "success" : "secondary"} className="rounded-full">
			<span aria-hidden="true" className="size-1.5 shrink-0 rounded-full bg-current" />
			{on ? labelOn : labelOff}
		</CossBadge>
	);
}

export { cn };
