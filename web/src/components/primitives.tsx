import { AlertDialog } from "@base-ui/react/alert-dialog";
import { Button as BaseButton } from "@base-ui/react/button";
import { Checkbox as BaseCheckbox } from "@base-ui/react/checkbox";
import { Dialog } from "@base-ui/react/dialog";
import { Input as BaseInput } from "@base-ui/react/input";
import { Select } from "@base-ui/react/select";
import { Switch as BaseSwitch } from "@base-ui/react/switch";
import { Toggle } from "@base-ui/react/toggle";
import { ToggleGroup } from "@base-ui/react/toggle-group";
import { IconCheck, IconChevronDown, IconX } from "@tabler/icons-react";
import { forwardRef, type ComponentProps, type ReactNode } from "react";

/* ============================================================
   coss (Cal.com) primitives on Base UI + Tailwind v4 utilities.
   Dense SaaS: 36px controls (30px small), 1px borders, 6px
   radius, subtle shadows, tabular numbers (set globally).
   Colors come from the @theme tokens in app.css (Cloudflare
   palette); light/dark follow [data-theme]. Logical (RTL-safe)
   utilities only: ms-/me-/ps-/pe-/start-/end-/text-start.
   ============================================================ */

function cx(...parts: (string | false | undefined)[]) {
	return parts.filter(Boolean).join(" ");
}

const focusRing =
	"focus-visible:outline-none focus-visible:border-info focus-visible:shadow-[0_0_0_3px_var(--ring)]";

/* ---------- Button ---------- */

export type ButtonVariant =
	| "primary"
	| "default"
	| "danger"
	| "outline-primary"
	| "outline-danger"
	| "ghost"
	| "ghost-danger";

const buttonVariants: Record<ButtonVariant, string> = {
	primary:
		"bg-primary text-primary-foreground font-semibold border-transparent hover:bg-primary-hover active:bg-primary-active",
	danger: "bg-destructive text-white font-semibold border-transparent hover:bg-destructive-hover",
	default: "bg-secondary text-foreground shadow-[var(--shadow-sm)] hover:bg-secondary-hover",
	"outline-primary": "bg-transparent border-primary text-primary-active hover:bg-primary/10",
	"outline-danger": "bg-transparent border-destructive text-destructive hover:bg-destructive-bg",
	ghost: "bg-transparent border-transparent text-muted-foreground shadow-none hover:bg-surface-hover hover:text-foreground",
	"ghost-danger": "bg-transparent border-transparent text-destructive shadow-none hover:bg-destructive-bg",
};

export interface ButtonProps extends ComponentProps<typeof BaseButton> {
	variant?: ButtonVariant;
	size?: "default" | "sm";
	iconOnly?: boolean;
}

export const Button = forwardRef<HTMLElement, ButtonProps>(function Button(
	{ variant = "default", size = "default", iconOnly, className, type, ...props },
	ref,
) {
	return (
		<BaseButton
			ref={ref}
			type={type ?? "button"}
			className={cx(
				"inline-flex items-center justify-center gap-1.5 border border-border rounded-ppm text-[13.5px] font-medium leading-none whitespace-nowrap cursor-pointer no-underline transition-colors duration-100 select-none [&_svg]:shrink-0 [&_svg]:pointer-events-none",
				"focus-visible:outline-none focus-visible:border-info focus-visible:shadow-[0_0_0_3px_var(--ring)]",
				"disabled:opacity-55 disabled:pointer-events-none",
				size === "sm" ? "h-[30px] px-3 text-[12.5px]" : "h-9 px-[15px]",
				iconOnly && (size === "sm" ? "w-[30px] px-0" : "w-9 px-0"),
				buttonVariants[variant],
				typeof className === "string" ? className : undefined,
			)}
			{...props}
		/>
	);
});

/* ---------- Input / Textarea ---------- */

const fieldBase =
	"block h-9 px-3 border border-border rounded-ppm bg-surface text-foreground text-[13.5px] leading-normal shadow-[var(--shadow-sm)] transition-[border-color,box-shadow] duration-100 placeholder:text-muted-foreground disabled:opacity-55";

export interface InputProps extends ComponentProps<typeof BaseInput> {
	invalid?: boolean;
}

export const Input = forwardRef<HTMLInputElement, InputProps>(function Input(
	{ invalid, className, ...props },
	ref,
) {
	return (
		<BaseInput
			ref={ref}
			className={cx(fieldBase, focusRing, invalid && "border-destructive focus-visible:border-destructive focus-visible:shadow-[0_0_0_3px_rgba(217,48,37,0.24)]", typeof className === "string" ? className : undefined)}
			{...props}
		/>
	);
});

export function Textarea({
	invalid,
	className,
	...props
}: ComponentProps<"textarea"> & { invalid?: boolean }) {
	return (
		<textarea
			className={cx(
				fieldBase,
				focusRing,
				"h-auto py-[9px] resize-y font-mono text-[12.5px]",
				invalid && "border-destructive focus-visible:border-destructive focus-visible:shadow-[0_0_0_3px_rgba(217,48,37,0.24)]",
				className,
			)}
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
		<label htmlFor={htmlFor} className="block mb-1.5 text-[12.5px] font-medium text-foreground">
			{children}
			{required && (
				<span aria-hidden="true" className="ms-1 text-primary">
					*
				</span>
			)}
		</label>
	);
}

export function FieldHelp({ children }: { children: ReactNode }) {
	return <div className="mt-1.5 text-[12px] leading-normal text-muted-foreground">{children}</div>;
}

export function FieldError({ children }: { children: ReactNode }) {
	return <div className="block mt-1.5 text-[12px] text-destructive-text">{children}</div>;
}

/* ---------- Select (Base UI) ---------- */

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
		<Select.Root
			value={value}
			items={options.map((o) => ({ label: o.label, value: o.value }))}
			onValueChange={(v) => onChange(String(v ?? ""))}
		>
			<Select.Trigger
				aria-label={ariaLabel}
				aria-invalid={invalid || undefined}
				className={cx(
					fieldBase,
					focusRing,
					"flex items-center justify-between gap-1.5 cursor-pointer data-[popup-open]:border-info data-[popup-open]:shadow-[0_0_0_3px_var(--ring)]",
					invalid && "border-destructive data-[popup-open]:border-destructive data-[popup-open]:shadow-[0_0_0_3px_rgba(217,48,37,0.24)]",
					className,
				)}
			>
				<Select.Value />
				<Select.Icon className="flex text-muted-foreground">
					<IconChevronDown size={15} />
				</Select.Icon>
			</Select.Trigger>
			<Select.Portal>
				<Select.Positioner sideOffset={6} className="z-[1150]">
					<Select.Popup className="min-w-(--anchor-width) max-h-[270px] overflow-y-auto py-1.5 rounded-ppm-lg border border-border bg-surface text-foreground shadow-[var(--shadow-lg)] outline-none">
						<Select.List>
							{options.map((o) => (
								<Select.Item
									key={o.value}
									value={o.value}
									className="flex items-center gap-1.5 px-[9px] py-1.5 text-[13.5px] cursor-pointer outline-none data-highlighted:bg-surface-hover data-selected:font-semibold"
								>
									<Select.ItemText>{o.label}</Select.ItemText>
									<Select.ItemIndicator className="ms-auto flex text-foreground">
										<IconCheck size={15} />
									</Select.ItemIndicator>
								</Select.Item>
							))}
						</Select.List>
					</Select.Popup>
				</Select.Positioner>
			</Select.Portal>
		</Select.Root>
	);
}

/* ---------- Switch (Base UI) ---------- */

export function Switch({
	checked,
	onChange,
	label,
}: {
	checked: boolean;
	onChange: (checked: boolean) => void;
	label?: ReactNode;
}) {
	const sw = (
		<BaseSwitch.Root
			checked={checked}
			onCheckedChange={(c) => onChange(c)}
			className="relative inline-flex h-[21px] w-9 shrink-0 cursor-pointer rounded-full border border-transparent bg-border-strong transition-colors duration-100 focus-visible:outline-none focus-visible:shadow-[0_0_0_3px_var(--ring)] data-checked:bg-primary"
		>
			<BaseSwitch.Thumb className="block h-[15px] w-[15px] translate-x-[2px] rtl:-translate-x-[2px] rounded-full bg-white shadow-[0_1px_3px_rgba(29,29,29,0.3)] transition-transform duration-150 data-checked:translate-x-[17px] rtl:data-checked:-translate-x-[17px]" />
		</BaseSwitch.Root>
	);
	if (!label) return sw;
	return (
		<label className="inline-flex items-center gap-[9px] cursor-pointer">
			{sw}
			<span className="text-[13.5px]">{label}</span>
		</label>
	);
}

/* ---------- Checkbox (Base UI) ---------- */

export function Checkbox({
	checked,
	onChange,
	label,
}: {
	checked: boolean;
	onChange: (checked: boolean) => void;
	label?: ReactNode;
}) {
	const box = (
		<BaseCheckbox.Root
			checked={checked}
			onCheckedChange={(c) => onChange(c === true)}
			className="flex h-[18px] w-[18px] shrink-0 cursor-pointer items-center justify-center rounded-[3px] border border-border-strong bg-surface transition-colors duration-100 focus-visible:outline-none focus-visible:shadow-[0_0_0_3px_var(--ring)] data-checked:border-primary data-checked:bg-primary"
		>
			<BaseCheckbox.Indicator className="flex text-primary-foreground">
				<IconCheck size={12} stroke={3.6} />
			</BaseCheckbox.Indicator>
		</BaseCheckbox.Root>
	);
	if (!label) return box;
	return (
		<label className="inline-flex items-center gap-[9px] cursor-pointer">
			{box}
			<span className="text-[13.5px]">{label}</span>
		</label>
	);
}

/* ---------- Segmented control (Base UI ToggleGroup) ---------- */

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
		<ToggleGroup
			aria-label={ariaLabel}
			value={[value]}
			onValueChange={(vals) => {
				const next = vals[vals.length - 1] as T | undefined;
				if (next) onChange(next);
			}}
			className="flex gap-[3px] p-[3px] border border-border rounded-ppm bg-surface-muted"
		>
			{options.map((o) => (
				<Toggle
					key={o.value}
					value={o.value}
					aria-label={o.ariaLabel}
					className="flex flex-1 items-center justify-center gap-1.5 h-[27px] px-[9px] border border-transparent rounded-[3px] bg-transparent text-muted-foreground text-[12.5px] font-medium leading-none cursor-pointer transition-colors duration-100 hover:text-foreground focus-visible:outline-none focus-visible:shadow-[0_0_0_3px_var(--ring)] data-pressed:bg-surface data-pressed:border-border data-pressed:text-foreground data-pressed:font-semibold data-pressed:shadow-[var(--shadow-sm)]"
				>
					{o.label}
				</Toggle>
			))}
		</ToggleGroup>
	);
}

/* ---------- Dialog (Base UI) ---------- */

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
	title: string;
	description?: string;
	closeLabel: string;
	wide?: boolean;
	children: ReactNode;
}) {
	return (
		<Dialog.Root
			open={open}
			onOpenChange={(next) => {
				if (!next) onClose();
			}}
		>
			<Dialog.Portal>
				<Dialog.Backdrop className="fixed inset-0 z-[1100] bg-(--overlay) transition-opacity duration-150 data-starting-style:opacity-0 data-ending-style:opacity-0" />
				<Dialog.Popup
					className={cx(
						"fixed inset-x-0 top-9 z-[1100] mx-auto w-[calc(100vw-36px)] rounded-xl border border-border bg-surface text-foreground shadow-[var(--shadow-lg)] outline-none transition-all duration-150 data-starting-style:opacity-0 data-starting-style:translate-y-1.5 data-ending-style:opacity-0 max-h-[calc(100vh-72px)] overflow-y-auto",
						wide ? "max-w-[720px]" : "max-w-[540px]",
					)}
				>
					<div className="flex items-start justify-between gap-3 px-[18px] pt-[18px]">
						<div className="min-w-0">
							<Dialog.Title className="m-0 text-[15px] font-semibold leading-snug">{title}</Dialog.Title>
							{description && (
								<Dialog.Description className="m-0 mt-1 text-[13px] leading-normal text-muted-foreground">
									{description}
								</Dialog.Description>
							)}
						</div>
						<Dialog.Close
							aria-label={closeLabel}
							className="inline-flex h-[30px] w-[30px] shrink-0 items-center justify-center rounded-ppm border-none bg-transparent text-muted-foreground cursor-pointer hover:bg-surface-hover hover:text-foreground focus-visible:outline-none focus-visible:shadow-[0_0_0_3px_var(--ring)]"
						>
							<IconX size={18} />
						</Dialog.Close>
					</div>
					{children}
				</Dialog.Popup>
			</Dialog.Portal>
		</Dialog.Root>
	);
}

/* ---------- Confirm dialog (Base UI AlertDialog) ---------- */

export function ConfirmDialog({
	open,
	onCancel,
	onConfirm,
	title,
	body,
	confirmLabel,
	cancelLabel,
}: {
	open: boolean;
	onCancel: () => void;
	onConfirm: () => void;
	title: string;
	body: string;
	confirmLabel: string;
	cancelLabel: string;
}) {
	return (
		<AlertDialog.Root
			open={open}
			onOpenChange={(next) => {
				if (!next) onCancel();
			}}
		>
			<AlertDialog.Portal>
				<AlertDialog.Backdrop className="fixed inset-0 z-[1100] bg-(--overlay) transition-opacity duration-150 data-starting-style:opacity-0 data-ending-style:opacity-0" />
				<AlertDialog.Popup className="fixed inset-x-0 top-1/2 z-[1100] mx-auto w-[calc(100vw-36px)] max-w-[444px] -translate-y-1/2 rounded-xl border border-border bg-surface text-foreground shadow-[var(--shadow-lg)] outline-none transition-all duration-150 data-starting-style:opacity-0 data-starting-style:scale-[0.99] data-ending-style:opacity-0">
					<div className="card-body">
						<AlertDialog.Title className="m-0 mb-3 text-[15px] font-semibold leading-snug">{title}</AlertDialog.Title>
						<p className="m-0 text-[13.5px] leading-normal text-muted-foreground">{body}</p>
						<div className="ppm-actions mt-[18px]">
							<AlertDialog.Close render={<Button />}>{cancelLabel}</AlertDialog.Close>
							<Button variant="danger" onClick={onConfirm}>
								{confirmLabel}
							</Button>
						</div>
					</div>
				</AlertDialog.Popup>
			</AlertDialog.Portal>
		</AlertDialog.Root>
	);
}

/* ---------- Alert ---------- */

export function Alert({ children }: { children: ReactNode }) {
	return (
		<div
			role="alert"
			className="mb-3 rounded-ppm border border-destructive/40 bg-destructive-bg px-[15px] py-3 text-[13.5px] text-destructive-text"
		>
			{children}
		</div>
	);
}

/* ---------- Badge ---------- */

export function BadgePill({ on, labelOn, labelOff }: { on: boolean; labelOn: string; labelOff: string }) {
	return (
		<span
			className={cx(
				"inline-flex items-center gap-1.5 rounded-full px-[9px] py-[3px] text-[12px] font-medium leading-[1.45] whitespace-nowrap before:content-[''] before:h-1.5 before:w-1.5 before:rounded-full before:bg-current before:shrink-0",
				on ? "bg-success-bg text-success-text" : "bg-surface-muted text-muted-foreground",
			)}
		>
			{on ? labelOn : labelOff}
		</span>
	);
}
