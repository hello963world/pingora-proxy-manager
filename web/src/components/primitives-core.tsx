import type { ReactNode } from "react";
import { Alert as CossAlert } from "@/components/ui/alert";
import { Button as CossButton, type ButtonProps as CossButtonProps } from "@/components/ui/button";
import { Input as CossInput, type InputProps as CossInputProps } from "@/components/ui/input";
import { cn } from "@/lib/utils";

/* Core adapters (Button/Input/Alert) split from primitives.tsx so the
   login chunk does not pull select/dialog/alert-dialog/segmented/
   switch/checkbox adapters. primitives.tsx re-exports these, so all
   existing imports keep working. */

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

export function Button({ variant = "default", size = "default", iconOnly, className, title, ...props }: ButtonProps) {
	const mapped = buttonVariantMap[variant];
	const cossSize = iconOnly ? (size === "sm" ? "icon-sm" : "icon") : size;
	/* Icon-only buttons named only by `title` get the same accessible
	   name — screen readers and automation cannot use title alone. */
	const ariaLabel = props["aria-label"] ?? (iconOnly && typeof title === "string" ? title : undefined);
	return (
		<CossButton
			variant={mapped.variant}
			size={cossSize}
			className={cn(mapped.className, className)}
			title={title}
			aria-label={ariaLabel}
			{...props}
		/>
	);
}

export interface InputProps extends Omit<CossInputProps, "size"> {
	invalid?: boolean;
}

export function Input({ invalid, ...props }: InputProps) {
	return <CossInput aria-invalid={invalid || undefined} {...props} />;
}

export function Alert({ children }: { children: ReactNode }) {
	return (
		<CossAlert variant="error" className="mb-3">
			{children}
		</CossAlert>
	);
}
