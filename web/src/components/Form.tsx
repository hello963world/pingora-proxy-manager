import { IconPlus, IconTrash } from "@tabler/icons-react";
import { useId, useMemo, useState, type ReactNode } from "react";
import { DialogFooter, DialogPanel } from "@/components/ui/dialog";
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field";
import { ApiError } from "../api/client";
import { useLocale, type Dict } from "../context/LocaleContext";
import { Alert, Button, Checkbox, Input, SelectField, Switch, Textarea } from "./primitives";
import { Modal } from "./ui";

export type FieldType =
	| "text"
	| "email"
	| "password"
	| "number"
	| "select"
	| "multiselect"
	| "checkbox"
	| "textarea"
	| "domains"
	| "locations"
	| "authItems"
	| "clients"
	| "custom";

export interface FieldDef {
	key: string;
	label: keyof Dict;
	type: FieldType;
	options?: { value: string | number; label: string }[];
	required?: boolean;
	help?: keyof Dict;
	validate?: "email" | "port" | "password";
	hideOnEdit?: boolean;
	/** Layout group: consecutive fields sharing a `row` key render in one flex row. */
	row?: string;
	/** Fixed flex-basis (px) inside a `row` group; other row fields flex to fill. */
	width?: number;
	/** Pair consecutive `half` fields in a 2-column grid instead of full width. */
	half?: boolean;
	/** LTR identifier input (e.g. cache-key parameter names):
	    keep LTR direction inside the RTL form. */
	ltr?: boolean;
	/** Custom section renderer (type "custom"): receives the whole form
	    values plus a key setter, for editors spanning several model keys
	    (e.g. load balancing + geo routing on proxy hosts). The field's
	    own `key` is a sentinel and must be stripped by the caller before
	    the payload is sent. */
	render?: (ctx: { values: Values; set: (key: string, value: unknown) => void }) => ReactNode;
	/** Whole-form validation for custom sections; return an error string
	    to block submit (shown under the section). */
	validateValues?: (values: Values) => string | undefined;
}

type Values = Record<string, unknown>;

/**
 * Field error text in the palette's error-text color. The coss
 * FieldError default paints with --destructive-foreground, which in
 * this theme is the white meant for text ON a destructive surface —
 * error strings would render white-on-white in the light theme.
 */
function FormError({ children }: { children: ReactNode }) {
	return (
		<FieldError match className="text-destructive-text">
			{children}
		</FieldError>
	);
}

/** Required asterisk inside a coss FieldLabel (primary color, as before). */
function RequiredMark() {
	return (
		<span aria-hidden="true" className="ms-1 text-primary">
			*
		</span>
	);
}

/** Parse the domains textarea raw text (one domain per line). */
export function parseDomains(text: string): string[] {
	return text.split("\n").map((s) => s.trim()).filter(Boolean);
}

/**
 * One form field in the real coss Field composition (ui/field):
 * Field.Root carries the validity state — the `invalid` prop is driven
 * by this panel's manual error strings (Base UI's documented path for
 * externally controlled validity) — FieldLabel labels the control,
 * FieldDescription carries the help text and FieldError renders the
 * error string (`match` forces visibility under external control,
 * since the message does not come from Base UI's own validation).
 */
function FieldInput({
	field,
	value,
	onChange,
	invalid,
	values,
	setValue,
}: {
	field: FieldDef;
	value: unknown;
	onChange: (v: unknown) => void;
	invalid?: string;
	values?: Values;
	setValue?: (key: string, v: unknown) => void;
}) {
	const { t } = useLocale();
	const uid = useId().replace(/[^a-zA-Z0-9_-]/g, "");
	const inputId = `field-${uid}-${field.key}`;
	if (field.type === "custom") {
		return (
			<Field invalid={Boolean(invalid)}>
				{field.render?.({ values: values ?? {}, set: setValue ?? (() => {}) })}
				{invalid && <FormError>{invalid}</FormError>}
			</Field>
		);
	}
	if (field.type === "checkbox") {
		// coss settings-row inside a Field: label + description at the
		// start, switch at the end. FieldLabel is a real <label> bound to
		// the switch, so clicking the label still toggles it.
		return (
			<Field invalid={Boolean(invalid)}>
				<div className="flex w-full items-center justify-between gap-3 py-1.5">
					<div className="min-w-0">
						<FieldLabel htmlFor={inputId}>
							{t(field.label)}
							{field.required && <RequiredMark />}
						</FieldLabel>
						{field.help && <FieldDescription className="mt-0.5">{t(field.help)}</FieldDescription>}
					</div>
					<Switch id={inputId} checked={Boolean(value)} onChange={onChange} ariaLabel={t(field.label)} />
				</div>
				{invalid && <FormError>{invalid}</FormError>}
			</Field>
		);
	}
	if (field.type === "multiselect") {
		const selected = Array.isArray(value) ? value.map(String) : value == null || value === "" ? [] : [String(value)];
		return (
			<Field invalid={Boolean(invalid)}>
				<FieldLabel>
					{t(field.label)}
					{field.required && <RequiredMark />}
				</FieldLabel>
				<div className="flex flex-wrap items-center gap-x-4 gap-y-2" role="group" aria-label={t(field.label)}>
					{(field.options ?? []).map((o) => {
						const v = String(o.value);
						return (
							<Checkbox
								key={v}
								checked={selected.includes(v)}
								label={o.label}
								onChange={(checked) =>
									onChange(checked ? [...selected, v] : selected.filter((s) => s !== v))
								}
							/>
						);
					})}
				</div>
				{field.help && <FieldDescription>{t(field.help)}</FieldDescription>}
				{invalid && <FormError>{invalid}</FormError>}
			</Field>
		);
	}
	if (field.type === "select") {
		return (
			<Field invalid={Boolean(invalid)}>
				<FieldLabel htmlFor={inputId}>
					{t(field.label)}
					{field.required && <RequiredMark />}
				</FieldLabel>
				<SelectField
					id={inputId}
					value={String(value ?? "")}
					onChange={onChange}
					invalid={Boolean(invalid)}
					options={(field.options ?? []).map((o) => ({ value: String(o.value), label: o.label }))}
				/>
				{field.help && <FieldDescription>{t(field.help)}</FieldDescription>}
				{invalid && <FormError>{invalid}</FormError>}
			</Field>
		);
	}
	if (field.type === "domains") {
		/* Raw text state while typing: trimming/filtering on every
		   keystroke eats the newline the user just typed, so the value
		   stays a string until blur (EntityForm also parses on submit). */
		const text = typeof value === "string" ? value : Array.isArray(value) ? (value as string[]).join("\n") : "";
		return (
			<Field invalid={Boolean(invalid)}>
				<FieldLabel htmlFor={inputId}>
					{t(field.label)}
					{field.required && <RequiredMark />}
				</FieldLabel>
				<Textarea
					id={inputId}
					rows={3}
					dir="ltr"
					value={text}
					invalid={Boolean(invalid)}
					onChange={(e) => onChange(e.target.value)}
					onBlur={(e) => onChange(parseDomains(e.target.value))}
				/>
				<FieldDescription>{t("domainsHint")}</FieldDescription>
				{invalid && <FormError>{invalid}</FormError>}
			</Field>
		);
	}
	if (field.type === "textarea") {
		return (
			<Field invalid={Boolean(invalid)}>
				<FieldLabel htmlFor={inputId}>
					{t(field.label)}
					{field.required && <RequiredMark />}
				</FieldLabel>
				<Textarea id={inputId} rows={4} dir="ltr" value={String(value ?? "")} invalid={Boolean(invalid)} onChange={(e) => onChange(e.target.value)} />
				{field.help && <FieldDescription>{t(field.help)}</FieldDescription>}
				{invalid && <FormError>{invalid}</FormError>}
			</Field>
		);
	}
	if (field.type === "locations" || field.type === "authItems" || field.type === "clients") {
		const rows = (Array.isArray(value) ? value : []) as Record<string, unknown>[];
		const cols: { key: string; label: keyof Dict; type: string; options?: string[] }[] =
			field.type === "locations"
				? [
						{ key: "path", label: "path", type: "text" },
						{ key: "forward_scheme", label: "scheme", type: "select", options: ["http", "https"] },
						{ key: "forward_host", label: "forwardHost", type: "text" },
						{ key: "forward_port", label: "forwardPort", type: "number" },
					]
				: field.type === "authItems"
					? [
							{ key: "username", label: "username", type: "text" },
							{ key: "password", label: "password", type: "password" },
						]
					: [
							{ key: "address", label: "address", type: "text" },
							{ key: "directive", label: "directive", type: "select", options: ["allow", "deny"] },
						];
		const blank: Record<string, unknown> =
			field.type === "locations"
				? { path: "", forward_scheme: "http", forward_host: "", forward_port: 80 }
				: field.type === "authItems"
					? { username: "", password: "" }
					: { address: "", directive: "allow" };
		return (
			<Field invalid={Boolean(invalid)}>
				<FieldLabel>
					{t(field.label)}
					{field.required && <RequiredMark />}
				</FieldLabel>
				<div className="flex w-full flex-col gap-3">
					{rows.map((row, i) => (
						<div key={i} className="rounded-xl border bg-muted p-3">
							<div className="flex items-center gap-1.5">
								{cols.map((c) =>
									c.type === "select" ? (
										<SelectField
											key={c.key}
											className="min-w-0 flex-1"
											ariaLabel={t(c.label)}
											value={String(row[c.key] ?? "")}
											onChange={(v) => {
												const next = rows.map((r, j) => (j === i ? { ...r, [c.key]: v } : r));
												onChange(next);
											}}
											options={(c.options ?? []).map((o) => ({ value: o, label: o }))}
										/>
									) : (
										<Input
											key={c.key}
											className="min-w-0 flex-1"
											dir="ltr"
											type={c.type}
											placeholder={t(c.label)}
											aria-label={t(c.label)}
											value={String(row[c.key] ?? "")}
											onChange={(e) => {
												const v = c.type === "number" ? (e.target.value === "" ? "" : Number(e.target.value)) : e.target.value;
												const next = rows.map((r, j) => (j === i ? { ...r, [c.key]: v } : r));
												onChange(next);
											}}
										/>
									),
								)}
								<Button
									variant="ghost-danger"
									iconOnly
									className="shrink-0"
									aria-label={t("delete")}
									onClick={() => onChange(rows.filter((_, j) => j !== i))}
								>
									<IconTrash size={18} />
								</Button>
							</div>
						</div>
					))}
					<Button className="w-full border-dashed" onClick={() => onChange([...rows, blank])}>
						<IconPlus size={15} /> {t("addRow")}
					</Button>
				</div>
				{field.help && <FieldDescription>{t(field.help)}</FieldDescription>}
				{invalid && <FormError>{invalid}</FormError>}
			</Field>
		);
	}
	return (
		<Field invalid={Boolean(invalid)}>
			<FieldLabel htmlFor={inputId}>
				{t(field.label)}
				{field.required && <RequiredMark />}
			</FieldLabel>
			<Input
				id={inputId}
				dir={field.ltr || field.type === "email" || field.type === "number" ? "ltr" : undefined}
				type={field.type === "number" ? "number" : field.type}
				value={value === null || value === undefined ? "" : String(value)}
				invalid={Boolean(invalid)}
				onChange={(e) =>
					onChange(field.type === "number" ? (e.target.value === "" ? "" : Number(e.target.value)) : e.target.value)
				}
			/>
			{field.help && <FieldDescription>{t(field.help)}</FieldDescription>}
			{invalid && <FormError>{invalid}</FormError>}
		</Field>
	);
}

/**
 * Field-level errors from an API error body, when the API provides them
 * (`{ fields: { key: msg } }` or `{ errors: { key: msg } }`). The current
 * API returns a flat `{ error: msg }` only, so this normally yields {}
 * and the message stays at form level.
 */
function apiFieldErrors(err: unknown): Record<string, string> {
	if (!(err instanceof ApiError)) return {};
	const body = err.body;
	if (!body || typeof body !== "object") return {};
	const rec = body as Record<string, unknown>;
	const src = rec.fields ?? rec.errors;
	if (!src || typeof src !== "object") return {};
	const out: Record<string, string> = {};
	for (const [k, v] of Object.entries(src as Record<string, unknown>)) {
		if (typeof v === "string" && v) out[k] = v;
	}
	return out;
}

const SUBTABLE_TYPES: FieldType[] = ["locations", "authItems", "clients"];

/**
 * Layout blocks for EntityForm: consecutive fields sharing a `row` key
 * collapse into one flex row; consecutive `half` fields pair up in a
 * 2-column grid; everything else stays full width. A field only gets
 * full width when its content needs it (domains, hosts, URLs, names,
 * textareas, long-option selects, sub-editors).
 */
type LayoutBlock =
	| { kind: "row"; key: string; fields: FieldDef[] }
	| { kind: "half"; fields: FieldDef[] }
	| { kind: "full"; field: FieldDef };

function layoutBlocks(fields: FieldDef[]): LayoutBlock[] {
	const blocks: LayoutBlock[] = [];
	for (const f of fields) {
		const last = blocks[blocks.length - 1];
		if (f.row) {
			if (last?.kind === "row" && last.key === f.row) last.fields.push(f);
			else blocks.push({ kind: "row", key: f.row, fields: [f] });
		} else if (f.half) {
			if (last?.kind === "half") last.fields.push(f);
			else blocks.push({ kind: "half", fields: [f] });
		} else {
			blocks.push({ kind: "full", field: f });
		}
	}
	return blocks;
}

export function EntityForm({
	title,
	icon,
	description,
	fields,
	initial,
	onClose,
	onSubmit,
}: {
	title: string;
	description?: string;
	/**
	 * Optional title icon (a Tabler element styled size 18, stroke 1.5,
	 * `shrink-0 text-icon`) for the inline-start of the dialog title.
	 * Accepted here so call sites can pass entity icons; the dialog
	 * title itself is rendered by Modal (components/ui) from a plain
	 * string, so actually painting the icon in the title row requires
	 * Modal/ModalDialog to expose a title slot — outside this file.
	 */
	icon?: ReactNode;
	fields: FieldDef[];
	initial: Values;
	onClose: () => void;
	onSubmit: (values: Values) => Promise<void>;
}) {
	const { t } = useLocale();
	const [values, setValues] = useState<Values>(initial);
	const [errors, setErrors] = useState<Record<string, string>>({});
	const [serverError, setServerError] = useState("");
	const [submitting, setSubmitting] = useState(false);
	const dirty = useMemo(() => JSON.stringify(values) !== JSON.stringify(initial), [values, initial]);

	const submit = async (e: React.FormEvent) => {
		e.preventDefault();
		/* Flush raw field state: domains may still be unparsed text
		   (submit without blur) and a cleared number is "" (not 0). */
		const normalized: Values = { ...values };
		for (const f of fields) {
			if (f.type === "domains" && typeof normalized[f.key] === "string")
				normalized[f.key] = parseDomains(normalized[f.key] as string);
			if (f.type === "number" && normalized[f.key] === "") normalized[f.key] = null;
			if (f.type === "locations" && Array.isArray(normalized[f.key]))
				normalized[f.key] = (normalized[f.key] as Record<string, unknown>[]).map((row) =>
					row.forward_port === "" ? { ...row, forward_port: null } : row,
				);
		}
		const errs: Record<string, string> = {};
		for (const f of fields) {
			const v = normalized[f.key];
			if (f.required && (v === undefined || v === null || v === "" || (Array.isArray(v) && v.length === 0)))
				errs[f.key] = t("validationRequired");
			else if (f.validate === "email" && v && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(v))) errs[f.key] = t("validationEmail");
			else if (f.validate === "port" && v !== "" && v != null && (Number(v) < 1 || Number(v) > 65535))
				errs[f.key] = t("validationPort");
			else if (f.validate === "password" && v && String(v).length < 10) errs[f.key] = t("validationPassword");
			if (!errs[f.key] && f.validateValues) {
				const msg = f.validateValues(normalized);
				if (msg) errs[f.key] = msg;
			}
		}
		setErrors(errs);
		if (Object.keys(errs).length) return;
		setSubmitting(true);
		setServerError("");
		try {
			await onSubmit(normalized);
		} catch (err) {
			const fieldErrs = apiFieldErrors(err);
			if (Object.keys(fieldErrs).length) {
				setErrors((p) => ({ ...p, ...fieldErrs }));
			} else {
				setServerError(err instanceof ApiError ? err.message : t("serverError"));
			}
			setSubmitting(false);
		}
	};

	const wide = fields.some((f) => SUBTABLE_TYPES.includes(f.type) || f.type === "custom");
	const blocks = layoutBlocks(fields);

	const renderField = (f: FieldDef) => (
		<FieldInput
			key={f.key}
			field={f}
			value={values[f.key]}
			invalid={errors[f.key]}
			values={values}
			setValue={(key, v) => {
				setValues((p) => ({ ...p, [key]: v }));
				setErrors((p) => {
					if (!(f.key in p)) return p;
					const next = { ...p };
					delete next[f.key];
					return next;
				});
			}}
			onChange={(v) => {
				setValues((p) => ({ ...p, [f.key]: v }));
				setErrors((p) => {
					if (!(f.key in p)) return p;
					const next = { ...p };
					delete next[f.key];
					return next;
				});
			}}
		/>
	);

	return (
		<Modal
			title={
				icon ? (
					<span className="flex items-center gap-2">
						{icon}
						{title}
					</span>
				) : (
					title
				)
			}
			description={description}
			wide={wide}
			onClose={onClose}
			dirty={dirty && !submitting}
		>
			<form onSubmit={submit} noValidate className="flex min-h-0 flex-col">
				{/* Fields stack with an 18px rhythm inside the dialog panel;
				    `row` groups share one flex row and `half` fields pair in
				    a 2-column grid, so short fields stay compact. */}
				<DialogPanel className="flex flex-col gap-[18px]">
					{serverError && (
						<Alert>
							{t("serverError")}: {serverError}
						</Alert>
					)}
					{blocks.map((b, i) => {
						if (b.kind === "row") {
							return (
								<div key={`row-${b.key}-${i}`} className="flex flex-wrap gap-3">
									{b.fields.map((f) => (
										<div
											key={f.key}
											className="min-w-0"
											style={
												f.width
													? { flex: `0 0 ${f.width}px`, maxWidth: "100%" }
													: { flex: "1 1 0" }
											}
										>
											{renderField(f)}
										</div>
									))}
								</div>
							);
						}
						if (b.kind === "half") {
							return (
								<div key={`half-${i}`} className="grid grid-cols-2 gap-[18px]">
									{b.fields.map((f) => (
										<div key={f.key} className="min-w-0">
											{renderField(f)}
										</div>
									))}
								</div>
							);
						}
						return renderField(b.field);
					})}
				</DialogPanel>
				<DialogFooter>
					<Button onClick={onClose} disabled={submitting}>
						{t("cancel")}
					</Button>
					<Button type="submit" variant="primary" loading={submitting} disabled={submitting}>
						{submitting ? t("loading") : t("save")}
					</Button>
				</DialogFooter>
			</form>
		</Modal>
	);
}
