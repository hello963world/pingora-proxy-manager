import { IconPlus, IconTrash } from "@tabler/icons-react";
import { useId, useMemo, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { DialogFooter, DialogPanel } from "@/components/ui/dialog";
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field";
import { playSound } from "@/lib/sound";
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
function FormError({
	id,
	hint,
	hintId,
	children,
}: {
	id?: string;
	/** Plain-language fix guidance with a real example, under the error. */
	hint?: string;
	hintId?: string;
	children: ReactNode;
}) {
	return (
		<>
			<FieldError match id={id} className="text-destructive-text">
				{children}
			</FieldError>
			{hint && (
				<p id={hintId} dir="auto" className="text-xs text-muted-foreground">
					{hint}
				</p>
			)}
		</>
	);
}

/** Always-visible destructive ring on an invalid control (the coss
    input only rings on focus); paired with aria-invalid. */
const INVALID_RING = "border-destructive/60 ring-[3px] ring-destructive/20 dark:ring-destructive/30";
/** Same highlight for composite controls (groups, sub-tables, custom
    sections) where ringing one inner control would be wrong. */
const INVALID_OUTLINE = "rounded-lg outline-2 outline-offset-2 outline-destructive/50";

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
	hint,
	values,
	setValue,
}: {
	field: FieldDef;
	value: unknown;
	onChange: (v: unknown) => void;
	invalid?: string;
	/** Fix guidance shown under the error (see hintFor). */
	hint?: string;
	values?: Values;
	setValue?: (key: string, v: unknown) => void;
}) {
	const { t } = useLocale();
	const uid = useId().replace(/[^a-zA-Z0-9_-]/g, "");
	const inputId = `field-${uid}-${field.key}`;
	const errorId = `${inputId}-error`;
	const hintId = `${inputId}-hint`;
	const describedBy = invalid ? (hint ? `${errorId} ${hintId}` : errorId) : undefined;
	const errorBlock = invalid ? (
		<FormError id={errorId} hint={hint} hintId={hintId}>
			{invalid}
		</FormError>
	) : null;
	if (field.type === "custom") {
		return (
			<Field invalid={Boolean(invalid)}>
				<div aria-invalid={invalid ? true : undefined} className={invalid ? INVALID_OUTLINE : undefined}>
					{field.render?.({ values: values ?? {}, set: setValue ?? (() => {}) })}
				</div>
				{errorBlock}
			</Field>
		);
	}
	if (field.type === "checkbox") {
		// coss settings-row inside a Field: label + description at the
		// start, switch at the end. FieldLabel is a real <label> bound to
		// the switch, so clicking the label still toggles it.
		return (
			<Field invalid={Boolean(invalid)}>
				<div
					aria-invalid={invalid ? true : undefined}
					className={`flex w-full items-center justify-between gap-3 py-1.5 ${invalid ? INVALID_OUTLINE : ""}`}
				>
					<div className="min-w-0">
						<FieldLabel htmlFor={inputId}>
							{t(field.label)}
							{field.required && <RequiredMark />}
						</FieldLabel>
						{field.help && <FieldDescription className="mt-0.5">{t(field.help)}</FieldDescription>}
					</div>
					<Switch id={inputId} checked={Boolean(value)} onChange={onChange} ariaLabel={t(field.label)} />
				</div>
				{errorBlock}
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
				<div
					className={`flex flex-wrap items-center gap-x-4 gap-y-2 ${invalid ? INVALID_OUTLINE : ""}`}
					role="group"
					aria-label={t(field.label)}
					aria-invalid={invalid ? true : undefined}
				>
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
				{errorBlock}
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
					className={invalid ? INVALID_RING : undefined}
					value={String(value ?? "")}
					onChange={onChange}
					invalid={Boolean(invalid)}
					options={(field.options ?? []).map((o) => ({ value: String(o.value), label: o.label }))}
				/>
				{field.help && <FieldDescription>{t(field.help)}</FieldDescription>}
				{errorBlock}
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
					className={invalid ? INVALID_RING : undefined}
					aria-describedby={describedBy}
					rows={3}
					dir="ltr"
					value={text}
					invalid={Boolean(invalid)}
					onChange={(e) => onChange(e.target.value)}
					onBlur={(e) => onChange(parseDomains(e.target.value))}
				/>
				<FieldDescription>{t("domainsHint")}</FieldDescription>
				{errorBlock}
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
				<Textarea id={inputId} className={invalid ? INVALID_RING : undefined} aria-describedby={describedBy} rows={4} dir="ltr" value={String(value ?? "")} invalid={Boolean(invalid)} onChange={(e) => onChange(e.target.value)} />
				{field.help && <FieldDescription>{t(field.help)}</FieldDescription>}
				{errorBlock}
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
				<div
					aria-invalid={invalid ? true : undefined}
					className={`flex w-full flex-col gap-3 ${invalid ? INVALID_OUTLINE : ""}`}
				>
					{rows.map((row, i) => (
						<div key={i} className="rounded-xl border bg-muted p-3">
							{/* Mobile: one column, every input labelled above it,
							    full-width delete target. sm+: the original row. */}
							<div className="grid grid-cols-1 gap-2.5 sm:flex sm:items-center sm:gap-1.5">
								{cols.map((c) => (
									<div key={c.key} className="flex min-w-0 flex-col gap-1 sm:flex-1">
										<span className="text-xs font-medium text-muted-foreground sm:hidden">{t(c.label)}</span>
										{c.type === "select" ? (
											<SelectField
												className="w-full min-w-0"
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
												className="w-full min-w-0"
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
										)}
									</div>
								))}
								<Button
									variant="ghost-danger"
									iconOnly
									className="shrink-0 max-sm:h-10 max-sm:min-h-10 max-sm:w-full"
									aria-label={t("delete")}
									onClick={() => onChange(rows.filter((_, j) => j !== i))}
								>
									<IconTrash size={18} />
									<span className="sm:hidden">{t("delete")}</span>
								</Button>
							</div>
						</div>
					))}
					<Button className="w-full border-dashed" onClick={() => onChange([...rows, blank])}>
						<IconPlus size={15} /> {t("addRow")}
					</Button>
				</div>
				{field.help && <FieldDescription>{t(field.help)}</FieldDescription>}
				{errorBlock}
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
				className={invalid ? INVALID_RING : undefined}
				aria-describedby={describedBy}
				dir={field.ltr || field.type === "email" || field.type === "number" ? "ltr" : undefined}
				type={field.type === "number" ? "number" : field.type}
				value={value === null || value === undefined ? "" : String(value)}
				invalid={Boolean(invalid)}
				onChange={(e) =>
					onChange(field.type === "number" ? (e.target.value === "" ? "" : Number(e.target.value)) : e.target.value)
				}
			/>
			{field.help && <FieldDescription>{t(field.help)}</FieldDescription>}
			{errorBlock}
		</Field>
	);
}

/** One field's error: the message plus plain-language fix guidance. */
interface FieldErrorState {
	message: string;
	hint?: string;
}

type Translate = (k: keyof Dict) => string;

function fill(template: string, vars: Record<string, string>): string {
	return template.replace(/\{(\w+)\}/g, (m, k: string) => vars[k] ?? m);
}

/** A real example value for a field, for the required-field hint. */
function exampleFor(field: FieldDef, t: Translate): string {
	if (field.validate === "email" || field.type === "email") return "name@example.com";
	if (field.validate === "port" || /port/.test(field.key)) return "8080";
	if (field.validate === "password" || field.type === "password") return "Aa1!bcdefg";
	if (field.type === "domains") return "example.com";
	if (field.type === "locations") return "/api";
	if (field.type === "authItems") return "user1";
	if (field.type === "clients") return "192.168.1.0/24";
	if (/host/.test(field.key)) return "host.example.com";
	if (/url/.test(field.key)) return "https://example.com";
	if (/path/.test(field.key)) return "/example";
	if (/user/.test(field.key)) return "user1";
	if (/address|_ip$/.test(field.key)) return "192.168.1.10";
	if (field.type === "number") return "10";
	return t("formExampleText");
}

type HintKind = "required" | "email" | "port" | "password" | "domains" | "fix";

/** Fix guidance with a real example, per error kind and field type. */
function hintFor(field: FieldDef, kind: HintKind, t: Translate): string {
	const label = t(field.label);
	switch (kind) {
		case "email":
			return t("formHintEmail");
		case "port":
			return t("formHintPort");
		case "password":
			return t("formHintPassword");
		case "domains":
			return t("formHintDomains");
		case "required":
			if (field.type === "select" || field.type === "multiselect")
				return fill(t("formHintRequiredSelect"), { field: label });
			if (SUBTABLE_TYPES.includes(field.type) || field.type === "domains")
				return fill(t("formHintRequiredList"), { field: label, example: exampleFor(field, t) });
			if (field.type === "checkbox" || field.type === "custom")
				return fill(t("formHintFieldFix"), { field: label });
			return fill(t("formHintRequired"), { field: label, example: exampleFor(field, t) });
		default:
			/* custom-section and server field errors: reuse the typed
			   guidance when the field has a known format, else generic. */
			if (field.validate === "email" || field.type === "email") return t("formHintEmail");
			if (field.validate === "port") return t("formHintPort");
			if (field.validate === "password" || field.type === "password") return t("formHintPassword");
			if (field.type === "domains") return t("formHintDomains");
			return fill(t("formHintFieldFix"), { field: label });
	}
}

/**
 * Map a server failure onto form fields where possible, so the same
 * highlight + scroll/focus + hint treatment applies as for client
 * validation. Recognized shapes:
 *   - body `{ fields: { key: msg } }` / `{ errors: { key: msg } }`
 *     (msg may be a string, a string array, or `{ message }`)
 *   - body `{ errors: [{ field|key|path, message|error }, ...] }`
 *   - message lines in `field: message` form (also inside body.error)
 * Keys match a field key exactly, or by their last dotted segment
 * (`data.forward_port` → `forward_port`). Anything unmapped stays as
 * the general form-level error message.
 */
function parseServerErrors(
	err: unknown,
	fields: FieldDef[],
	t: Translate,
): { fieldErrors: Record<string, FieldErrorState>; general: string } {
	const byKey = new Map(fields.map((f) => [f.key, f]));
	const fieldErrors: Record<string, FieldErrorState> = {};
	const generalParts: string[] = [];
	const add = (rawKey: string, message: string) => {
		const key = byKey.has(rawKey) ? rawKey : rawKey.split(".").pop() ?? rawKey;
		const field = byKey.get(key);
		if (field && message) fieldErrors[key] = { message, hint: hintFor(field, "fix", t) };
		else if (message) generalParts.push(rawKey ? `${rawKey}: ${message}` : message);
	};
	const msgOf = (v: unknown): string => {
		if (typeof v === "string") return v;
		if (Array.isArray(v)) return v.map(msgOf).filter(Boolean).join("؛ ");
		if (v && typeof v === "object") {
			const rec = v as Record<string, unknown>;
			return msgOf(rec.message ?? rec.error ?? "");
		}
		return "";
	};
	const addLine = (line: string): boolean => {
		const m = /^\s*([A-Za-z][\w.-]*)\s*:\s*(.+)$/.exec(line);
		if (!m) return false;
		const key = byKey.has(m[1]) ? m[1] : m[1].split(".").pop() ?? m[1];
		if (!byKey.has(key)) return false;
		add(m[1], m[2].trim());
		return true;
	};

	if (err instanceof ApiError && err.body && typeof err.body === "object") {
		const rec = err.body as Record<string, unknown>;
		const src = rec.fields ?? rec.errors;
		if (Array.isArray(src)) {
			for (const item of src) {
				if (typeof item === "string") {
					if (!addLine(item)) generalParts.push(item);
				} else if (item && typeof item === "object") {
					const r = item as Record<string, unknown>;
					const k = r.field ?? r.key ?? r.path;
					add(typeof k === "string" ? k : "", msgOf(r.message ?? r.error ?? ""));
				}
			}
		} else if (src && typeof src === "object") {
			for (const [k, v] of Object.entries(src as Record<string, unknown>)) add(k, msgOf(v));
		}
	}
	if (!Object.keys(fieldErrors).length && !generalParts.length) {
		const message = err instanceof Error && err.message ? err.message : "";
		const lines = message.split("\n").map((l) => l.trim()).filter(Boolean);
		if (!(lines.length && lines.every(addLine))) {
			/* Not (fully) field-mapped: keep the original message whole. */
			for (const k of Object.keys(fieldErrors)) delete fieldErrors[k];
			generalParts.length = 0;
			if (message) generalParts.push(message);
		}
	}
	return { fieldErrors, general: generalParts.join("؛ ") };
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
	const [errors, setErrors] = useState<Record<string, FieldErrorState>>({});
	const [serverError, setServerError] = useState("");
	const [submitting, setSubmitting] = useState(false);
	const formRef = useRef<HTMLFormElement>(null);
	const dirty = useMemo(() => JSON.stringify(values) !== JSON.stringify(initial), [values, initial]);

	/**
	 * Smooth-scroll to a field and focus its first control. Runs after
	 * the error state has painted (double rAF); scrollIntoView walks
	 * every scrollable ancestor, so it works inside the dialog's
	 * scrollable panel too. Focus uses preventScroll so it does not
	 * cancel the smooth scroll.
	 */
	const revealField = (key: string) => {
		requestAnimationFrame(() =>
			requestAnimationFrame(() => {
				const wrap = formRef.current?.querySelector<HTMLElement>(`[data-form-field="${CSS.escape(key)}"]`);
				if (!wrap) return;
				const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
				wrap.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "center", inline: "nearest" });
				const target =
					wrap.querySelector<HTMLElement>("input:not([disabled]), textarea:not([disabled])") ??
					wrap.querySelector<HTMLElement>("button:not([disabled]), [tabindex]:not([tabindex='-1'])");
				target?.focus({ preventScroll: true });
			}),
		);
	};

	const revealServerError = () => {
		requestAnimationFrame(() =>
			requestAnimationFrame(() => {
				const el = formRef.current?.querySelector<HTMLElement>("[data-form-server-error]");
				if (!el) return;
				const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
				el.scrollIntoView({ behavior: reduce ? "auto" : "smooth", block: "center", inline: "nearest" });
				el.focus({ preventScroll: true });
			}),
		);
	};

	const submit = async (e: React.FormEvent) => {
		e.preventDefault();
		setServerError("");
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
		const errs: Record<string, FieldErrorState> = {};
		let hasRequired = false;
		for (const f of fields) {
			const v = normalized[f.key];
			if (
				f.required &&
				(v === undefined ||
					v === null ||
					(typeof v === "string" && v.trim() === "") ||
					(Array.isArray(v) && v.length === 0))
			) {
				errs[f.key] = { message: t("validationRequired"), hint: hintFor(f, "required", t) };
				hasRequired = true;
			} else if (f.validate === "email" && v && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(v).trim()))
				errs[f.key] = { message: t("validationEmail"), hint: hintFor(f, "email", t) };
			else if (
				f.validate === "port" &&
				v !== "" &&
				v != null &&
				(!Number.isInteger(Number(v)) || Number(v) < 1 || Number(v) > 65535)
			)
				errs[f.key] = { message: t("validationPort"), hint: hintFor(f, "port", t) };
			else if (f.validate === "password" && v && String(v).length < 10)
				errs[f.key] = { message: t("validationPassword"), hint: hintFor(f, "password", t) };
			else if (
				f.type === "domains" &&
				Array.isArray(v) &&
				(v as string[]).some((d) => /[\s/:]/.test(d) || d.startsWith(".") || d.endsWith(".") || d.includes(".."))
			)
				errs[f.key] = { message: t("validationDomains"), hint: hintFor(f, "domains", t) };
			if (!errs[f.key] && f.validateValues) {
				const msg = f.validateValues(normalized);
				if (msg) errs[f.key] = { message: msg, hint: hintFor(f, "fix", t) };
			}
		}
		setErrors(errs);
		if (Object.keys(errs).length) {
			/* Missing required fields sound "incomplete"; malformed
			   values sound "error". Either way, take the user straight
			   to the first offending field. */
			playSound(hasRequired ? "incomplete" : "error");
			const first = fields.find((f) => errs[f.key]);
			if (first) revealField(first.key);
			return;
		}
		setSubmitting(true);
		try {
			await onSubmit(normalized);
		} catch (err) {
			const { fieldErrors, general } = parseServerErrors(err, fields, t);
			playSound("error");
			if (Object.keys(fieldErrors).length) {
				setErrors((p) => ({ ...p, ...fieldErrors }));
				const first = fields.find((f) => fieldErrors[f.key]);
				if (first) revealField(first.key);
			}
			if (general) {
				setServerError(general);
				if (!Object.keys(fieldErrors).length) revealServerError();
			} else if (!Object.keys(fieldErrors).length) {
				setServerError(t("serverError"));
				revealServerError();
			}
			setSubmitting(false);
		}
	};

	const wide = fields.some((f) => SUBTABLE_TYPES.includes(f.type) || f.type === "custom");
	const blocks = layoutBlocks(fields);

	const clearFieldError = (key: string) => {
		setServerError("");
		setErrors((p) => {
			if (!(key in p)) return p;
			const next = { ...p };
			delete next[key];
			return next;
		});
	};

	const renderField = (f: FieldDef) => (
		/* data-form-field is the scroll/focus anchor for revealField. */
		<div key={f.key} data-form-field={f.key} className="min-w-0 scroll-my-6">
			<FieldInput
				field={f}
				value={values[f.key]}
				invalid={errors[f.key]?.message}
				hint={errors[f.key]?.hint}
				values={values}
				setValue={(key, v) => {
					setValues((p) => ({ ...p, [key]: v }));
					clearFieldError(f.key);
				}}
				onChange={(v) => {
					setValues((p) => ({ ...p, [f.key]: v }));
					clearFieldError(f.key);
				}}
			/>
		</div>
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
			<form ref={formRef} onSubmit={submit} noValidate className="flex min-h-0 flex-col">
				{/* Fields stack with an 18px rhythm inside the dialog panel;
				    `row` groups share one flex row and `half` fields pair in
				    a 2-column grid, so short fields stay compact. */}
				<DialogPanel className="flex flex-col gap-[18px]">
					{serverError && (
						<div data-form-server-error tabIndex={-1} className="scroll-my-6 outline-none">
							<Alert>
								<div dir="auto">
									{t("serverError")}: {serverError}
								</div>
								<p className="mt-1 text-xs opacity-80">{t("formHintServer")}</p>
							</Alert>
						</div>
					)}
					{blocks.map((b, i) => {
						if (b.kind === "row") {
							/* Mobile: stacked full-width (no squeezing); sm+:
							   the original flex row with per-field basis. */
							return (
								<div key={`row-${b.key}-${i}`} className="flex flex-col gap-3 sm:flex-row sm:flex-wrap">
									{b.fields.map((f) => (
										<div
											key={f.key}
											className="w-full min-w-0 sm:w-auto sm:[flex:var(--ppm-row-flex)]"
											style={
												{
													"--ppm-row-flex": f.width ? `0 0 ${f.width}px` : "1 1 0",
													maxWidth: "100%",
												} as CSSProperties
											}
										>
											{renderField(f)}
										</div>
									))}
								</div>
							);
						}
						if (b.kind === "half") {
							/* One column on small phones; two from 480px up. */
							return (
								<div key={`half-${i}`} className="grid grid-cols-1 gap-[18px] min-[480px]:grid-cols-2">
									{b.fields.map((f) => renderField(f))}
								</div>
							);
						}
						return renderField(b.field);
					})}
				</DialogPanel>
				{/* Mobile: cancel/save side by side, equal width. */}
				<DialogFooter className="max-sm:flex-row max-sm:[&>button]:min-w-0 max-sm:[&>button]:flex-1">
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
