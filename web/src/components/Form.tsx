import { IconPlus, IconTrash } from "@tabler/icons-react";
import { useMemo, useState } from "react";
import { DialogFooter, DialogPanel } from "@/components/ui/dialog";
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field";
import { ApiError } from "../api/client";
import { useLocale, type Dict } from "../context/LocaleContext";
import { Alert, Button, Input, SelectField, Switch, Textarea } from "./primitives";
import { Modal } from "./ui";

export type FieldType =
	| "text"
	| "email"
	| "password"
	| "number"
	| "select"
	| "checkbox"
	| "textarea"
	| "domains"
	| "locations"
	| "authItems"
	| "clients";

export interface FieldDef {
	key: string;
	label: keyof Dict;
	type: FieldType;
	options?: { value: string | number; label: string }[];
	required?: boolean;
	help?: keyof Dict;
	validate?: "email" | "port" | "password";
	hideOnEdit?: boolean;
}

type Values = Record<string, unknown>;

/** Required asterisk inside a coss FieldLabel (primary color, as before). */
function RequiredMark() {
	return (
		<span aria-hidden="true" className="ms-1 text-primary">
			*
		</span>
	);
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
}: {
	field: FieldDef;
	value: unknown;
	onChange: (v: unknown) => void;
	invalid?: string;
}) {
	const { t } = useLocale();
	if (field.type === "checkbox") {
		// coss settings-row inside a Field: label + description at the
		// start, switch at the end. FieldLabel is a real <label> bound to
		// the switch, so clicking the label still toggles it.
		return (
			<Field invalid={Boolean(invalid)}>
				<div className="flex w-full items-center justify-between gap-3 py-1.5">
					<div className="min-w-0">
						<FieldLabel>
							{t(field.label)}
							{field.required && <RequiredMark />}
						</FieldLabel>
						{field.help && <FieldDescription className="mt-0.5">{t(field.help)}</FieldDescription>}
					</div>
					<Switch checked={Boolean(value)} onChange={onChange} />
				</div>
				{invalid && <FieldError match>{invalid}</FieldError>}
			</Field>
		);
	}
	if (field.type === "select") {
		return (
			<Field invalid={Boolean(invalid)}>
				<FieldLabel>
					{t(field.label)}
					{field.required && <RequiredMark />}
				</FieldLabel>
				<SelectField
					value={String(value ?? "")}
					onChange={onChange}
					invalid={Boolean(invalid)}
					options={(field.options ?? []).map((o) => ({ value: String(o.value), label: o.label }))}
				/>
				{field.help && <FieldDescription>{t(field.help)}</FieldDescription>}
				{invalid && <FieldError match>{invalid}</FieldError>}
			</Field>
		);
	}
	if (field.type === "domains") {
		const text = Array.isArray(value) ? (value as string[]).join("\n") : "";
		return (
			<Field invalid={Boolean(invalid)}>
				<FieldLabel>
					{t(field.label)}
					{field.required && <RequiredMark />}
				</FieldLabel>
				<Textarea
					rows={3}
					dir="ltr"
					value={text}
					invalid={Boolean(invalid)}
					onChange={(e) => onChange(e.target.value.split("\n").map((s) => s.trim()).filter(Boolean))}
				/>
				<FieldDescription>{t("domainsHint")}</FieldDescription>
				{invalid && <FieldError match>{invalid}</FieldError>}
			</Field>
		);
	}
	if (field.type === "textarea") {
		return (
			<Field invalid={Boolean(invalid)}>
				<FieldLabel>
					{t(field.label)}
					{field.required && <RequiredMark />}
				</FieldLabel>
				<Textarea rows={4} dir="ltr" value={String(value ?? "")} invalid={Boolean(invalid)} onChange={(e) => onChange(e.target.value)} />
				{field.help && <FieldDescription>{t(field.help)}</FieldDescription>}
				{invalid && <FieldError match>{invalid}</FieldError>}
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
												const v = c.type === "number" ? Number(e.target.value) : e.target.value;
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
				{invalid && <FieldError match>{invalid}</FieldError>}
			</Field>
		);
	}
	return (
		<Field invalid={Boolean(invalid)}>
			<FieldLabel>
				{t(field.label)}
				{field.required && <RequiredMark />}
			</FieldLabel>
			<Input
				dir={field.type === "email" || field.type === "number" ? "ltr" : undefined}
				type={field.type === "number" ? "number" : field.type}
				value={value === null || value === undefined ? "" : String(value)}
				invalid={Boolean(invalid)}
				onChange={(e) => onChange(field.type === "number" ? Number(e.target.value) : e.target.value)}
			/>
			{field.help && <FieldDescription>{t(field.help)}</FieldDescription>}
			{invalid && <FieldError match>{invalid}</FieldError>}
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

export function EntityForm({
	title,
	description,
	fields,
	initial,
	onClose,
	onSubmit,
}: {
	title: string;
	description?: string;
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
		const errs: Record<string, string> = {};
		for (const f of fields) {
			const v = values[f.key];
			if (f.required && (v === undefined || v === null || v === "" || (Array.isArray(v) && v.length === 0)))
				errs[f.key] = t("validationRequired");
			else if (f.validate === "email" && v && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(v))) errs[f.key] = t("validationEmail");
			else if (f.validate === "port" && v !== "" && v != null && (Number(v) < 1 || Number(v) > 65535))
				errs[f.key] = t("validationPort");
			else if (f.validate === "password" && v && String(v).length < 9) errs[f.key] = t("validationPassword");
		}
		setErrors(errs);
		if (Object.keys(errs).length) return;
		setSubmitting(true);
		setServerError("");
		try {
			await onSubmit(values);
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

	const wide = fields.some((f) => SUBTABLE_TYPES.includes(f.type));

	return (
		<Modal title={title} description={description} wide={wide} onClose={onClose} dirty={dirty && !submitting}>
			<form onSubmit={submit} noValidate className="flex min-h-0 flex-col">
				{/* coss form particles are single-column: fields stack with
				    an 18px rhythm inside the dialog panel. */}
				<DialogPanel className="flex flex-col gap-[18px]">
					{serverError && (
						<Alert>
							{t("serverError")}: {serverError}
						</Alert>
					)}
					{fields.map((f) => (
						<FieldInput
							key={f.key}
							field={f}
							value={values[f.key]}
							invalid={errors[f.key]}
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
					))}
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
