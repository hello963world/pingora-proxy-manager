import { IconPlus, IconTrash } from "@tabler/icons-react";
import { useMemo, useState } from "react";
import { ApiError } from "../api/client";
import { useLocale, type Dict } from "../context/LocaleContext";
import { Alert, Button, FieldError, FieldLabel, Input, SelectField, Switch, Textarea } from "./primitives";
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
	validate?: "email" | "port" | "password";
	hideOnEdit?: boolean;
}

type Values = Record<string, unknown>;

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
		return (
			<div className="ppm-field">
				<Switch checked={Boolean(value)} onChange={onChange} label={t(field.label)} />
			</div>
		);
	}
	if (field.type === "select") {
		return (
			<div className="ppm-field">
				<FieldLabel>{t(field.label)}</FieldLabel>
				<SelectField
					value={String(value ?? "")}
					onChange={onChange}
					options={(field.options ?? []).map((o) => ({ value: String(o.value), label: o.label }))}
				/>
				{invalid && <FieldError>{invalid}</FieldError>}
			</div>
		);
	}
	if (field.type === "domains") {
		const text = Array.isArray(value) ? (value as string[]).join("\n") : "";
		return (
			<div className="ppm-field ppm-field-wide">
				<FieldLabel>{t(field.label)}</FieldLabel>
				<Textarea
					rows={3}
					dir="ltr"
					value={text}
					invalid={Boolean(invalid)}
					onChange={(e) => onChange(e.target.value.split("\n").map((s) => s.trim()).filter(Boolean))}
				/>
				<div className="ppm-help">{t("domainsHint")}</div>
				{invalid && <FieldError>{invalid}</FieldError>}
			</div>
		);
	}
	if (field.type === "textarea") {
		return (
			<div className="ppm-field ppm-field-wide">
				<FieldLabel>{t(field.label)}</FieldLabel>
				<Textarea rows={4} dir="ltr" value={String(value ?? "")} invalid={Boolean(invalid)} onChange={(e) => onChange(e.target.value)} />
				{invalid && <FieldError>{invalid}</FieldError>}
			</div>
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
			<div className="ppm-field ppm-field-wide">
				<FieldLabel>{t(field.label)}</FieldLabel>
				{rows.map((row, i) => (
					<div key={i} className="ppm-subrow">
						{cols.map((c) =>
							c.type === "select" ? (
								<SelectField
									key={c.key}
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
									dir="ltr"
									type={c.type}
									placeholder={t(c.label)}
									value={String(row[c.key] ?? "")}
									onChange={(e) => {
										const v = c.type === "number" ? Number(e.target.value) : e.target.value;
										const next = rows.map((r, j) => (j === i ? { ...r, [c.key]: v } : r));
										onChange(next);
									}}
								/>
							),
						)}
						<Button variant="ghost-danger" iconOnly aria-label={t("delete")} onClick={() => onChange(rows.filter((_, j) => j !== i))}>
							<IconTrash size={18} />
						</Button>
					</div>
				))}
				<Button variant="outline-primary" size="sm" onClick={() => onChange([...rows, blank])}>
					<IconPlus size={18} /> {t("addRow")}
				</Button>
			</div>
		);
	}
	return (
		<div className="ppm-field">
			<FieldLabel>{t(field.label)}</FieldLabel>
			<Input
				dir={field.type === "email" || field.type === "number" ? "ltr" : undefined}
				type={field.type === "number" ? "number" : field.type}
				value={value === null || value === undefined ? "" : String(value)}
				invalid={Boolean(invalid)}
				onChange={(e) => onChange(field.type === "number" ? Number(e.target.value) : e.target.value)}
			/>
			{invalid && <FieldError>{invalid}</FieldError>}
		</div>
	);
}

export function EntityForm({
	title,
	fields,
	initial,
	onClose,
	onSubmit,
}: {
	title: string;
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
			setServerError(err instanceof ApiError ? err.message : t("serverError"));
			setSubmitting(false);
		}
	};

	return (
		<Modal title={title} onClose={onClose} dirty={dirty && !submitting}>
			<form onSubmit={submit} noValidate>
				<div className="card-body ppm-form-grid">
					{serverError && (
						<div className="ppm-field-wide">
							<Alert>
								{t("serverError")}: {serverError}
							</Alert>
						</div>
					)}
					{fields.map((f) => (
						<FieldInput
							key={f.key}
							field={f}
							value={values[f.key]}
							invalid={errors[f.key]}
							onChange={(v) => setValues((p) => ({ ...p, [f.key]: v }))}
						/>
					))}
				</div>
				<div className="card-footer ppm-actions">
					<Button type="submit" variant="primary" disabled={submitting}>
						{submitting ? t("loading") : t("save")}
					</Button>
					<Button onClick={onClose} disabled={submitting}>
						{t("cancel")}
					</Button>
				</div>
			</form>
		</Modal>
	);
}
