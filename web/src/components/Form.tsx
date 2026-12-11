import { IconPlus, IconTrash } from "@tabler/icons-react";
import { useMemo, useState } from "react";
import { ApiError } from "../api/client";
import { useLocale, type Dict } from "../context/LocaleContext";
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
	const cls = `form-control${invalid ? " is-invalid" : ""}`;
	if (field.type === "checkbox") {
		return (
			<label className="form-check form-switch ppm-field">
				<input
					type="checkbox"
					className="form-check-input"
					checked={Boolean(value)}
					onChange={(e) => onChange(e.target.checked)}
				/>
				<span className="form-check-label">{t(field.label)}</span>
			</label>
		);
	}
	if (field.type === "select") {
		return (
			<div className="ppm-field">
				<label className="form-label">{t(field.label)}</label>
				<select className="form-select" value={String(value ?? "")} onChange={(e) => onChange(e.target.value)}>
					{field.options?.map((o) => (
						<option key={String(o.value)} value={String(o.value)}>
							{o.label}
						</option>
					))}
				</select>
				{invalid && <div className="invalid-feedback d-block">{invalid}</div>}
			</div>
		);
	}
	if (field.type === "domains") {
		const text = Array.isArray(value) ? (value as string[]).join("\n") : "";
		return (
			<div className="ppm-field">
				<label className="form-label">{t(field.label)}</label>
				<textarea
					className={cls}
					rows={3}
					dir="ltr"
					value={text}
					placeholder={t("domainsHint")}
					onChange={(e) => onChange(e.target.value.split("\n").map((s) => s.trim()).filter(Boolean))}
				/>
				{invalid && <div className="invalid-feedback d-block">{invalid}</div>}
			</div>
		);
	}
	if (field.type === "textarea") {
		return (
			<div className="ppm-field">
				<label className="form-label">{t(field.label)}</label>
				<textarea className={cls} rows={4} dir="ltr" value={String(value ?? "")} onChange={(e) => onChange(e.target.value)} />
				{invalid && <div className="invalid-feedback d-block">{invalid}</div>}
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
			<div className="ppm-field">
				<label className="form-label">{t(field.label)}</label>
				{rows.map((row, i) => (
					<div key={i} className="ppm-subrow">
						{cols.map((c) =>
							c.type === "select" ? (
								<select
									key={c.key}
									className="form-select"
									value={String(row[c.key] ?? "")}
									onChange={(e) => {
										const next = rows.map((r, j) => (j === i ? { ...r, [c.key]: e.target.value } : r));
										onChange(next);
									}}
								>
									{c.options?.map((o) => (
										<option key={o} value={o}>
											{o}
										</option>
									))}
								</select>
							) : (
								<input
									key={c.key}
									className="form-control"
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
						<button
							type="button"
							className="btn btn-ghost-danger btn-icon"
							aria-label={t("delete")}
							onClick={() => onChange(rows.filter((_, j) => j !== i))}
						>
							<IconTrash size={18} />
						</button>
					</div>
				))}
				<button type="button" className="btn btn-outline-primary btn-sm" onClick={() => onChange([...rows, blank])}>
					<IconPlus size={18} /> {t("addRow")}
				</button>
			</div>
		);
	}
	return (
		<div className="ppm-field">
			<label className="form-label">{t(field.label)}</label>
			<input
				className={cls}
				dir={field.type === "email" || field.type === "number" ? "ltr" : undefined}
				type={field.type === "number" ? "number" : field.type}
				value={value === null || value === undefined ? "" : String(value)}
				onChange={(e) => onChange(field.type === "number" ? Number(e.target.value) : e.target.value)}
			/>
			{invalid && <div className="invalid-feedback d-block">{invalid}</div>}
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
						<div className="alert alert-danger" role="alert">
							{t("serverError")}: {serverError}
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
					<button type="submit" className="btn btn-primary" disabled={submitting}>
						{submitting ? t("loading") : t("save")}
					</button>
					<button type="button" className="btn" onClick={onClose} disabled={submitting}>
						{t("cancel")}
					</button>
				</div>
			</form>
		</Modal>
	);
}
