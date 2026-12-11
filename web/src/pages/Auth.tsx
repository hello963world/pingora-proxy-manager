import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { Card, CardPanel } from "@/components/ui/card";
import { Field, FieldError, FieldLabel } from "@/components/ui/field";
import { api, ApiError, setToken } from "../api/client";
import { Alert, Button, Input } from "../components/primitives";
import { LangSwitch, ThemeSwitch } from "../components/ui";
import { useLocale } from "../context/LocaleContext";

/** Required asterisk inside a coss FieldLabel (primary color, as before). */
function RequiredMark() {
	return (
		<span aria-hidden="true" className="ms-1 text-primary">
			*
		</span>
	);
}

/**
 * coss auth composition: a centered narrow column (max-w 400px) —
 * logo, title and muted subtitle above a framed card that holds the
 * form; the language/theme segmented controls sit below the card.
 */
function AuthShell({ title, children }: { title: string; children: React.ReactNode }) {
	const { t } = useLocale();
	return (
		<div className="ppm-auth">
			<div className="flex w-full max-w-[400px] flex-col items-center">
				<img className="ppm-auth-logo" src="/logo.svg" alt="" width="36" height="36" />
				<h1 className="ppm-auth-title mt-[12px]">{title}</h1>
				<div className="ppm-auth-subtitle mt-[3px]">{t("appName")}</div>
				<Card className="mt-[18px] w-full">
					<CardPanel className="p-[18px]">{children}</CardPanel>
				</Card>
				<div className="mt-[18px] flex w-full flex-col gap-[9px]">
					<LangSwitch />
					<ThemeSwitch />
				</div>
			</div>
		</div>
	);
}

export function LoginPage() {
	const { t } = useLocale();
	const navigate = useNavigate();
	const [email, setEmail] = useState("");
	const [password, setPassword] = useState("");
	const [error, setError] = useState("");
	const [submitting, setSubmitting] = useState(false);
	const submit = async (e: React.FormEvent) => {
		e.preventDefault();
		if (!email || !password) {
			setError(t("validationRequired"));
			return;
		}
		setSubmitting(true);
		setError("");
		try {
			const { token } = await api.login(email, password);
			setToken(token);
			navigate("/", { replace: true });
		} catch (err) {
			setError(err instanceof ApiError && err.status === 0 ? t("serverError") : t("loginError"));
			setSubmitting(false);
		}
	};
	return (
		<AuthShell title={t("loginTitle")}>
			<form onSubmit={submit} noValidate>
				{error && <Alert>{error}</Alert>}
				<Field>
					<FieldLabel>
						{t("email")}
						<RequiredMark />
					</FieldLabel>
					<Input dir="ltr" type="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
				</Field>
				<Field>
					<FieldLabel>
						{t("password")}
						<RequiredMark />
					</FieldLabel>
					<Input dir="ltr" type="password" value={password} onChange={(e) => setPassword(e.target.value)} required />
				</Field>
				<Button type="submit" variant="primary" className="w-full" loading={submitting} disabled={submitting}>
					{submitting ? t("loading") : t("login")}
				</Button>
			</form>
		</AuthShell>
	);
}

export function SetupPage() {
	const { t } = useLocale();
	const navigate = useNavigate();
	const [name, setName] = useState("");
	const [email, setEmail] = useState("");
	const [password, setPassword] = useState("");
	const [error, setError] = useState("");
	const [fieldErrors, setFieldErrors] = useState<{ name?: string; email?: string; password?: string }>({});
	const [submitting, setSubmitting] = useState(false);
	const submit = async (e: React.FormEvent) => {
		e.preventDefault();
		const errs: typeof fieldErrors = {};
		if (!name) errs.name = t("validationRequired");
		if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) errs.email = t("validationEmail");
		if (password.length < 9) errs.password = t("validationPassword");
		setFieldErrors(errs);
		if (Object.keys(errs).length) return;
		setSubmitting(true);
		setError("");
		try {
			const out = await api.setup({ name, email, password });
			if (out.token) {
				setToken(out.token);
				navigate("/", { replace: true });
			} else {
				const { token } = await api.login(email, password);
				setToken(token);
				navigate("/", { replace: true });
			}
		} catch (err) {
			setError(err instanceof ApiError ? err.message : t("serverError"));
			setSubmitting(false);
		}
	};
	return (
		<AuthShell title={t("setup")}>
			<p className="mb-3 text-[13px] leading-normal text-muted-foreground">{t("setupPreamble")}</p>
			<form onSubmit={submit} noValidate>
				{error && <Alert>{error}</Alert>}
				<Field invalid={Boolean(fieldErrors.name)}>
					<FieldLabel>
						{t("name")}
						<RequiredMark />
					</FieldLabel>
					<Input value={name} invalid={Boolean(fieldErrors.name)} onChange={(e) => setName(e.target.value)} required />
					{fieldErrors.name && <FieldError match>{fieldErrors.name}</FieldError>}
				</Field>
				<Field invalid={Boolean(fieldErrors.email)}>
					<FieldLabel>
						{t("email")}
						<RequiredMark />
					</FieldLabel>
					<Input dir="ltr" type="email" value={email} invalid={Boolean(fieldErrors.email)} onChange={(e) => setEmail(e.target.value)} required />
					{fieldErrors.email && <FieldError match>{fieldErrors.email}</FieldError>}
				</Field>
				<Field invalid={Boolean(fieldErrors.password)}>
					<FieldLabel>
						{t("password")}
						<RequiredMark />
					</FieldLabel>
					<Input dir="ltr" type="password" value={password} invalid={Boolean(fieldErrors.password)} onChange={(e) => setPassword(e.target.value)} required />
					{fieldErrors.password && <FieldError match>{fieldErrors.password}</FieldError>}
				</Field>
				<Button type="submit" variant="primary" className="w-full" loading={submitting} disabled={submitting}>
					{submitting ? t("loading") : t("createAdmin")}
				</Button>
			</form>
		</AuthShell>
	);
}
