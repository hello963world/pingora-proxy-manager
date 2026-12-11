import { IconLoader2 } from "@tabler/icons-react";
import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, ApiError, setToken } from "../api/client";
import { Alert, Button, FieldError, FieldLabel, Input } from "../components/primitives";
import { LangSwitch, ThemeSwitch } from "../components/ui";
import { useLocale } from "../context/LocaleContext";

function AuthShell({ title, children }: { title: string; children: React.ReactNode }) {
	const { t } = useLocale();
	return (
		<div className="ppm-auth">
			<div className="card ppm-auth-card">
				<div className="card-body">
					<div className="ppm-auth-head">
						<img className="ppm-auth-logo" src="/logo.svg" alt="" width="36" height="36" />
						<h2 className="ppm-auth-title">{title}</h2>
						<div className="ppm-auth-subtitle">{t("appName")}</div>
					</div>
					{children}
					<div className="ppm-auth-switches">
						<LangSwitch />
						<ThemeSwitch />
					</div>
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
				<div className="ppm-field">
					<FieldLabel required>{t("email")}</FieldLabel>
					<Input dir="ltr" type="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
				</div>
				<div className="ppm-field">
					<FieldLabel required>{t("password")}</FieldLabel>
					<Input dir="ltr" type="password" value={password} onChange={(e) => setPassword(e.target.value)} required />
				</div>
				<Button type="submit" variant="primary" className="w-full" disabled={submitting}>
					{submitting ? (
						<>
							<IconLoader2 className="ppm-spin" size={15} /> {t("loading")}
						</>
					) : (
						t("login")
					)}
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
			<p className="text-muted-foreground">{t("setupPreamble")}</p>
			<form onSubmit={submit} noValidate>
				{error && <Alert>{error}</Alert>}
				<div className="ppm-field">
					<FieldLabel required>{t("name")}</FieldLabel>
					<Input value={name} invalid={Boolean(fieldErrors.name)} onChange={(e) => setName(e.target.value)} required />
					{fieldErrors.name && <FieldError>{fieldErrors.name}</FieldError>}
				</div>
				<div className="ppm-field">
					<FieldLabel required>{t("email")}</FieldLabel>
					<Input dir="ltr" type="email" value={email} invalid={Boolean(fieldErrors.email)} onChange={(e) => setEmail(e.target.value)} required />
					{fieldErrors.email && <FieldError>{fieldErrors.email}</FieldError>}
				</div>
				<div className="ppm-field">
					<FieldLabel required>{t("password")}</FieldLabel>
					<Input dir="ltr" type="password" value={password} invalid={Boolean(fieldErrors.password)} onChange={(e) => setPassword(e.target.value)} required />
					{fieldErrors.password && <FieldError>{fieldErrors.password}</FieldError>}
				</div>
				<Button type="submit" variant="primary" className="w-full" disabled={submitting}>
					{submitting ? (
						<>
							<IconLoader2 className="ppm-spin" size={15} /> {t("loading")}
						</>
					) : (
						t("createAdmin")
					)}
				</Button>
			</form>
		</AuthShell>
	);
}
