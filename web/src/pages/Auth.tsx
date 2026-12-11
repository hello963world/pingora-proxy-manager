import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { api, ApiError, setToken } from "../api/client";
import { useLocale } from "../context/LocaleContext";

function AuthShell({ title, children }: { title: string; children: React.ReactNode }) {
	const { lang, setLang } = useLocale();
	return (
		<div className="ppm-auth">
			<div className="card ppm-auth-card">
				<div className="card-body">
					<h2 className="ppm-auth-title">{title}</h2>
					{children}
					<div className="ppm-auth-lang">
						<button type="button" className={`btn btn-sm ${lang === "fa" ? "btn-primary" : ""}`} onClick={() => setLang("fa")}>
							فارسی
						</button>
						<button type="button" className={`btn btn-sm ${lang === "en" ? "btn-primary" : ""}`} onClick={() => setLang("en")}>
							English
						</button>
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
				{error && (
					<div className="alert alert-danger" role="alert">
						{error}
					</div>
				)}
				<div className="ppm-field">
					<label className="form-label">{t("email")}</label>
					<input className="form-control" dir="ltr" type="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
				</div>
				<div className="ppm-field">
					<label className="form-label">{t("password")}</label>
					<input className="form-control" dir="ltr" type="password" value={password} onChange={(e) => setPassword(e.target.value)} required />
				</div>
				<button type="submit" className="btn btn-primary w-100" disabled={submitting}>
					{submitting ? t("loading") : t("login")}
				</button>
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
	const [submitting, setSubmitting] = useState(false);
	const submit = async (e: React.FormEvent) => {
		e.preventDefault();
		if (!name || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
			setError(t("validationEmail"));
			return;
		}
		if (password.length < 9) {
			setError(t("validationPassword"));
			return;
		}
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
			<p className="text-secondary">{t("setupPreamble")}</p>
			<form onSubmit={submit} noValidate>
				{error && (
					<div className="alert alert-danger" role="alert">
						{error}
					</div>
				)}
				<div className="ppm-field">
					<label className="form-label">{t("name")}</label>
					<input className="form-control" value={name} onChange={(e) => setName(e.target.value)} required />
				</div>
				<div className="ppm-field">
					<label className="form-label">{t("email")}</label>
					<input className="form-control" dir="ltr" type="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
				</div>
				<div className="ppm-field">
					<label className="form-label">{t("password")}</label>
					<input className="form-control" dir="ltr" type="password" value={password} onChange={(e) => setPassword(e.target.value)} required />
				</div>
				<button type="submit" className="btn btn-primary w-100" disabled={submitting}>
					{submitting ? t("loading") : t("createAdmin")}
				</button>
			</form>
		</AuthShell>
	);
}
