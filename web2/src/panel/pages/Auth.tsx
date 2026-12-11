import { useState, type FormEvent, type ReactNode } from "react";
import { api, ApiError, setToken } from "../api/client";
import { AsciiCloud } from "../AsciiCloud";
import { useLocale } from "../context/LocaleContext";
import { useNavigate } from "../router";
import {
	Alert,
	Button,
	Card,
	CardPanel,
	Field,
	FieldError,
	FieldLabel,
	Input,
	LangSwitch,
	RequiredMark,
	ThemeSwitch,
} from "../ui";

/**
 * Dash-login composition: at >=1024px the screen splits — a dark
 * ASCII-cloud hero panel (~55%, AsciiCloud canvas + app name + page
 * title) beside the form column; below that, a single centered
 * 400px column (logo, title, muted subtitle, compact cloud above a
 * bordered card holding the form; language + theme controls below
 * the card).
 */
function AuthShell({ title, children }: { title: string; children: ReactNode }) {
	const { t } = useLocale();
	return (
		<div className="cf-auth">
			<aside className="cf-auth-hero" aria-hidden="true">
				<AsciiCloud />
				<div className="cf-ascii-anchor" />
				<div className="cf-auth-hero-name">{t("appName")}</div>
				<div className="cf-auth-hero-sub">{title}</div>
			</aside>
			<div className="cf-auth-main">
				<div className="cf-auth-col">
					<img className="cf-auth-logo" src="/logo.svg" alt="" width={36} height={36} />
					<h1 className="cf-auth-title">{title}</h1>
					<div className="cf-auth-subtitle">{t("appName")}</div>
					<div className="cf-auth-compact">
						<AsciiCloud />
						<div className="cf-ascii-anchor cf-ascii-anchor--fill" />
					</div>
					<Card className="cf-auth-card">
						<CardPanel>{children}</CardPanel>
					</Card>
					<div className="cf-auth-below">
						<LangSwitch />
						<div style={{ display: "flex", justifyContent: "center" }}>
							<ThemeSwitch />
						</div>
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
	/* Step 2 (TOTP): set when the login answer carries a 2FA challenge. */
	const [challenge, setChallenge] = useState<string | null>(null);
	const [code, setCode] = useState("");
	const finish = (token: string) => {
		setToken(token);
		navigate("/", { replace: true });
	};
	const submit = async (e: FormEvent) => {
		e.preventDefault();
		if (!email || !password) {
			setError(t("validationRequired"));
			return;
		}
		setSubmitting(true);
		setError("");
		try {
			const res = await api.login(email, password);
			if (res.requires_2fa && res.challenge) {
				setChallenge(res.challenge);
				setCode("");
				setSubmitting(false);
				return;
			}
			if (res.token) {
				finish(res.token);
				return;
			}
			setError(t("loginError"));
			setSubmitting(false);
		} catch (err) {
			setError(err instanceof ApiError && err.status === 0 ? t("serverError") : t("loginError"));
			setSubmitting(false);
		}
	};
	const submit2fa = async (e: FormEvent) => {
		e.preventDefault();
		if (!challenge) return;
		if (!code.trim()) {
			setError(t("validationRequired"));
			return;
		}
		setSubmitting(true);
		setError("");
		try {
			const res = await api.login2fa(challenge, code.trim());
			finish(res.token);
		} catch (err) {
			const msg = err instanceof ApiError ? err.message : "";
			if (msg === "challenge_expired") {
				setChallenge(null);
				setCode("");
				setError(t("loginError"));
			} else if (msg === "invalid_code") {
				setError(t("invalidCode"));
			} else if (err instanceof ApiError && err.status === 0) {
				setError(t("serverError"));
			} else {
				setError(msg || t("invalidCode"));
			}
			setSubmitting(false);
		}
	};
	if (challenge) {
		return (
			<AuthShell title={t("login2faTitle")}>
				<p className="cf-auth-note">{t("login2faDesc")}</p>
				<form onSubmit={submit2fa} noValidate>
					{error && <Alert>{error}</Alert>}
					<Field>
						<FieldLabel>
							{t("setup2faStep3")}
							<RequiredMark />
						</FieldLabel>
						<Input
							dir="ltr"
							inputMode="numeric"
							autoComplete="one-time-code"
							className="cf-mono"
							value={code}
							onChange={(e) => setCode(e.target.value)}
							required
						/>
					</Field>
					<Button type="submit" variant="primary" className="cf-btn--block" loading={submitting} disabled={submitting}>
						{submitting ? t("loading") : t("verify")}
					</Button>
					<Button
						type="button"
						variant="ghost"
						className="cf-btn--block"
						disabled={submitting}
						style={{ marginTop: 6 }}
						onClick={() => {
							setChallenge(null);
							setCode("");
							setError("");
						}}
					>
						{t("backToLogin")}
					</Button>
				</form>
			</AuthShell>
		);
	}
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
				<Button type="submit" variant="primary" className="cf-btn--block" loading={submitting} disabled={submitting}>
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
	const submit = async (e: FormEvent) => {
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
				const res = await api.login(email, password);
				if (res.token) {
					setToken(res.token);
					navigate("/", { replace: true });
				}
			}
		} catch (err) {
			setError(err instanceof ApiError ? err.message : t("serverError"));
			setSubmitting(false);
		}
	};
	return (
		<AuthShell title={t("setup")}>
			<p className="cf-auth-note">{t("setupPreamble")}</p>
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
					<Input
						dir="ltr"
						type="email"
						value={email}
						invalid={Boolean(fieldErrors.email)}
						onChange={(e) => setEmail(e.target.value)}
						required
					/>
					{fieldErrors.email && <FieldError match>{fieldErrors.email}</FieldError>}
				</Field>
				<Field invalid={Boolean(fieldErrors.password)}>
					<FieldLabel>
						{t("password")}
						<RequiredMark />
					</FieldLabel>
					<Input
						dir="ltr"
						type="password"
						value={password}
						invalid={Boolean(fieldErrors.password)}
						onChange={(e) => setPassword(e.target.value)}
						required
					/>
					{fieldErrors.password && <FieldError match>{fieldErrors.password}</FieldError>}
				</Field>
				<Button type="submit" variant="primary" className="cf-btn--block" loading={submitting} disabled={submitting}>
					{submitting ? t("loading") : t("createAdmin")}
				</Button>
			</form>
		</AuthShell>
	);
}
