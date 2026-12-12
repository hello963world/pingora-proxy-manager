import { useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Card, CardPanel } from "@/components/ui/card";
import { Field, FieldError, FieldLabel } from "@/components/ui/field";
import { api, ApiError, assetUrl, setToken } from "../api/client";
import { AsciiCloud } from "../components/AsciiCloud";
import { Alert, Button, Input } from "../components/primitives";
import { GitHubButton, LangSwitch, ThemeSwitch } from "../components/ui";
import { useLocale } from "../context/LocaleContext";
import { sfx } from "../lib/sfx";
import { useTheme } from "../hooks/use-theme";

/** Required asterisk inside a coss FieldLabel (primary color, as before). */
function RequiredMark() {
	return (
		<span aria-hidden="true" className="ms-1 text-primary">
			*
		</span>
	);
}

/**
 * coss auth composition: on lg screens a split — a theme-following
 * hero panel (AsciiCloud glyph-field canvas + app name) beside the
 * form column;
 * below lg a single column with a compact hero band above the card.
 * The canvas covers the hero panel; the cloud outline anchors to an
 * invisible 196x92-aspect div in the content column. The form column
 * itself is unchanged: logo, title and muted subtitle above a framed
 * card that holds the form; the language/theme controls sit below
 * the card in a single 36px row aligned to the form's start edge.
 */
function AuthShell({ title, children }: { title: string; children: React.ReactNode }) {
	const { t } = useLocale();
	/* The hero panel follows the panel theme (app.css); on the light
	   background the resting glyph alphas rise slightly so the field
	   stays legible on white — dark keeps the extracted values. */
	const light = useTheme() === "light";
	const heroRef = useRef<HTMLElement | null>(null);
	const anchorRef = useRef<HTMLDivElement | null>(null);
	return (
		<div className="ppm-auth">
			<aside ref={heroRef} className="ppm-auth-hero" aria-hidden="true">
				<AsciiCloud
					containerRef={heroRef}
					anchorRef={anchorRef}
					insideAlpha={light ? 0.5 : 0.42}
					outsideAlpha={light ? 0.09 : 0.055}
				/>
				<div className="ppm-auth-glow" />
				<div className="ppm-auth-hero-inner">
					<div ref={anchorRef} className="ppm-cloud-anchor" />
					<div className="ppm-auth-hero-text">
						<div className="ppm-auth-hero-name">{t("appName")}</div>
						<div className="ppm-auth-hero-sub">{title}</div>
					</div>
				</div>
			</aside>
			<div className="ppm-auth-main">
				<div className="flex w-full max-w-[400px] flex-col items-center">
					<img className="ppm-auth-logo" src={assetUrl("/logo.svg")} alt="" width="36" height="36" />
					<h1 className="ppm-auth-title mt-[12px]">{title}</h1>
					<div className="ppm-auth-subtitle mt-[3px]">{t("appName")}</div>
					<Card className="mt-[18px] w-full">
						<CardPanel className="p-[18px]">{children}</CardPanel>
					</Card>
					<div className="mt-[18px] flex w-full items-center gap-[9px]">
						<LangSwitch />
						<ThemeSwitch />
						<GitHubButton />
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
	const submit = async (e: React.FormEvent) => {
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
			sfx.play("error");
			setError(t("loginError"));
			setSubmitting(false);
		} catch (err) {
			sfx.play("error");
			setError(err instanceof ApiError && err.status === 0 ? t("serverError") : t("loginError"));
			setSubmitting(false);
		}
	};
	const submit2fa = async (e: React.FormEvent) => {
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
			sfx.play("error");
			const msg = err instanceof ApiError ? err.message : "";
			if (msg === "challenge_expired") {
				// Challenge is dead: restart from the credentials step.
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
				<p className="mb-3 text-[13px] leading-normal text-muted-foreground">{t("login2faDesc")}</p>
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
							className="font-mono tabular-nums"
							value={code}
							onChange={(e) => setCode(e.target.value)}
							required
						/>
					</Field>
					<Button type="submit" variant="primary" className="w-full" loading={submitting} disabled={submitting}>
						{submitting ? t("loading") : t("verify")}
					</Button>
					<Button
						type="button"
						variant="ghost"
						className="mt-[9px] w-full"
						disabled={submitting}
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
				const out = await api.login(email, password);
				if (out.token) {
					setToken(out.token);
					navigate("/", { replace: true });
				}
			}
		} catch (err) {
			sfx.play("error");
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
