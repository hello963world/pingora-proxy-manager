import { IconCheck, IconCopy, IconDice } from "@tabler/icons-react";
import { Fragment, lazy, Suspense, useCallback, useEffect, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { Card, CardPanel } from "@/components/ui/card";
import { Checkbox as CossCheckbox } from "@/components/ui/checkbox";
import { Field, FieldError, FieldLabel } from "@/components/ui/field";
import { Switch as CossSwitch } from "@/components/ui/switch";
import {
	api,
	ApiError,
	assetUrl,
	consumeReturnTo,
	getToken,
	resource,
	safeReturnTo,
	setToken,
	subscribeStepUp,
} from "../api/client";
import type { PanelDomain, ProxyHost } from "../api/types";
/* Decorative hero canvas: deferred so login text/form paint first. */
const AsciiCloud = lazy(() => import("../components/AsciiCloud").then((m) => ({ default: m.AsciiCloud })));
import { Alert, Button, Input } from "../components/primitives-core";
import { GitHubButton, LangSwitch, ThemeSwitch } from "../components/header-controls";
import { useLocale } from "../context/LocaleContext";
import { qrSvgDataUri } from "../lib/qr-svg";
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
				<Suspense fallback={null}>
					<AsciiCloud
						containerRef={heroRef}
						anchorRef={anchorRef}
						insideAlpha={light ? 0.5 : 0.42}
						outsideAlpha={light ? 0.09 : 0.055}
					/>
				</Suspense>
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
				<div className="flex w-full min-w-0 max-w-[400px] flex-col items-center">
					<img className="ppm-auth-logo" src={assetUrl("/logo.svg")} alt="" width="36" height="36" />
					<h1 className="ppm-auth-title mt-[12px]">{title}</h1>
					<div className="ppm-auth-subtitle mt-[3px]">{t("appName")}</div>
					<Card className="mt-[18px] w-full">
						<CardPanel className="min-w-0 p-3 min-[420px]:p-[18px]">{children}</CardPanel>
					</Card>
					<div className="mt-[18px] flex w-full flex-wrap items-center gap-[9px] [&>*]:max-md:min-h-9">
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
	const [searchParams] = useSearchParams();
	const [email, setEmail] = useState("");
	const [password, setPassword] = useState("");
	const [error, setError] = useState("");
	const [submitting, setSubmitting] = useState(false);
	/* Step 2 (TOTP): set when the login answer carries a 2FA challenge. */
	const [challenge, setChallenge] = useState<string | null>(null);
	const [code, setCode] = useState("");
	const finish = (token: string) => {
		setToken(token);
		navigate(safeReturnTo(searchParams.get("next")) ?? consumeReturnTo() ?? "/", { replace: true });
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
					<Input dir="ltr" type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} required />
				</Field>
				<Field>
					<FieldLabel>
						{t("password")}
						<RequiredMark />
					</FieldLabel>
					<Input dir="ltr" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
				</Field>
				<Button type="submit" variant="primary" className="w-full" loading={submitting} disabled={submitting}>
					{submitting ? t("loading") : t("login")}
				</Button>
			</form>
		</AuthShell>
	);
}

/* ---------- First-run setup wizard (5 steps) ---------- */

const StepUpModal = lazy(() =>
	import("../components/StepUpModal").then((m) => ({ default: m.StepUpModal })),
);

const WIZARD_KEY = "ppm_setup_wizard";
const WIZARD_SECRET_KEY = "ppm_setup_secret_path";
const proxyHostRes = resource<ProxyHost>("proxy-hosts");

interface WizardPersist {
	step: number;
	name: string;
	email: string;
	acmeEmail: string;
	panelDomain: string;
	twoFaDone: boolean;
	secretOn: boolean;
	botOn: boolean;
	whitelist: string;
	hostDomain: string;
	forwardHost: string;
	forwardPort: string;
}

const WIZARD_DEFAULTS: WizardPersist = {
	step: 1,
	name: "",
	email: "",
	acmeEmail: "",
	panelDomain: "",
	twoFaDone: false,
	secretOn: false,
	botOn: false,
	whitelist: "",
	hostDomain: "",
	forwardHost: "",
	forwardPort: "",
};

/**
 * Progress survives a refresh; password and tokens are never persisted.
 * The secret panel path lives only in sessionStorage (cleared with the
 * tab), never localStorage; a legacy localStorage copy is migrated to
 * sessionStorage once and then dropped by the persist effect.
 */
function loadWizardPersist(): WizardPersist {
	try {
		const raw = localStorage.getItem(WIZARD_KEY);
		if (!raw) return { ...WIZARD_DEFAULTS };
		const parsed = JSON.parse(raw) as Partial<WizardPersist> & { secretPath?: string };
		if (parsed.secretPath) {
			try {
				if (!sessionStorage.getItem(WIZARD_SECRET_KEY))
					sessionStorage.setItem(WIZARD_SECRET_KEY, parsed.secretPath);
			} catch {
				/* session storage unavailable */
			}
		}
		delete parsed.secretPath;
		const merged = { ...WIZARD_DEFAULTS, ...parsed };
		merged.step = Math.min(5, Math.max(1, Math.floor(merged.step) || 1));
		return merged;
	} catch {
		return { ...WIZARD_DEFAULTS };
	}
}

function randomSecretPath(): string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
	const bytes = new Uint8Array(16);
	crypto.getRandomValues(bytes);
	return [...bytes].map((b) => alphabet[b % alphabet.length]).join("");
}

/** Clipboard with a fallback for non-secure contexts (execCommand). */
async function copyText(text: string): Promise<boolean> {
	try {
		await navigator.clipboard.writeText(text);
		sfx.play("copy");
		return true;
	} catch {
		try {
			const ta = document.createElement("textarea");
			ta.value = text;
			ta.style.position = "fixed";
			ta.style.opacity = "0";
			document.body.appendChild(ta);
			ta.select();
			const ok = document.execCommand("copy");
			ta.remove();
			return ok;
		} catch {
			return false;
		}
	}
}

function CopyButton({ text, label }: { text: string; label?: string }) {
	const { t } = useLocale();
	const [copied, setCopied] = useState(false);
	useEffect(() => {
		if (!copied) return;
		const id = setTimeout(() => setCopied(false), 1800);
		return () => clearTimeout(id);
	}, [copied]);
	return (
		<Button
			type="button"
			className="shrink-0 max-md:min-h-9"
			aria-label={label ?? t("copy")}
			onClick={async () => {
				if (await copyText(text)) setCopied(true);
			}}
		>
			{copied ? <IconCheck size={16} /> : <IconCopy size={16} />}
			{copied ? t("copied") : t("copy")}
		</Button>
	);
}

/** 0–4 from length and character classes. */
function passwordScore(password: string): number {
	if (!password) return 0;
	const classes =
		Number(/[a-z]/.test(password)) +
		Number(/[A-Z]/.test(password)) +
		Number(/[0-9]/.test(password)) +
		Number(/[^a-zA-Z0-9]/.test(password));
	let score =
		Number(password.length >= 10) +
		Number(password.length >= 16) +
		Number(classes >= 2) +
		Number(classes >= 3);
	if (password.length < 10) score = Math.min(score, 1);
	return Math.max(1, Math.min(4, score));
}

function validIpOrCidr(value: string): boolean {
	const [address, prefix, ...rest] = value.trim().split("/");
	if (!address || rest.length > 0) return false;
	if (address.includes(":")) {
		if (!/^[0-9a-fA-F:.]+$/.test(address)) return false;
		return prefix === undefined || (/^\d+$/.test(prefix) && Number(prefix) <= 128);
	}
	const octets = address.split(".");
	if (octets.length !== 4 || octets.some((o) => !/^\d+$/.test(o) || Number(o) > 255)) return false;
	return prefix === undefined || (/^\d+$/.test(prefix) && Number(prefix) <= 32);
}

const DOMAIN_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function WizardProgress({ step }: { step: number }) {
	const { t, lang } = useLocale();
	const labels = [
		t("wizStepAdminShort"),
		t("wizStepDomainShort"),
		t("wizStep2faShort"),
		t("wizStepHardeningShort"),
		t("wizStepHostShort"),
	];
	const num = (n: number) => n.toLocaleString(lang === "fa" ? "fa-IR" : "en-US");
	return (
		<div className="mb-[18px]">
			<div className="flex items-center gap-[6px]" aria-hidden="true">
				{labels.map((label, i) => {
					const n = i + 1;
					const done = n < step;
					const current = n === step;
					return (
						<Fragment key={label}>
							{i > 0 && (
								<div className={`h-[3px] min-w-[9px] flex-1 rounded-full ${done || current ? "bg-primary" : "bg-border"}`} />
							)}
							<div
								className={`flex size-[27px] shrink-0 items-center justify-center rounded-full border text-[12px] font-semibold tabular-nums ${
									done
										? "border-primary bg-primary text-primary-foreground"
										: current
											? "border-primary text-primary"
											: "border-border text-muted-foreground"
								}`}
							>
								{done ? <IconCheck size={14} stroke={2} /> : num(n)}
							</div>
						</Fragment>
					);
				})}
			</div>
			<div className="mt-[6px] grid grid-cols-1 min-[420px]:grid-cols-5" aria-hidden="true">
				{labels.map((label, i) => (
					<div
						key={label}
						className={`break-words px-[3px] text-center text-[11px] leading-[1.35] ${i + 1 === step ? "" : "max-[419px]:hidden"} ${
							i + 1 === step ? "font-semibold text-foreground" : "text-muted-foreground"
						}`}
					>
						{label}
					</div>
				))}
			</div>
			<div className="mt-[9px] text-center text-[12px] text-muted-foreground">
				{t("wizStepOf").replace("{n}", num(step))}
			</div>
		</div>
	);
}

function WizardHeading({ title, desc }: { title: string; desc: string }) {
	return (
		<div className="mb-[12px]">
			<h2 className="break-words text-[15px] font-semibold leading-6">{title}</h2>
			<p className="mt-[3px] break-words text-[13px] leading-normal text-muted-foreground">{desc}</p>
		</div>
	);
}

/** Back / Skip pair: equal halves under the full-width primary action. */
function WizardSecondary({
	onBack,
	skipLabel,
	onSkip,
	skipDisabled,
	disabled,
}: {
	onBack: () => void;
	skipLabel?: string;
	onSkip?: () => void;
	skipDisabled?: boolean;
	disabled?: boolean;
}) {
	const { t } = useLocale();
	if (!skipLabel || !onSkip) {
		return (
			<Button type="button" variant="ghost" className="mt-[9px] w-full" disabled={disabled} onClick={onBack}>
				{t("wizBack")}
			</Button>
		);
	}
	return (
		<div className="mt-[9px] grid grid-cols-1 gap-[9px] min-[420px]:grid-cols-2 [&>button]:max-md:min-h-9">
			<Button type="button" variant="ghost" disabled={disabled} onClick={onBack}>
				{t("wizBack")}
			</Button>
			<Button type="button" variant="ghost" disabled={disabled || skipDisabled} onClick={onSkip}>
				{skipLabel}
			</Button>
		</div>
	);
}

function ToggleRow({
	label,
	desc,
	checked,
	onChange,
	disabled,
}: {
	label: string;
	desc: string;
	checked: boolean;
	onChange: (checked: boolean) => void;
	disabled?: boolean;
}) {
	return (
		<div className="flex items-start justify-between gap-3 sm:gap-[18px]">
			<div className="min-w-0 flex-1">
				<div className="break-words text-[13.5px] font-medium leading-5">{label}</div>
				<div className="mt-[3px] break-words text-[12px] leading-[1.5] text-muted-foreground">{desc}</div>
			</div>
			<CossSwitch
				checked={checked}
				onCheckedChange={(c) => onChange(c === true)}
				disabled={disabled}
				aria-label={label}
				className="mt-[3px] shrink-0"
			/>
		</div>
	);
}

export function SetupPage() {
	const { t } = useLocale();
	const navigate = useNavigate();
	const [initial] = useState<WizardPersist>(loadWizardPersist);
	/* Resuming past step 1 needs the session created there; without a
	   token the only honest place is step 1 (409 explains if done). */
	const [step, setStep] = useState(() => (initial.step > 1 && !getToken() ? 1 : initial.step));
	const [name, setName] = useState(initial.name);
	const [email, setEmail] = useState(initial.email);
	const [password, setPassword] = useState("");
	const [confirm, setConfirm] = useState("");
	const [setupToken, setSetupToken] = useState("");
	const [tokenRequired, setTokenRequired] = useState(false);
	const [acmeEmail, setAcmeEmail] = useState(initial.acmeEmail);
	const [panelDomain, setPanelDomain] = useState(initial.panelDomain);
	const [domainStatus, setDomainStatus] = useState<PanelDomain | null>(null);
	const [domainAppliedFor, setDomainAppliedFor] = useState("");
	const [twoFaSetup, setTwoFaSetup] = useState<{ secret: string; qr_svg: string } | null>(null);
	const [twoFaError, setTwoFaError] = useState("");
	const [twoFaCode, setTwoFaCode] = useState("");
	/* Step 3 enable needs current_password. The just-created admin's
	   password is kept in memory only (never in the persist effect
	   below) so the fresh flow need not ask again; after a refresh it
	   is gone and the step-3 field collects it into twoFaPassword.
	   Both are cleared once 2FA is enabled, skipped, or finished. */
	const [adminPassword, setAdminPassword] = useState("");
	const [twoFaPassword, setTwoFaPassword] = useState("");
	const [twoFaDone, setTwoFaDone] = useState(initial.twoFaDone);
	const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
	const [recoverySaved, setRecoverySaved] = useState(false);
	const [twoFaAlreadyEnabled, setTwoFaAlreadyEnabled] = useState(false);
	const [skipAck, setSkipAck] = useState(false);
	const [secretOn, setSecretOn] = useState(initial.secretOn);
	const [secretPath, setSecretPath] = useState(() => {
		try {
			return sessionStorage.getItem(WIZARD_SECRET_KEY) ?? "";
		} catch {
			return "";
		}
	});
	const [botOn, setBotOn] = useState(initial.botOn);
	const [whitelist, setWhitelist] = useState(initial.whitelist);
	const [checklist, setChecklist] = useState<Record<"pass" | "warn" | "fail" | "info", number> | null>(null);
	const [checklistState, setChecklistState] = useState<"idle" | "loading" | "error" | "ready">("idle");
	const [hostDomain, setHostDomain] = useState(initial.hostDomain);
	const [forwardHost, setForwardHost] = useState(initial.forwardHost);
	const [forwardPort, setForwardPort] = useState(initial.forwardPort);
	const [error, setError] = useState("");
	const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
	const [busy, setBusy] = useState(false);
	/* The step-up modal chunk loads only if a gated call actually
	   demands it; subscribeStepUp replays the open state on mount. */
	const [stepUpNeeded, setStepUpNeeded] = useState(false);
	useEffect(
		() =>
			subscribeStepUp((open) => {
				if (open) setStepUpNeeded(true);
			}),
		[],
	);
	const finishedRef = useRef(false);
	const savedAcmeRef = useRef("");
	const existingWhitelistRef = useRef<string[] | null>(null);
	const botTouchedRef = useRef(false);
	const domainFetchedRef = useRef(false);
	const twoFaRequestedRef = useRef(false);
	const hardeningFetchedRef = useRef(false);

	/* Persist progress (never the password or any token). */
	useEffect(() => {
		if (finishedRef.current) return;
		const persist: WizardPersist = {
			step,
			name,
			email,
			acmeEmail,
			panelDomain,
			twoFaDone,
			secretOn,
			botOn,
			whitelist,
			hostDomain,
			forwardHost,
			forwardPort,
		};
		try {
			localStorage.setItem(WIZARD_KEY, JSON.stringify(persist));
		} catch {
			/* storage unavailable: wizard still works in-memory */
		}
	}, [step, name, email, acmeEmail, panelDomain, twoFaDone, secretOn, botOn, whitelist, hostDomain, forwardHost, forwardPort]);

	/* Secret path: sessionStorage only, never localStorage. */
	useEffect(() => {
		try {
			if (secretPath) sessionStorage.setItem(WIZARD_SECRET_KEY, secretPath);
			else sessionStorage.removeItem(WIZARD_SECRET_KEY);
		} catch {
			/* storage unavailable: wizard still works in-memory */
		}
	}, [secretPath]);

	/* Setup-token requirement + stale-progress correction, once. */
	useEffect(() => {
		let alive = true;
		api
			.setupStatus()
			.then((s) => {
				if (!alive) return;
				setTokenRequired(Boolean(s.setup_token_required));
				if (!s.setup && initial.step > 1) setStep(1);
			})
			.catch(() => {
				/* a 403 on submit reveals the token field instead */
			});
		return () => {
			alive = false;
		};
		// eslint-disable-next-line react-hooks/exhaustive-deps
	}, []);

	const goStep = (n: number) => {
		setError("");
		setFieldErrors({});
		setStep(n);
	};

	const finish = async () => {
		if (finishedRef.current) return;
		setAdminPassword("");
		setTwoFaPassword("");
		setBusy(true);
		setError("");
		try {
			if (secretOn && secretPath) {
				/* Applied last: the panel and API move under /<secret>/,
				   so every earlier call must happen before this one. */
				await api.updateSettings({ panel_secret_path: secretPath });
				finishedRef.current = true;
				localStorage.removeItem(WIZARD_KEY);
				sessionStorage.removeItem(WIZARD_SECRET_KEY);
				location.href = `/${secretPath}/`;
				return;
			}
			finishedRef.current = true;
			localStorage.removeItem(WIZARD_KEY);
			sessionStorage.removeItem(WIZARD_SECRET_KEY);
			navigate("/", { replace: true });
		} catch (err) {
			sfx.play("error");
			setError(err instanceof ApiError ? err.message : t("serverError"));
			setBusy(false);
		}
	};

	/* ----- Step 1: admin ----- */
	const submitAdmin = async (e: React.FormEvent) => {
		e.preventDefault();
		const errs: Record<string, string> = {};
		if (!name.trim()) errs.name = t("validationRequired");
		if (!EMAIL_RE.test(email.trim())) errs.email = t("validationEmail");
		if (password.length < 10) errs.password = t("validationPassword");
		if (confirm !== password) errs.confirm = t("wizPasswordMismatch");
		if (tokenRequired && !setupToken.trim()) errs.setupToken = t("validationRequired");
		setFieldErrors(errs);
		if (Object.keys(errs).length) return;
		setBusy(true);
		setError("");
		try {
			const body: { name: string; email: string; password: string; setup_token?: string } = {
				name: name.trim(),
				email: email.trim(),
				password,
			};
			if (tokenRequired) body.setup_token = setupToken.trim();
			const out = await api.setup(body);
			if (out.token) {
				setToken(out.token);
			} else {
				const login = await api.login(email.trim(), password);
				if (!login.token) throw new ApiError(0, t("serverError"));
				setToken(login.token);
			}
			setAdminPassword(password);
			setPassword("");
			setConfirm("");
			setSetupToken("");
			if (!acmeEmail) setAcmeEmail(email.trim());
			setBusy(false);
			goStep(2);
		} catch (err) {
			sfx.play("error");
			if (err instanceof ApiError && err.status === 403 && err.message === "setup_token_required") {
				setTokenRequired(true);
				setFieldErrors({ setupToken: t("setupTokenInvalid") });
			} else if (err instanceof ApiError && err.status === 409) {
				setError(t("wizAlreadySetup"));
			} else {
				setError(err instanceof ApiError ? err.message : t("serverError"));
			}
			setBusy(false);
		}
	};

	/* ----- Step 2: domain & HTTPS ----- */
	useEffect(() => {
		if (step !== 2 || domainFetchedRef.current) return;
		domainFetchedRef.current = true;
		if (!acmeEmail && email) setAcmeEmail(email);
		api
			.getPanelDomain()
			.then((d) => {
				setDomainStatus(d);
				if (d.domain) {
					setPanelDomain(d.domain);
					setDomainAppliedFor(d.domain);
				}
			})
			.catch(() => {
				/* status row simply stays hidden */
			});
		// eslint-disable-next-line react-hooks/exhaustive-deps
	}, [step]);

	useEffect(() => {
		if (domainStatus?.status !== "pending") return;
		const id = setInterval(() => {
			api
				.getPanelDomain()
				.then(setDomainStatus)
				.catch(() => {
					/* keep polling; a transient failure is not a verdict */
				});
		}, 3000);
		return () => clearInterval(id);
	}, [domainStatus?.status]);

	const saveAcmeIfChanged = async () => {
		const value = acmeEmail.trim();
		if (value === savedAcmeRef.current) return;
		await api.updateSettings({ acme_email: value });
		savedAcmeRef.current = value;
	};

	const submitDomain = async (e: React.FormEvent) => {
		e.preventDefault();
		const errs: Record<string, string> = {};
		if (acmeEmail.trim() && !EMAIL_RE.test(acmeEmail.trim())) errs.acmeEmail = t("validationEmail");
		const domain = panelDomain.trim().toLowerCase();
		if (domain && !DOMAIN_RE.test(domain)) errs.panelDomain = t("wizDomainInvalid");
		setFieldErrors(errs);
		if (Object.keys(errs).length) return;
		setBusy(true);
		setError("");
		try {
			await saveAcmeIfChanged();
			if (domain && domain !== domainAppliedFor) {
				const status = await api.setPanelDomain(domain);
				setDomainStatus(status);
				setDomainAppliedFor(domain);
				setBusy(false);
				return; /* stay: status + polling show issuance progress */
			}
			setBusy(false);
			goStep(3);
		} catch (err) {
			sfx.play("error");
			setError(err instanceof ApiError ? err.message : t("serverError"));
			setBusy(false);
		}
	};

	const skipDomain = async () => {
		setBusy(true);
		try {
			if (!acmeEmail.trim() || EMAIL_RE.test(acmeEmail.trim())) await saveAcmeIfChanged();
		} catch {
			/* best effort: skipping must not trap the user here */
		}
		setBusy(false);
		goStep(3);
	};

	/* ----- Step 3: 2FA ----- */
	const requestTwoFa = useCallback(() => {
		if (twoFaRequestedRef.current) return;
		twoFaRequestedRef.current = true;
		setTwoFaError("");
		/* Resume after a refresh between enabling 2FA and saving the
		   recovery codes: setup would 409 (already enabled) and the
		   codes are gone, so offer regeneration with a TOTP code. */
		api
			.me()
			.then((me) => {
				if (me.totp_enabled) {
					setTwoFaAlreadyEnabled(true);
					return null;
				}
				return api.setup2fa();
			})
			.then((out) => {
				if (out) setTwoFaSetup(out);
			})
			.catch((err) => {
				twoFaRequestedRef.current = false;
				if (err instanceof ApiError && err.status === 409) setTwoFaAlreadyEnabled(true);
				else setTwoFaError(err instanceof ApiError ? err.message : t("serverError"));
			});
	}, [t]);

	useEffect(() => {
		if (step === 3 && !twoFaDone && !recoveryCodes) requestTwoFa();
	}, [step, twoFaDone, recoveryCodes, requestTwoFa]);

	const submitTwoFa = async (e: React.FormEvent) => {
		e.preventDefault();
		const currentPassword = adminPassword || twoFaPassword;
		const errs: Record<string, string> = {};
		if (!twoFaCode.trim()) errs.twoFaCode = t("validationRequired");
		if (!twoFaAlreadyEnabled && !currentPassword) errs.twoFaPassword = t("validationRequired");
		setFieldErrors(errs);
		if (Object.keys(errs).length) return;
		setBusy(true);
		setError("");
		try {
			const out = twoFaAlreadyEnabled
				? await api.regenerateRecoveryCodes(twoFaCode.trim())
				: await api.enable2fa(twoFaCode.trim(), currentPassword);
			setRecoveryCodes(out.recovery_codes);
			/* twoFaDone is only persisted once the codes are confirmed
			   saved (Next below); a refresh before that lands back here
			   and regenerates instead of silently losing the codes. */
			setTwoFaCode("");
			setAdminPassword("");
			setTwoFaPassword("");
			sfx.play("success");
		} catch (err) {
			sfx.play("error");
			if (err instanceof ApiError && err.message === "invalid_code") {
				setFieldErrors({ twoFaCode: t("invalidCode") });
			} else if (err instanceof ApiError && err.message === "current_password_incorrect") {
				/* Drop the remembered password so the field appears for
				   a manual retry instead of resubmitting the same one. */
				setAdminPassword("");
				setTwoFaPassword("");
				setFieldErrors({ twoFaPassword: t("passwordWrongCurrent") });
			} else {
				setError(err instanceof ApiError ? err.message : t("serverError"));
			}
		}
		setBusy(false);
	};

	/* ----- Step 4: hardening ----- */
	const loadChecklist = useCallback(async () => {
		setChecklistState("loading");
		try {
			const out = await api.checklistEvaluate("panel");
			setChecklist(out.summary);
			setChecklistState("ready");
		} catch {
			setChecklistState("error");
		}
	}, []);

	useEffect(() => {
		if (step !== 4 || hardeningFetchedRef.current) return;
		hardeningFetchedRef.current = true;
		void loadChecklist();
		api
			.settings()
			.then((data) => {
				existingWhitelistRef.current = Array.isArray(data.ip_whitelist)
					? data.ip_whitelist.filter((v): v is string => typeof v === "string")
					: [];
				if (!botTouchedRef.current) setBotOn(Boolean(data.bot_protection_enabled));
			})
			.catch(() => {
				existingWhitelistRef.current = [];
			});
	}, [step, loadChecklist]);

	const toggleBot = async (checked: boolean) => {
		botTouchedRef.current = true;
		setBotOn(checked);
		setError("");
		try {
			await api.updateSettings({ bot_protection_enabled: checked });
			void loadChecklist();
		} catch (err) {
			sfx.play("error");
			setBotOn(!checked);
			setError(err instanceof ApiError ? err.message : t("serverError"));
		}
	};

	const submitHardening = async (saveWhitelist: boolean) => {
		const errs: Record<string, string> = {};
		if (secretOn && !/^[A-Za-z0-9_-]{8,64}$/.test(secretPath)) errs.secretPath = t("secretPathInvalid");
		if (saveWhitelist && whitelist.trim() && !validIpOrCidr(whitelist)) errs.whitelist = t("ipWhitelistInvalid");
		setFieldErrors(errs);
		if (Object.keys(errs).length) return;
		setBusy(true);
		setError("");
		try {
			if (saveWhitelist && whitelist.trim()) {
				const merged = [...new Set([...(existingWhitelistRef.current ?? []), whitelist.trim()])];
				await api.updateSettings({ ip_whitelist: merged });
				existingWhitelistRef.current = merged;
			}
			setBusy(false);
			goStep(5);
		} catch (err) {
			sfx.play("error");
			setError(err instanceof ApiError ? err.message : t("serverError"));
			setBusy(false);
		}
	};

	/* ----- Step 5: first proxy host ----- */
	const submitHost = async (e: React.FormEvent) => {
		e.preventDefault();
		const errs: Record<string, string> = {};
		const domain = hostDomain.trim().toLowerCase();
		if (!DOMAIN_RE.test(domain)) errs.hostDomain = t("wizDomainInvalid");
		if (!forwardHost.trim()) errs.forwardHost = t("validationRequired");
		const port = Number(forwardPort);
		if (!Number.isInteger(port) || port < 1 || port > 65535) errs.forwardPort = t("validationPort");
		setFieldErrors(errs);
		if (Object.keys(errs).length) return;
		setBusy(true);
		setError("");
		try {
			await proxyHostRes.create({
				domain_names: [domain],
				forward_scheme: "http",
				forward_host: forwardHost.trim(),
				forward_port: port,
				certificate_id: null,
				ssl_forced: false,
				http2_support: false,
				hsts_enabled: false,
				hsts_subdomains: false,
				block_exploits: false,
				websocket_support: false,
				access_list_id: null,
				locations: [],
				advanced_config: "",
				enabled: true,
			});
			sfx.play("success");
			await finish();
		} catch (err) {
			sfx.play("error");
			setError(err instanceof ApiError ? err.message : t("serverError"));
			setBusy(false);
		}
	};

	const score = passwordScore(password);
	const scoreLabel = [t("pwWeak"), t("pwFair"), t("pwGood"), t("pwStrong")][Math.max(0, score - 1)];
	const scoreBar = ["bg-destructive", "bg-warning", "bg-success/60", "bg-success"][Math.max(0, score - 1)];
	const domainStatusLabel =
		domainStatus?.status === "pending"
			? t("panelDomainPending")
			: domainStatus?.status === "active"
				? t("panelDomainActive")
				: domainStatus?.status === "failed"
					? t("panelDomainFailed")
					: t("panelDomainUnset");
	const domainStatusClass =
		domainStatus?.status === "active"
			? "text-success-text"
			: domainStatus?.status === "failed"
				? "text-destructive-text"
				: domainStatus?.status === "pending"
					? "text-warning-text"
					: "text-muted-foreground";

	return (
		<AuthShell title={t("setup")}>
			{/* Settings writes after 2FA enrollment can demand an OTP
			    step-up; the modal must exist on this route too. */}
			{stepUpNeeded && (
				<Suspense fallback={null}>
					<StepUpModal />
				</Suspense>
			)}
			<WizardProgress step={step} />
			{error && <Alert>{error}</Alert>}

			{step === 1 && (
				<>
					<WizardHeading title={t("wizStepAdmin")} desc={t("wizAdminDesc")} />
					<form onSubmit={submitAdmin} noValidate className="flex flex-col gap-[12px]">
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
							<Input dir="ltr" type="email" autoComplete="email" value={email} invalid={Boolean(fieldErrors.email)} onChange={(e) => setEmail(e.target.value)} required />
							{fieldErrors.email && <FieldError match>{fieldErrors.email}</FieldError>}
						</Field>
						<Field invalid={Boolean(fieldErrors.password)}>
							<FieldLabel>
								{t("password")}
								<RequiredMark />
							</FieldLabel>
							<Input dir="ltr" type="password" autoComplete="new-password" value={password} invalid={Boolean(fieldErrors.password)} onChange={(e) => setPassword(e.target.value)} required />
							{fieldErrors.password && <FieldError match>{fieldErrors.password}</FieldError>}
						</Field>
						{password.length > 0 && (
							<div aria-live="polite">
								<div className="flex gap-[6px]" aria-hidden="true">
									{[1, 2, 3, 4].map((n) => (
										<div key={n} className={`h-[6px] flex-1 rounded-full ${n <= score ? scoreBar : "bg-border"}`} />
									))}
								</div>
								<div className="mt-[6px] flex flex-wrap items-center justify-between gap-2 text-[12px] text-muted-foreground">
									<span>{t("pwStrength")}</span>
									<span className="font-medium text-foreground">{scoreLabel}</span>
								</div>
							</div>
						)}
						<Field invalid={Boolean(fieldErrors.confirm)}>
							<FieldLabel>
								{t("wizConfirmPassword")}
								<RequiredMark />
							</FieldLabel>
							<Input dir="ltr" type="password" autoComplete="new-password" value={confirm} invalid={Boolean(fieldErrors.confirm)} onChange={(e) => setConfirm(e.target.value)} required />
							{fieldErrors.confirm && <FieldError match>{fieldErrors.confirm}</FieldError>}
						</Field>
						{tokenRequired && (
							<Field invalid={Boolean(fieldErrors.setupToken)}>
								<FieldLabel>
									{t("setupToken")}
									<RequiredMark />
								</FieldLabel>
								<Input
									dir="ltr"
									className="font-mono"
									autoComplete="off"
									value={setupToken}
									invalid={Boolean(fieldErrors.setupToken)}
									onChange={(e) => {
										setSetupToken(e.target.value);
										if (fieldErrors.setupToken) setFieldErrors((p) => ({ ...p, setupToken: "" }));
									}}
									required
								/>
								{fieldErrors.setupToken ? (
									<FieldError match>{fieldErrors.setupToken}</FieldError>
								) : (
									<p className="text-[12px] leading-[1.5] text-muted-foreground">{t("setupTokenHint")}</p>
								)}
							</Field>
						)}
						<Button type="submit" variant="primary" className="mt-[6px] w-full" loading={busy} disabled={busy}>
							{busy ? t("loading") : t("createAdmin")}
						</Button>
					</form>
				</>
			)}

			{step === 2 && (
				<>
					<WizardHeading title={t("wizStepDomain")} desc={t("wizDomainDesc")} />
					<form onSubmit={submitDomain} noValidate className="flex flex-col gap-[12px]">
						<Field invalid={Boolean(fieldErrors.acmeEmail)}>
							<FieldLabel>{t("acmeEmail")}</FieldLabel>
							<Input dir="ltr" type="email" autoComplete="email" value={acmeEmail} invalid={Boolean(fieldErrors.acmeEmail)} onChange={(e) => setAcmeEmail(e.target.value)} />
							{fieldErrors.acmeEmail && <FieldError match>{fieldErrors.acmeEmail}</FieldError>}
						</Field>
						<Field invalid={Boolean(fieldErrors.panelDomain)}>
							<FieldLabel>
								{t("panelDomain")}
								<span className="ms-1 text-[12px] font-normal text-muted-foreground">({t("wizOptional")})</span>
							</FieldLabel>
							<Input dir="ltr" placeholder="panel.example.com" value={panelDomain} invalid={Boolean(fieldErrors.panelDomain)} onChange={(e) => setPanelDomain(e.target.value)} />
							{fieldErrors.panelDomain && <FieldError match>{fieldErrors.panelDomain}</FieldError>}
						</Field>
						{domainStatus && domainStatus.status !== "unset" && (
							<div className="rounded-xl border border-border p-[12px] text-[13px]">
								<div className="flex flex-wrap items-center justify-between gap-[12px]">
									<span className="min-w-0 break-all font-medium" dir="ltr">
										{domainStatus.domain ?? panelDomain}
									</span>
									<span className={`shrink-0 font-medium ${domainStatusClass}`}>{domainStatusLabel}</span>
								</div>
								{domainStatus.status === "pending" && (
									<p className="mt-[6px] text-[12px] text-muted-foreground">{t("wizDomainApplying")}</p>
								)}
								{domainStatus.status === "failed" && domainStatus.error && (
									<p className="mt-[6px] break-all text-[12px] leading-[1.5] text-destructive-text" dir="ltr">
										{domainStatus.error}
									</p>
								)}
							</div>
						)}
						<Button type="submit" variant="primary" className="mt-[6px] w-full" loading={busy} disabled={busy}>
							{busy
								? t("loading")
								: panelDomain.trim() && panelDomain.trim().toLowerCase() !== domainAppliedFor
									? t("panelDomainSave")
									: t("wizNext")}
						</Button>
					</form>
					<WizardSecondary onBack={() => goStep(1)} skipLabel={t("wizDomainSkip")} onSkip={() => void skipDomain()} disabled={busy} />
				</>
			)}

			{step === 3 && (
				<>
					<WizardHeading title={t("setup2faTitle")} desc={t("wiz2faDesc")} />
					{recoveryCodes ? (
						<div className="flex flex-col gap-[12px]">
							<div>
								<div className="text-[13.5px] font-medium">{t("recoveryTitle")}</div>
								<p className="mt-[3px] text-[12px] leading-[1.5] text-muted-foreground">{t("recoveryDesc")}</p>
							</div>
							<div className="grid grid-cols-1 gap-[6px] min-[420px]:grid-cols-2" dir="ltr">
								{recoveryCodes.map((code) => (
									<div key={code} className="break-all rounded-lg border border-border px-[9px] py-[6px] text-center font-mono text-[13px] tabular-nums">
										{code}
									</div>
								))}
							</div>
							<div className="flex justify-center max-sm:[&>button]:w-full">
								<CopyButton text={recoveryCodes.join("\n")} />
							</div>
							<label className="flex min-h-9 cursor-pointer items-start gap-[9px] py-[6px] text-[13px] leading-normal">
								<CossCheckbox checked={recoverySaved} onCheckedChange={(c) => setRecoverySaved(c === true)} className="mt-[3px] shrink-0" />
								<span>{t("wizRecoverySaved")}</span>
							</label>
							<Button
								type="button"
								variant="primary"
								className="mt-[6px] w-full"
								disabled={!recoverySaved || busy}
								onClick={() => {
									setTwoFaDone(true);
									goStep(4);
								}}
							>
								{t("wizNext")}
							</Button>
							<WizardSecondary onBack={() => goStep(2)} disabled={busy} />
						</div>
					) : twoFaDone ? (
						<div className="flex flex-col gap-[12px]">
							<p className="flex items-center gap-[9px] text-[13.5px] font-medium text-success-text">
								<IconCheck size={18} stroke={2} className="shrink-0" />
								{t("wiz2faDone")}
							</p>
							<Button type="button" variant="primary" className="mt-[6px] w-full" disabled={busy} onClick={() => goStep(4)}>
								{t("wizNext")}
							</Button>
							<WizardSecondary onBack={() => goStep(2)} disabled={busy} />
						</div>
					) : (
						<>
							{twoFaAlreadyEnabled ? (
								<form onSubmit={submitTwoFa} noValidate className="flex flex-col gap-[12px]">
									<p className="flex items-center gap-[9px] text-[13.5px] font-medium text-success-text">
										<IconCheck size={18} stroke={2} className="shrink-0" />
										{t("wiz2faDone")}
									</p>
									<p className="text-[12px] leading-[1.5] text-muted-foreground">{t("recoveryDesc")}</p>
									<Field invalid={Boolean(fieldErrors.twoFaCode)}>
										<FieldLabel>{t("setup2faStep3")}</FieldLabel>
										<Input
											dir="ltr"
											inputMode="numeric"
											autoComplete="one-time-code"
											className="font-mono tabular-nums"
											value={twoFaCode}
											invalid={Boolean(fieldErrors.twoFaCode)}
											onChange={(e) => setTwoFaCode(e.target.value)}
										/>
										{fieldErrors.twoFaCode && <FieldError match>{fieldErrors.twoFaCode}</FieldError>}
									</Field>
									<Button type="submit" variant="primary" className="mt-[6px] w-full" loading={busy} disabled={busy}>
										{busy ? t("loading") : t("recoveryRegen")}
									</Button>
								</form>
							) : twoFaError ? (
								<div className="flex flex-col gap-[12px]">
									<Alert>
										{t("serverError")}: {twoFaError}
									</Alert>
									<Button type="button" className="w-full" onClick={requestTwoFa}>
										{t("retry")}
									</Button>
								</div>
							) : !twoFaSetup ? (
								<p className="py-[18px] text-center text-[13px] text-muted-foreground">{t("loading")}</p>
							) : (
								<form onSubmit={submitTwoFa} noValidate className="flex flex-col gap-[12px]">
									<div>
										<p className="text-[13.5px]">{t("setup2faStep1")}</p>
										<div className="mt-[9px] flex justify-center">
											<div className="size-[min(192px,100%)] shrink-0 rounded-xl bg-white p-[9px]">
												<img src={qrSvgDataUri(twoFaSetup.qr_svg)} alt="" className="block h-full w-full" />
											</div>
										</div>
									</div>
									<div>
										<p className="text-[13.5px]">{t("setup2faStep2")}</p>
										<div className="mt-[9px] flex flex-col gap-[9px] sm:flex-row sm:items-center max-sm:[&>button]:w-full">
											<Input
												readOnly
												dir="ltr"
												className="min-w-0 flex-1 font-mono tabular-nums"
												value={twoFaSetup.secret}
												onFocus={(e) => e.target.select()}
											/>
											<CopyButton text={twoFaSetup.secret} />
										</div>
									</div>
									<Field invalid={Boolean(fieldErrors.twoFaCode)}>
										<FieldLabel>{t("setup2faStep3")}</FieldLabel>
										<Input
											dir="ltr"
											inputMode="numeric"
											autoComplete="one-time-code"
											className="font-mono tabular-nums"
											value={twoFaCode}
											invalid={Boolean(fieldErrors.twoFaCode)}
											onChange={(e) => setTwoFaCode(e.target.value)}
										/>
										{fieldErrors.twoFaCode && <FieldError match>{fieldErrors.twoFaCode}</FieldError>}
									</Field>
									{!adminPassword && (
										<Field invalid={Boolean(fieldErrors.twoFaPassword)}>
											<FieldLabel>
												{t("currentPassword")}
												<RequiredMark />
											</FieldLabel>
											<Input
												dir="ltr"
												type="password"
												autoComplete="current-password"
												value={twoFaPassword}
												invalid={Boolean(fieldErrors.twoFaPassword)}
												onChange={(e) => setTwoFaPassword(e.target.value)}
												required
											/>
											{fieldErrors.twoFaPassword && <FieldError match>{fieldErrors.twoFaPassword}</FieldError>}
										</Field>
									)}
									<Button type="submit" variant="primary" className="mt-[6px] w-full" loading={busy} disabled={busy}>
										{busy ? t("loading") : t("verifyAndEnable")}
									</Button>
								</form>
							)}
							<label className="mt-[18px] flex min-h-9 cursor-pointer items-start gap-[9px] border-t border-border pt-[12px] text-[13px] leading-normal">
								<CossCheckbox checked={skipAck} onCheckedChange={(c) => setSkipAck(c === true)} className="mt-[3px] shrink-0" />
								<span>{t("wiz2faSkipAck")}</span>
							</label>
							<WizardSecondary
								onBack={() => goStep(2)}
								skipLabel={t("wizSkip")}
								onSkip={() => {
									setAdminPassword("");
									setTwoFaPassword("");
									goStep(4);
								}}
								skipDisabled={!skipAck}
								disabled={busy}
							/>
						</>
					)}
				</>
			)}

			{step === 4 && (
				<>
					<WizardHeading title={t("wizStepHardening")} desc={t("wizHardeningDesc")} />
					<div className="flex flex-col gap-[18px]">
						<div>
							<ToggleRow
								label={t("secretPath")}
								desc={t("wizSecretDeferred")}
								checked={secretOn}
								onChange={(checked) => {
									setSecretOn(checked);
									if (checked && !secretPath) setSecretPath(randomSecretPath());
								}}
								disabled={busy}
							/>
							{secretOn && (
								<div className="mt-[9px] flex flex-col gap-[9px]">
									<div className="grid grid-cols-2 gap-[9px] sm:flex sm:items-center [&>button]:max-md:min-h-9 max-sm:[&>button]:w-full">
										<Input
											dir="ltr"
											className="col-span-2 w-full min-w-0 flex-1 font-mono tabular-nums sm:w-auto"
											value={secretPath}
											invalid={Boolean(fieldErrors.secretPath)}
											onChange={(e) => setSecretPath(e.target.value.trim().replace(/^\/+|\/+$/g, ""))}
										/>
										<Button
											type="button"
											className="shrink-0"
											aria-label={t("secretPathGenerate")}
											title={t("secretPathGenerate")}
											onClick={() => setSecretPath(randomSecretPath())}
										>
											<IconDice size={16} />
										</Button>
										<CopyButton text={`${location.origin}/${secretPath}/`} label={t("copyPanelUrl")} />
									</div>
									{fieldErrors.secretPath && <p className="text-[12px] text-destructive-text">{fieldErrors.secretPath}</p>}
									<p className="break-all text-[12px] leading-[1.5] text-muted-foreground" dir="ltr">
										{location.origin}/{secretPath}/
									</p>
								</div>
							)}
						</div>
						<ToggleRow
							label={t("botProtection")}
							desc={t("botProtectionDesc")}
							checked={botOn}
							onChange={(checked) => void toggleBot(checked)}
							disabled={busy}
						/>
						<Field invalid={Boolean(fieldErrors.whitelist)}>
							<FieldLabel>
								{t("ipWhitelist")}
								<span className="ms-1 text-[12px] font-normal text-muted-foreground">({t("wizOptional")})</span>
							</FieldLabel>
							<Input
								dir="ltr"
								className="font-mono tabular-nums"
								placeholder="203.0.113.10"
								value={whitelist}
								invalid={Boolean(fieldErrors.whitelist)}
								onChange={(e) => setWhitelist(e.target.value)}
							/>
							{fieldErrors.whitelist ? (
								<FieldError match>{fieldErrors.whitelist}</FieldError>
							) : (
								<p className="text-[12px] leading-[1.5] text-muted-foreground">{t("wizWhitelistDesc")}</p>
							)}
						</Field>
						<div>
							<div className="text-[13.5px] font-medium">{t("wizChecklistTitle")}</div>
							<p className="mt-[3px] text-[12px] leading-[1.5] text-muted-foreground">{t("wizChecklistDesc")}</p>
							{checklistState === "loading" || checklistState === "idle" ? (
								<p className="mt-[9px] text-[13px] text-muted-foreground">{t("loading")}</p>
							) : checklistState === "error" || !checklist ? (
								<div className="mt-[9px] flex flex-wrap items-center justify-between gap-[12px]">
									<span className="text-[13px] text-destructive-text">{t("serverError")}</span>
									<Button type="button" size="sm" className="max-md:min-h-9" onClick={() => void loadChecklist()}>
										{t("retry")}
									</Button>
								</div>
							) : (
								<div className="mt-[9px] grid grid-cols-2 items-stretch gap-[6px] min-[420px]:grid-cols-4">
									{(
										[
											["pass", t("securityPass"), "text-success-text"],
											["warn", t("securityWarn"), "text-warning-text"],
											["fail", t("securityFail"), "text-destructive-text"],
											["info", t("securityInfo"), "text-muted-foreground"],
										] as const
									).map(([key, label, cls]) => (
										<div key={key} className="rounded-xl border border-border px-[6px] py-[9px] text-center">
											<div className={`text-[18px] font-semibold tabular-nums ${cls}`}>{checklist[key]}</div>
											<div className="mt-[3px] break-words text-[11px] leading-[1.35] text-muted-foreground">{label}</div>
										</div>
									))}
								</div>
							)}
						</div>
						<Button
							type="button"
							variant="primary"
							className="mt-[6px] w-full"
							loading={busy}
							disabled={busy}
							onClick={() => void submitHardening(true)}
						>
							{busy ? t("loading") : t("wizNext")}
						</Button>
					</div>
					<WizardSecondary
						onBack={() => goStep(3)}
						skipLabel={t("wizSkip")}
						onSkip={() => void submitHardening(false)}
						disabled={busy}
					/>
				</>
			)}

			{step === 5 && (
				<>
					<WizardHeading title={t("wizStepHost")} desc={t("wizHostDesc")} />
					<form onSubmit={submitHost} noValidate className="flex flex-col gap-[12px]">
						<Field invalid={Boolean(fieldErrors.hostDomain)}>
							<FieldLabel>{t("wizHostDomain")}</FieldLabel>
							<Input dir="ltr" placeholder="example.com" value={hostDomain} invalid={Boolean(fieldErrors.hostDomain)} onChange={(e) => setHostDomain(e.target.value)} />
							{fieldErrors.hostDomain && <FieldError match>{fieldErrors.hostDomain}</FieldError>}
						</Field>
						<div className="grid grid-cols-1 gap-[9px] min-[420px]:grid-cols-[minmax(0,1fr)_108px]">
							<Field invalid={Boolean(fieldErrors.forwardHost)}>
								<FieldLabel>{t("forwardHost")}</FieldLabel>
								<Input dir="ltr" placeholder="127.0.0.1" value={forwardHost} invalid={Boolean(fieldErrors.forwardHost)} onChange={(e) => setForwardHost(e.target.value)} />
								{fieldErrors.forwardHost && <FieldError match>{fieldErrors.forwardHost}</FieldError>}
							</Field>
							<Field invalid={Boolean(fieldErrors.forwardPort)}>
								<FieldLabel>{t("forwardPort")}</FieldLabel>
								<Input dir="ltr" type="number" min={1} max={65535} className="tabular-nums" placeholder="8080" value={forwardPort} invalid={Boolean(fieldErrors.forwardPort)} onChange={(e) => setForwardPort(e.target.value)} />
								{fieldErrors.forwardPort && <FieldError match>{fieldErrors.forwardPort}</FieldError>}
							</Field>
						</div>
						<p className="text-[12px] leading-[1.5] text-muted-foreground">{t("wizHostPrivateNote")}</p>
						<Button type="submit" variant="primary" className="mt-[6px] w-full" loading={busy} disabled={busy}>
							{busy ? t("loading") : t("wizCreateAndFinish")}
						</Button>
					</form>
					<WizardSecondary
						onBack={() => goStep(4)}
						skipLabel={t("wizFinishNoHost")}
						onSkip={() => void finish()}
						disabled={busy}
					/>
				</>
			)}
		</AuthShell>
	);
}
