import { IconCheck, IconCopy, IconShieldCheck, IconUserCircle } from "@tabler/icons-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { api, ApiError } from "../api/client";
import type { User } from "../api/types";
import {
	Alert,
	Avatar,
	AvatarFallback,
	Button,
	Card,
	CardPanel,
	DialogFooter,
	DialogPanel,
	ErrorState,
	Field,
	FieldError,
	FieldLabel,
	Frame,
	FrameDescription,
	FrameFooter,
	FrameHeader,
	FramePanel,
	FrameTitle,
	Input,
	Modal,
	PageHeader,
	Pill,
	Spinner,
} from "../ui";
import { localeMeta, useLocale } from "../context/LocaleContext";
import { useToast } from "../context/ToastContext";

/** Tell the app shell to refetch /api/auth/me (sidebar user card). */
function notifyMeChanged() {
	window.dispatchEvent(new Event("ppm:me-changed"));
}

/** Clipboard with a fallback for non-secure contexts (execCommand). */
async function copyText(text: string): Promise<boolean> {
	try {
		await navigator.clipboard.writeText(text);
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
			style={{ flexShrink: 0 }}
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

/* ---------- Summary card ---------- */

function SummaryCard({ user }: { user: User }) {
	const { t, lang } = useLocale();
	const memberSince =
		user.created_at && user.created_at > 0
			? new Intl.DateTimeFormat(localeMeta(lang)?.intl ?? "en-US", { dateStyle: "medium" }).format(
					new Date(user.created_at * 1000),
				)
			: null;
	const roles = Array.isArray(user.roles) ? user.roles : [];
	return (
		<Card>
			<CardPanel>
				<div style={{ padding: 18 }}>
					<div style={{ display: "flex", alignItems: "center", gap: 18 }}>
						<Avatar style={{ width: 54, height: 54, flexShrink: 0 }}>
							<AvatarFallback
								style={{
									background: "linear-gradient(135deg, #ff5e1f, #ff7038)",
									color: "#fff",
									fontSize: 20,
									fontWeight: 700,
								}}
							>
								{(user.name ?? "—").trim().charAt(0).toUpperCase()}
							</AvatarFallback>
						</Avatar>
						<div style={{ minWidth: 0, display: "flex", flexDirection: "column", gap: 3 }}>
							<div style={{ fontSize: 17, fontWeight: 600, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{user.name}</div>
							<div className="cf-muted" style={{ fontSize: 13, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} dir="ltr">
								{user.email}
							</div>
						</div>
					</div>
					<div
						style={{
							marginTop: 18,
							paddingTop: 18,
							borderTop: "1px solid rgba(127,127,127,0.25)",
							display: "flex",
							flexWrap: "wrap",
							alignItems: "center",
							columnGap: 18,
							rowGap: 9,
						}}
					>
						<div style={{ display: "flex", alignItems: "center", gap: 8 }}>
							<span className="cf-muted" style={{ fontSize: 12 }}>{t("roles")}</span>
							<span style={{ display: "inline-flex", flexWrap: "wrap", gap: 6 }}>
								{roles.map((role) => (
									<Pill key={role} tone={role === "admin" ? "primary" : "muted"}>
										{role === "admin" ? t("roleAdmin") : role === "viewer" ? t("roleViewer") : role === "user" ? t("user") : role}
									</Pill>
								))}
							</span>
						</div>
						{memberSince && (
							<div style={{ marginInlineStart: "auto", display: "flex", alignItems: "baseline", gap: 8 }}>
								<span className="cf-muted" style={{ fontSize: 12 }}>{t("memberSince")}</span>
								<span style={{ fontSize: 13, fontWeight: 500, fontVariantNumeric: "tabular-nums" }}>{memberSince}</span>
							</div>
						)}
					</div>
				</div>
			</CardPanel>
		</Card>
	);
}

/* ---------- Personal information ---------- */

function PersonalInfoFrame({ user, onSaved }: { user: User; onSaved: (u: User) => void }) {
	const { t } = useLocale();
	const toast = useToast();
	const [name, setName] = useState(user.name ?? "");
	const [email, setEmail] = useState(user.email ?? "");
	const [errors, setErrors] = useState<{ name?: string; email?: string }>({});
	const [serverError, setServerError] = useState("");
	const [submitting, setSubmitting] = useState(false);
	const submit = async (e: React.FormEvent) => {
		e.preventDefault();
		const errs: typeof errors = {};
		if (!name.trim()) errs.name = t("validationRequired");
		if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) errs.email = t("validationEmail");
		setErrors(errs);
		if (Object.keys(errs).length) return;
		setSubmitting(true);
		setServerError("");
		try {
			const updated = await api.updateProfile({ name: name.trim(), email: email.trim() });
			onSaved(updated);
			notifyMeChanged();
			toast.push("success", t("profileSaved"));
		} catch (err) {
			setServerError(err instanceof ApiError ? err.message : t("serverError"));
		}
		setSubmitting(false);
	};
	return (
		<Frame>
			<FrameHeader>
				<FrameTitle>{t("personalInfo")}</FrameTitle>
				<FrameDescription>{t("personalInfoDesc")}</FrameDescription>
			</FrameHeader>
			<form onSubmit={submit} noValidate>
				<FramePanel>
					<div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
						{serverError && (
							<Alert>
								{t("serverError")}: {serverError}
							</Alert>
						)}
						<Field invalid={Boolean(errors.name)}>
							<FieldLabel>{t("fullName")}</FieldLabel>
							<Input value={name} invalid={Boolean(errors.name)} onChange={(e) => setName(e.target.value)} />
							{errors.name && <FieldError>{errors.name}</FieldError>}
						</Field>
						<Field invalid={Boolean(errors.email)}>
							<FieldLabel>{t("email")}</FieldLabel>
							<Input
								dir="ltr"
								type="email"
								value={email}
								invalid={Boolean(errors.email)}
								onChange={(e) => setEmail(e.target.value)}
							/>
							{errors.email && <FieldError>{errors.email}</FieldError>}
						</Field>
					</div>
				</FramePanel>
				<FrameFooter>
					<div style={{ display: "flex", justifyContent: "flex-end" }}>
						<Button type="submit" variant="primary" loading={submitting} disabled={submitting}>
							{submitting ? t("loading") : t("save")}
						</Button>
					</div>
				</FrameFooter>
			</form>
		</Frame>
	);
}

/* ---------- Change password ---------- */

function ChangePasswordFrame() {
	const { t } = useLocale();
	const toast = useToast();
	const [current, setCurrent] = useState("");
	const [next, setNext] = useState("");
	const [confirm, setConfirm] = useState("");
	const [errors, setErrors] = useState<{ current?: string; next?: string; confirm?: string }>({});
	const [serverError, setServerError] = useState("");
	const [submitting, setSubmitting] = useState(false);
	const submit = async (e: React.FormEvent) => {
		e.preventDefault();
		const errs: typeof errors = {};
		if (!current) errs.current = t("validationRequired");
		if (!next) errs.next = t("validationRequired");
		else if (next.length < 9) errs.next = t("validationPassword");
		if (!confirm) errs.confirm = t("validationRequired");
		else if (confirm !== next) errs.confirm = t("passwordMismatch");
		setErrors(errs);
		if (Object.keys(errs).length) return;
		setSubmitting(true);
		setServerError("");
		try {
			await api.changePassword(current, next);
			setCurrent("");
			setNext("");
			setConfirm("");
			toast.push("success", t("passwordChanged"));
		} catch (err) {
			if (err instanceof ApiError && err.message === "current_password_incorrect") {
				setErrors({ current: t("passwordWrongCurrent") });
			} else {
				setServerError(err instanceof ApiError ? err.message : t("serverError"));
			}
		}
		setSubmitting(false);
	};
	return (
		<Frame>
			<FrameHeader>
				<FrameTitle>{t("changePassword")}</FrameTitle>
			</FrameHeader>
			<form onSubmit={submit} noValidate>
				<FramePanel>
					<div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
						{serverError && (
							<Alert>
								{t("serverError")}: {serverError}
							</Alert>
						)}
						<Field invalid={Boolean(errors.current)}>
							<FieldLabel>{t("currentPassword")}</FieldLabel>
							<Input
								dir="ltr"
								type="password"
								autoComplete="current-password"
								value={current}
								invalid={Boolean(errors.current)}
								onChange={(e) => setCurrent(e.target.value)}
							/>
							{errors.current && <FieldError>{errors.current}</FieldError>}
						</Field>
						<Field invalid={Boolean(errors.next)}>
							<FieldLabel>{t("newPasswordPlain")}</FieldLabel>
							<Input
								dir="ltr"
								type="password"
								autoComplete="new-password"
								value={next}
								invalid={Boolean(errors.next)}
								onChange={(e) => setNext(e.target.value)}
							/>
							{errors.next && <FieldError>{errors.next}</FieldError>}
						</Field>
						<Field invalid={Boolean(errors.confirm)}>
							<FieldLabel>{t("confirmPassword")}</FieldLabel>
							<Input
								dir="ltr"
								type="password"
								autoComplete="new-password"
								value={confirm}
								invalid={Boolean(errors.confirm)}
								onChange={(e) => setConfirm(e.target.value)}
							/>
							{errors.confirm && <FieldError>{errors.confirm}</FieldError>}
						</Field>
					</div>
				</FramePanel>
				<FrameFooter>
					<div style={{ display: "flex", justifyContent: "flex-end" }}>
						<Button type="submit" variant="primary" loading={submitting} disabled={submitting}>
							{submitting ? t("loading") : t("changePassword")}
						</Button>
					</div>
				</FrameFooter>
			</form>
		</Frame>
	);
}

/* ---------- 2FA dialogs ---------- */

function RecoveryCodesDialog({ codes, onClose }: { codes: string[]; onClose: () => void }) {
	const { t } = useLocale();
	return (
		<Modal title={t("recoveryTitle")} description={t("recoveryDesc")} onClose={onClose}>
			<DialogPanel>
				<div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
					<div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }} dir="ltr">
						{codes.map((code) => (
							<div
								key={code}
								style={{
									borderRadius: 8,
									background: "rgba(127,127,127,0.12)",
									padding: "9px 12px",
									textAlign: "center",
									fontFamily: "var(--cf-font-mono, ui-monospace, monospace)",
									fontSize: 13,
									fontVariantNumeric: "tabular-nums",
								}}
							>
								{code}
							</div>
						))}
					</div>
					<div style={{ display: "flex", justifyContent: "flex-start" }} dir="ltr">
						<CopyButton text={codes.join("\n")} />
					</div>
				</div>
			</DialogPanel>
			<DialogFooter>
				<Button variant="primary" onClick={onClose}>
					{t("confirm")}
				</Button>
			</DialogFooter>
		</Modal>
	);
}

/** QR box: the backend returns an SVG string; size it to fill the box. */
function QrBox({ svg }: { svg: string }) {
	const ref = useRef<HTMLDivElement>(null);
	useEffect(() => {
		const el = ref.current?.querySelector("svg");
		if (el) {
			el.style.display = "block";
			el.style.width = "100%";
			el.style.height = "100%";
		}
	}, [svg]);
	return (
		<div
			ref={ref}
			style={{
				width: 192,
				height: 192,
				flexShrink: 0,
				borderRadius: 12,
				background: "#fff",
				padding: 9,
				boxSizing: "border-box",
			}}
			dangerouslySetInnerHTML={{ __html: svg }}
		/>
	);
}

function Setup2faDialog({
	onClose,
	onEnabled,
}: {
	onClose: () => void;
	onEnabled: (codes: string[]) => void;
}) {
	const { t } = useLocale();
	const [setup, setSetup] = useState<{ secret: string; qr_svg: string } | null>(null);
	const [loadError, setLoadError] = useState("");
	const [code, setCode] = useState("");
	const [codeError, setCodeError] = useState("");
	const [serverError, setServerError] = useState("");
	const [submitting, setSubmitting] = useState(false);
	useEffect(() => {
		let alive = true;
		api
			.setup2fa()
			.then((out) => {
				if (alive) setSetup(out);
			})
			.catch((err) => {
				if (alive) setLoadError(err instanceof ApiError ? err.message : t("serverError"));
			});
		return () => {
			alive = false;
		};
	}, [t]);
	const submit = async (e: React.FormEvent) => {
		e.preventDefault();
		if (!code.trim()) {
			setCodeError(t("validationRequired"));
			return;
		}
		setSubmitting(true);
		setCodeError("");
		setServerError("");
		try {
			const out = await api.enable2fa(code.trim());
			onEnabled(out.recovery_codes);
		} catch (err) {
			if (err instanceof ApiError && err.message === "invalid_code") setCodeError(t("invalidCode"));
			else setServerError(err instanceof ApiError ? err.message : t("serverError"));
			setSubmitting(false);
		}
	};
	return (
		<Modal title={t("setup2faTitle")} onClose={onClose}>
			<form onSubmit={submit} noValidate style={{ display: "flex", flexDirection: "column", minHeight: 0 }}>
				<DialogPanel>
					<div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
						{loadError ? (
							<Alert>
								{t("serverError")}: {loadError}
							</Alert>
						) : !setup ? (
							<Spinner />
						) : (
							<>
								{serverError && (
									<Alert>
										{t("serverError")}: {serverError}
									</Alert>
								)}
								<div>
									<p style={{ fontSize: 13.5, margin: 0 }}>{t("setup2faStep1")}</p>
									<div style={{ marginTop: 9, display: "flex", justifyContent: "center" }}>
										<QrBox svg={setup.qr_svg} />
									</div>
								</div>
								<div>
									<p style={{ fontSize: 13.5, margin: 0 }}>{t("setup2faStep2")}</p>
									<div style={{ marginTop: 9, display: "flex", alignItems: "center", gap: 8 }}>
										<Input
											readOnly
											dir="ltr"
											style={{ minWidth: 0, flex: 1, fontFamily: "var(--cf-font-mono, ui-monospace, monospace)", fontVariantNumeric: "tabular-nums" }}
											value={setup.secret}
											onFocus={(e) => e.target.select()}
										/>
										<CopyButton text={setup.secret} />
									</div>
								</div>
								<Field invalid={Boolean(codeError)}>
									<FieldLabel>{t("setup2faStep3")}</FieldLabel>
									<Input
										dir="ltr"
										inputMode="numeric"
										autoComplete="one-time-code"
										style={{ fontFamily: "var(--cf-font-mono, ui-monospace, monospace)", fontVariantNumeric: "tabular-nums" }}
										value={code}
										invalid={Boolean(codeError)}
										onChange={(e) => setCode(e.target.value)}
									/>
									{codeError && <FieldError>{codeError}</FieldError>}
								</Field>
							</>
						)}
					</div>
				</DialogPanel>
				<DialogFooter>
					<Button onClick={onClose} disabled={submitting}>
						{t("cancel")}
					</Button>
					<Button type="submit" variant="primary" loading={submitting} disabled={submitting || !setup}>
						{submitting ? t("loading") : t("verifyAndEnable")}
					</Button>
				</DialogFooter>
			</form>
		</Modal>
	);
}

/** One-code prompt used for both disabling 2FA and regenerating codes. */
function CodePromptDialog({
	title,
	description,
	submitLabel,
	danger,
	onClose,
	onSubmit,
}: {
	title: string;
	description?: string;
	submitLabel: string;
	danger?: boolean;
	onClose: () => void;
	onSubmit: (code: string) => Promise<void>;
}) {
	const { t } = useLocale();
	const [code, setCode] = useState("");
	const [codeError, setCodeError] = useState("");
	const [serverError, setServerError] = useState("");
	const [submitting, setSubmitting] = useState(false);
	const submit = async (e: React.FormEvent) => {
		e.preventDefault();
		if (!code.trim()) {
			setCodeError(t("validationRequired"));
			return;
		}
		setSubmitting(true);
		setCodeError("");
		setServerError("");
		try {
			await onSubmit(code.trim());
		} catch (err) {
			if (err instanceof ApiError && err.message === "invalid_code") setCodeError(t("invalidCode"));
			else setServerError(err instanceof ApiError ? err.message : t("serverError"));
			setSubmitting(false);
		}
	};
	return (
		<Modal title={title} description={description} onClose={onClose}>
			<form onSubmit={submit} noValidate style={{ display: "flex", flexDirection: "column", minHeight: 0 }}>
				<DialogPanel>
					<div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
						{serverError && (
							<Alert>
								{t("serverError")}: {serverError}
							</Alert>
						)}
						<Field invalid={Boolean(codeError)}>
							<FieldLabel>{t("setup2faStep3")}</FieldLabel>
							<Input
								dir="ltr"
								inputMode="numeric"
								autoComplete="one-time-code"
								style={{ fontFamily: "var(--cf-font-mono, ui-monospace, monospace)", fontVariantNumeric: "tabular-nums" }}
								value={code}
								invalid={Boolean(codeError)}
								onChange={(e) => setCode(e.target.value)}
							/>
							{codeError && <FieldError>{codeError}</FieldError>}
						</Field>
					</div>
				</DialogPanel>
				<DialogFooter>
					<Button onClick={onClose} disabled={submitting}>
						{t("cancel")}
					</Button>
					<Button
						type="submit"
						variant={danger ? "danger" : "primary"}
						loading={submitting}
						disabled={submitting}
					>
						{submitting ? t("loading") : submitLabel}
					</Button>
				</DialogFooter>
			</form>
		</Modal>
	);
}

/* ---------- Two-factor card ---------- */

function TwoFactorFrame({ enabled, onChanged }: { enabled: boolean; onChanged: () => void }) {
	const { t } = useLocale();
	const [setupOpen, setSetupOpen] = useState(false);
	const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
	const [disableOpen, setDisableOpen] = useState(false);
	const [regenOpen, setRegenOpen] = useState(false);
	return (
		<Frame>
			<FrameHeader>
				<div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
					<div>
						<FrameTitle>{t("twoFactor")}</FrameTitle>
						<FrameDescription>{t("twoFactorDesc")}</FrameDescription>
					</div>
					<Pill tone={enabled ? "success" : "muted"}>
						<span
							aria-hidden="true"
							style={{
								display: "inline-block",
								width: 6,
								height: 6,
								borderRadius: "50%",
								background: "currentColor",
								marginInlineEnd: 6,
								verticalAlign: "middle",
							}}
						/>
						{enabled ? t("twoFactorOn") : t("twoFactorOff")}
					</Pill>
				</div>
			</FrameHeader>
			<FramePanel>
				{enabled ? (
					<div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
						<Button onClick={() => setRegenOpen(true)}>{t("recoveryRegen")}</Button>
						<Button variant="danger" onClick={() => setDisableOpen(true)}>
							{t("disable2fa")}
						</Button>
					</div>
				) : (
					<div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
						<Button variant="primary" onClick={() => setSetupOpen(true)}>
							{t("enable2fa")}
						</Button>
					</div>
				)}
			</FramePanel>
			{setupOpen && (
				<Setup2faDialog
					onClose={() => setSetupOpen(false)}
					onEnabled={(codes) => {
						setSetupOpen(false);
						setRecoveryCodes(codes);
					}}
				/>
			)}
			{recoveryCodes && (
				<RecoveryCodesDialog
					codes={recoveryCodes}
					onClose={() => {
						setRecoveryCodes(null);
						onChanged();
					}}
				/>
			)}
			{disableOpen && (
				<CodePromptDialog
					title={t("disable2faTitle")}
					description={t("disable2faDesc")}
					submitLabel={t("disable2fa")}
					danger
					onClose={() => setDisableOpen(false)}
					onSubmit={async (code) => {
						await api.disable2fa(code);
						setDisableOpen(false);
						onChanged();
					}}
				/>
			)}
			{regenOpen && (
				<CodePromptDialog
					title={t("recoveryRegen")}
					submitLabel={t("confirm")}
					onClose={() => setRegenOpen(false)}
					onSubmit={async (code) => {
						const out = await api.regenerateRecoveryCodes(code);
						setRegenOpen(false);
						setRecoveryCodes(out.recovery_codes);
					}}
				/>
			)}
		</Frame>
	);
}

/* ---------- Page ---------- */

export function ProfilePage() {
	const { t } = useLocale();
	const [me, setMe] = useState<User | null>(null);
	const [state, setState] = useState<"loading" | "error" | "ready">("loading");
	const load = useCallback(async () => {
		try {
			setMe(await api.me());
			setState("ready");
		} catch {
			setState("error");
		}
	}, []);
	useEffect(() => {
		load();
	}, [load]);
	if (state === "loading")
		return (
			<div className="cf-page">
				<PageHeader title={t("profile")} icon={<IconUserCircle size={20} />} />
				<div className="cf-page-body">
					<Spinner />
				</div>
			</div>
		);
	if (state === "error" || !me)
		return (
			<div className="cf-page">
				<PageHeader title={t("profile")} icon={<IconUserCircle size={20} />} />
				<div className="cf-page-body">
					<ErrorState onRetry={load} />
				</div>
			</div>
		);
	return (
		<div className="cf-page">
			<PageHeader title={t("profile")} icon={<IconUserCircle size={20} />} />
			<div className="cf-page-body">
				<div style={{ margin: "0 auto", width: "100%", maxWidth: 768, display: "flex", flexDirection: "column", gap: 36 }}>
					<div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
						<SummaryCard user={me} />
						<PersonalInfoFrame user={me} onSaved={setMe} />
					</div>
					<section style={{ display: "flex", flexDirection: "column", gap: 18 }}>
						<div style={{ display: "flex", alignItems: "center", gap: 12 }}>
							<span
								style={{
									display: "flex",
									width: 40,
									height: 40,
									flexShrink: 0,
									alignItems: "center",
									justifyContent: "center",
									borderRadius: 12,
									background: "rgba(127,127,127,0.12)",
								}}
							>
								<IconShieldCheck size={20} />
							</span>
							<div style={{ minWidth: 0, display: "flex", flexDirection: "column", gap: 2 }}>
								<h2 style={{ fontSize: 20, fontWeight: 600, letterSpacing: "-0.01em", margin: 0 }}>{t("security")}</h2>
								<p className="cf-muted" style={{ fontSize: 14, margin: 0 }}>{t("securityDesc")}</p>
							</div>
						</div>
						<ChangePasswordFrame />
						<TwoFactorFrame
							enabled={Boolean(me.totp_enabled)}
							onChanged={() => {
								load();
								notifyMeChanged();
							}}
						/>
					</section>
				</div>
			</div>
		</div>
	);
}
