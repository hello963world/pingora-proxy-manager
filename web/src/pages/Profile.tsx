import { IconCalendar, IconCheck, IconCopy, IconShield, IconShieldCheck, IconUser, IconUserCircle } from "@tabler/icons-react";
import { useCallback, useEffect, useState } from "react";
import { qrSvgDataUri } from "../lib/qr-svg";
import { sfx } from "../lib/sfx";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import { Badge as CossBadge } from "@/components/ui/badge";
import { Card, CardPanel } from "@/components/ui/card";
import { DialogFooter, DialogPanel } from "@/components/ui/dialog";
import { Field, FieldError, FieldLabel } from "@/components/ui/field";
import { Frame, FrameDescription, FrameFooter, FrameHeader, FramePanel, FrameTitle } from "@/components/ui/frame";
import { api, ApiError } from "../api/client";
import type { User } from "../api/types";
import { CfIcon } from "../components/CfIcon";
import { Alert, Button, Input } from "../components/primitives";
import { ErrorState, Modal, PageHeader, Spinner } from "../components/ui";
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
			<CardPanel className="p-[18px]">
				<div className="flex items-center gap-3 sm:gap-[18px]">
					<Avatar className="size-[54px] shrink-0">
						<AvatarFallback className="bg-[image:var(--brand-gradient)] text-[20px] font-bold text-primary-foreground">
							{(user.name ?? "—").trim().charAt(0).toUpperCase()}
						</AvatarFallback>
					</Avatar>
					<div className="flex min-w-0 flex-col gap-[3px]">
						<div className="break-words text-[17px] font-semibold leading-6">{user.name}</div>
						<div className="break-all text-[13px] leading-5 text-muted-foreground" dir="ltr">
							{user.email}
						</div>
					</div>
				</div>
				<div className="mt-[18px] flex flex-wrap items-center gap-x-[18px] gap-y-[9px] border-t pt-[18px]">
					<div className="flex flex-wrap items-center gap-2">
						<span className="flex items-center gap-1.5 text-[12px] text-muted-foreground"><IconShield size={14} stroke={1.5} className="shrink-0 text-icon" />{t("roles")}</span>
						<span className="inline-flex flex-wrap gap-1.5">
							{roles.map((role) => (
								<CossBadge key={role} variant={role === "admin" ? "default" : "secondary"}>
									{role === "admin" ? t("roleAdmin") : role === "viewer" ? t("roleViewer") : role === "user" ? t("user") : role}
								</CossBadge>
							))}
						</span>
					</div>
					{memberSince && (
						<div className="flex flex-wrap items-baseline gap-2 sm:ms-auto">
							<span className="flex items-center gap-1.5 text-[12px] text-muted-foreground"><IconCalendar size={14} stroke={1.5} className="shrink-0 text-icon" />{t("memberSince")}</span>
							<span className="text-[13px] font-medium tabular-nums">{memberSince}</span>
						</div>
					)}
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
				<FrameTitle className="flex items-center gap-2">
					<IconUser size={18} stroke={1.5} className="shrink-0 text-icon" />
					{t("personalInfo")}
				</FrameTitle>
				<FrameDescription>{t("personalInfoDesc")}</FrameDescription>
			</FrameHeader>
			<form onSubmit={submit} noValidate>
				<FramePanel className="flex min-w-0 flex-col gap-3 md:gap-[18px]">
					{serverError && (
						<Alert>
							{t("serverError")}: {serverError}
						</Alert>
					)}
					<Field invalid={Boolean(errors.name)}>
						<FieldLabel>{t("fullName")}</FieldLabel>
						<Input value={name} invalid={Boolean(errors.name)} onChange={(e) => setName(e.target.value)} />
						{errors.name && <FieldError match>{errors.name}</FieldError>}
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
						{errors.email && <FieldError match>{errors.email}</FieldError>}
					</Field>
				</FramePanel>
				<FrameFooter className="flex justify-end max-sm:[&>button]:w-full [&>button]:max-md:min-h-9">
					<Button type="submit" variant="primary" loading={submitting} disabled={submitting}>
						{submitting ? t("loading") : t("save")}
					</Button>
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
		else if (next.length < 10) errs.next = t("validationPassword");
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
				<FrameTitle className="flex items-center gap-2">
					<CfIcon name="password-lock" size={18} className="shrink-0 text-icon" />
					{t("changePassword")}
				</FrameTitle>
			</FrameHeader>
			<form onSubmit={submit} noValidate>
				<FramePanel className="flex min-w-0 flex-col gap-3 md:gap-[18px]">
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
						{errors.current && <FieldError match>{errors.current}</FieldError>}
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
						{errors.next && <FieldError match>{errors.next}</FieldError>}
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
						{errors.confirm && <FieldError match>{errors.confirm}</FieldError>}
					</Field>
				</FramePanel>
				<FrameFooter className="flex justify-end max-sm:[&>button]:w-full [&>button]:max-md:min-h-9">
					<Button type="submit" variant="primary" loading={submitting} disabled={submitting}>
						{submitting ? t("loading") : t("changePassword")}
					</Button>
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
			<DialogPanel className="flex min-w-0 flex-col gap-3 md:gap-[18px]">
				<div className="grid grid-cols-1 gap-2 min-[420px]:grid-cols-2" dir="ltr">
					{codes.map((code) => (
						<div
							key={code}
							className="break-all rounded-lg bg-muted px-3 py-[9px] text-center font-mono text-[13px] tabular-nums"
						>
							{code}
						</div>
					))}
				</div>
				<div className="flex justify-start max-sm:[&>button]:w-full" dir="ltr">
					<CopyButton text={codes.join("\n")} />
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
	const [currentPassword, setCurrentPassword] = useState("");
	const [passwordError, setPasswordError] = useState("");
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
		setCodeError(code.trim() ? "" : t("validationRequired"));
		setPasswordError(currentPassword ? "" : t("validationRequired"));
		if (!code.trim() || !currentPassword) return;
		setSubmitting(true);
		setServerError("");
		try {
			const out = await api.enable2fa(code.trim(), currentPassword);
			setCurrentPassword("");
			onEnabled(out.recovery_codes);
		} catch (err) {
			if (err instanceof ApiError && err.message === "invalid_code") setCodeError(t("invalidCode"));
			else if (err instanceof ApiError && err.message === "current_password_incorrect")
				setPasswordError(t("passwordWrongCurrent"));
			else setServerError(err instanceof ApiError ? err.message : t("serverError"));
			setSubmitting(false);
		}
	};
	return (
		<Modal title={t("setup2faTitle")} onClose={onClose}>
			<form onSubmit={submit} noValidate className="flex min-h-0 flex-col">
				<DialogPanel className="flex min-w-0 flex-col gap-3 md:gap-[18px]">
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
								<p className="text-[13.5px]">{t("setup2faStep1")}</p>
								<div className="mt-[9px] flex justify-center">
									<div className="size-[min(192px,100%)] shrink-0 rounded-xl bg-white p-[9px]">
										<img src={qrSvgDataUri(setup.qr_svg)} alt="" className="block h-full w-full" />
									</div>
								</div>
							</div>
							<div>
								<p className="text-[13.5px]">{t("setup2faStep2")}</p>
								<div className="mt-[9px] flex flex-col gap-2 sm:flex-row sm:items-center max-sm:[&>button]:w-full">
									<Input
										readOnly
										dir="ltr"
										className="min-w-0 flex-1 font-mono tabular-nums"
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
									className="font-mono tabular-nums"
									value={code}
									invalid={Boolean(codeError)}
									onChange={(e) => setCode(e.target.value)}
								/>
								{codeError && <FieldError match>{codeError}</FieldError>}
							</Field>
							<Field invalid={Boolean(passwordError)}>
								<FieldLabel>{t("currentPassword")}</FieldLabel>
								<Input
									dir="ltr"
									type="password"
									autoComplete="current-password"
									value={currentPassword}
									invalid={Boolean(passwordError)}
									onChange={(e) => setCurrentPassword(e.target.value)}
								/>
								{passwordError && <FieldError match>{passwordError}</FieldError>}
							</Field>
						</>
					)}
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
			<form onSubmit={submit} noValidate className="flex min-h-0 flex-col">
				<DialogPanel className="flex min-w-0 flex-col gap-3 md:gap-[18px]">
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
							className="font-mono tabular-nums"
							value={code}
							invalid={Boolean(codeError)}
							onChange={(e) => setCode(e.target.value)}
						/>
						{codeError && <FieldError match>{codeError}</FieldError>}
					</Field>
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
			<FrameHeader className="flex-row flex-wrap items-center justify-between gap-3">
				<div>
					<FrameTitle className="flex items-center gap-2">
						<CfIcon name="password-lock" size={18} className="shrink-0 text-icon" />
						{t("twoFactor")}
					</FrameTitle>
					<FrameDescription>{t("twoFactorDesc")}</FrameDescription>
				</div>
				<CossBadge variant={enabled ? "success" : "secondary"} className="rounded-full">
					<span aria-hidden="true" className="size-1.5 shrink-0 rounded-full bg-current" />
					{enabled ? t("twoFactorOn") : t("twoFactorOff")}
				</CossBadge>
			</FrameHeader>
			<FramePanel>
				{enabled ? (
					<div className="flex flex-col gap-2 sm:flex-row sm:flex-wrap sm:items-center [&>button]:max-md:min-h-9 max-sm:[&>button]:w-full">
						<Button onClick={() => setRegenOpen(true)}>{t("recoveryRegen")}</Button>
						<Button variant="danger" onClick={() => setDisableOpen(true)}>
							{t("disable2fa")}
						</Button>
					</div>
				) : (
					<div className="flex flex-col gap-2 sm:flex-row sm:flex-wrap sm:items-center [&>button]:max-md:min-h-9 max-sm:[&>button]:w-full">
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
			<div className="ppm-page">
				<PageHeader title={t("profile")} icon={<IconUserCircle size={20} />} />
				<div className="ppm-page-body">
					<Spinner />
				</div>
			</div>
		);
	if (state === "error" || !me)
		return (
			<div className="ppm-page">
				<PageHeader title={t("profile")} icon={<IconUserCircle size={20} />} />
				<div className="ppm-page-body">
					<ErrorState onRetry={load} />
				</div>
			</div>
		);
	return (
		<div className="ppm-page">
			<PageHeader title={t("profile")} icon={<IconUserCircle size={20} />} />
			<div className="ppm-page-body">
				<div className="grid w-full grid-cols-1 items-start gap-3 md:gap-[18px] xl:grid-cols-2">
					<div className="flex min-w-0 flex-col gap-3 md:gap-[18px]">
						<SummaryCard user={me} />
						<PersonalInfoFrame user={me} onSaved={setMe} />
					</div>
					<section className="flex min-w-0 flex-col gap-3 md:gap-[18px]">
						<div className="flex items-center gap-3">
							<span className="flex size-10 shrink-0 items-center justify-center rounded-xl bg-muted text-foreground">
								<IconShieldCheck size={20} />
							</span>
							<div className="flex min-w-0 flex-col gap-0.5">
								<h2 className="break-words text-xl font-semibold tracking-tight">{t("security")}</h2>
								<p className="break-words text-sm leading-5 text-muted-foreground">{t("securityDesc")}</p>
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
