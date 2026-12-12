import { IconKey, IconShieldLock } from "@tabler/icons-react";
import {
	useCallback,
	useEffect,
	useRef,
	useState,
	type ClipboardEvent,
	type KeyboardEvent,
} from "react";
import { ApiError, api, resolveStepUp, subscribeStepUp } from "../api/client";
import { useLocale } from "../context/LocaleContext";
import { Button, FieldError, ModalDialog } from "./primitives";

const CODE_LENGTH = 6;

/**
 * Global OTP step-up modal. The API client opens it when a sensitive
 * call answers 403 step_up_required and queues every concurrent call
 * behind this one prompt. Verifying resolves the queue so each
 * original request retries once; cancelling rejects the queue with
 * the original 403. The code itself is posted only to
 * POST /api/auth/step-up and is never stored.
 */
export function StepUpModal() {
	const { t } = useLocale();
	const [open, setOpen] = useState(false);
	const [digits, setDigits] = useState<string[]>(() => Array(CODE_LENGTH).fill(""));
	const [error, setError] = useState("");
	const [busy, setBusy] = useState(false);
	const inputsRef = useRef<Array<HTMLInputElement | null>>([]);
	const settledRef = useRef(false);

	useEffect(
		() =>
			subscribeStepUp((nextOpen) => {
				setOpen(nextOpen);
				if (nextOpen) {
					settledRef.current = false;
					setDigits(Array(CODE_LENGTH).fill(""));
					setError("");
					setBusy(false);
					requestAnimationFrame(() => inputsRef.current[0]?.focus());
				}
			}),
		[],
	);

	const cancel = useCallback(() => {
		if (settledRef.current || busy) return;
		settledRef.current = true;
		resolveStepUp(false);
	}, [busy]);

	const code = digits.join("");
	const complete = code.length === CODE_LENGTH && digits.every(Boolean);

	const verify = useCallback(async () => {
		if (!complete || busy || settledRef.current) return;
		setBusy(true);
		setError("");
		try {
			await api.stepUp(code);
			settledRef.current = true;
			resolveStepUp(true);
		} catch (err) {
			const message = err instanceof ApiError ? err.message : "";
			setError(
				message === "invalid_code" || message === "invalid_otp" || message === "step_up_required"
					? t("stepUpInvalid")
					: t("stepUpFailed"),
			);
			setDigits(Array(CODE_LENGTH).fill(""));
			requestAnimationFrame(() => inputsRef.current[0]?.focus());
		} finally {
			setBusy(false);
		}
	}, [busy, code, complete, t]);

	const fillFrom = (start: number, raw: string) => {
		const incoming = raw.replace(/\D/g, "").slice(0, CODE_LENGTH - start);
		if (!incoming) return;
		setError("");
		setDigits((prev) => {
			const next = [...prev];
			for (let i = 0; i < incoming.length; i += 1) next[start + i] = incoming[i];
			return next;
		});
		const focusIndex = Math.min(CODE_LENGTH - 1, start + incoming.length);
		requestAnimationFrame(() => inputsRef.current[focusIndex]?.focus());
	};

	const onChange = (index: number, value: string) => {
		const clean = value.replace(/\D/g, "");
		if (!clean) {
			setDigits((prev) => prev.map((digit, i) => (i === index ? "" : digit)));
			return;
		}
		fillFrom(index, clean);
	};

	const onKeyDown = (index: number, event: KeyboardEvent<HTMLInputElement>) => {
		if (event.key === "Enter") {
			event.preventDefault();
			void verify();
			return;
		}
		if (event.key === "Backspace" && !digits[index] && index > 0) {
			event.preventDefault();
			setDigits((prev) => prev.map((digit, i) => (i === index - 1 ? "" : digit)));
			inputsRef.current[index - 1]?.focus();
			return;
		}
		if (event.key === "ArrowLeft" && index > 0) {
			event.preventDefault();
			inputsRef.current[index - 1]?.focus();
		}
		if (event.key === "ArrowRight" && index < CODE_LENGTH - 1) {
			event.preventDefault();
			inputsRef.current[index + 1]?.focus();
		}
		if (event.key === "Home") {
			event.preventDefault();
			inputsRef.current[0]?.focus();
		}
		if (event.key === "End") {
			event.preventDefault();
			inputsRef.current[CODE_LENGTH - 1]?.focus();
		}
	};

	const onPaste = (index: number, event: ClipboardEvent<HTMLInputElement>) => {
		event.preventDefault();
		fillFrom(index, event.clipboardData.getData("text"));
	};

	if (!open) return null;

	return (
		<ModalDialog
			open={open}
			onClose={cancel}
			title={
				<span className="flex items-center gap-2">
					<IconShieldLock size={20} stroke={1.5} className="shrink-0 text-icon" />
					{t("stepUpTitle")}
				</span>
			}
			description={t("stepUpDesc")}
			closeLabel={t("cancel")}
		>
			<form
				onSubmit={(event) => {
					event.preventDefault();
					void verify();
				}}
				className="space-y-[18px]"
			>
				<div>
					<div className="mb-[9px] flex items-center gap-2 text-[13px] font-medium">
						<IconKey size={16} stroke={1.5} className="shrink-0 text-icon" />
						{t("stepUpCode")}
					</div>
					<div className="flex flex-wrap justify-center gap-[9px]" dir="ltr">
						{digits.map((digit, index) => (
							<input
								key={index}
								ref={(node) => {
									inputsRef.current[index] = node;
								}}
								value={digit}
								onChange={(event) => onChange(index, event.target.value)}
								onKeyDown={(event) => onKeyDown(index, event)}
								onPaste={(event) => onPaste(index, event)}
								onFocus={(event) => event.target.select()}
								type="text"
								inputMode="numeric"
								pattern="[0-9]*"
								autoComplete={index === 0 ? "one-time-code" : "off"}
								aria-label={`${t("stepUpDigit")} ${index + 1}`}
								aria-invalid={Boolean(error) || undefined}
								disabled={busy}
								className="h-12 w-11 rounded-[9px] border border-input bg-background text-center font-mono text-[20px] font-semibold tabular-nums shadow-sm outline-none transition-[border-color,box-shadow] focus:border-primary focus:ring-2 focus:ring-primary/25 disabled:opacity-55 aria-[invalid=true]:border-destructive"
							/>
						))}
					</div>
					{error && (
						<div className="mt-[9px] text-center">
							<FieldError>{error}</FieldError>
						</div>
					)}
				</div>
				<div className="flex flex-wrap items-center justify-end gap-[9px]">
					<Button type="button" onClick={cancel} disabled={busy}>
						{t("cancel")}
					</Button>
					<button
						type="submit"
						disabled={!complete || busy}
						data-physical-button="step-up"
						className="inline-flex h-9 items-center justify-center gap-1.5 rounded-[9px] border border-[#bf4c14] bg-[linear-gradient(180deg,#ff7038_0%,#ff5e1f_55%,#e64d12_100%)] px-3.5 text-[13px] font-semibold text-white shadow-[0_3px_0_#9a3a0d,0_7px_14px_rgba(214,60,1,0.28)] transition-[translate,box-shadow,filter] duration-[120ms] ease-out hover:brightness-[1.04] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary active:translate-y-[2px] active:shadow-[0_1px_0_#9a3a0d,0_2px_6px_rgba(214,60,1,0.24)] disabled:cursor-not-allowed disabled:opacity-55 motion-reduce:transition-none motion-reduce:active:translate-y-0"
					>
						<IconShieldLock size={16} stroke={1.5} />
						{busy ? t("loading") : t("stepUpVerify")}
					</button>
				</div>
			</form>
		</ModalDialog>
	);
}
