import { IconAlertTriangle, IconInbox, IconLoader2, IconX } from "@tabler/icons-react";
import { useEffect, useState, type ReactNode } from "react";
import { useLocale } from "../context/LocaleContext";

export function Spinner() {
	return (
		<div className="ppm-state">
			<IconLoader2 className="ppm-spin" size={36} stroke={1.5} />
		</div>
	);
}

export function EmptyState({ text }: { text?: string }) {
	const { t } = useLocale();
	return (
		<div className="ppm-state">
			<IconInbox size={36} stroke={1.5} />
			<div>{text ?? t("empty")}</div>
		</div>
	);
}

export function ErrorState({ onRetry }: { onRetry: () => void }) {
	const { t } = useLocale();
	return (
		<div className="ppm-state">
			<IconAlertTriangle size={36} stroke={1.5} />
			<div>{t("errorLoad")}</div>
			<button type="button" className="btn btn-outline-danger btn-sm" onClick={onRetry}>
				{t("retry")}
			</button>
		</div>
	);
}

export function Modal({
	title,
	onClose,
	children,
	dirty,
}: {
	title: string;
	onClose: () => void;
	children: ReactNode;
	dirty?: boolean;
}) {
	const { t } = useLocale();
	const [confirming, setConfirming] = useState(false);
	const tryClose = () => {
		if (dirty) setConfirming(true);
		else onClose();
	};
	useEffect(() => {
		const h = (e: KeyboardEvent) => {
			if (e.key === "Escape") tryClose();
		};
		document.addEventListener("keydown", h);
		return () => document.removeEventListener("keydown", h);
	});
	return (
		<div className="ppm-modal-backdrop" role="dialog" aria-modal="true">
			<div className="ppm-modal card">
				<div className="card-header">
					<h3 className="card-title">{title}</h3>
					<button type="button" className="btn-close" aria-label={t("cancel")} onClick={tryClose}>
						<IconX size={18} />
					</button>
				</div>
				{confirming ? (
					<div className="card-body">
						<p>{t("confirmCloseDirty")}</p>
						<div className="ppm-actions">
							<button type="button" className="btn btn-danger" onClick={onClose}>
								{t("confirm")}
							</button>
							<button type="button" className="btn" onClick={() => setConfirming(false)}>
								{t("cancel")}
							</button>
						</div>
					</div>
				) : (
					children
				)}
			</div>
		</div>
	);
}

export function ConfirmDelete({ onCancel, onConfirm }: { onCancel: () => void; onConfirm: () => void }) {
	const { t } = useLocale();
	return (
		<Modal title={t("delete")} onClose={onCancel}>
			<div className="card-body">
				<p>{t("confirmDelete")}</p>
				<div className="ppm-actions">
					<button type="button" className="btn btn-danger" onClick={onConfirm}>
						{t("delete")}
					</button>
					<button type="button" className="btn" onClick={onCancel}>
						{t("cancel")}
					</button>
				</div>
			</div>
		</Modal>
	);
}

export function Badge({ on, labelOn, labelOff }: { on: boolean; labelOn: string; labelOff: string }) {
	return <span className={`badge ${on ? "bg-green text-white" : "bg-secondary text-white"}`}>{on ? labelOn : labelOff}</span>;
}
