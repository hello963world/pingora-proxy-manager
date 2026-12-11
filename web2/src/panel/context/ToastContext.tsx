import { IconAlertTriangle, IconCheck } from "@tabler/icons-react";
import { createContext, useCallback, useContext, useRef, useState, type ReactNode } from "react";

type ToastKind = "success" | "error";

interface Toast {
	id: number;
	kind: ToastKind;
	text: string;
}

/**
 * cf toast system — same call-site API as web/
 * (useToast().push(kind, text)) over hand-written cf markup.
 */
const ToastCtx = createContext<{ push: (kind: ToastKind, text: string) => void }>({
	push: () => {},
});

export function ToastProvider({ children }: { children: ReactNode }) {
	const [toasts, setToasts] = useState<Toast[]>([]);
	const nextId = useRef(1);
	const push = useCallback((kind: ToastKind, text: string) => {
		const id = nextId.current++;
		setToasts((prev) => [...prev, { id, kind, text }]);
		window.setTimeout(() => {
			setToasts((prev) => prev.filter((t) => t.id !== id));
		}, 3600);
	}, []);
	return (
		<ToastCtx.Provider value={{ push }}>
			{children}
			<div className="cf-toasts" aria-live="polite">
				{toasts.map((t) => (
					<div key={t.id} className={`cf-toast cf-toast--${t.kind}`}>
						{t.kind === "success" ? <IconCheck size={16} /> : <IconAlertTriangle size={16} />}
						<span>{t.text}</span>
					</div>
				))}
			</div>
		</ToastCtx.Provider>
	);
}

export const useToast = () => useContext(ToastCtx);
