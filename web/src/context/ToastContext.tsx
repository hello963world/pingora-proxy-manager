import { createContext, useCallback, useContext, useState, type ReactNode } from "react";

interface Toast {
	id: number;
	kind: "success" | "error";
	text: string;
}

const ToastCtx = createContext<{ push: (kind: Toast["kind"], text: string) => void }>({ push: () => {} });

export function ToastProvider({ children }: { children: ReactNode }) {
	const [toasts, setToasts] = useState<Toast[]>([]);
	const push = useCallback((kind: Toast["kind"], text: string) => {
		const id = Date.now() + Math.random();
		setToasts((p) => [...p, { id, kind, text }]);
		setTimeout(() => setToasts((p) => p.filter((t) => t.id !== id)), 3600);
	}, []);
	return (
		<ToastCtx.Provider value={{ push }}>
			{children}
			<div className="ppm-toasts" aria-live="polite">
				{toasts.map((t) => (
					<div key={t.id} className={`ppm-toast ppm-toast-${t.kind}`}>
						{t.text}
					</div>
				))}
			</div>
		</ToastCtx.Provider>
	);
}

export const useToast = () => useContext(ToastCtx);
