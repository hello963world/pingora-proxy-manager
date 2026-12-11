import { createContext, useContext, type ReactNode } from "react";
import { ToastProvider as CossToastProvider, toastManager } from "@/components/ui/toast";

type ToastKind = "success" | "error";

/**
 * Adapter over the real coss Toast system (provider + toastManager
 * from src/components/ui/toast.tsx, as shipped). The panel's
 * long-standing useToast().push(kind, text) call sites are unchanged.
 */
const ToastCtx = createContext<{ push: (kind: ToastKind, text: string) => void }>({
	push: (kind, text) => {
		toastManager.add({ title: text, type: kind, timeout: 3600 });
	},
});

export function ToastProvider({ children }: { children: ReactNode }) {
	return (
		<ToastCtx.Provider
			value={{ push: (kind, text) => toastManager.add({ title: text, type: kind, timeout: 3600 }) }}
		>
			<CossToastProvider timeout={3600}>{children}</CossToastProvider>
		</ToastCtx.Provider>
	);
}

export const useToast = () => useContext(ToastCtx);
