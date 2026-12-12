import { createContext, useContext, type ReactNode } from "react";
import { ToastProvider as CossToastProvider, toastManager } from "@/components/ui/toast";
import { sfx } from "@/lib/sfx";

type ToastKind = "success" | "error";

/** The single toast emit path for the whole panel: every toast also
    plays its UI sound here (success blip / error buzz), so individual
    pages never wire sounds themselves. */
const pushToast = (kind: ToastKind, text: string) => {
	sfx.play(kind === "success" ? "success" : "error");
	toastManager.add({ title: text, type: kind, timeout: 3600 });
};

/**
 * Adapter over the real coss Toast system (provider + toastManager
 * from src/components/ui/toast.tsx, as shipped). The panel's
 * long-standing useToast().push(kind, text) call sites are unchanged.
 */
const ToastCtx = createContext<{ push: (kind: ToastKind, text: string) => void }>({
	push: pushToast,
});

export function ToastProvider({ children }: { children: ReactNode }) {
	return (
		<ToastCtx.Provider value={{ push: pushToast }}>
			<CossToastProvider timeout={3600} position="bottom-center">{children}</CossToastProvider>
		</ToastCtx.Provider>
	);
}

export const useToast = () => useContext(ToastCtx);
