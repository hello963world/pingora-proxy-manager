import { createContext, useContext, type ReactNode } from "react";
import { ToastProvider as CossToastProvider, toastManager } from "@/components/ui/toast";
import { playSound, type SoundName } from "@/lib/sound";

export type ToastKind = "success" | "error" | "warning";

const KIND_SOUND: Record<ToastKind, SoundName> = {
	success: "success",
	error: "error",
	warning: "warning",
};

/** The single toast emit path for the whole panel: every toast also
    plays its UI sound here, by kind (success / error / warning from
    lib/sound), so individual pages never wire sounds themselves.
    Confirmations of delete and other successful operations reach the
    user through the success toast, so they are covered here too. */
const pushToast = (kind: ToastKind, text: string) => {
	playSound(KIND_SOUND[kind]);
	toastManager.add({ title: text, type: kind, timeout: 3600 });
};

/**
 * Adapter over the real coss Toast system (provider + toastManager
 * from src/components/ui/toast.tsx, as shipped). The panel's
 * long-standing useToast().push(kind, text) call sites are unchanged;
 * "warning" is an additive kind (the coss toast already renders it).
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
