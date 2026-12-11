import { Toast } from "@base-ui/react/toast";
import { IconCheck, IconX } from "@tabler/icons-react";
import { createContext, useContext, type ReactNode } from "react";

type ToastKind = "success" | "error";

const manager = Toast.createToastManager();

const ToastCtx = createContext<{ push: (kind: ToastKind, text: string) => void }>({
	push: (kind, text) => {
		manager.add({ title: text, type: kind, timeout: 3600 });
	},
});

function ToastList() {
	const { toasts } = Toast.useToastManager();
	return toasts.map((toast) => (
		<Toast.Root
			key={toast.id}
			toast={toast}
			className="pointer-events-auto flex items-center gap-[9px] rounded-ppm-lg bg-[#1d1d1d] px-[15px] py-3 text-[13.5px] font-medium text-[#f3f3f3] shadow-[var(--shadow-lg)] border-s-[3px] border-s-info-accent data-[type=success]:border-s-success data-[type=error]:border-s-destructive transition-all duration-200 data-starting-style:opacity-0 data-starting-style:translate-y-1.5 data-ending-style:opacity-0"
		>
			<Toast.Title className="flex items-center gap-[9px]">
				{toast.type === "success" ? (
					<IconCheck size={16} className="text-success" />
				) : toast.type === "error" ? (
					<IconX size={16} className="text-destructive" />
				) : null}
				{toast.title}
			</Toast.Title>
		</Toast.Root>
	));
}

export function ToastProvider({ children }: { children: ReactNode }) {
	return (
		<ToastCtx.Provider value={{ push: (kind, text) => manager.add({ title: text, type: kind, timeout: 3600 }) }}>
			<Toast.Provider toastManager={manager} timeout={3600}>
				{children}
				<Toast.Portal>
					<Toast.Viewport className="fixed bottom-[18px] end-[18px] z-[1200] flex w-[min(396px,calc(100vw-36px))] flex-col gap-[9px] outline-none">
						<ToastList />
					</Toast.Viewport>
				</Toast.Portal>
			</Toast.Provider>
		</ToastCtx.Provider>
	);
}

export const useToast = () => useContext(ToastCtx);
