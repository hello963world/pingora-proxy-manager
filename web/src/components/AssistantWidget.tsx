import {
	IconCheck,
	IconMessagePlus,
	IconRobot,
	IconSend,
	IconSettings,
	IconSparkles,
	IconX,
} from "@tabler/icons-react";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { api, type AiPendingAction, type AiProvider } from "../api/client";
import { useLocale } from "../context/LocaleContext";
import { useToast } from "../context/ToastContext";
import { Button, SelectField } from "./primitives";

/* ============================================================
   Floating AI assistant: a FAB on every authenticated page
   (admins only) opening a chat drawer. The widget is mounted
   once in the app Layout — outside the route switch — so the
   conversation survives page navigation; the conversation id
   and chosen provider persist in localStorage. Mutating tool
   calls arrive as pending actions and apply only after the
   admin approves them here in the chat.
   ============================================================ */

const CONVERSATION_KEY = "ppm-ai-conversation";
const PROVIDER_KEY = "ppm-ai-provider";

/* ---------- markdown-lite (safe: builds React nodes, never HTML) ---------- */

function renderInline(text: string, keyPrefix: string): ReactNode[] {
	const out: ReactNode[] = [];
	// Token order matters: code spans first so their contents stay literal.
	const pattern = /(`[^`\n]+`)|(\*\*[^*\n]+\*\*)|(\*[^*\n]+\*)|(\[[^\]\n]+\]\(https?:\/\/[^\s)]+\))/g;
	let last = 0;
	let m: RegExpExecArray | null;
	let i = 0;
	while ((m = pattern.exec(text)) !== null) {
		if (m.index > last) out.push(text.slice(last, m.index));
		const token = m[0];
		const key = `${keyPrefix}-${i++}`;
		if (token.startsWith("`")) {
			out.push(
				<code key={key} dir="ltr" className="rounded bg-background/60 px-1 py-px font-mono text-[12px]">
					{token.slice(1, -1)}
				</code>,
			);
		} else if (token.startsWith("**")) {
			out.push(<strong key={key}>{token.slice(2, -2)}</strong>);
		} else if (token.startsWith("*")) {
			out.push(<em key={key}>{token.slice(1, -1)}</em>);
		} else {
			const close = token.indexOf("](");
			const label = token.slice(1, close);
			const href = token.slice(close + 2, -1);
			out.push(
				<a
					key={key}
					href={href}
					target="_blank"
					rel="noopener noreferrer"
					className="text-primary underline underline-offset-2"
				>
					{label}
				</a>,
			);
		}
		last = m.index + token.length;
	}
	if (last < text.length) out.push(text.slice(last));
	return out;
}

/** Small, safe markdown subset for assistant replies: fenced code,
    headings, bold/italic/inline code, links, bullet and numbered
    lists, paragraphs. Everything renders as React text nodes, so
    model output can never inject markup. */
export function MarkdownLite({ text }: { text: string }) {
	const lines = text.split("\n");
	const blocks: ReactNode[] = [];
	let i = 0;
	let key = 0;
	while (i < lines.length) {
		const line = lines[i];
		if (line.trimStart().startsWith("```")) {
			const buf: string[] = [];
			i++;
			while (i < lines.length && !lines[i].trimStart().startsWith("```")) buf.push(lines[i++]);
			i++; // closing fence
			blocks.push(
				<pre
					key={key++}
					dir="ltr"
					className="my-1.5 overflow-x-auto rounded-[9px] bg-background/70 p-2.5 text-left font-mono text-[12px] leading-relaxed"
				>
					{buf.join("\n")}
				</pre>,
			);
			continue;
		}
		const heading = line.match(/^(#{1,3})\s+(.*)$/);
		if (heading) {
			blocks.push(
				<div key={key++} className="mt-2 mb-1 font-semibold first:mt-0">
					{renderInline(heading[2], `h${key}`)}
				</div>,
			);
			i++;
			continue;
		}
		if (/^\s*[-*]\s+/.test(line)) {
			const items: string[] = [];
			while (i < lines.length && /^\s*[-*]\s+/.test(lines[i]))
				items.push(lines[i++].replace(/^\s*[-*]\s+/, ""));
			blocks.push(
				<ul key={key++} className="my-1 list-disc space-y-0.5 ps-5">
					{items.map((item, j) => (
						<li key={j}>{renderInline(item, `li${key}-${j}`)}</li>
					))}
				</ul>,
			);
			continue;
		}
		if (/^\s*\d+[.)]\s+/.test(line)) {
			const items: string[] = [];
			while (i < lines.length && /^\s*\d+[.)]\s+/.test(lines[i]))
				items.push(lines[i++].replace(/^\s*\d+[.)]\s+/, ""));
			blocks.push(
				<ol key={key++} className="my-1 list-decimal space-y-0.5 ps-5">
					{items.map((item, j) => (
						<li key={j}>{renderInline(item, `ol${key}-${j}`)}</li>
					))}
				</ol>,
			);
			continue;
		}
		if (!line.trim()) {
			i++;
			continue;
		}
		const para: string[] = [line];
		i++;
		while (
			i < lines.length &&
			lines[i].trim() &&
			!/^\s*([-*]|\d+[.)])\s+/.test(lines[i]) &&
			!lines[i].trimStart().startsWith("```") &&
			!/^#{1,3}\s+/.test(lines[i])
		)
			para.push(lines[i++]);
		blocks.push(
			<p key={key++} className="my-1 first:mt-0 last:mb-0">
				{para.map((l, j) => (
					<span key={j}>
						{j > 0 && <br />}
						{renderInline(l, `p${key}-${j}`)}
					</span>
				))}
			</p>,
		);
	}
	return <div className="text-[13.5px] leading-relaxed break-words">{blocks}</div>;
}

/* ---------- widget ---------- */

interface ChatMessage {
	key: string;
	role: "user" | "assistant";
	content: string;
}

interface PendingState {
	action: AiPendingAction;
	status: "pending" | "busy" | "approved" | "rejected";
}

let localSeq = 0;
const nextKey = () => `m${++localSeq}`;

export function AssistantWidget({ isAdmin }: { isAdmin: boolean }) {
	const { t } = useLocale();
	const toast = useToast();
	const [open, setOpen] = useState(false);
	const [providers, setProviders] = useState<AiProvider[] | null>(null);
	const [providerId, setProviderId] = useState<number | null>(() => {
		const raw = localStorage.getItem(PROVIDER_KEY);
		return raw ? Number(raw) || null : null;
	});
	const [conversationId, setConversationId] = useState<number | null>(() => {
		const raw = localStorage.getItem(CONVERSATION_KEY);
		return raw ? Number(raw) || null : null;
	});
	const [messages, setMessages] = useState<ChatMessage[]>([]);
	const [pending, setPending] = useState<PendingState[]>([]);
	const [input, setInput] = useState("");
	const [sending, setSending] = useState(false);
	const [loadedConversation, setLoadedConversation] = useState<number | null>(null);
	const scrollRef = useRef<HTMLDivElement>(null);
	const inputRef = useRef<HTMLTextAreaElement>(null);

	const usableProviders = (providers ?? []).filter((p) => p.enabled && p.has_key);
	const setupNeeded = providers !== null && usableProviders.length === 0;

	const loadProviders = useCallback(async () => {
		try {
			const list = await api.aiProviders();
			setProviders(list);
			setProviderId((current) => {
				const usable = list.filter((p) => p.enabled && p.has_key);
				if (current && usable.some((p) => p.id === current)) return current;
				return usable.find((p) => p.is_default)?.id ?? usable[0]?.id ?? null;
			});
		} catch {
			setProviders([]);
		}
	}, []);

	const loadConversation = useCallback(async (id: number) => {
		try {
			const conv = await api.aiConversation(id);
			setMessages(
				conv.messages
					.filter((m) => m.role === "user" || m.role === "assistant")
					.map((m) => ({ key: `s${m.id}`, role: m.role as "user" | "assistant", content: m.content })),
			);
			setPending([]);
			setLoadedConversation(id);
		} catch {
			// Conversation was deleted (archive page) — start fresh.
			localStorage.removeItem(CONVERSATION_KEY);
			setConversationId(null);
			setMessages([]);
			setLoadedConversation(null);
		}
	}, []);

	// First open: fetch providers and restore the persisted conversation.
	useEffect(() => {
		if (!open) return;
		if (providers === null) void loadProviders();
		if (conversationId && loadedConversation !== conversationId) void loadConversation(conversationId);
		inputRef.current?.focus();
	}, [open, providers, conversationId, loadedConversation, loadProviders, loadConversation]);

	// Archive page "continue" action + provider edits made there.
	useEffect(() => {
		const onOpen = (e: Event) => {
			const id = (e as CustomEvent<{ conversationId?: number }>).detail?.conversationId;
			if (id) {
				setConversationId(id);
				localStorage.setItem(CONVERSATION_KEY, String(id));
				setLoadedConversation(null);
			}
			setOpen(true);
		};
		const onProvidersChanged = () => void loadProviders();
		window.addEventListener("ppm:ai-open", onOpen);
		window.addEventListener("ppm:ai-providers-changed", onProvidersChanged);
		return () => {
			window.removeEventListener("ppm:ai-open", onOpen);
			window.removeEventListener("ppm:ai-providers-changed", onProvidersChanged);
		};
	}, [loadProviders]);

	useEffect(() => {
		const el = scrollRef.current;
		if (el) el.scrollTop = el.scrollHeight;
	}, [messages, pending, sending, open]);

	useEffect(() => {
		if (!open) return;
		const onKey = (e: KeyboardEvent) => {
			if (e.key === "Escape") setOpen(false);
		};
		window.addEventListener("keydown", onKey);
		return () => window.removeEventListener("keydown", onKey);
	}, [open]);

	if (!isAdmin) return null;

	const chooseProvider = (value: string) => {
		const id = Number(value) || null;
		setProviderId(id);
		if (id) localStorage.setItem(PROVIDER_KEY, String(id));
		else localStorage.removeItem(PROVIDER_KEY);
	};

	const newChat = () => {
		setConversationId(null);
		setLoadedConversation(null);
		setMessages([]);
		setPending([]);
		localStorage.removeItem(CONVERSATION_KEY);
		inputRef.current?.focus();
	};

	const applyReply = (reply: { conversation_id: number; reply: string; pending_actions: AiPendingAction[] }) => {
		setConversationId(reply.conversation_id);
		setLoadedConversation(reply.conversation_id);
		localStorage.setItem(CONVERSATION_KEY, String(reply.conversation_id));
		if (reply.reply.trim())
			setMessages((prev) => [...prev, { key: nextKey(), role: "assistant", content: reply.reply }]);
		if (reply.pending_actions?.length)
			setPending((prev) => [
				...prev,
				...reply.pending_actions.map((action) => ({ action, status: "pending" as const })),
			]);
	};

	const send = async () => {
		const message = input.trim();
		if (!message || sending) return;
		setInput("");
		setMessages((prev) => [...prev, { key: nextKey(), role: "user", content: message }]);
		setSending(true);
		try {
			const reply = await api.aiChat({
				conversation_id: conversationId ?? undefined,
				provider_id: providerId ?? undefined,
				message,
			});
			applyReply(reply);
		} catch (e) {
			toast.push("error", e instanceof Error && e.message ? e.message : t("assistantError"));
		} finally {
			setSending(false);
			inputRef.current?.focus();
		}
	};

	const decide = async (entry: PendingState, approve: boolean) => {
		if (!conversationId || entry.status !== "pending") return;
		setPending((prev) =>
			prev.map((p) => (p.action.action_id === entry.action.action_id ? { ...p, status: "busy" } : p)),
		);
		try {
			const reply = await api.aiChatConfirm({
				conversation_id: conversationId,
				action_id: entry.action.action_id,
				approve,
			});
			setPending((prev) =>
				prev.map((p) =>
					p.action.action_id === entry.action.action_id
						? { ...p, status: approve ? "approved" : "rejected" }
						: p,
				),
			);
			applyReply(reply);
		} catch (e) {
			setPending((prev) =>
				prev.map((p) => (p.action.action_id === entry.action.action_id ? { ...p, status: "pending" } : p)),
			);
			toast.push("error", e instanceof Error && e.message ? e.message : t("assistantError"));
		}
	};

	if (!open) {
		return (
			<button
				type="button"
				aria-label={t("assistantOpen")}
				title={t("assistantOpen")}
				onClick={() => setOpen(true)}
				className="fixed end-[18px] bottom-[18px] z-50 flex size-12 items-center justify-center rounded-full bg-[image:var(--brand-gradient)] text-white shadow-lg transition-transform hover:scale-105 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
			>
				<IconSparkles size={22} stroke={1.5} />
			</button>
		);
	}

	return (
		<section
			aria-label={t("assistant")}
			className="fixed end-[18px] bottom-[18px] z-50 flex h-[min(648px,calc(100dvh-36px))] w-[420px] max-w-[calc(100vw-36px)] flex-col overflow-hidden rounded-[9px] border bg-card shadow-2xl"
		>
			<header className="border-b px-4 pt-3 pb-2.5">
				<div className="flex items-center gap-[9px]">
					<span className="flex size-9 shrink-0 items-center justify-center rounded-[9px] bg-icon-tile text-icon">
						<IconRobot size={19} stroke={1.5} />
					</span>
					<h2 className="min-w-0 flex-1 truncate text-[15px] font-semibold">{t("assistant")}</h2>
					<Button
						variant="ghost"
						size="sm"
						iconOnly
						title={t("assistantNewChat")}
						aria-label={t("assistantNewChat")}
						onClick={newChat}
					>
						<IconMessagePlus size={17} stroke={1.5} className="text-icon" />
					</Button>
					<Button
						variant="ghost"
						size="sm"
						iconOnly
						title={t("assistantClose")}
						aria-label={t("assistantClose")}
						onClick={() => setOpen(false)}
					>
						<IconX size={17} stroke={1.5} />
					</Button>
				</div>
				{usableProviders.length > 0 && (
					<div className="mt-2.5">
						<SelectField
							ariaLabel={t("assistantProvider")}
							className="w-full"
							value={providerId ? String(providerId) : ""}
							onChange={chooseProvider}
							options={usableProviders.map((p) => ({
								value: String(p.id),
								label: `${p.name} · ${p.model}`,
							}))}
						/>
					</div>
				)}
			</header>

			{setupNeeded ? (
				<div className="flex flex-1 flex-col items-center justify-center gap-2 px-6 text-center">
					<span className="flex size-10 items-center justify-center rounded-xl bg-icon-tile text-icon">
						<IconSettings size={20} stroke={1.5} />
					</span>
					<p className="text-[14px] font-semibold">{t("assistantNoProvider")}</p>
					<p className="text-[13px] leading-relaxed text-muted-foreground">{t("assistantNoProviderDesc")}</p>
					<Button variant="primary" size="sm" className="mt-1.5" render={<Link to="/assistant" />}>
						{t("assistantSetupProviders")}
					</Button>
				</div>
			) : (
				<>
					<div ref={scrollRef} data-lenis-prevent className="flex-1 space-y-2.5 overflow-y-auto px-4 py-3">
						{messages.length === 0 && !sending && (
							<p className="px-2 pt-6 text-center text-[13px] leading-relaxed text-muted-foreground">
								{t("assistantEmptyChat")}
							</p>
						)}
						{messages.map((m) =>
							m.role === "user" ? (
								<div
									key={m.key}
									className="ms-auto w-fit max-w-[88%] rounded-[9px] bg-primary px-3 py-2 text-white"
								>
									<div className="text-[13.5px] leading-relaxed break-words whitespace-pre-wrap">
										{m.content}
									</div>
								</div>
							) : (
								<div key={m.key} className="me-auto w-fit max-w-[92%] rounded-[9px] bg-muted px-3 py-2">
									<MarkdownLite text={m.content} />
								</div>
							),
						)}
						{pending.map((entry) => (
							<div
								key={entry.action.action_id}
								className="me-auto w-full max-w-[92%] rounded-[9px] border border-warning/50 bg-warning-bg px-3 py-2.5"
							>
								<div className="flex items-center gap-1.5 text-[12.5px] font-semibold text-warning-text">
									<IconSparkles size={15} stroke={1.5} className="shrink-0 text-icon" />
									{t("assistantPendingAction")}
									<code dir="ltr" className="ms-auto font-mono text-[11.5px] font-normal">
										{entry.action.tool}
									</code>
								</div>
								<p className="mt-1 text-[13px] leading-relaxed">{entry.action.summary}</p>
								{entry.action.args != null && (
									<pre
										dir="ltr"
										className="mt-1.5 max-h-36 overflow-auto rounded-[9px] bg-background/70 p-2 text-left font-mono text-[11.5px] leading-relaxed"
									>
										{JSON.stringify(entry.action.args, null, 2)}
									</pre>
								)}
								{entry.status === "approved" || entry.status === "rejected" ? (
									<p className="mt-2 flex items-center gap-1.5 text-[12.5px] font-medium text-muted-foreground">
										{entry.status === "approved" ? (
											<IconCheck size={15} stroke={1.5} className="text-success" />
										) : (
											<IconX size={15} stroke={1.5} className="text-destructive" />
										)}
										{t(entry.status === "approved" ? "assistantApproved" : "assistantRejected")}
									</p>
								) : (
									<div className="mt-2.5 flex gap-2">
										<Button
											variant="primary"
											size="sm"
											disabled={entry.status === "busy"}
											onClick={() => void decide(entry, true)}
										>
											<IconCheck size={15} stroke={1.5} />
											{t("assistantApprove")}
										</Button>
										<Button
											variant="outline-danger"
											size="sm"
											// coss destructive-outline uses text-destructive-foreground
											// (white, meant for filled buttons) — invisible on the
											// light popover surface; override with the text token.
											className="text-destructive-text"
											disabled={entry.status === "busy"}
											onClick={() => void decide(entry, false)}
										>
											<IconX size={15} stroke={1.5} />
											{t("assistantReject")}
										</Button>
									</div>
								)}
							</div>
						))}
						{sending && (
							<div
								aria-label={t("assistantThinking")}
								className="me-auto flex w-fit items-center gap-1 rounded-[9px] bg-muted px-3 py-2.5"
							>
								<span className="size-1.5 animate-bounce rounded-full bg-muted-foreground [animation-delay:0ms]" />
								<span className="size-1.5 animate-bounce rounded-full bg-muted-foreground [animation-delay:150ms]" />
								<span className="size-1.5 animate-bounce rounded-full bg-muted-foreground [animation-delay:300ms]" />
							</div>
						)}
					</div>
					<div className="border-t px-3 py-2.5">
						<div className="flex items-end gap-2">
							<textarea
								ref={inputRef}
								value={input}
								rows={1}
								placeholder={t("assistantPlaceholder")}
								aria-label={t("assistantPlaceholder")}
								className="max-h-28 min-h-9 flex-1 resize-none rounded-[9px] border bg-background px-3 py-2 text-[13.5px] leading-relaxed outline-none placeholder:text-muted-foreground focus-visible:border-primary focus-visible:ring-2 focus-visible:ring-primary/30"
								onChange={(e) => setInput(e.target.value)}
								onKeyDown={(e) => {
									if (e.key === "Enter" && !e.shiftKey) {
										e.preventDefault();
										void send();
									}
								}}
							/>
							<Button
								variant="primary"
								iconOnly
								disabled={sending || !input.trim()}
								title={t("assistantSend")}
								aria-label={t("assistantSend")}
								onClick={() => void send()}
							>
								<IconSend size={17} stroke={1.5} className="rtl:-scale-x-100" />
							</Button>
						</div>
					</div>
				</>
			)}
		</section>
	);
}
