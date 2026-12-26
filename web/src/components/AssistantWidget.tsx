import {
	IconCheck,
	IconMessagePlus,
	IconRobot,
	IconSettings,
	IconSparkles,
	IconX,
} from "@tabler/icons-react";
import { ArrowUpIcon } from "lucide-react";
import Lenis from "lenis";
import { motion, useReducedMotion } from "motion/react";
import {
	useCallback,
	useEffect,
	useLayoutEffect,
	useRef,
	useState,
	type ReactNode,
	type RefObject,
} from "react";
import { Link, useNavigate } from "react-router-dom";
import {
	api,
	type AiChatReply,
	type AiPendingAction,
	type AiProvider,
} from "../api/client";
import { localeMeta, useLocale } from "../context/LocaleContext";
import { useToast } from "../context/ToastContext";
import { getComposerText, type ComposerValue } from "../lib/composer-document";
import { useChatScroll } from "../hooks/use-chat-scroll";
import { Button, SelectField } from "./primitives";
import { Button as CossButton } from "./ui/button";
import { ChatConversation } from "./ui/chat-conversation";
import { ChatMessage } from "./ui/chat-message";
import { ChatTypingIndicator } from "./ui/chat-typing-indicator";
import {
	Composer,
	ComposerActionGroup,
	ComposerActions,
	ComposerInput,
	ComposerSubmit,
} from "./ui/composer";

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
const ANNOUNCED_KEY = "ppm-ai-announced";
const OPENED_KEY = "ppm-ai-opened";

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
	return (
		<div dir="auto" className="text-start text-[13.5px] leading-relaxed break-words">
			{blocks}
		</div>
	);
}

/* ---------- coss chat message (widget + archive) ---------- */

/** Tool-call-only assistant rows have no display text; pending
    proposals still render through their confirmation cards. */
export function isVisibleAssistantMessage(message: {
	role: string;
	content: string;
	pending_actions?: unknown[];
}): boolean {
	return (
		message.role === "user" ||
		(message.role === "assistant" &&
			Boolean(message.content.trim() || message.pending_actions?.length))
	);
}

function formatChatTime(value: number | string, lang: string, withDate: boolean): string {
	const date =
		typeof value === "number" ? new Date(value < 1e12 ? value * 1000 : value) : new Date(value);
	if (Number.isNaN(date.getTime())) return "";
	return new Intl.DateTimeFormat(localeMeta(lang)?.intl, {
		...(withDate ? { dateStyle: "medium" as const } : {}),
		timeStyle: "short",
	}).format(date);
}

export function AssistantChatMessage({
	role,
	content,
	grouped = false,
	animateEntrance = false,
	author,
	createdAt,
	timestampWithDate = false,
}: {
	role: "user" | "assistant";
	content: string;
	grouped?: boolean;
	animateEntrance?: boolean;
	author?: string;
	createdAt?: number | string;
	timestampWithDate?: boolean;
}) {
	const { lang } = useLocale();
	const dir = localeMeta(lang)?.dir ?? "ltr";
	const timestamp = createdAt == null ? "" : formatChatTime(createdAt, lang, timestampWithDate);
	const footer = timestamp ? (
		<time dir={dir} className="tabular-nums">
			{timestamp}
		</time>
	) : undefined;
	if (role === "user")
		return (
			<ChatMessage
				side="outgoing"
				grouped={grouped}
				animateEntrance={animateEntrance}
				footer={footer}
			>
				<span dir="auto" className="block text-start break-words">
					{content}
				</span>
			</ChatMessage>
		);
	return (
		<ChatMessage
			side="incoming"
			grouped={grouped}
			animateEntrance={animateEntrance}
			author={author}
			footer={footer}
			avatar={
				<span className="flex size-7 items-center justify-center rounded-full bg-icon-tile text-icon">
					<IconRobot size={15} stroke={1.5} />
				</span>
			}
		>
			<MarkdownLite text={content} />
		</ChatMessage>
	);
}

export interface AssistantPendingState {
	action: AiPendingAction;
	status: "pending" | "busy" | "approved" | "rejected";
}

/** Tactile confirmation button: a raised face over a hard lower edge.
    Pressing compresses it into the card (translate + shadow shrink)
    in ~120ms; reduced-motion keeps the raised look without travel. */
export function PhysicalDecisionButton({
	kind,
	disabled,
	onClick,
	children,
}: {
	kind: "approve" | "reject";
	disabled?: boolean;
	onClick: () => void;
	children: ReactNode;
}) {
	return (
		<button
			type="button"
			data-physical-button={kind}
			disabled={disabled}
			onClick={onClick}
			className={
				kind === "approve"
					? "inline-flex h-9 items-center justify-center gap-1.5 rounded-[9px] border border-[#bf4c14] bg-[linear-gradient(180deg,#ff7038_0%,#ff5e1f_55%,#e64d12_100%)] px-3.5 text-[13px] font-semibold text-white shadow-[0_3px_0_#9a3a0d,0_7px_14px_rgba(214,60,1,0.28)] transition-[translate,box-shadow,filter] duration-[120ms] ease-out hover:brightness-[1.04] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary active:translate-y-[2px] active:shadow-[0_1px_0_#9a3a0d,0_2px_6px_rgba(214,60,1,0.24)] disabled:cursor-not-allowed disabled:opacity-55 motion-reduce:transition-none motion-reduce:active:translate-y-0"
					: "inline-flex h-9 items-center justify-center gap-1.5 rounded-[9px] border border-destructive/55 bg-card px-3.5 text-[13px] font-semibold text-destructive-text shadow-[0_3px_0_rgba(127,29,29,0.34),0_7px_14px_rgba(0,0,0,0.12)] transition-[translate,box-shadow,background-color] duration-[120ms] ease-out hover:bg-destructive-bg focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary active:translate-y-[2px] active:shadow-[0_1px_0_rgba(127,29,29,0.34),0_2px_6px_rgba(0,0,0,0.10)] disabled:cursor-not-allowed disabled:opacity-55 motion-reduce:transition-none motion-reduce:active:translate-y-0"
			}
		>
			{children}
		</button>
	);
}

export function AssistantPendingActionCard({
	entry,
	author,
	onDecide,
}: {
	entry: AssistantPendingState;
	author: string;
	onDecide: (entry: AssistantPendingState, approve: boolean) => void;
}) {
	const { t, lang } = useLocale();
	const dir = localeMeta(lang)?.dir ?? "ltr";
	return (
		<ChatMessage
			side="incoming"
			author={author}
			avatar={
				<span className="flex size-7 items-center justify-center rounded-full bg-icon-tile text-icon">
					<IconRobot size={15} stroke={1.5} />
				</span>
			}
			bubbleProps={{ className: "border border-warning/50 bg-warning-bg" }}
		>
			<div dir={dir}>
				<div className="flex items-center gap-1.5 text-[12.5px] font-semibold text-warning-text">
					<IconSparkles size={15} stroke={1.5} className="shrink-0 text-icon" />
					{t("assistantPendingAction")}
					<code dir="ltr" className="ms-auto font-mono text-[11.5px] font-normal">
						{entry.action.tool}
					</code>
				</div>
				<p dir="auto" className="mt-1 text-start text-[13px] leading-relaxed">
					{entry.action.summary}
				</p>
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
					<div className="mt-3 flex flex-wrap gap-2 pb-1">
						<PhysicalDecisionButton
							kind="approve"
							disabled={entry.status === "busy"}
							onClick={() => onDecide(entry, true)}
						>
							<IconCheck size={15} stroke={1.5} />
							{t("assistantApprove")}
						</PhysicalDecisionButton>
						<PhysicalDecisionButton
							kind="reject"
							disabled={entry.status === "busy"}
							onClick={() => onDecide(entry, false)}
						>
							<IconX size={15} stroke={1.5} />
							{t("assistantReject")}
						</PhysicalDecisionButton>
					</div>
				)}
			</div>
		</ChatMessage>
	);
}

export function AssistantLoadingOlder() {
	const { t } = useLocale();
	return (
		<div
			role="status"
			aria-live="polite"
			className="pointer-events-none absolute start-1/2 top-2 z-40 flex -translate-x-1/2 items-center gap-2 rounded-full border bg-card/95 px-3 py-1.5 text-[12px] font-medium shadow-lg rtl:translate-x-1/2"
		>
			<span className="size-3.5 animate-spin rounded-full border-2 border-primary/30 border-t-primary motion-reduce:animate-none" />
			{t("assistantLoadingOlder")}
		</div>
	);
}

/** Nested Lenis instance for a chat scroll container, matching the
    panel's window smooth-scroll feel (lerp 0.1). The container is
    marked data-lenis-prevent so the window instance never double-
    handles its wheel events. Reduced motion keeps native scrolling. */
export function useAssistantSmoothScroll(
	viewportRef: RefObject<HTMLDivElement | null>,
	active: boolean,
) {
	const lenisRef = useRef<Lenis | null>(null);
	const reduceMotion = useReducedMotion();

	useEffect(() => {
		const viewport = viewportRef.current;
		if (!active || !viewport) return;
		viewport.dataset.lenisPrevent = "";
		if (reduceMotion) {
			viewport.dataset.ppmChatScroll = "native";
			return () => {
				delete viewport.dataset.ppmChatScroll;
			};
		}
		const content = viewport.firstElementChild;
		if (!(content instanceof HTMLElement)) return;
		const lenis = new Lenis({
			wrapper: viewport,
			content,
			eventsTarget: viewport,
			lerp: 0.1,
			smoothWheel: true,
			overscroll: false,
		});
		lenisRef.current = lenis;
		viewport.dataset.ppmChatScroll = "lenis";
		let rafId = 0;
		const raf = (time: number) => {
			lenis.raf(time);
			rafId = requestAnimationFrame(raf);
		};
		rafId = requestAnimationFrame(raf);
		return () => {
			cancelAnimationFrame(rafId);
			lenis.destroy();
			if (lenisRef.current === lenis) lenisRef.current = null;
			delete viewport.dataset.ppmChatScroll;
		};
	}, [active, reduceMotion, viewportRef]);

	return {
		scrollToImmediate: useCallback(
			(top: number) => {
				const viewport = viewportRef.current;
				if (!viewport) return;
				if (lenisRef.current) {
					lenisRef.current.resize();
					lenisRef.current.scrollTo(top, { immediate: true, force: true });
				} else {
					viewport.scrollTop = top;
				}
			},
			[viewportRef],
		),
		scrollToLatest: useCallback(() => {
			const viewport = viewportRef.current;
			if (!viewport) return;
			if (lenisRef.current) {
				lenisRef.current.resize();
				lenisRef.current.scrollTo(viewport.scrollHeight, {
					duration: 0.45,
					force: true,
				});
			} else {
				viewport.scrollTo({
					top: viewport.scrollHeight,
					behavior: reduceMotion ? "auto" : "smooth",
				});
			}
		}, [reduceMotion, viewportRef]),
	};
}

/* ---------- widget ---------- */

interface ChatMessage {
	key: string;
	id?: number;
	role: "user" | "assistant";
	content: string;
	createdAt?: number | string;
}

type PendingState = AssistantPendingState;

let localSeq = 0;
const nextKey = () => `m${++localSeq}`;

export function AssistantWidget({ isAdmin }: { isAdmin: boolean }) {
	const { t, lang } = useLocale();
	const dir = localeMeta(lang)?.dir ?? "ltr";
	const toast = useToast();
	const navigate = useNavigate();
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
	const [composerValue, setComposerValue] = useState<ComposerValue>([]);
	const [announced, setAnnounced] = useState(() => localStorage.getItem(ANNOUNCED_KEY) === "1");
	const [hasOpened, setHasOpened] = useState(() => localStorage.getItem(OPENED_KEY) === "1");
	const reduceMotion = useReducedMotion();
	const [sending, setSending] = useState(false);
	const [loadedConversation, setLoadedConversation] = useState<number | null>(null);
	const [hasMore, setHasMore] = useState(false);
	const [oldestId, setOldestId] = useState<number | null>(null);
	const [loadingOlder, setLoadingOlder] = useState(false);
	const loadingOlderRef = useRef(false);
	const prependAnchorRef = useRef<{ height: number; top: number } | null>(null);
	const inputRef = useRef<HTMLDivElement>(null);
	const chatScroll = useChatScroll({
		active: open,
		itemCount: messages.length + pending.length + (sending ? 1 : 0),
	});
	const smoothScroll = useAssistantSmoothScroll(chatScroll.viewportRef, open);
	const chatScrollForConversation = {
		...chatScroll,
		scrollToLatest: () => {
			chatScroll.atBottomRef.current = true;
			smoothScroll.scrollToLatest();
		},
	};

	// Keep stick-to-bottom authoritative while Lenis owns wheel motion:
	// a direct scrollTop write can otherwise be overwritten by an
	// in-flight smooth-scroll target when a reply arrives.
	useLayoutEffect(() => {
		if (!open || !chatScroll.atBottomRef.current) return;
		const viewport = chatScroll.viewportRef.current;
		if (viewport) smoothScroll.scrollToImmediate(viewport.scrollHeight);
	}, [
		chatScroll.atBottomRef,
		chatScroll.viewportRef,
		messages.length,
		open,
		pending.length,
		sending,
		smoothScroll,
	]);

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
			const conv = await api.aiConversation(id, { limit: 30 });
			setMessages(
				conv.messages
					.filter(isVisibleAssistantMessage)
					.map((m) => ({
						key: `s${m.id}`,
						id: m.id,
						role: m.role as "user" | "assistant",
						content: m.content,
						createdAt: m.created_at,
					})),
			);
			setPending(
				(conv.pending_actions ?? []).map((action) => ({
					action,
					status: "pending" as const,
				})),
			);
			setHasMore(Boolean(conv.has_more));
			setOldestId(conv.oldest_id ?? conv.messages[0]?.id ?? null);
			setLoadedConversation(id);
		} catch {
			// Conversation was deleted (archive page) — start fresh.
			localStorage.removeItem(CONVERSATION_KEY);
			setConversationId(null);
			setMessages([]);
			setPending([]);
			setHasMore(false);
			setOldestId(null);
			setLoadedConversation(null);
		}
	}, []);

	const loadOlder = useCallback(async () => {
		if (
			!conversationId ||
			!hasMore ||
			oldestId == null ||
			loadingOlderRef.current
		)
			return;
		const viewport = chatScroll.viewportRef.current;
		if (viewport) {
			prependAnchorRef.current = {
				height: viewport.scrollHeight,
				top: viewport.scrollTop,
			};
		}
		loadingOlderRef.current = true;
		setLoadingOlder(true);
		try {
			const conv = await api.aiConversation(conversationId, {
				limit: 30,
				before: oldestId,
			});
			const older = conv.messages
				.filter(isVisibleAssistantMessage)
				.map((m) => ({
					key: `s${m.id}`,
					id: m.id,
					role: m.role as "user" | "assistant",
					content: m.content,
					createdAt: m.created_at,
				}));
			setMessages((prev) => {
				const seen = new Set(prev.map((m) => m.id).filter((id) => id != null));
				return [...older.filter((m) => !seen.has(m.id)), ...prev];
			});
			setPending((prev) => {
				const seen = new Set(prev.map((entry) => entry.action.action_id));
				return [
					...prev,
					...(conv.pending_actions ?? [])
						.filter((action) => !seen.has(action.action_id))
						.map((action) => ({ action, status: "pending" as const })),
				];
			});
			setHasMore(Boolean(conv.has_more));
			setOldestId(conv.oldest_id ?? conv.messages[0]?.id ?? null);
		} catch {
			prependAnchorRef.current = null;
			toast.push("error", t("assistantError"));
		} finally {
			loadingOlderRef.current = false;
			setLoadingOlder(false);
		}
	}, [chatScroll.viewportRef, conversationId, hasMore, oldestId, t, toast]);

	// Restore the exact reading position after older messages prepend.
	useLayoutEffect(() => {
		const anchor = prependAnchorRef.current;
		const viewport = chatScroll.viewportRef.current;
		if (!anchor || !viewport || loadingOlder) return;
		prependAnchorRef.current = null;
		smoothScroll.scrollToImmediate(
			anchor.top + (viewport.scrollHeight - anchor.height),
		);
	}, [chatScroll.viewportRef, loadingOlder, messages.length, smoothScroll]);

	// Fetch the previous page as the reader approaches the top.
	useEffect(() => {
		if (!open || !hasMore) return;
		const viewport = chatScroll.viewportRef.current;
		if (!viewport) return;
		const onScroll = () => {
			if (viewport.scrollTop <= 96) void loadOlder();
		};
		viewport.addEventListener("scroll", onScroll, { passive: true });
		return () => viewport.removeEventListener("scroll", onScroll);
	}, [chatScroll.viewportRef, hasMore, loadOlder, open]);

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
			const detail = (e as CustomEvent<{ conversationId?: number; prompt?: string }>).detail;
			const id = detail?.conversationId;
			if (detail?.prompt) setComposerValue([{ type: "text", text: detail.prompt }]);
			if (id) {
				setConversationId(id);
				localStorage.setItem(CONVERSATION_KEY, String(id));
				setLoadedConversation(null);
			}
			setOpen(true);
			setHasOpened(true);
			localStorage.setItem(OPENED_KEY, "1");
			setAnnounced(true);
			localStorage.setItem(ANNOUNCED_KEY, "1");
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
		if (!open) return;
		const onKey = (e: KeyboardEvent) => {
			if (e.key === "Escape") setOpen(false);
		};
		window.addEventListener("keydown", onKey);
		return () => window.removeEventListener("keydown", onKey);
	}, [open]);

	const dismissAnnouncement = () => {
		setAnnounced(true);
		localStorage.setItem(ANNOUNCED_KEY, "1");
	};

	/* The announcement must not sit over page content indefinitely:
	   it dismisses itself after 15s (same persisted flag as manual). */
	useEffect(() => {
		if (announced || open) return;
		const timer = window.setTimeout(dismissAnnouncement, 15_000);
		return () => window.clearTimeout(timer);
		// eslint-disable-next-line react-hooks/exhaustive-deps
	}, [announced, open]);
	if (!isAdmin) return null;

	const openChat = () => {
		setOpen(true);
		setHasOpened(true);
		localStorage.setItem(OPENED_KEY, "1");
		setAnnounced(true);
		localStorage.setItem(ANNOUNCED_KEY, "1");
	};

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
		setHasMore(false);
		setOldestId(null);
		localStorage.removeItem(CONVERSATION_KEY);
		inputRef.current?.focus();
	};

	const applyReply = (reply: AiChatReply) => {
		setConversationId(reply.conversation_id);
		setLoadedConversation(reply.conversation_id);
		localStorage.setItem(CONVERSATION_KEY, String(reply.conversation_id));
		if (reply.reply.trim())
			setMessages((prev) => [
				...prev,
				{
					key: nextKey(),
					role: "assistant",
					content: reply.reply,
					createdAt: Math.floor(Date.now() / 1000),
				},
			]);
		if (reply.pending_actions?.length)
			setPending((prev) => {
				const seen = new Set(prev.map((entry) => entry.action.action_id));
				return [
					...prev,
					...reply.pending_actions
						.filter((action) => !seen.has(action.action_id))
						.map((action) => ({ action, status: "pending" as const })),
				];
			});
		if (
			reply.navigate_to &&
			reply.navigate_to.startsWith("/") &&
			!reply.navigate_to.startsWith("//")
		) {
			navigate(reply.navigate_to);
			if (window.innerWidth < 768) setOpen(false);
		}
	};

	const send = async () => {
		const message = getComposerText(composerValue).trim();
		if (!message || sending) return;
		const draft = composerValue;
		const optimisticKey = nextKey();
		setComposerValue([]);
		setMessages((prev) => [
			...prev,
			{
				key: optimisticKey,
				role: "user",
				content: message,
				createdAt: Math.floor(Date.now() / 1000),
			},
		]);
		setSending(true);
		try {
			const reply = await api.aiChat({
				conversation_id: conversationId ?? undefined,
				provider_id: providerId ?? undefined,
				message,
			});
			applyReply(reply);
		} catch (e) {
			/* Send failed: drop the optimistic bubble and give the draft
			   back (unless the user already typed something new). */
			setMessages((prev) => prev.filter((m) => m.key !== optimisticKey));
			setComposerValue((prev) => (getComposerText(prev).trim() ? prev : draft));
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
			<div dir={dir} className="fixed end-[18px] bottom-[18px] z-50 flex flex-col items-end gap-3">
				{!announced && (
					<motion.div
						role="status"
						initial={reduceMotion ? false : { opacity: 0, transform: "translateY(8px) scale(0.97)" }}
						animate={{ opacity: 1, transform: "translateY(0px) scale(1)" }}
						transition={{ duration: reduceMotion ? 0 : 0.35, ease: [0.22, 1, 0.36, 1] }}
						className="w-64 max-w-[calc(100vw-36px)] rounded-[9px] border bg-card p-3 shadow-2xl"
					>
						<div className="flex items-start gap-[9px]">
							<span className="flex size-9 shrink-0 items-center justify-center rounded-[9px] bg-icon-tile text-icon">
								<IconSparkles size={18} stroke={1.5} />
							</span>
							<div className="min-w-0 flex-1">
								<p className="text-[14px] font-semibold">{t("assistantAnnounceTitle")}</p>
								<p className="mt-1 text-[13px] leading-relaxed text-muted-foreground">
									{t("assistantAnnounceBody")}
								</p>
							</div>
							<Button
								variant="ghost"
								size="sm"
								iconOnly
								title={t("assistantAnnounceDismiss")}
								aria-label={t("assistantAnnounceDismiss")}
								onClick={dismissAnnouncement}
							>
								<IconX size={15} stroke={1.5} />
							</Button>
						</div>
						<div className="mt-3 flex justify-end gap-2">
							<Button variant="ghost" size="sm" onClick={dismissAnnouncement}>
								{t("assistantAnnounceDismiss")}
							</Button>
							<Button variant="primary" size="sm" onClick={openChat}>
								{t("assistantAnnounceOpen")}
							</Button>
						</div>
					</motion.div>
				)}
				<button
					type="button"
					aria-label={t("assistantOpen")}
					title={t("assistantOpen")}
					onClick={openChat}
					className="relative flex size-12 items-center justify-center rounded-full bg-[image:var(--brand-gradient)] text-white shadow-lg transition-transform hover:scale-105 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary"
				>
					{!hasOpened && (
						<span
							aria-hidden="true"
							className="absolute inset-0 animate-ping rounded-full bg-primary/40 motion-reduce:hidden"
						/>
					)}
					<IconSparkles size={22} stroke={1.5} className="relative" />
				</button>
			</div>
		);
	}

	return (
		<section
			dir={dir}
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
					<ChatConversation
						scroll={chatScrollForConversation}
						label={t("assistant")}
						jumpLabel={t("assistantJumpLatest")}
						contentClassName="pt-3"
						overlay={loadingOlder ? <AssistantLoadingOlder /> : undefined}
					>
						<div className="flex flex-col gap-3">
							{messages.length === 0 && (
								<AssistantChatMessage role="assistant" content={t("assistantGreeting")} author={t("assistant")} />
							)}
							{messages.map((m, i) => (
								<AssistantChatMessage
									key={m.key}
									role={m.role}
									content={m.content}
									author={t("assistant")}
									grouped={i > 0 && messages[i - 1].role === m.role}
									animateEntrance={m.key.startsWith("m")}
									createdAt={m.createdAt}
								/>
							))}
							{pending.map((entry) => (
								<AssistantPendingActionCard
									key={entry.action.action_id}
									entry={entry}
									author={t("assistant")}
									onDecide={(item, approve) => void decide(item, approve)}
								/>
							))}
							<ChatTypingIndicator visible={sending} label={t("assistantThinking")} />
						</div>
					</ChatConversation>
					<div dir={dir} className="shrink-0 px-3 pb-3">
						<Composer
							layout="adaptive"
							submitOnEnter="always"
							value={composerValue}
							onValueChange={setComposerValue}
							onSubmit={() => void send()}
							submitDisabled={sending || !getComposerText(composerValue).trim()}
							className="[--composer-max-rows:5]"
						>
							<ComposerInput
								dir="auto"
								className="text-start"
								ref={inputRef}
								aria-label={t("assistantPlaceholder")}
								placeholder={t("assistantPlaceholder")}
							/>
							<ComposerActions>
								<ComposerActionGroup align="end">
									<ComposerSubmit
										aria-label={t("assistantSend")}
										render={
											<CossButton
												aria-label={t("assistantSend")}
												title={t("assistantSend")}
												className="rounded-full before:rounded-full"
												size="icon"
											>
												<ArrowUpIcon aria-hidden="true" className="size-4" />
											</CossButton>
										}
									/>
								</ComposerActionGroup>
							</ComposerActions>
						</Composer>
					</div>
				</>
			)}
		</section>
	);
}
