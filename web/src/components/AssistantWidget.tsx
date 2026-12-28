import {
	IconCheck,
	IconFileText,
	IconMessagePlus,
	IconPaperclip,
	IconPhoto,
	IconRobot,
	IconSettings,
	IconSparkles,
	IconX,
} from "@tabler/icons-react";
import { ArrowUpIcon, SquareIcon } from "lucide-react";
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
	type AiAttachmentMeta,
	type AiChatReply,
	type AiProgressEvent,
	type AiPendingAction,
	type AiProvider,
} from "../api/client";
import { localeMeta, useLocale } from "../context/LocaleContext";
import type { Dict } from "../i18n/fa";
import { useToast } from "../context/ToastContext";
import { getComposerText, type ComposerValue } from "../lib/composer-document";
import { useChatScroll } from "../hooks/use-chat-scroll";
import { Button, SelectField } from "./primitives";
import { Button as CossButton } from "./ui/button";
import { ChatConversation } from "./ui/chat-conversation";
import { ChatMessage } from "./ui/chat-message";
import { Progress } from "./ui/progress";
import { Spinner } from "./ui/spinner";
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
	attachments,
}: {
	role: "user" | "assistant";
	content: string;
	grouped?: boolean;
	animateEntrance?: boolean;
	author?: string;
	createdAt?: number | string;
	timestampWithDate?: boolean;
	/** Attachment metadata kept in history (name/type/size only). */
	attachments?: AiAttachmentMeta[];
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
				{content && (
					<span dir="auto" className="block text-start break-words">
						{content}
					</span>
				)}
				{attachments && attachments.length > 0 && (
					<div className={content ? "mt-1.5" : undefined}>
						<AssistantAttachmentChips
							items={attachments.map((a, i) => ({
								id: `${a.name}-${i}`,
								name: a.name,
								size: a.size,
								kind: a.kind,
							}))}
						/>
					</div>
				)}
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
	/** Timeline position: the confirmation card renders inline in the
	    chat at this sequence, as a continuation of the conversation —
	    never in a separate list after all messages. Messages carry the
	    same sequence space, so a reply that follows an approval renders
	    below the (now decided) card, not above it. */
	seq: number;
	/** Key/id of the message that proposed this action, when known. */
	anchor?: string;
}

/** Similar proposals (same tool, same proposing message, same decision
    state) collapse into ONE confirmation message with one decision,
    instead of one card per request. */
export function groupPendingActions(
	entries: AssistantPendingState[],
): AssistantPendingState[][] {
	const groups = new Map<string, AssistantPendingState[]>();
	for (const entry of entries) {
		const bucket =
			entry.status === "approved" || entry.status === "rejected"
				? entry.status
				: "open";
		const key = `${entry.anchor ?? ""}|${entry.action.tool}|${bucket}`;
		const group = groups.get(key);
		if (group) group.push(entry);
		else groups.set(key, [entry]);
	}
	return [...groups.values()].sort(
		(a, b) => Math.min(...a.map((e) => e.seq)) - Math.min(...b.map((e) => e.seq)),
	);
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
	return (
		<AssistantPendingGroupCard
			entries={[entry]}
			author={author}
			onDecide={(entries, approve) => onDecide(entries[0], approve)}
		/>
	);
}

/** One confirmation message for a group of similar proposals: every
    request is listed inside the single card and one approve/reject
    decides the whole group. */
export function AssistantPendingGroupCard({
	entries,
	author,
	onDecide,
}: {
	entries: AssistantPendingState[];
	author: string;
	onDecide: (entries: AssistantPendingState[], approve: boolean) => void;
}) {
	const { t, lang } = useLocale();
	const dir = localeMeta(lang)?.dir ?? "ltr";
	const first = entries[0];
	const decided =
		first.status === "approved" || first.status === "rejected" ? first.status : null;
	const busy = entries.some((entry) => entry.status === "busy");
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
					{entries.length > 1
						? t("assistantPendingActions").replace("{n}", String(entries.length))
						: t("assistantPendingAction")}
					<code dir="ltr" className="ms-auto font-mono text-[11.5px] font-normal">
						{first.action.tool}
					</code>
				</div>
				<div className={entries.length > 1 ? "mt-1 divide-y divide-warning/30" : undefined}>
					{entries.map((entry) => (
						<div key={entry.action.action_id} className={entries.length > 1 ? "py-1.5 first:pt-0.5 last:pb-0" : undefined}>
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
						</div>
					))}
				</div>
				{decided ? (
					<p className="mt-2 flex items-center gap-1.5 text-[12.5px] font-medium text-muted-foreground">
						{decided === "approved" ? (
							<IconCheck size={15} stroke={1.5} className="text-success" />
						) : (
							<IconX size={15} stroke={1.5} className="text-destructive" />
						)}
						{t(decided === "approved" ? "assistantApproved" : "assistantRejected")}
					</p>
				) : (
					<div className="mt-3 flex flex-wrap gap-2 pb-1">
						<PhysicalDecisionButton
							kind="approve"
							disabled={busy}
							onClick={() => onDecide(entries, true)}
						>
							<IconCheck size={15} stroke={1.5} />
							{t(entries.length > 1 ? "assistantApproveAll" : "assistantApprove")}
						</PhysicalDecisionButton>
						<PhysicalDecisionButton
							kind="reject"
							disabled={busy}
							onClick={() => onDecide(entries, false)}
						>
							<IconX size={15} stroke={1.5} />
							{t(entries.length > 1 ? "assistantRejectAll" : "assistantReject")}
						</PhysicalDecisionButton>
					</div>
				)}
			</div>
		</ChatMessage>
	);
}

/** Working state while the assistant executes — never a typing
    indicator, which would imply the assistant is merely composing
    text. Built only from existing coss pieces (Spinner, Progress)
    and the chat's own avatar tile / bubble anatomy. */
export interface AssistantProgress {
	/** 0..100, derived only from real agent-loop events. */
	percent: number;
	label: string;
	tokens: number;
}

export function AssistantWorkingIndicator({
	visible,
	progress,
}: {
	visible: boolean;
	progress?: AssistantProgress | null;
}) {
	const { t } = useLocale();
	if (!visible) return null;
	return (
		<div role="status" aria-live="polite" className="flex items-center gap-2">
			<span className="flex size-7 shrink-0 items-center justify-center rounded-full bg-icon-tile text-icon">
				<IconSparkles size={15} stroke={1.5} className="animate-pulse motion-reduce:animate-none" />
			</span>
			<div className="flex items-center gap-2.5 rounded-[9px] border bg-card px-3 py-2 shadow-sm">
				<Spinner className="size-3.5 shrink-0 text-primary" />
				<span className="text-[12.5px] font-medium text-muted-foreground">
					{progress ? progress.label : t("assistantWorking")}
					{progress && progress.tokens > 0
						? ` · ${t("assistantTokens").replace("{count}", String(progress.tokens))}`
						: ""}
				</span>
				<Progress
					value={progress ? progress.percent : null}
					className="w-24 shrink-0"
					aria-label={t("assistantWorking")}
				/>
				{progress ? (
					<span className="text-[12.5px] font-medium text-muted-foreground tabular-nums">
						{Math.round(progress.percent)}%
					</span>
				) : null}
			</div>
		</div>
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

/* ---------- chat attachments (widget + assistant page) ---------- */

/** Bounds mirrored on the server, which re-validates everything:
    at most 4 files, each at most 5 MB, images png/jpeg/webp/gif,
    text txt/md/log/json/csv/yaml/yml/conf/ini. */
export const ASSISTANT_MAX_ATTACHMENTS = 4;
export const ASSISTANT_MAX_ATTACHMENT_BYTES = 5 * 1024 * 1024;
export const ASSISTANT_ATTACHMENT_ACCEPT =
	".png,.jpg,.jpeg,.webp,.gif,.txt,.md,.log,.json,.csv,.yaml,.yml,.conf,.ini," +
	"image/png,image/jpeg,image/webp,image/gif,text/plain,text/markdown," +
	"application/json,text/csv,application/yaml";

const ATTACHMENT_IMAGE_MEDIA: Record<string, string> = {
	png: "image/png",
	jpg: "image/jpeg",
	jpeg: "image/jpeg",
	webp: "image/webp",
	gif: "image/gif",
};
const ATTACHMENT_TEXT_MEDIA: Record<string, string> = {
	txt: "text/plain",
	log: "text/plain",
	conf: "text/plain",
	ini: "text/plain",
	md: "text/markdown",
	json: "application/json",
	csv: "text/csv",
	yaml: "application/yaml",
	yml: "application/yaml",
};

export interface AssistantPendingAttachment {
	id: string;
	name: string;
	media_type: string;
	size: number;
	kind: "image" | "text";
	data_base64: string;
	/** Object URL thumbnail for images (revoked on remove/send). */
	previewUrl?: string;
}

export interface AssistantAttachmentChipItem {
	id: string;
	name: string;
	size: number;
	kind: string;
	previewUrl?: string;
}

export type AssistantAttachmentErrorCode =
	| "too_many"
	| "too_large"
	| "unsupported"
	| "invalid";

export interface AssistantAttachmentError {
	code: AssistantAttachmentErrorCode;
	name: string;
}

export function formatAssistantAttachmentSize(size: number): string {
	if (size < 1024) return `${size} B`;
	if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
	return `${(size / (1024 * 1024)).toFixed(1)} MB`;
}

export function assistantAttachmentErrorText(
	t: (key: keyof Dict) => string,
	error: AssistantAttachmentError,
): string {
	switch (error.code) {
		case "too_many":
			return t("assistantAttachmentTooMany");
		case "too_large":
			return t("assistantAttachmentTooLarge").replace("{name}", error.name);
		case "unsupported":
			return t("assistantAttachmentUnsupported").replace("{name}", error.name);
		default:
			return t("assistantAttachmentInvalid").replace("{name}", error.name);
	}
}

/** Localize a server attachment refusal (`attachment_*` codes);
    any other server message passes through unchanged. */
export function assistantServerErrorText(
	t: (key: keyof Dict) => string,
	message: string,
): string {
	const name = message.match(/"([^"]+)"/)?.[1] ?? "";
	if (message.startsWith("attachment_too_many"))
		return assistantAttachmentErrorText(t, { code: "too_many", name });
	if (message.startsWith("attachment_too_large"))
		return assistantAttachmentErrorText(t, { code: "too_large", name });
	if (message.startsWith("attachment_unsupported_type"))
		return assistantAttachmentErrorText(t, { code: "unsupported", name });
	if (message.startsWith("attachment_invalid"))
		return assistantAttachmentErrorText(t, { code: "invalid", name });
	return message;
}

/** Localized label for the dual-model routing stages streamed as
    SSE progress (vision extraction, analysis, direct image, and
    the transparent vision-failure fallback). */
export function assistantStageLabel(
	t: (key: keyof Dict) => string,
	event: AiProgressEvent,
): string | null {
	const model = event.model ?? "";
	switch (event.stage) {
		case "vision":
			return t("assistantStageVision").replace("{model}", model);
		case "analysis":
			return t("assistantStageAnalysis").replace("{model}", model);
		case "direct_image":
			return t("assistantStageDirectImage").replace("{model}", model);
		case "vision_fallback":
			return t("assistantStageVisionFallback").replace("{model}", model);
		case "thinking":
			return t("assistantStageThinking");
		default:
			return null;
	}
}

let attachmentSeq = 0;

/** Read and validate picked files client-side (the server checks
    again). Rejected files come back as localized-error codes with
    guidance; accepted ones carry base64 for the chat request. */
export async function readAssistantAttachments(
	files: FileList | File[],
	currentCount: number,
): Promise<{
	added: AssistantPendingAttachment[];
	errors: AssistantAttachmentError[];
}> {
	const added: AssistantPendingAttachment[] = [];
	const errors: AssistantAttachmentError[] = [];
	for (const file of Array.from(files)) {
		if (currentCount + added.length >= ASSISTANT_MAX_ATTACHMENTS) {
			errors.push({ code: "too_many", name: file.name });
			break;
		}
		const ext = file.name.split(".").pop()?.toLowerCase() ?? "";
		const imageMedia = ATTACHMENT_IMAGE_MEDIA[ext];
		const textMedia = ATTACHMENT_TEXT_MEDIA[ext];
		if (!imageMedia && !textMedia) {
			errors.push({ code: "unsupported", name: file.name });
			continue;
		}
		if (file.size === 0 || file.size > ASSISTANT_MAX_ATTACHMENT_BYTES) {
			errors.push({
				code: file.size === 0 ? "invalid" : "too_large",
				name: file.name,
			});
			continue;
		}
		// A contradicting browser-reported type is refused here too;
		// ""/octet-stream are common for allowed text extensions and
		// the server's magic-byte/UTF-8 checks decide those.
		const claimed = file.type.toLowerCase();
		const canonical = imageMedia ?? textMedia;
		const claimOk =
			!claimed ||
			claimed === canonical ||
			claimed === "application/octet-stream" ||
			(!imageMedia && claimed === "text/plain") ||
			(ext === "csv" && claimed === "application/vnd.ms-excel") ||
			((ext === "yaml" || ext === "yml") &&
				["application/x-yaml", "text/yaml", "text/x-yaml"].includes(claimed));
		if (!claimOk) {
			errors.push({ code: "unsupported", name: file.name });
			continue;
		}
		try {
			const buffer = await file.arrayBuffer();
			const bytes = new Uint8Array(buffer);
			let binary = "";
			const chunk = 0x8000;
			for (let i = 0; i < bytes.length; i += chunk)
				binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
			added.push({
				id: `att${++attachmentSeq}`,
				name: file.name,
				media_type: canonical,
				size: file.size,
				kind: imageMedia ? "image" : "text",
				data_base64: btoa(binary),
				previewUrl: imageMedia ? URL.createObjectURL(file) : undefined,
			});
		} catch {
			errors.push({ code: "invalid", name: file.name });
		}
	}
	return { added, errors };
}

export function releaseAssistantAttachments(
	attachments: AssistantPendingAttachment[],
) {
	for (const attachment of attachments)
		if (attachment.previewUrl) URL.revokeObjectURL(attachment.previewUrl);
}

/** Attachment preview chips: thumbnail for images, name + size for
    every file, and a remove button while composing. */
export function AssistantAttachmentChips({
	items,
	onRemove,
}: {
	items: AssistantAttachmentChipItem[];
	onRemove?: (id: string) => void;
}) {
	const { t } = useLocale();
	if (items.length === 0) return null;
	return (
		<ul className="flex flex-wrap gap-1.5" aria-label={t("assistantAttach")}>
			{items.map((item) => (
				<li
					key={item.id}
					className="flex max-w-full items-center gap-1.5 rounded-[9px] border bg-card py-1 ps-1 pe-1.5 text-[12px] shadow-sm"
				>
					{item.previewUrl ? (
						<img
							src={item.previewUrl}
							alt=""
							className="size-7 shrink-0 rounded-md object-cover"
						/>
					) : (
						<span className="flex size-7 shrink-0 items-center justify-center rounded-md bg-icon-tile text-icon">
							{item.kind === "image" ? (
								<IconPhoto size={15} stroke={1.5} />
							) : (
								<IconFileText size={15} stroke={1.5} />
							)}
						</span>
					)}
					<span dir="ltr" className="min-w-0 truncate font-medium">
						{item.name}
					</span>
					<span className="shrink-0 text-muted-foreground tabular-nums">
						{formatAssistantAttachmentSize(item.size)}
					</span>
					{onRemove && (
						<button
							type="button"
							aria-label={`${t("assistantRemoveAttachment")}: ${item.name}`}
							title={t("assistantRemoveAttachment")}
							className="flex size-5 shrink-0 items-center justify-center rounded-full text-muted-foreground hover:bg-accent hover:text-foreground focus-visible:outline-2 focus-visible:outline-primary"
							onClick={() => onRemove(item.id)}
						>
							<IconX size={13} stroke={1.5} />
						</button>
					)}
				</li>
			))}
		</ul>
	);
}

/** Coss attach button + hidden file picker (mobile and desktop:
    the native picker offers camera/gallery/files where available). */
export function AssistantAttachButton({
	disabled,
	onFiles,
}: {
	disabled?: boolean;
	onFiles: (files: FileList) => void;
}) {
	const { t } = useLocale();
	const inputRef = useRef<HTMLInputElement>(null);
	return (
		<>
			<input
				ref={inputRef}
				type="file"
				multiple
				accept={ASSISTANT_ATTACHMENT_ACCEPT}
				className="hidden"
				aria-hidden="true"
				tabIndex={-1}
				onChange={(e) => {
					if (e.target.files?.length) onFiles(e.target.files);
					e.target.value = "";
				}}
			/>
			<CossButton
				type="button"
				variant="ghost"
				size="icon"
				disabled={disabled}
				aria-label={t("assistantAttach")}
				title={`${t("assistantAttach")} — ${t("assistantAttachmentHint")}`}
				className="rounded-full before:rounded-full"
				onClick={() => inputRef.current?.click()}
			>
				<IconPaperclip aria-hidden="true" className="size-4" />
			</CossButton>
		</>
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
	attachments?: AiAttachmentMeta[];
	createdAt?: number | string;
	/** Shared timeline sequence with pending confirmation cards. */
	seq: number;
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
	const [attachments, setAttachments] = useState<AssistantPendingAttachment[]>([]);
	const [announced, setAnnounced] = useState(() => localStorage.getItem(ANNOUNCED_KEY) === "1");
	const [hasOpened, setHasOpened] = useState(() => localStorage.getItem(OPENED_KEY) === "1");
	const reduceMotion = useReducedMotion();
	const [sending, setSending] = useState(false);
	const [progress, setProgress] = useState<AssistantProgress | null>(null);
	const [loadedConversation, setLoadedConversation] = useState<number | null>(null);
	const [hasMore, setHasMore] = useState(false);
	const [oldestId, setOldestId] = useState<number | null>(null);
	const [loadingOlder, setLoadingOlder] = useState(false);
	const loadingOlderRef = useRef(false);
	const seqRef = useRef(0);
	const messagesRef = useRef<ChatMessage[]>([]);
	const abortRef = useRef<AbortController | null>(null);
	const prependAnchorRef = useRef<{ height: number; top: number } | null>(null);
	const inputRef = useRef<HTMLDivElement>(null);
	const chatScroll = useChatScroll({
		active: open,
		itemCount: messages.length + pending.length + (sending ? 1 : 0),
	});
	const smoothScroll = useAssistantSmoothScroll(chatScroll.viewportRef, open);
	messagesRef.current = messages;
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
			const visible = conv.messages.filter(isVisibleAssistantMessage);
			seqRef.current = visible.length * 2;
			setMessages(
				visible.map((m, i) => ({
					key: `s${m.id}`,
					id: m.id,
					role: m.role as "user" | "assistant",
					content: m.content,
					attachments: m.attachments,
					createdAt: m.created_at,
					seq: i * 2,
				})),
			);
			/* Confirmation cards sit inline right after the message that
			   proposed them; proposals whose message is outside the loaded
			   page keep their chronological place before it. */
			const anchored = new Map<string, { seq: number; anchor: string }>();
			visible.forEach((m, i) => {
				for (const action of m.pending_actions ?? [])
					anchored.set(action.action_id, { seq: i * 2 + 1, anchor: `s${m.id}` });
			});
			setPending(
				(conv.pending_actions ?? []).map((action) => ({
					action,
					status: "pending" as const,
					seq: anchored.get(action.action_id)?.seq ?? -1,
					anchor: anchored.get(action.action_id)?.anchor,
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
			const visibleOlder = conv.messages.filter(isVisibleAssistantMessage);
			/* Older page sequences sit below everything already loaded. */
			const base = Math.min(0, ...messagesRef.current.map((m) => m.seq)) - visibleOlder.length * 2;
			const older = visibleOlder.map((m, i) => ({
				key: `s${m.id}`,
				id: m.id,
				role: m.role as "user" | "assistant",
				content: m.content,
				attachments: m.attachments,
				createdAt: m.created_at,
				seq: base + i * 2,
			}));
			setMessages((prev) => {
				const seen = new Set(prev.map((m) => m.id).filter((id) => id != null));
				return [...older.filter((m) => !seen.has(m.id)), ...prev];
			});
			const anchored = new Map<string, { seq: number; anchor: string }>();
			visibleOlder.forEach((m, i) => {
				for (const action of m.pending_actions ?? [])
					anchored.set(action.action_id, { seq: base + i * 2 + 1, anchor: `s${m.id}` });
			});
			setPending((prev) => {
				const seen = new Set(prev.map((entry) => entry.action.action_id));
				/* Already-known orphan cards gain their real anchor once
				   their proposing message page loads. */
				const updated = prev.map((entry) => {
					const found = anchored.get(entry.action.action_id);
					return found && entry.seq < 0 ? { ...entry, ...found } : entry;
				});
				return [
					...updated,
					...(conv.pending_actions ?? [])
						.filter((action) => !seen.has(action.action_id))
						.map((action) => ({
							action,
							status: "pending" as const,
							seq: anchored.get(action.action_id)?.seq ?? -1,
							anchor: anchored.get(action.action_id)?.anchor,
						})),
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
		releaseAssistantAttachments(attachments);
		setAttachments([]);
		seqRef.current = 0;
		setConversationId(null);
		setLoadedConversation(null);
		setMessages([]);
		setPending([]);
		setHasMore(false);
		setOldestId(null);
		localStorage.removeItem(CONVERSATION_KEY);
		inputRef.current?.focus();
	};

	const addAttachments = async (files: FileList) => {
		const { added, errors } = await readAssistantAttachments(
			files,
			attachments.length,
		);
		if (added.length) setAttachments((prev) => [...prev, ...added]);
		for (const error of errors)
			toast.push("error", assistantAttachmentErrorText(t, error));
	};

	const removeAttachment = (id: string) => {
		setAttachments((prev) => {
			releaseAssistantAttachments(prev.filter((a) => a.id === id));
			return prev.filter((a) => a.id !== id);
		});
	};

	const applyReply = (reply: AiChatReply) => {
		setConversationId(reply.conversation_id);
		setLoadedConversation(reply.conversation_id);
		localStorage.setItem(CONVERSATION_KEY, String(reply.conversation_id));
		const replyKey = nextKey();
		const replySeq = seqRef.current++;
		if (reply.reply.trim())
			setMessages((prev) => [
				...prev,
				{
					key: replyKey,
					role: "assistant",
					content: reply.reply,
					createdAt: Math.floor(Date.now() / 1000),
					seq: replySeq,
				},
			]);
		if (reply.pending_actions?.length) {
			/* The confirmation card continues the chat right after the
			   proposing reply — same timeline, next sequence. */
			const cardSeq = seqRef.current++;
			setPending((prev) => {
				const seen = new Set(prev.map((entry) => entry.action.action_id));
				return [
					...prev,
					...reply.pending_actions
						.filter((action) => !seen.has(action.action_id))
						.map((action) => ({
							action,
							status: "pending" as const,
							seq: cardSeq,
							anchor: replyKey,
						})),
				];
			});
		}
		if (
			reply.navigate_to &&
			reply.navigate_to.startsWith("/") &&
			!reply.navigate_to.startsWith("//")
		) {
			navigate(reply.navigate_to);
			if (window.innerWidth < 768) setOpen(false);
		}
	};

	const stopSending = () => {
		abortRef.current?.abort();
	};

	const send = async () => {
		const message = getComposerText(composerValue).trim();
		if ((!message && attachments.length === 0) || sending) return;
		const draft = composerValue;
		const draftAttachments = attachments;
		const optimisticKey = nextKey();
		setComposerValue([]);
		setAttachments([]);
		setMessages((prev) => [
			...prev,
			{
				key: optimisticKey,
				role: "user",
				content: message,
				attachments: draftAttachments.map((a) => ({
					name: a.name,
					media_type: a.media_type,
					size: a.size,
					kind: a.kind,
				})),
				createdAt: Math.floor(Date.now() / 1000),
				seq: seqRef.current++,
			},
		]);
		setSending(true);
		setProgress({ percent: 2, label: t("assistantStageThinking"), tokens: 0 });
		const controller = new AbortController();
		abortRef.current = controller;
		/* Real progress: every SSE event is an actual agent-loop
		   step (provider round, token usage, tool execution), and
		   the bar only ever moves forward on those events. */
		let tokens = 0;
		const onProgress = (event: AiProgressEvent) => {
			const maxRounds = event.max_rounds ?? 8;
			const round = event.round ?? 1;
			if (event.type === "provider_reply" && event.tokens) tokens += event.tokens;
			setProgress((prev) => {
				const base = ((round - 1) / maxRounds) * 90;
				let percent = prev?.percent ?? 2;
				let label = prev?.label ?? t("assistantStageThinking");
				if (event.type === "stage") {
					percent = Math.max(
						percent,
						event.stage === "vision"
							? 8
							: event.stage === "analysis" ||
								  event.stage === "direct_image" ||
								  event.stage === "vision_fallback"
								? 15
								: base + 5,
					);
					label = assistantStageLabel(t, event) ?? t("assistantStageThinking");
				} else if (event.type === "provider_reply") {
					percent = Math.max(percent, base + 45 / maxRounds + 5);
					label = event.tool_calls?.length
						? t("assistantStageTool").replace("{tool}", event.tool_calls[0])
						: t("assistantStageThinking");
				} else if (event.type === "tool_start" && event.tool) {
					percent = Math.max(percent, base + 60 / maxRounds + 5);
					label = t("assistantStageTool").replace("{tool}", event.tool);
				} else if (event.type === "tool_done") {
					percent = Math.max(percent, base + 85 / maxRounds + 5);
				} else if (event.type === "pending") {
					percent = 100;
					label = t("assistantStagePending");
				}
				return { percent: Math.min(percent, 100), label, tokens };
			});
		};
		try {
			const reply = await api.aiChatStream(
				{
					conversation_id: conversationId ?? undefined,
					provider_id: providerId ?? undefined,
					message,
					attachments: draftAttachments.length
						? draftAttachments.map((a) => ({
								name: a.name,
								media_type: a.media_type,
								size: a.size,
								data_base64: a.data_base64,
							}))
						: undefined,
				},
				onProgress,
				controller.signal,
			);
			setProgress((prev) => (prev ? { ...prev, percent: 100 } : prev));
			releaseAssistantAttachments(draftAttachments);
			applyReply(reply);
		} catch (e) {
			if (controller.signal.aborted) {
				releaseAssistantAttachments(draftAttachments);
				/* Stopped by the user: the message stays in the chat and a
				   stopped note continues the timeline. */
				setMessages((prev) => [
					...prev,
					{
						key: nextKey(),
						role: "assistant",
						content: t("assistantStopped"),
						createdAt: Math.floor(Date.now() / 1000),
						seq: seqRef.current++,
					},
				]);
			} else {
				/* Send failed: drop the optimistic bubble and give the draft
				   back (unless the user already typed something new). */
				setMessages((prev) => prev.filter((m) => m.key !== optimisticKey));
				setComposerValue((prev) => (getComposerText(prev).trim() ? prev : draft));
				setAttachments((prev) => (prev.length ? prev : draftAttachments));
				toast.push(
					"error",
					e instanceof Error && e.message
						? assistantServerErrorText(t, e.message)
						: t("assistantError"),
				);
			}
		} finally {
			if (abortRef.current === controller) abortRef.current = null;
			setSending(false);
			setProgress(null);
			inputRef.current?.focus();
		}
	};

	/* One decision for the whole group of similar proposals: each action
	   is confirmed in turn, its card stays in place marked decided, and
	   every continuation reply renders below the card. */
	const decideGroup = async (entries: PendingState[], approve: boolean) => {
		if (!conversationId || entries.some((entry) => entry.status !== "pending")) return;
		const ids = new Set(entries.map((entry) => entry.action.action_id));
		setPending((prev) =>
			prev.map((p) => (ids.has(p.action.action_id) ? { ...p, status: "busy" } : p)),
		);
		setSending(true);
		const controller = new AbortController();
		abortRef.current = controller;
		let stopped = false;
		for (const entry of entries) {
			try {
				const reply = await api.aiChatConfirm(
					{
						conversation_id: conversationId,
						action_id: entry.action.action_id,
						approve,
					},
					controller.signal,
				);
				setPending((prev) =>
					prev.map((p) =>
						p.action.action_id === entry.action.action_id
							? { ...p, status: approve ? "approved" : "rejected" }
							: p,
					),
				);
				applyReply(reply);
			} catch (e) {
				stopped = controller.signal.aborted;
				setPending((prev) =>
					prev.map((p) =>
						ids.has(p.action.action_id) && p.status === "busy"
							? { ...p, status: "pending" }
							: p,
					),
				);
				if (!stopped)
					toast.push("error", e instanceof Error && e.message ? e.message : t("assistantError"));
				break;
			}
		}
		if (stopped)
			setMessages((prev) => [
				...prev,
				{
					key: nextKey(),
					role: "assistant",
					content: t("assistantStopped"),
					createdAt: Math.floor(Date.now() / 1000),
					seq: seqRef.current++,
				},
			]);
		if (abortRef.current === controller) abortRef.current = null;
		setSending(false);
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
			className="fixed end-[18px] bottom-[18px] z-50 flex h-[min(720px,calc(100dvh-36px))] w-[min(560px,calc(100vw-36px))] flex-col overflow-hidden rounded-[9px] border bg-card shadow-2xl"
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
							{/* One timeline: messages and confirmation cards
							    interleaved by sequence, so a card stays where it
							    was proposed and the continuation after approval
							    renders below it. */}
							{[
								...messages.map((m) => ({ kind: "message" as const, seq: m.seq, message: m })),
								...groupPendingActions(pending).map((entries) => ({
									kind: "pending" as const,
									seq: Math.min(...entries.map((e) => e.seq)),
									entries,
								})),
							]
								.sort((a, b) => a.seq - b.seq)
								.map((item, i, timeline) =>
									item.kind === "message" ? (
										<AssistantChatMessage
											key={item.message.key}
											role={item.message.role}
											content={item.message.content}
											attachments={item.message.attachments}
											author={t("assistant")}
											grouped={
												i > 0 &&
												timeline[i - 1].kind === "message" &&
												(timeline[i - 1] as { message: ChatMessage }).message.role ===
													item.message.role
											}
											animateEntrance={item.message.key.startsWith("m")}
											createdAt={item.message.createdAt}
										/>
									) : (
										<AssistantPendingGroupCard
											key={item.entries.map((e) => e.action.action_id).join(",")}
											entries={item.entries}
											author={t("assistant")}
											onDecide={(entries, approve) => void decideGroup(entries, approve)}
										/>
									),
								)}
							<AssistantWorkingIndicator visible={sending} progress={progress} />
						</div>
					</ChatConversation>
					<div dir={dir} className="shrink-0 px-3 pb-3">
						{attachments.length > 0 && (
							<div className="pb-2">
								<AssistantAttachmentChips
									items={attachments}
									onRemove={removeAttachment}
								/>
							</div>
						)}
						<Composer
							layout="adaptive"
							submitOnEnter="always"
							value={composerValue}
							onValueChange={setComposerValue}
							onSubmit={() => void send()}
							submitDisabled={
								sending ||
								(!getComposerText(composerValue).trim() && attachments.length === 0)
							}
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
								<ComposerActionGroup align="start">
									<AssistantAttachButton
										disabled={sending}
										onFiles={(files) => void addAttachments(files)}
									/>
								</ComposerActionGroup>
								<ComposerActionGroup align="end">
									{sending ? (
										<CossButton
											type="button"
											aria-label={t("assistantStop")}
											title={t("assistantStop")}
											className="rounded-full before:rounded-full"
											size="icon"
											onClick={stopSending}
										>
											<SquareIcon aria-hidden="true" className="size-3.5 fill-current" />
										</CossButton>
									) : (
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
								)}
								</ComposerActionGroup>
							</ComposerActions>
						</Composer>
					</div>
				</>
			)}
		</section>
	);
}
