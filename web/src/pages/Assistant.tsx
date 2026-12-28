import {
	IconArchive,
	IconBolt,
	IconBrain,
	IconEye,
	IconCheck,
	IconCpu,
	IconKey,
	IconMessages,
	IconPlus,
	IconRobot,
	IconStar,
	IconStarFilled,
	IconTrash,
	IconWorld,
} from "@tabler/icons-react";
import {
	useCallback,
	useEffect,
	useLayoutEffect,
	useRef,
	useState,
	type ReactNode,
} from "react";
import { useNavigate } from "react-router-dom";
import { Frame, FrameDescription, FrameHeader, FramePanel, FrameTitle } from "@/components/ui/frame";
import { Skeleton } from "@/components/ui/skeleton";
import {
	api,
	ApiError,
	type AiConversation,
	type AiConversationSummary,
	type AiProvider,
} from "../api/client";
import {
	AssistantAttachButton,
	AssistantAttachmentChips,
	AssistantChatMessage,
	AssistantLoadingOlder,
	AssistantPendingGroupCard,
	AssistantWorkingIndicator,
	assistantAttachmentErrorText,
	assistantServerErrorText,
	assistantStageLabel,
	groupPendingActions,
	isVisibleAssistantMessage,
	readAssistantAttachments,
	releaseAssistantAttachments,
	useAssistantSmoothScroll,
	type AssistantPendingAttachment,
	type AssistantPendingState,
	type AssistantProgress,
} from "../components/AssistantWidget";
import { Button as CossButton } from "../components/ui/button";
import {
	Composer,
	ComposerActionGroup,
	ComposerActions,
	ComposerInput,
	ComposerSubmit,
} from "../components/ui/composer";
import { getComposerText, type ComposerValue } from "../lib/composer-document";
import { ArrowUpIcon } from "lucide-react";
import { ListPaginationFooter, useListPagination } from "../components/ListPagination";
import { Button, ConfirmDialog, FieldLabel, Input, SelectField, Switch } from "../components/primitives";
import { EmptyState, ErrorState, PageHeader } from "../components/ui";
import { localeMeta, useLocale } from "../context/LocaleContext";
import { useToast } from "../context/ToastContext";

/* ============================================================
   Assistant page: conversation archive (list + transcript,
   side by side) and model-provider management. Provider API
   keys are write-only from here — the API returns only a
   masked form. Presets (OpenAI, Anthropic, Gemini, NVIDIA,
   ...) come from the API; nothing is hardcoded.
   ============================================================ */

function formatWhen(value: number | string, lang: string): string {
	const date =
		typeof value === "number" ? new Date(value < 1e12 ? value * 1000 : value) : new Date(value);
	if (Number.isNaN(date.getTime())) return "—";
	return new Intl.DateTimeFormat(localeMeta(lang)?.intl, {
		dateStyle: "medium",
		timeStyle: "short",
	}).format(date);
}

function FrameHeading({ icon, children }: { icon: ReactNode; children: ReactNode }) {
	return (
		<span className="flex items-center gap-2">
			<span className="text-icon">{icon}</span>
			{children}
		</span>
	);
}

export function AssistantPage() {
	const { t, lang } = useLocale();
	const dir = localeMeta(lang)?.dir ?? "ltr";
	const toast = useToast();
	const navigate = useNavigate();
	const [state, setState] = useState<"loading" | "error" | "ready">("loading");
	const [conversations, setConversations] = useState<AiConversationSummary[]>([]);
	const [providers, setProviders] = useState<AiProvider[]>([]);
	const [selectedId, setSelectedId] = useState<number | null>(null);
	const [transcript, setTranscript] = useState<AiConversation | null>(null);
	const [transcriptLoading, setTranscriptLoading] = useState(false);
	const [deleteTarget, setDeleteTarget] = useState<AiConversationSummary | null>(null);
	const [pending, setPending] = useState<AssistantPendingState[]>([]);
	const [hasMore, setHasMore] = useState(false);
	const [oldestId, setOldestId] = useState<number | null>(null);
	const [loadingOlder, setLoadingOlder] = useState(false);
	const [composerValue, setComposerValue] = useState<ComposerValue>([]);
	const [attachments, setAttachments] = useState<AssistantPendingAttachment[]>([]);
	const [sending, setSending] = useState(false);
	const [progress, setProgress] = useState<AssistantProgress | null>(null);
	const loadingOlderRef = useRef(false);
	const openSeqRef = useRef(0);
	const prependAnchorRef = useRef<{ height: number; top: number } | null>(null);
	const initialScrollForRef = useRef<number | null>(null);
	const transcriptScrollRef = useRef<HTMLDivElement>(null);
	const smoothScroll = useAssistantSmoothScroll(
		transcriptScrollRef,
		Boolean(transcript) && !transcriptLoading,
	);
	const conversationsPage = useListPagination(conversations);

	const load = useCallback(async () => {
		setState("loading");
		try {
			const [convs, provs] = await Promise.all([api.aiConversations(), api.aiProviders()]);
			setConversations(convs);
			setProviders(provs);
			setState("ready");
		} catch {
			setState("error");
		}
	}, []);

	useEffect(() => {
		void load();
	}, [load]);

	const openConversation = useCallback(
		async (id: number) => {
			const seq = ++openSeqRef.current;
			setSelectedId(id);
			setTranscriptLoading(true);
			try {
				const conv = await api.aiConversation(id, { limit: 30 });
				if (seq !== openSeqRef.current) return; // a newer open won
				initialScrollForRef.current = null;
				setTranscript(conv);
				const visible = conv.messages.filter(isVisibleAssistantMessage);
				const anchored = new Map<string, { seq: number; anchor: string }>();
				visible.forEach((m, i) => {
					for (const action of m.pending_actions ?? [])
						anchored.set(action.action_id, { seq: i * 2 + 1, anchor: String(m.id) });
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
			} catch (e) {
				if (seq !== openSeqRef.current) return;
				toast.push("error", e instanceof Error && e.message ? e.message : t("assistantError"));
				setTranscript(null);
				setPending([]);
				setHasMore(false);
				setOldestId(null);
			} finally {
				if (seq === openSeqRef.current) setTranscriptLoading(false);
			}
		},
		[t, toast],
	);

	const loadOlder = useCallback(async () => {
		if (!transcript || !hasMore || oldestId == null || loadingOlderRef.current)
			return;
		const viewport = transcriptScrollRef.current;
		if (viewport) {
			prependAnchorRef.current = {
				height: viewport.scrollHeight,
				top: viewport.scrollTop,
			};
		}
		loadingOlderRef.current = true;
		setLoadingOlder(true);
		try {
			const conv = await api.aiConversation(transcript.id, {
				limit: 30,
				before: oldestId,
			});
			setTranscript((prev) => {
				if (!prev || prev.id !== conv.id) return prev;
				const seen = new Set(prev.messages.map((m) => m.id));
				return {
					...prev,
					messages: [
						...conv.messages.filter((m) => !seen.has(m.id)),
						...prev.messages,
					],
					pending_actions: conv.pending_actions,
					has_more: conv.has_more,
					oldest_id: conv.oldest_id,
				};
			});
			const olderVisible = conv.messages.filter(isVisibleAssistantMessage);
			const anchored = new Map<string, { seq: number; anchor: string }>();
			olderVisible.forEach((m, i) => {
				for (const action of m.pending_actions ?? [])
					anchored.set(action.action_id, {
						seq: (i - olderVisible.length) * 2 + 1,
						anchor: String(m.id),
					});
			});
			setPending((prev) => {
				const seen = new Set(prev.map((entry) => entry.action.action_id));
				const updated = prev.map((entry) => {
					const found = anchored.get(entry.action.action_id);
					return found && entry.seq < 0 && entry.anchor == null
						? { ...entry, ...found }
						: entry;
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
	}, [hasMore, oldestId, t, toast, transcript]);

	// A newly opened archive transcript starts at its newest page.
	useLayoutEffect(() => {
		if (!transcript || transcriptLoading) return;
		if (initialScrollForRef.current === transcript.id) return;
		const viewport = transcriptScrollRef.current;
		if (!viewport) return;
		initialScrollForRef.current = transcript.id;
		smoothScroll.scrollToImmediate(viewport.scrollHeight);
	}, [smoothScroll, transcript, transcriptLoading]);

	// Keep the reader anchored on the same message after prepending.
	useLayoutEffect(() => {
		const anchor = prependAnchorRef.current;
		const viewport = transcriptScrollRef.current;
		if (!anchor || !viewport || loadingOlder) return;
		prependAnchorRef.current = null;
		smoothScroll.scrollToImmediate(
			anchor.top + (viewport.scrollHeight - anchor.height),
		);
	}, [loadingOlder, smoothScroll, transcript?.messages.length]);

	useEffect(() => {
		if (!transcript || !hasMore || transcriptLoading) return;
		const viewport = transcriptScrollRef.current;
		if (!viewport) return;
		const onScroll = () => {
			if (viewport.scrollTop <= 96) void loadOlder();
		};
		viewport.addEventListener("scroll", onScroll, { passive: true });
		return () => viewport.removeEventListener("scroll", onScroll);
	}, [hasMore, loadOlder, transcript, transcriptLoading]);

	/* One decision for a group of similar proposals; each action is
	   confirmed in turn and continuation replies append below the card. */
	const decideGroup = async (entries: AssistantPendingState[], approve: boolean) => {
		if (!transcript || entries.some((entry) => entry.status !== "pending")) return;
		const ids = new Set(entries.map((entry) => entry.action.action_id));
		setPending((prev) =>
			prev.map((item) => (ids.has(item.action.action_id) ? { ...item, status: "busy" } : item)),
		);
		for (const entry of entries) {
			try {
				const reply = await api.aiChatConfirm({
					conversation_id: transcript.id,
					action_id: entry.action.action_id,
					approve,
				});
				const replyId = -Date.now() - Math.floor(Math.random() * 1000);
				setPending((prev) => {
					const decided = prev.map((item) =>
						item.action.action_id === entry.action.action_id
							? { ...item, status: approve ? ("approved" as const) : ("rejected" as const) }
							: item,
					);
					const seen = new Set(decided.map((item) => item.action.action_id));
					return [
						...decided,
						...(reply.pending_actions ?? [])
							.filter((action) => !seen.has(action.action_id))
							.map((action) => ({
								action,
								status: "pending" as const,
								seq: Number.MAX_SAFE_INTEGER,
								anchor: String(replyId),
							})),
					];
				});
				if (reply.reply.trim()) {
					setTranscript((prev) =>
						prev
							? {
									...prev,
									messages: [
										...prev.messages,
										{
											id: replyId,
											role: "assistant",
											content: reply.reply,
											created_at: Math.floor(Date.now() / 1000),
										},
									],
								}
							: prev,
					);
				}
				if (
					reply.navigate_to &&
					reply.navigate_to.startsWith("/") &&
					!reply.navigate_to.startsWith("//")
				) {
					navigate(reply.navigate_to);
				}
			} catch (e) {
				setPending((prev) =>
					prev.map((item) =>
						ids.has(item.action.action_id) && item.status === "busy"
							? { ...item, status: "pending" }
							: item,
					),
				);
				toast.push("error", e instanceof Error && e.message ? e.message : t("assistantError"));
				break;
			}
		}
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

	/* Chat directly on this page (new conversation, or continuing
	   the selected archive one), with the same attachment limits
	   and vision/analysis routing progress as the widget. */
	const sendFromPage = async () => {
		const message = getComposerText(composerValue).trim();
		if ((!message && attachments.length === 0) || sending) return;
		const draft = composerValue;
		const draftAttachments = attachments;
		setComposerValue([]);
		setAttachments([]);
		setSending(true);
		setProgress({ percent: 2, label: t("assistantStageThinking"), tokens: 0 });
		let tokens = 0;
		try {
			const reply = await api.aiChatStream(
				{
					conversation_id: transcript?.id,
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
				(event) => {
					if (event.type === "provider_reply" && event.tokens)
						tokens += event.tokens;
					setProgress((prev) => {
						let percent = prev?.percent ?? 2;
						let label = prev?.label ?? t("assistantStageThinking");
						if (event.type === "stage") {
							percent = Math.max(percent, 10);
							label = assistantStageLabel(t, event) ?? label;
						} else if (event.type === "tool_start" && event.tool) {
							percent = Math.max(percent, 60);
							label = t("assistantStageTool").replace("{tool}", event.tool);
						} else if (event.type === "provider_reply") {
							percent = Math.max(percent, 45);
						} else if (event.type === "pending") {
							percent = 100;
							label = t("assistantStagePending");
						}
						return { percent: Math.min(percent, 100), label, tokens };
					});
				},
			);
			releaseAssistantAttachments(draftAttachments);
			if (
				reply.navigate_to &&
				reply.navigate_to.startsWith("/") &&
				!reply.navigate_to.startsWith("//")
			)
				navigate(reply.navigate_to);
			setConversations(await api.aiConversations().catch(() => conversations));
			await openConversation(reply.conversation_id);
		} catch (e) {
			setComposerValue((prev) => (getComposerText(prev).trim() ? prev : draft));
			setAttachments((prev) => (prev.length ? prev : draftAttachments));
			toast.push(
				"error",
				e instanceof Error && e.message
					? assistantServerErrorText(t, e.message)
					: t("assistantError"),
			);
		} finally {
			setSending(false);
			setProgress(null);
		}
	};

	const removeConversation = async () => {
		if (!deleteTarget) return;
		const id = deleteTarget.id;
		openSeqRef.current += 1; // invalidate any in-flight open
		setDeleteTarget(null);
		try {
			await api.aiDeleteConversation(id);
			setConversations((prev) => prev.filter((c) => c.id !== id));
			if (selectedId === id) {
				setSelectedId(null);
				setTranscript(null);
				setPending([]);
				setHasMore(false);
				setOldestId(null);
			}
			if (localStorage.getItem("ppm-ai-conversation") === String(id))
				localStorage.removeItem("ppm-ai-conversation");
		} catch (e) {
			toast.push("error", e instanceof Error && e.message ? e.message : t("assistantError"));
		}
	};

	const continueInWidget = (id: number) => {
		window.dispatchEvent(new CustomEvent("ppm:ai-open", { detail: { conversationId: id } }));
	};

	const refreshProviders = useCallback(async () => {
		try {
			setProviders(await api.aiProviders());
		} catch {
			/* keep the current list; the failing action already toasted */
		}
		window.dispatchEvent(new Event("ppm:ai-providers-changed"));
	}, []);

	return (
		<div className="ppm-page">
			<PageHeader
				title={t("assistant")}
				description={t("assistantDesc")}
				icon={<IconRobot size={20} stroke={1.5} />}
			/>
			<div className="ppm-page-body">
				{state === "loading" ? (
					<div className="space-y-[18px]">
						<Skeleton className="h-64 w-full" />
						<Skeleton className="h-64 w-full" />
					</div>
				) : state === "error" ? (
					<ErrorState onRetry={() => void load()} />
				) : (
					<div className="space-y-[18px]">
						<div className="grid items-start gap-[18px] xl:grid-cols-[minmax(320px,432px)_1fr]">
							<Frame>
								<FrameHeader>
									<FrameTitle>
										<FrameHeading icon={<IconArchive size={18} stroke={1.5} />}>
											{t("assistantArchive")}
										</FrameHeading>
									</FrameTitle>
								</FrameHeader>
								<FramePanel>
									{conversations.length === 0 ? (
										<EmptyState text={t("assistantArchiveEmpty")} description={t("assistantArchiveEmptyDesc")} />
									) : (
										<>
										<ul className="divide-y">
											{conversationsPage.paged.map((c) => (
												<li key={c.id}>
													<div
														className={`flex items-start gap-2 rounded-[9px] px-2.5 py-2.5 ${
															selectedId === c.id ? "bg-icon-tile/60" : ""
														}`}
													>
														<button
															type="button"
															className="min-w-0 flex-1 text-start"
															onClick={() => void openConversation(c.id)}
														>
															<span className="flex items-center gap-1.5">
																<IconMessages size={15} stroke={1.5} className="shrink-0 text-icon" />
																<span className="truncate text-[13.5px] font-medium">
																	{c.title || t("assistantNewChat")}
																</span>
															</span>
															<span className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[12px] text-muted-foreground">
																<span dir="ltr">
																	{c.provider_name} · {c.model}
																</span>
																<span>
																	{c.message_count} {t("assistantMessages")}
																</span>
																<span>{formatWhen(c.updated_at, lang)}</span>
															</span>
														</button>
														<Button
															variant="ghost-danger"
															size="sm"
															iconOnly
															title={t("assistantDeleteConversation")}
															aria-label={t("assistantDeleteConversation")}
															onClick={() => setDeleteTarget(c)}
														>
															<IconTrash size={15} stroke={1.5} />
														</Button>
													</div>
												</li>
											))}
										</ul>
											<ListPaginationFooter
												page={conversationsPage.page}
												totalPages={conversationsPage.totalPages}
												total={conversationsPage.total}
												onPage={conversationsPage.setPage}
											/>
											</>
									)}
								</FramePanel>
							</Frame>

							<Frame>
								<FrameHeader>
									<FrameTitle>
										<FrameHeading icon={<IconMessages size={18} stroke={1.5} />}>
											{transcript?.title || t("assistantArchive")}
										</FrameHeading>
									</FrameTitle>
									{transcript && (
										<FrameDescription>
											<span dir="ltr">{transcript.model}</span>
										</FrameDescription>
									)}
								</FrameHeader>
								<FramePanel>
									{transcriptLoading ? (
										<div className="space-y-2.5">
											<Skeleton className="h-12 w-2/3" />
											<Skeleton className="ms-auto h-12 w-1/2" />
											<Skeleton className="h-12 w-3/4" />
										</div>
									) : !transcript ? (
										<EmptyState text={t("assistantSelectConversation")} />
									) : (
									<>
										<div className="relative">
											{loadingOlder && <AssistantLoadingOlder />}
											<div
												ref={transcriptScrollRef}
												dir={dir}
												data-lenis-prevent
												data-testid="assistant-archive-scroll"
												className="max-h-[min(648px,72dvh)] overflow-y-auto overscroll-y-contain pe-1"
											>
												<div className="flex flex-col gap-3 py-1">
													{(() => {
														const visible = transcript.messages.filter(
															isVisibleAssistantMessage,
														);
														const indexById = new Map(
															visible.map((m, i) => [String(m.id), i]),
														);
														const timeline = [
															...visible.map((m, i) => ({
																kind: "message" as const,
																seq: i * 2,
																message: m,
															})),
															...groupPendingActions(pending).map((entries) => {
																const anchorIndex =
																	entries[0].anchor != null
																		? indexById.get(entries[0].anchor)
																		: undefined;
																return {
																	kind: "pending" as const,
																	seq:
																		anchorIndex != null
																			? anchorIndex * 2 + 1
																			: Math.min(...entries.map((e) => e.seq)),
																	entries,
																};
															}),
														].sort((a, b) => a.seq - b.seq);
														return timeline.map((item, i) =>
															item.kind === "message" ? (
																<AssistantChatMessage
																	key={item.message.id}
																	role={item.message.role as "user" | "assistant"}
																	content={item.message.content}
																	attachments={item.message.attachments}
																	author={t("assistant")}
																	grouped={
																		i > 0 &&
																		timeline[i - 1].kind === "message" &&
																		(
																			timeline[i - 1] as {
																				message: (typeof visible)[number];
																			}
																		).message.role === item.message.role
																	}
																	createdAt={item.message.created_at}
																	timestampWithDate
																/>
															) : (
																<AssistantPendingGroupCard
																	key={item.entries
																		.map((e) => e.action.action_id)
																		.join(",")}
																	entries={item.entries}
																	author={t("assistant")}
																	onDecide={(entries, approve) =>
																		void decideGroup(entries, approve)
																	}
																/>
															),
														);
													})()}
												</div>
											</div>
										</div>
										<div className="mt-4 flex justify-end">
											<Button variant="primary" size="sm" onClick={() => continueInWidget(transcript.id)}>
												<IconMessages size={15} stroke={1.5} />
												{t("assistantContinue")}
											</Button>
										</div>
									</>
									)}
								{!transcriptLoading && (
									<div dir={dir} className="mt-4">
										{transcript && (
											<div className="flex justify-end pb-1">
												<Button
													variant="ghost"
													size="sm"
													disabled={sending}
													onClick={() => {
														setSelectedId(null);
														setTranscript(null);
														setPending([]);
														setHasMore(false);
														setOldestId(null);
													}}
												>
													<IconPlus size={15} stroke={1.5} />
													{t("assistantNewChat")}
												</Button>
											</div>
										)}
										<AssistantWorkingIndicator
											visible={sending}
											progress={progress}
										/>
										{attachments.length > 0 && (
											<div className="pt-2 pb-2">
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
											onSubmit={() => void sendFromPage()}
											submitDisabled={
												sending ||
												(!getComposerText(composerValue).trim() &&
													attachments.length === 0)
											}
											className="mt-2 [--composer-max-rows:5]"
										>
											<ComposerInput
												dir="auto"
												className="text-start"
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
													<ComposerSubmit
														aria-label={t("assistantSend")}
														render={
															<CossButton
																aria-label={t("assistantSend")}
																title={t("assistantSend")}
																className="rounded-full before:rounded-full"
																size="icon"
															>
																<ArrowUpIcon
																	aria-hidden="true"
																	className="size-4"
																/>
															</CossButton>
														}
													/>
												</ComposerActionGroup>
											</ComposerActions>
										</Composer>
										<p className="mt-1.5 text-[12px] text-muted-foreground">
											{t("assistantAttachmentHint")}
										</p>
									</div>
								)}
								</FramePanel>
							</Frame>
						</div>

						<ProvidersSection providers={providers} onChanged={refreshProviders} />
					</div>
				)}
			</div>
			<ConfirmDialog
				open={deleteTarget !== null}
				onCancel={() => setDeleteTarget(null)}
				onConfirm={() => void removeConversation()}
				title={t("assistantDeleteConversation")}
				body={t("assistantDeleteConversationBody")}
				confirmLabel={t("delete")}
				cancelLabel={t("cancel")}
				icon={<IconTrash size={18} stroke={1.5} className="text-destructive" />}
			/>
		</div>
	);
}

/* ---------- providers ---------- */

function ProvidersSection({
	providers,
	onChanged,
}: {
	providers: AiProvider[];
	onChanged: () => Promise<void>;
}) {
	const { t } = useLocale();
	const providersPage = useListPagination(providers, 6);
	return (
		<Frame>
			<FrameHeader>
				<FrameTitle>
					<FrameHeading icon={<IconCpu size={18} stroke={1.5} />}>{t("assistantProviders")}</FrameHeading>
				</FrameTitle>
				<FrameDescription>{t("assistantProvidersDesc")}</FrameDescription>
			</FrameHeader>
			<FramePanel>
				<div className="grid items-start gap-[18px] xl:grid-cols-2">
					{providersPage.paged.map((p) => (
						<ProviderCard key={p.id} provider={p} onChanged={onChanged} />
					))}
					<AddProviderCard onChanged={onChanged} />
				</div>
				<ListPaginationFooter
					page={providersPage.page}
					totalPages={providersPage.totalPages}
					total={providersPage.total}
					onPage={providersPage.setPage}
				/>
			</FramePanel>
		</Frame>
	);
}

/** Optional dual-model fields beside the main model: a fast vision
    model for attached images and a strong analysis model. Empty
    keeps the previous single-model behaviour. */
function DualModelFields({
	idPrefix,
	visionModel,
	onVisionModel,
	analysisModel,
	onAnalysisModel,
}: {
	idPrefix: string;
	visionModel: string;
	onVisionModel: (value: string) => void;
	analysisModel: string;
	onAnalysisModel: (value: string) => void;
}) {
	const { t } = useLocale();
	return (
		<div className="grid gap-3 sm:grid-cols-2">
			<div>
				<FieldLabel htmlFor={`${idPrefix}-vision-model`}>
					<span className="flex items-center gap-1.5">
						<IconEye size={14} stroke={1.5} className="text-icon" />
						{t("assistantVisionModel")}
					</span>
				</FieldLabel>
				<Input
					id={`${idPrefix}-vision-model`}
					dir="ltr"
					className="text-left font-mono text-[12.5px]"
					placeholder="deepseek-flash"
					value={visionModel}
					onChange={(e) => onVisionModel(e.target.value)}
				/>
				<p className="mt-1 text-[12px] leading-relaxed text-muted-foreground">
					{t("assistantVisionModelDesc")}
				</p>
			</div>
			<div>
				<FieldLabel htmlFor={`${idPrefix}-analysis-model`}>
					<span className="flex items-center gap-1.5">
						<IconBrain size={14} stroke={1.5} className="text-icon" />
						{t("assistantAnalysisModel")}
					</span>
				</FieldLabel>
				<Input
					id={`${idPrefix}-analysis-model`}
					dir="ltr"
					className="text-left font-mono text-[12.5px]"
					placeholder="deepseek-pro"
					value={analysisModel}
					onChange={(e) => onAnalysisModel(e.target.value)}
				/>
				<p className="mt-1 text-[12px] leading-relaxed text-muted-foreground">
					{t("assistantAnalysisModelDesc")}
				</p>
			</div>
		</div>
	);
}

function ProviderCard({ provider, onChanged }: { provider: AiProvider; onChanged: () => Promise<void> }) {
	const { t } = useLocale();
	const toast = useToast();
	const [baseUrl, setBaseUrl] = useState(provider.base_url);
	const [model, setModel] = useState(provider.model);
	const [visionModel, setVisionModel] = useState(provider.vision_model ?? "");
	const [analysisModel, setAnalysisModel] = useState(provider.analysis_model ?? "");
	const [apiKey, setApiKey] = useState("");
	const [busy, setBusy] = useState(false);
	const [confirmDelete, setConfirmDelete] = useState(false);

	useEffect(() => {
		setBaseUrl(provider.base_url);
		setModel(provider.model);
		setVisionModel(provider.vision_model ?? "");
		setAnalysisModel(provider.analysis_model ?? "");
	}, [provider.base_url, provider.model, provider.vision_model, provider.analysis_model]);

	const fail = (e: unknown) =>
		toast.push("error", e instanceof Error && e.message ? e.message : t("assistantError"));

	const save = async () => {
		setBusy(true);
		try {
			await api.aiUpdateProvider(provider.id, {
				base_url: baseUrl.trim(),
				model: model.trim(),
				vision_model: visionModel.trim(),
				analysis_model: analysisModel.trim(),
				...(apiKey.trim() ? { api_key: apiKey.trim() } : {}),
			});
			setApiKey("");
			toast.push("success", t("assistantSaved"));
			await onChanged();
		} catch (e) {
			fail(e);
		} finally {
			setBusy(false);
		}
	};

	const patch = async (body: { enabled?: boolean; is_default?: boolean }) => {
		try {
			await api.aiUpdateProvider(provider.id, body);
			await onChanged();
		} catch (e) {
			fail(e);
		}
	};

	const test = async () => {
		setBusy(true);
		try {
			const result = await api.aiTestProvider(provider.id);
			toast.push(
				result.ok ? "success" : "error",
				result.detail || (result.ok ? t("assistantTestOk") : t("assistantTestFail")),
			);
		} catch (e) {
			fail(e);
		} finally {
			setBusy(false);
		}
	};

	const remove = async () => {
		setConfirmDelete(false);
		try {
			await api.aiDeleteProvider(provider.id);
			await onChanged();
		} catch (e) {
			fail(e);
		}
	};

	return (
		<div className="rounded-[9px] border p-4">
			<div className="flex items-center gap-2">
				<IconBolt size={17} stroke={1.5} className="shrink-0 text-icon" />
				<span className="min-w-0 flex-1 truncate text-[14.5px] font-semibold">{provider.name}</span>
				<span className="shrink-0 rounded-full bg-muted px-2 py-0.5 text-[11.5px] text-muted-foreground">
					{provider.builtin ? t("assistantBuiltin") : t("assistantCustom")}
				</span>
				<span dir="ltr" className="shrink-0 rounded-full bg-muted px-2 py-0.5 font-mono text-[11.5px] text-muted-foreground">
					{provider.kind}
				</span>
				{provider.is_default ? (
					<span className="flex shrink-0 items-center gap-1 rounded-full bg-icon-tile px-2 py-0.5 text-[11.5px] font-medium text-icon-active">
						<IconStarFilled size={12} />
						{t("assistantDefault")}
					</span>
				) : (
					<Button
						variant="ghost"
						size="sm"
						iconOnly
						title={t("assistantMakeDefault")}
						aria-label={t("assistantMakeDefault")}
						onClick={() => void patch({ is_default: true })}
					>
						<IconStar size={16} stroke={1.5} className="text-icon" />
					</Button>
				)}
			</div>

			<div className="mt-3.5 space-y-3">
				<div>
					<FieldLabel htmlFor={`ai-base-${provider.id}`}>
						<span className="flex items-center gap-1.5">
							<IconWorld size={14} stroke={1.5} className="text-icon" />
							{t("assistantBaseUrl")}
						</span>
					</FieldLabel>
					<Input
						id={`ai-base-${provider.id}`}
						dir="ltr"
						className="text-left font-mono text-[12.5px]"
						value={baseUrl}
						onChange={(e) => setBaseUrl(e.target.value)}
					/>
				</div>
				<div className="grid gap-3 sm:grid-cols-2">
					<div>
						<FieldLabel htmlFor={`ai-model-${provider.id}`}>
							<span className="flex items-center gap-1.5">
								<IconCpu size={14} stroke={1.5} className="text-icon" />
								{t("assistantModel")}
							</span>
						</FieldLabel>
						<Input
							id={`ai-model-${provider.id}`}
							dir="ltr"
							className="text-left font-mono text-[12.5px]"
							value={model}
							onChange={(e) => setModel(e.target.value)}
						/>
						<p className="mt-1 text-[12px] leading-relaxed text-muted-foreground">
							{t("assistantModelDesc")}
						</p>
					</div>
					<div>
						<FieldLabel htmlFor={`ai-key-${provider.id}`}>
							<span className="flex items-center gap-1.5">
								<IconKey size={14} stroke={1.5} className="text-icon" />
								{t("assistantApiKey")}
								{provider.has_key && (
									<IconCheck size={14} stroke={1.5} className="text-success" aria-label={t("assistantApiKeySet")} />
								)}
							</span>
						</FieldLabel>
						<Input
							id={`ai-key-${provider.id}`}
							type="password"
							dir="ltr"
							autoComplete="off"
							className="text-left font-mono text-[12.5px]"
							placeholder={provider.api_key_masked ?? t("assistantApiKeyPlaceholder")}
							value={apiKey}
							onChange={(e) => setApiKey(e.target.value)}
						/>
					</div>
				</div>
				<DualModelFields
					idPrefix={`ai-${provider.id}`}
					visionModel={visionModel}
					onVisionModel={setVisionModel}
					analysisModel={analysisModel}
					onAnalysisModel={setAnalysisModel}
				/>
			</div>

			<div className="mt-4 flex flex-wrap items-center gap-2">
				<Switch
					checked={provider.enabled}
					onChange={(enabled) => void patch({ enabled })}
					label={t("enabled")}
				/>
				<span className="ms-auto flex items-center gap-2">
					{!provider.builtin && (
						<Button
							variant="ghost-danger"
							size="sm"
							iconOnly
							title={t("assistantDeleteProvider")}
							aria-label={t("assistantDeleteProvider")}
							onClick={() => setConfirmDelete(true)}
						>
							<IconTrash size={15} stroke={1.5} />
						</Button>
					)}
					<Button variant="default" size="sm" disabled={busy || !provider.has_key} onClick={() => void test()}>
						<IconBolt size={15} stroke={1.5} className="text-icon" />
						{t("assistantTest")}
					</Button>
					<Button variant="primary" size="sm" disabled={busy} onClick={() => void save()}>
						{t("save")}
					</Button>
				</span>
			</div>

			<ConfirmDialog
				open={confirmDelete}
				onCancel={() => setConfirmDelete(false)}
				onConfirm={() => void remove()}
				title={t("assistantDeleteProvider")}
				body={t("assistantDeleteProviderBody")}
				confirmLabel={t("delete")}
				cancelLabel={t("cancel")}
				icon={<IconTrash size={18} stroke={1.5} className="text-destructive" />}
			/>
		</div>
	);
}

function AddProviderCard({ onChanged }: { onChanged: () => Promise<void> }) {
	const { t } = useLocale();
	const toast = useToast();
	const [name, setName] = useState("");
	const [kind, setKind] = useState("openai");
	const [baseUrl, setBaseUrl] = useState("");
	const [model, setModel] = useState("");
	const [visionModel, setVisionModel] = useState("");
	const [analysisModel, setAnalysisModel] = useState("");
	const [apiKey, setApiKey] = useState("");
	const [busy, setBusy] = useState(false);
	const valid = name.trim() && baseUrl.trim() && model.trim() && apiKey.trim();

	const create = async () => {
		if (!valid) return;
		setBusy(true);
		try {
			await api.aiCreateProvider({
				name: name.trim(),
				kind,
				base_url: baseUrl.trim(),
				model: model.trim(),
				vision_model: visionModel.trim(),
				analysis_model: analysisModel.trim(),
				api_key: apiKey.trim(),
			});
			setName("");
			setBaseUrl("");
			setModel("");
			setVisionModel("");
			setAnalysisModel("");
			setApiKey("");
			toast.push("success", t("assistantSaved"));
			await onChanged();
		} catch (e) {
			toast.push(
				"error",
				e instanceof ApiError && e.message ? e.message : t("assistantError"),
			);
		} finally {
			setBusy(false);
		}
	};

	return (
		<div className="rounded-[9px] border border-dashed p-4">
			<div className="flex items-center gap-2">
				<IconPlus size={17} stroke={1.5} className="shrink-0 text-icon" />
				<span className="text-[14.5px] font-semibold">{t("assistantAddProvider")}</span>
			</div>
			<div className="mt-3.5 space-y-3">
				<div className="grid gap-3 sm:grid-cols-2">
					<div>
						<FieldLabel htmlFor="ai-new-name">{t("assistantProviderName")}</FieldLabel>
						<Input id="ai-new-name" value={name} onChange={(e) => setName(e.target.value)} />
					</div>
					<div>
						<FieldLabel>{t("assistantProviderKind")}</FieldLabel>
						<SelectField
							ariaLabel={t("assistantProviderKind")}
							className="w-full"
							value={kind}
							onChange={setKind}
							options={[
								{ value: "openai", label: t("assistantKindOpenAiCompatible") },
								{ value: "anthropic", label: "Anthropic" },
							]}
						/>
					</div>
				</div>
				<div>
					<FieldLabel htmlFor="ai-new-base">
						<span className="flex items-center gap-1.5">
							<IconWorld size={14} stroke={1.5} className="text-icon" />
							{t("assistantBaseUrl")}
						</span>
					</FieldLabel>
					<Input
						id="ai-new-base"
						dir="ltr"
						className="text-left font-mono text-[12.5px]"
						placeholder="https://api.example.com/v1"
						value={baseUrl}
						onChange={(e) => setBaseUrl(e.target.value)}
					/>
				</div>
				<div className="grid gap-3 sm:grid-cols-2">
					<div>
						<FieldLabel htmlFor="ai-new-model">
							<span className="flex items-center gap-1.5">
								<IconCpu size={14} stroke={1.5} className="text-icon" />
								{t("assistantModel")}
							</span>
						</FieldLabel>
						<Input
							id="ai-new-model"
							dir="ltr"
							className="text-left font-mono text-[12.5px]"
							value={model}
							onChange={(e) => setModel(e.target.value)}
						/>
						<p className="mt-1 text-[12px] leading-relaxed text-muted-foreground">
							{t("assistantModelDesc")}
						</p>
					</div>
					<div>
						<FieldLabel htmlFor="ai-new-key">
							<span className="flex items-center gap-1.5">
								<IconKey size={14} stroke={1.5} className="text-icon" />
								{t("assistantApiKey")}
							</span>
						</FieldLabel>
						<Input
							id="ai-new-key"
							type="password"
							dir="ltr"
							autoComplete="off"
							className="text-left font-mono text-[12.5px]"
							placeholder={t("assistantApiKeyPlaceholder")}
							value={apiKey}
							onChange={(e) => setApiKey(e.target.value)}
						/>
					</div>
				</div>
				<DualModelFields
					idPrefix="ai-new"
					visionModel={visionModel}
					onVisionModel={setVisionModel}
					analysisModel={analysisModel}
					onAnalysisModel={setAnalysisModel}
				/>
			</div>
			<div className="mt-4 flex justify-end">
				<Button variant="primary" size="sm" disabled={busy || !valid} onClick={() => void create()}>
					<IconPlus size={15} stroke={1.5} />
					{t("assistantAddProvider")}
				</Button>
			</div>
		</div>
	);
}
