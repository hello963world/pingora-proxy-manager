import {
	IconArchive,
	IconBolt,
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
import { useCallback, useEffect, useState, type ReactNode } from "react";
import { Frame, FrameDescription, FrameHeader, FramePanel, FrameTitle } from "@/components/ui/frame";
import { Skeleton } from "@/components/ui/skeleton";
import {
	api,
	ApiError,
	type AiConversation,
	type AiConversationSummary,
	type AiProvider,
} from "../api/client";
import { MarkdownLite } from "../components/AssistantWidget";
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
	const toast = useToast();
	const [state, setState] = useState<"loading" | "error" | "ready">("loading");
	const [conversations, setConversations] = useState<AiConversationSummary[]>([]);
	const [providers, setProviders] = useState<AiProvider[]>([]);
	const [selectedId, setSelectedId] = useState<number | null>(null);
	const [transcript, setTranscript] = useState<AiConversation | null>(null);
	const [transcriptLoading, setTranscriptLoading] = useState(false);
	const [deleteTarget, setDeleteTarget] = useState<AiConversationSummary | null>(null);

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

	const openConversation = useCallback(async (id: number) => {
		setSelectedId(id);
		setTranscriptLoading(true);
		try {
			setTranscript(await api.aiConversation(id));
		} catch (e) {
			toast.push("error", e instanceof Error && e.message ? e.message : t("assistantError"));
			setTranscript(null);
		} finally {
			setTranscriptLoading(false);
		}
	}, [t, toast]);

	const removeConversation = async () => {
		if (!deleteTarget) return;
		const id = deleteTarget.id;
		setDeleteTarget(null);
		try {
			await api.aiDeleteConversation(id);
			setConversations((prev) => prev.filter((c) => c.id !== id));
			if (selectedId === id) {
				setSelectedId(null);
				setTranscript(null);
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
										<ul className="divide-y">
											{conversations.map((c) => (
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
											<div className="space-y-2.5">
												{transcript.messages
													.filter((m) => m.role === "user" || m.role === "assistant")
													.map((m) =>
														m.role === "user" ? (
															<div
																key={m.id}
																className="ms-auto w-fit max-w-[88%] rounded-[9px] bg-primary px-3 py-2 text-white"
															>
																<div className="text-[13.5px] leading-relaxed break-words whitespace-pre-wrap">
																	{m.content}
																</div>
															</div>
														) : (
															<div
																key={m.id}
																className="me-auto w-fit max-w-[92%] rounded-[9px] bg-muted px-3 py-2"
															>
																<MarkdownLite text={m.content} />
															</div>
														),
													)}
											</div>
											<div className="mt-4 flex justify-end">
												<Button variant="primary" size="sm" onClick={() => continueInWidget(transcript.id)}>
													<IconMessages size={15} stroke={1.5} />
													{t("assistantContinue")}
												</Button>
											</div>
										</>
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
					{providers.map((p) => (
						<ProviderCard key={p.id} provider={p} onChanged={onChanged} />
					))}
					<AddProviderCard onChanged={onChanged} />
				</div>
			</FramePanel>
		</Frame>
	);
}

function ProviderCard({ provider, onChanged }: { provider: AiProvider; onChanged: () => Promise<void> }) {
	const { t } = useLocale();
	const toast = useToast();
	const [baseUrl, setBaseUrl] = useState(provider.base_url);
	const [model, setModel] = useState(provider.model);
	const [apiKey, setApiKey] = useState("");
	const [busy, setBusy] = useState(false);
	const [confirmDelete, setConfirmDelete] = useState(false);

	useEffect(() => {
		setBaseUrl(provider.base_url);
		setModel(provider.model);
	}, [provider.base_url, provider.model]);

	const fail = (e: unknown) =>
		toast.push("error", e instanceof Error && e.message ? e.message : t("assistantError"));

	const save = async () => {
		setBusy(true);
		try {
			await api.aiUpdateProvider(provider.id, {
				base_url: baseUrl.trim(),
				model: model.trim(),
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
				api_key: apiKey.trim(),
			});
			setName("");
			setBaseUrl("");
			setModel("");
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
