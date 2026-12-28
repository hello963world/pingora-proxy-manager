import { IconEdit, IconPlus, IconPower, IconSearch, IconTrash } from "@tabler/icons-react";
import { ChevronLeftIcon, ChevronRightIcon } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useSearchParams } from "react-router-dom";
import { Frame, FrameFooter, FramePanel } from "@/components/ui/frame";
import {
	Pagination,
	PaginationContent,
	PaginationEllipsis,
	PaginationItem,
	PaginationLink,
} from "@/components/ui/pagination";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, ApiError, type Resource } from "../api/client";
import { useLocale, type Dict } from "../context/LocaleContext";
import { useToast } from "../context/ToastContext";
import { EntityForm, type FieldDef } from "./Form";
import { Button, Input } from "./primitives";
import { ConfirmDelete, EmptyState, ErrorState, PageHeader } from "./ui";

export interface Column<T> {
	label: keyof Dict;
	render: (row: T) => ReactNode;
}

interface Props<T extends { id: number }> {
	title: keyof Dict;
	description?: keyof Dict;
	icon?: ReactNode;
	resource: Resource<T>;
	columns: Column<T>[];
	fields: FieldDef[];
	defaults: Partial<T>;
	searchText?: (row: T) => string;
	extraActions?: (row: T, reload: () => void) => ReactNode;
	canToggle?: boolean;
	canDeleteRow?: (row: T) => boolean;
	canToggleRow?: (row: T) => boolean;
	fieldsFor?: (editing: T | null) => FieldDef[];
}

/** Client-side page size for every CrudPage table (coss table pattern). */
export const CRUD_PAGE_SIZE = 12;

/** Page-number sequence with ellipses: 1 … 4 5 6 … 12 (all pages when ≤ 7). */
function pageItems(current: number, total: number): (number | "ellipsis")[] {
	if (total <= 7) return Array.from({ length: total }, (_, i) => i + 1);
	const keep = [...new Set([1, total, current - 1, current, current + 1])]
		.filter((p) => p >= 1 && p <= total)
		.sort((a, b) => a - b);
	const out: (number | "ellipsis")[] = [];
	keep.forEach((p, i) => {
		if (i > 0 && p - keep[i - 1] > 1) out.push("ellipsis");
		out.push(p);
	});
	return out;
}

export function CrudPage<T extends { id: number; enabled?: boolean }>({
	title,
	description,
	icon,
	resource: res,
	columns,
	fields,
	defaults,
	searchText,
	extraActions,
	canToggle = true,
	canDeleteRow,
	canToggleRow,
	fieldsFor,
}: Props<T>) {
	const { t } = useLocale();
	const toast = useToast();
	const [rows, setRows] = useState<T[]>([]);
	const [state, setState] = useState<"loading" | "error" | "ready">("loading");
	const [query, setQuery] = useState("");
	const [page, setPage] = useState(1);
	const [editing, setEditing] = useState<T | null>(null);
	const [creating, setCreating] = useState(false);
	const [deleting, setDeleting] = useState<T | null>(null);
	const [busyIds, setBusyIds] = useState<ReadonlySet<number>>(new Set());
	const [deleteBusy, setDeleteBusy] = useState(false);
	/* Mutations are admin-only server-side; unknown role counts as
	   non-admin so no admin controls flash before /auth/me resolves. */
	const [isAdmin, setIsAdmin] = useState(false);
	const [adminKnown, setAdminKnown] = useState(false);
	const [searchParams, setSearchParams] = useSearchParams();
	const editParam = searchParams.get("edit");
	const handledEditRef = useRef<string | null>(null);

	useEffect(() => {
		let alive = true;
		api
			.me()
			.then((me) => {
				if (alive) setIsAdmin(me.roles?.includes("admin") ?? false);
			})
			.catch(() => {
				if (alive) setIsAdmin(false);
			})
			.finally(() => {
				if (alive) setAdminKnown(true);
			});
		return () => {
			alive = false;
		};
	}, []);

	const clearEditParam = useCallback(() => {
		setSearchParams(
			(prev) => {
				if (!prev.has("edit")) return prev;
				const next = new URLSearchParams(prev);
				next.delete("edit");
				return next;
			},
			{ replace: true },
		);
	}, [setSearchParams]);

	const load = useCallback(async () => {
		setState("loading");
		try {
			setRows(await res.list());
			setState("ready");
		} catch {
			setState("error");
		}
	}, [res]);

	useEffect(() => {
		load();
	}, [load]);

	/* ?edit=<id> deep link (e.g. from GeoDNS): open that row's editor
	   once rows and role are known; unknown/non-admin or a missing row
	   just drops the parameter. */
	useEffect(() => {
		if (!editParam) {
			handledEditRef.current = null;
			return;
		}
		if (state !== "ready" || !adminKnown || handledEditRef.current === editParam) return;
		handledEditRef.current = editParam;
		const row = isAdmin ? rows.find((r) => r.id === Number(editParam)) : undefined;
		if (row) setEditing(row);
		else clearEditParam();
	}, [editParam, state, adminKnown, isAdmin, rows, clearEditParam]);

	const filtered = useMemo(() => {
		if (!query.trim() || !searchText) return rows;
		const q = query.toLowerCase();
		return rows.filter((r) => searchText(r).toLowerCase().includes(q));
	}, [rows, query, searchText]);

	/* Pagination: page resets whenever the search text changes, and is
	   clamped when a reload shrinks the result set below the current page. */
	const totalPages = Math.max(1, Math.ceil(filtered.length / CRUD_PAGE_SIZE));
	useEffect(() => {
		setPage(1);
	}, [query]);
	useEffect(() => {
		if (page > totalPages) setPage(totalPages);
	}, [page, totalPages]);
	const paged = filtered.slice((page - 1) * CRUD_PAGE_SIZE, page * CRUD_PAGE_SIZE);

	const submit = async (values: Record<string, unknown>) => {
		if (editing) {
			await res.update(editing.id, values as Partial<T>);
			toast.push("success", t("saved"));
			setEditing(null);
			clearEditParam();
		} else {
			await res.create(values as Partial<T>);
			toast.push("success", t("created"));
			setCreating(false);
		}
		await load();
	};

	const doToggle = async (row: T) => {
		if (busyIds.has(row.id)) return;
		setBusyIds((prev) => new Set(prev).add(row.id));
		try {
			await res.toggle(row.id);
			toast.push("success", t("saved"));
			await load();
		} catch (e) {
			toast.push("error", e instanceof ApiError ? e.message : t("serverError"));
		} finally {
			setBusyIds((prev) => {
				const next = new Set(prev);
				next.delete(row.id);
				return next;
			});
		}
	};

	const rowLabel = (row: T): string => {
		const r = row as Record<string, unknown>;
		if (typeof r.name === "string" && r.name) return r.name;
		if (Array.isArray(r.domain_names) && r.domain_names.length) return r.domain_names.join(", ");
		if (typeof r.incoming_port === "number") return `:${r.incoming_port}`;
		return `#${row.id}`;
	};

	const doDelete = async () => {
		if (!deleting || deleteBusy) return;
		setDeleteBusy(true);
		try {
			await res.remove(deleting.id);
			toast.push("success", t("deleted"));
		} catch (e) {
			toast.push("error", e instanceof ApiError ? e.message : t("serverError"));
		} finally {
			setDeleteBusy(false);
		}
		setDeleting(null);
		await load();
	};

	const goTo = (p: number) => (e: React.MouseEvent) => {
		e.preventDefault();
		setPage(Math.min(Math.max(1, p), totalPages));
	};

	const headerRow = (
		<TableRow>
			{columns.map((c) => (
				<TableHead key={c.label}>{t(c.label)}</TableHead>
			))}
			<TableHead>{t("actions")}</TableHead>
		</TableRow>
	);

	return (
		<div className="ppm-page">
			<PageHeader
				title={t(title)}
				description={description ? t(description) : undefined}
				icon={icon}
				actions={
					isAdmin ? (
						<Button variant="primary" onClick={() => setCreating(true)}>
							<IconPlus size={18} /> {t("create")}
						</Button>
					) : undefined
				}
			/>
			<div className="ppm-page-body">
				{searchText && (
					<div className="mb-[18px] flex flex-wrap items-center gap-3 max-[720px]:mb-0 max-[720px]:flex-col max-[720px]:items-stretch max-[720px]:gap-[9px]">
						<div className="relative w-full max-w-[300px] max-[720px]:max-w-none">
							<IconSearch
								size={16}
								className="pointer-events-none absolute start-3 top-1/2 z-10 -translate-y-1/2 text-icon"
							/>
							<Input
								className="ps-9"
								type="search"
								placeholder={t("search")}
								value={query}
								disabled={state === "loading"}
								onChange={(e) => setQuery(e.target.value)}
							/>
						</div>
						{/* Mobile: the count sits on its own line under the
						    full-width search, aligned to the start edge —
						    never orphaned at the far end. */}
						<span className="ms-auto text-[13px] leading-[18px] text-muted-foreground tabular-nums max-[720px]:ms-0">
							{state === "loading" ? <Skeleton className="h-4 w-9" /> : filtered.length}
						</span>
					</div>
				)}
				<Frame className="ppm-crud-frame w-full">
					{state === "loading" ? (
						/* Same ppm-crud-table + data-label anatomy as the data
						   table, so the loading skeleton becomes the same
						   mobile cards (app.css) instead of a wide table. */
						<Table variant="card" className="ppm-crud-table">
							<TableHeader>{headerRow}</TableHeader>
							<TableBody>
								{Array.from({ length: 6 }, (_, r) => (
									<TableRow key={r}>
										{columns.map((c, i) => (
											<TableCell key={c.label} data-label={t(c.label)}>
												<Skeleton
													className={`h-4 ${["w-3/4", "w-1/2", "w-2/3", "w-1/3"][i % 4]}`}
												/>
											</TableCell>
										))}
										<TableCell data-label={t("actions")} className="ppm-crud-actions-cell">
											<span className="ppm-row-actions flex items-center gap-1">
												<Skeleton className="size-6 rounded-md max-[720px]:h-10 max-[720px]:flex-1" />
												<Skeleton className="size-6 rounded-md max-[720px]:h-10 max-[720px]:flex-1" />
												<Skeleton className="size-6 rounded-md max-[720px]:h-10 max-[720px]:flex-1" />
											</span>
										</TableCell>
									</TableRow>
								))}
							</TableBody>
						</Table>
					) : state === "error" ? (
						<FramePanel className="p-0">
							<ErrorState onRetry={load} />
						</FramePanel>
					) : filtered.length === 0 ? (
						<FramePanel className="p-0">
							<EmptyState
								text={query ? t("empty") : undefined}
								description={query ? undefined : t("emptyHint")}
							/>
						</FramePanel>
					) : (
						<>
							{/* data-label carries the column label into the
							    ≤720px card layout (app.css): first cell is the
							    card title, every other cell shows its label,
							    actions close the card. Desktop table unchanged. */}
							<Table variant="card" className="ppm-crud-table">
								<TableHeader>{headerRow}</TableHeader>
								<TableBody>
									{paged.map((row) => (
										<TableRow key={row.id}>
											{columns.map((c, i) => (
												<TableCell
													key={c.label}
													data-label={t(c.label)}
													className={
														i === 0
															? "font-medium leading-normal whitespace-normal"
															: "leading-normal whitespace-normal"
													}
												>
													{c.render(row)}
												</TableCell>
											))}
											<TableCell data-label={t("actions")} className="ppm-crud-actions-cell">
												<div className="ppm-row-actions flex items-center gap-1">
													{isAdmin && extraActions?.(row, load)}
													{isAdmin && canToggle && (canToggleRow?.(row) ?? true) && (
														<Button
															variant="ghost"
															iconOnly
															title={t("enabled")}
															disabled={busyIds.has(row.id)}
															aria-busy={busyIds.has(row.id) || undefined}
															onClick={() => doToggle(row)}
														>
															<IconPower
																size={18}
																className={
																	row.enabled
																		? "text-success"
																		: "text-muted-foreground"
																}
															/>
														</Button>
													)}
													{isAdmin && (
														<>
															<Button
																variant="ghost"
																iconOnly
																title={t("edit")}
																disabled={busyIds.has(row.id)}
																onClick={() => setEditing(row)}
															>
																<IconEdit size={18} />
															</Button>
															<Button
																variant="ghost-danger"
																iconOnly
																title={t("delete")}
																disabled={busyIds.has(row.id)}
																onClick={() => setDeleting(row)}
															>
																<IconTrash size={18} />
															</Button>
														</>
													)}
												</div>
											</TableCell>
										</TableRow>
									))}
								</TableBody>
							</Table>
							<FrameFooter className="flex flex-wrap items-center justify-between gap-3 px-3 py-2.5 max-[720px]:flex-col max-[720px]:items-center max-[720px]:gap-[9px] max-[720px]:px-0 max-[720px]:py-[12px]">
								<span className="text-[13px] leading-[18px] text-muted-foreground tabular-nums">
									{filtered.length}
								</span>
								{totalPages > 1 && (
									<Pagination className="mx-0 w-auto justify-end max-[720px]:w-full max-[720px]:justify-center">
										<PaginationContent className="max-[720px]:flex-wrap max-[720px]:justify-center max-[720px]:gap-[6px]">
											<PaginationItem>
												<PaginationLink
													href="#"
													aria-label={t("previousPage")}
													aria-disabled={page <= 1 || undefined}
													tabIndex={page <= 1 ? -1 : undefined}
													onClick={goTo(page - 1)}
													className={page <= 1 ? "pointer-events-none opacity-50" : undefined}
												>
													<ChevronLeftIcon className="rtl:rotate-180" />
												</PaginationLink>
											</PaginationItem>
											{pageItems(page, totalPages).map((item, i) =>
												item === "ellipsis" ? (
													<PaginationItem key={`e${i}`}>
														<PaginationEllipsis />
													</PaginationItem>
												) : (
													<PaginationItem key={item}>
														<PaginationLink
															href="#"
															aria-label={t("pageNumber").replace("{n}", String(item))}
															aria-current={item === page ? "page" : undefined}
															isActive={item === page}
															onClick={goTo(item)}
															className="tabular-nums"
														>
															{item}
														</PaginationLink>
													</PaginationItem>
												),
											)}
											<PaginationItem>
												<PaginationLink
													href="#"
													aria-label={t("nextPage")}
													aria-disabled={page >= totalPages || undefined}
													tabIndex={page >= totalPages ? -1 : undefined}
													onClick={goTo(page + 1)}
													className={
														page >= totalPages ? "pointer-events-none opacity-50" : undefined
													}
												>
													<ChevronRightIcon className="rtl:rotate-180" />
												</PaginationLink>
											</PaginationItem>
										</PaginationContent>
									</Pagination>
								)}
							</FrameFooter>
						</>
					)}
				</Frame>
			</div>
			{(creating || editing) && (
				<EntityForm
					title={`${editing ? t("edit") : t("create")} · ${t(title)}`}
					icon={icon}
					description={description ? t(description) : undefined}
					fields={fieldsFor ? fieldsFor(editing) : fields}
					initial={{ ...defaults, ...(editing ?? {}) } as Record<string, unknown>}
					onClose={() => {
						setCreating(false);
						setEditing(null);
						clearEditParam();
					}}
					onSubmit={submit}
				/>
			)}
			{deleting && (
				<ConfirmDelete name={rowLabel(deleting)} busy={deleteBusy} onCancel={() => setDeleting(null)} onConfirm={doDelete} />
			)}
		</div>
	);
}
