import {
	IconChevronLeft,
	IconChevronRight,
	IconEdit,
	IconPlus,
	IconPower,
	IconSearch,
	IconTrash,
} from "@tabler/icons-react";
import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { ApiError, type Resource } from "./api/client";
import { useLocale, type Dict } from "./context/LocaleContext";
import { useToast } from "./context/ToastContext";
import { EntityForm, type FieldDef } from "./Form";

export type { FieldDef, FieldType } from "./Form";
import { Button, Card, CardFooter, CardPanel, ConfirmDelete, EmptyState, ErrorState, Input, PageHeader, Skeleton } from "./ui";

export interface Column<T> {
	label: keyof Dict;
	render: (row: T) => ReactNode;
}

export interface CrudCfProps<T extends { id: number }> {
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
}

/** Client-side page size for every CrudCf table (same as web/). */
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

/**
 * Generic CRUD page in cf (Cloudflare Dashboard) style — the web2
 * counterpart of web/src/components/CrudPage.tsx with the IDENTICAL
 * props/data model: same Column/FieldDef descriptors, same Resource
 * client, same search + pagination behavior. Sibling tracks build
 * pages by copying the web/ page's columns/fields/defaults and
 * rendering <CrudCf ... /> instead of <CrudPage ... />.
 */
export function CrudCf<T extends { id: number; enabled?: boolean; is_disabled?: boolean }>({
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
}: CrudCfProps<T>) {
	const { t } = useLocale();
	const toast = useToast();
	const [rows, setRows] = useState<T[]>([]);
	const [state, setState] = useState<"loading" | "error" | "ready">("loading");
	const [query, setQuery] = useState("");
	const [page, setPage] = useState(1);
	const [editing, setEditing] = useState<T | null>(null);
	const [creating, setCreating] = useState(false);
	const [deleting, setDeleting] = useState<T | null>(null);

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

	const filtered = useMemo(() => {
		if (!query.trim() || !searchText) return rows;
		const q = query.toLowerCase();
		return rows.filter((r) => searchText(r).toLowerCase().includes(q));
	}, [rows, query, searchText]);

	/* Pagination: page resets whenever the search text changes, and is
	   clamped when a reload shrinks the result set below the page. */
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
		} else {
			await res.create(values as Partial<T>);
			toast.push("success", t("created"));
			setCreating(false);
		}
		await load();
	};

	const doToggle = async (row: T) => {
		try {
			await res.toggle(row.id);
			toast.push("success", t("saved"));
			await load();
		} catch (e) {
			toast.push("error", e instanceof ApiError ? e.message : t("serverError"));
		}
	};

	const rowLabel = (row: T): string => {
		const r = row as Record<string, unknown>;
		if (typeof r.name === "string" && r.name) return r.name;
		if (typeof r.nice_name === "string" && r.nice_name) return r.nice_name;
		if (Array.isArray(r.domain_names) && r.domain_names.length) return r.domain_names.join(", ");
		if (typeof r.incoming_port === "number") return `:${r.incoming_port}`;
		return `#${row.id}`;
	};

	const doDelete = async () => {
		if (!deleting) return;
		try {
			await res.remove(deleting.id);
			toast.push("success", t("deleted"));
		} catch (e) {
			toast.push("error", e instanceof ApiError ? e.message : t("serverError"));
		}
		setDeleting(null);
		await load();
	};

	const headerRow = (
		<tr>
			{columns.map((c) => (
				<th key={c.label}>{t(c.label)}</th>
			))}
			<th style={{ textAlign: "end" }}>{t("actions")}</th>
		</tr>
	);

	return (
		<div className="cf-page">
			<PageHeader
				title={t(title)}
				description={description ? t(description) : undefined}
				icon={icon}
				actions={
					<Button variant="primary" onClick={() => setCreating(true)}>
						<IconPlus size={18} /> {t("create")}
					</Button>
				}
			/>
			{searchText && (
				<div className="cf-toolbar">
					<div className="cf-search">
						<IconSearch size={16} />
						<Input
							type="search"
							placeholder={t("search")}
							value={query}
							disabled={state === "loading"}
							onChange={(e) => setQuery(e.target.value)}
						/>
					</div>
					<span className="cf-toolbar-count">
						{state === "loading" ? <Skeleton width={36} height={16} /> : filtered.length}
					</span>
				</div>
			)}
			<Card>
				{state === "loading" ? (
					<CardPanel flush>
						<div className="cf-table-wrap">
							<table className="cf-table">
								<thead>{headerRow}</thead>
								<tbody>
									{Array.from({ length: 6 }, (_, r) => (
										<tr key={r}>
											{columns.map((c, i) => (
												<td key={c.label}>
													<Skeleton width={["75%", "50%", "66%", "33%"][i % 4]} height={16} />
												</td>
											))}
											<td>
												<Skeleton width={84} height={24} />
											</td>
										</tr>
									))}
								</tbody>
							</table>
						</div>
					</CardPanel>
				) : state === "error" ? (
					<CardPanel flush>
						<ErrorState onRetry={load} />
					</CardPanel>
				) : filtered.length === 0 ? (
					<CardPanel flush>
						<EmptyState
							text={query ? t("empty") : undefined}
							description={query ? undefined : t("emptyHint")}
						/>
					</CardPanel>
				) : (
					<>
						<CardPanel flush>
							<div className="cf-table-wrap">
								<table className="cf-table">
									<thead>{headerRow}</thead>
									<tbody>
										{paged.map((row) => (
											<tr key={row.id}>
												{columns.map((c, i) => (
													<td key={c.label} className={i === 0 ? "is-first" : undefined}>
														{c.render(row)}
													</td>
												))}
												<td>
													<div className="cf-row-actions">
														{extraActions?.(row, load)}
														{canToggle && (
															<button
																type="button"
																className={`cf-icon-btn ${(row.enabled ?? !row.is_disabled) ? "is-on" : "is-off"}`}
																title={t("enabled")}
																aria-label={t("enabled")}
																onClick={() => doToggle(row)}
															>
																<IconPower size={18} />
															</button>
														)}
														<button
															type="button"
															className="cf-icon-btn"
															title={t("edit")}
															aria-label={t("edit")}
															onClick={() => setEditing(row)}
														>
															<IconEdit size={18} />
														</button>
														<button
															type="button"
															className="cf-icon-btn cf-icon-btn--danger"
															title={t("delete")}
															aria-label={t("delete")}
															onClick={() => setDeleting(row)}
														>
															<IconTrash size={18} />
														</button>
													</div>
												</td>
											</tr>
										))}
									</tbody>
								</table>
							</div>
						</CardPanel>
						<CardFooter>
							<span className="cf-num">{rows.length}</span>
							{totalPages > 1 && (
								<nav className="cf-pagination" aria-label="Pagination">
									<button
										type="button"
										className={`cf-page-link${page <= 1 ? " is-disabled" : ""}`}
										aria-label="Previous page"
										onClick={() => setPage(Math.max(1, page - 1))}
									>
										<IconChevronLeft size={15} />
									</button>
									{pageItems(page, totalPages).map((item, i) =>
										item === "ellipsis" ? (
											<span key={`e${i}`} className="cf-page-ellipsis">
												…
											</span>
										) : (
											<button
												key={item}
												type="button"
												className={`cf-page-link${item === page ? " is-active" : ""}`}
												onClick={() => setPage(item)}
											>
												{item}
											</button>
										),
									)}
									<button
										type="button"
										className={`cf-page-link${page >= totalPages ? " is-disabled" : ""}`}
										aria-label="Next page"
										onClick={() => setPage(Math.min(totalPages, page + 1))}
									>
										<IconChevronRight size={15} />
									</button>
								</nav>
							)}
						</CardFooter>
					</>
				)}
			</Card>
			{(creating || editing) && (
				<EntityForm
					title={`${editing ? t("edit") : t("create")} · ${t(title)}`}
					description={description ? t(description) : undefined}
					fields={fields}
					initial={{ ...defaults, ...(editing ?? {}) } as Record<string, unknown>}
					onClose={() => {
						setCreating(false);
						setEditing(null);
					}}
					onSubmit={submit}
				/>
			)}
			{deleting && <ConfirmDelete name={rowLabel(deleting)} onCancel={() => setDeleting(null)} onConfirm={doDelete} />}
		</div>
	);
}

/** Alias so ported page code can keep the familiar name. */
export const CrudPage = CrudCf;
