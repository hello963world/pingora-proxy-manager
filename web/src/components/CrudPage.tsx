import { IconEdit, IconPlus, IconPower, IconTrash } from "@tabler/icons-react";
import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { ApiError, type Resource } from "../api/client";
import { useLocale, type Dict } from "../context/LocaleContext";
import { useToast } from "../context/ToastContext";
import { EntityForm, type FieldDef } from "./Form";
import { ConfirmDelete, EmptyState, ErrorState, Spinner } from "./ui";

export interface Column<T> {
	label: keyof Dict;
	render: (row: T) => ReactNode;
}

interface Props<T extends { id: number }> {
	title: keyof Dict;
	resource: Resource<T>;
	columns: Column<T>[];
	fields: FieldDef[];
	defaults: Partial<T>;
	searchText?: (row: T) => string;
	extraActions?: (row: T, reload: () => void) => ReactNode;
	canToggle?: boolean;
}

export function CrudPage<T extends { id: number; enabled?: boolean; is_disabled?: boolean }>({
	title,
	resource: res,
	columns,
	fields,
	defaults,
	searchText,
	extraActions,
	canToggle = true,
}: Props<T>) {
	const { t } = useLocale();
	const toast = useToast();
	const [rows, setRows] = useState<T[]>([]);
	const [state, setState] = useState<"loading" | "error" | "ready">("loading");
	const [query, setQuery] = useState("");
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

	return (
		<div className="card">
			<div className="card-header ppm-list-head">
				<h3 className="card-title">{t(title)}</h3>
				<div className="ppm-list-tools">
					{searchText && (
						<input
							className="form-control"
							type="search"
							placeholder={t("search")}
							value={query}
							onChange={(e) => setQuery(e.target.value)}
						/>
					)}
					<button type="button" className="btn btn-primary" onClick={() => setCreating(true)}>
						<IconPlus size={18} /> {t("create")}
					</button>
				</div>
			</div>
			{state === "loading" ? (
				<Spinner />
			) : state === "error" ? (
				<ErrorState onRetry={load} />
			) : filtered.length === 0 ? (
				<EmptyState />
			) : (
				<div className="table-responsive">
					<table className="table table-vcenter card-table">
						<thead>
							<tr>
								{columns.map((c) => (
									<th key={c.label}>{t(c.label)}</th>
								))}
								<th>{t("actions")}</th>
							</tr>
						</thead>
						<tbody>
							{filtered.map((row) => (
								<tr key={row.id}>
									{columns.map((c) => (
										<td key={c.label}>{c.render(row)}</td>
									))}
									<td>
										<div className="ppm-row-actions">
											{extraActions?.(row, load)}
											{canToggle && (
												<button type="button" className="btn btn-ghost-secondary btn-icon" title={t("enabled")} onClick={() => doToggle(row)}>
													<IconPower size={18} className={row.enabled ?? !row.is_disabled ? "text-green" : "text-secondary"} />
												</button>
											)}
											<button type="button" className="btn btn-ghost-secondary btn-icon" title={t("edit")} onClick={() => setEditing(row)}>
												<IconEdit size={18} />
											</button>
											<button type="button" className="btn btn-ghost-danger btn-icon" title={t("delete")} onClick={() => setDeleting(row)}>
												<IconTrash size={18} />
											</button>
										</div>
									</td>
								</tr>
							))}
						</tbody>
					</table>
				</div>
			)}
			{(creating || editing) && (
				<EntityForm
					title={editing ? t("edit") : t("create")}
					fields={fields}
					initial={{ ...defaults, ...(editing ?? {}) } as Record<string, unknown>}
					onClose={() => {
						setCreating(false);
						setEditing(null);
					}}
					onSubmit={submit}
				/>
			)}
			{deleting && <ConfirmDelete onCancel={() => setDeleting(null)} onConfirm={doDelete} />}
		</div>
	);
}
