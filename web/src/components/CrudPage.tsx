import { IconEdit, IconPlus, IconPower, IconTrash } from "@tabler/icons-react";
import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { ApiError, type Resource } from "../api/client";
import { useLocale, type Dict } from "../context/LocaleContext";
import { useToast } from "../context/ToastContext";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { EntityForm, type FieldDef } from "./Form";
import { Button, Input } from "./primitives";
import { ConfirmDelete, EmptyState, ErrorState, PageHeader, Spinner } from "./ui";

export interface Column<T> {
	label: keyof Dict;
	render: (row: T) => ReactNode;
}

interface Props<T extends { id: number }> {
	title: keyof Dict;
	description?: keyof Dict;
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
	description,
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

	return (
		<div className="ppm-page">
			<PageHeader
				title={t(title)}
				description={description ? t(description) : undefined}
				actions={
					<>
						{searchText && (
							<Input
								className="min-w-[180px]"
								type="search"
								placeholder={t("search")}
								value={query}
								onChange={(e) => setQuery(e.target.value)}
							/>
						)}
						<Button variant="primary" onClick={() => setCreating(true)}>
							<IconPlus size={18} /> {t("create")}
						</Button>
					</>
				}
			/>
			<div className="ppm-page-body">
				{state === "loading" ? (
					<Spinner />
				) : state === "error" ? (
					<ErrorState onRetry={load} />
				) : filtered.length === 0 ? (
					<EmptyState description={t("emptyHint")} />
				) : (
					<Table variant="card">
						<TableHeader>
							<TableRow>
								{columns.map((c) => (
									<TableHead key={c.label}>{t(c.label)}</TableHead>
								))}
								<TableHead>{t("actions")}</TableHead>
							</TableRow>
						</TableHeader>
						<TableBody>
							{filtered.map((row) => (
								<TableRow key={row.id}>
									{columns.map((c) => (
										<TableCell key={c.label} className="leading-normal whitespace-normal">
											{c.render(row)}
										</TableCell>
									))}
									<TableCell>
										<div className="ppm-row-actions">
											{extraActions?.(row, load)}
											{canToggle && (
												<Button variant="ghost" iconOnly title={t("enabled")} onClick={() => doToggle(row)}>
													<IconPower size={18} className={row.enabled ?? !row.is_disabled ? "text-success" : "text-muted-foreground"} />
												</Button>
											)}
											<Button variant="ghost" iconOnly title={t("edit")} onClick={() => setEditing(row)}>
												<IconEdit size={18} />
											</Button>
											<Button variant="ghost-danger" iconOnly title={t("delete")} onClick={() => setDeleting(row)}>
												<IconTrash size={18} />
											</Button>
										</div>
									</TableCell>
								</TableRow>
							))}
						</TableBody>
					</Table>
				)}
			</div>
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
