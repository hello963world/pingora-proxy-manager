import { ChevronLeftIcon, ChevronRightIcon } from "lucide-react";
import { useEffect, useState } from "react";
import {
	Pagination,
	PaginationContent,
	PaginationEllipsis,
	PaginationItem,
	PaginationLink,
} from "@/components/ui/pagination";
import { useLocale } from "../context/LocaleContext";

/* ============================================================
   Shared client-side pagination for list pages that are not
   CrudPage tables (cache hosts, DNS records, archive, ...).
   Same coss Pagination pattern and page size as CrudPage, so
   every list page in the panel paginates identically.
   ============================================================ */

export const LIST_PAGE_SIZE = 12;

/** Page-number sequence with ellipses: 1 … 4 5 6 … 12 (all pages when ≤ 7). */
function pageItems(current: number, total: number): (number | "ellipsis")[] {
	if (total <= 7) return Array.from({ length: total }, (_, i) => i + 1);
	const pages = [...new Set([1, current - 1, current, current + 1, total])]
		.filter((p) => p >= 1 && p <= total)
		.sort((a, b) => a - b);
	const out: (number | "ellipsis")[] = [];
	for (const p of pages) {
		if (out.length && typeof out[out.length - 1] === "number" && p - (out[out.length - 1] as number) > 1)
			out.push("ellipsis");
		out.push(p);
	}
	return out;
}

/** Paginate a list; `resetKey` returns to page 1 when it changes
    (search text, selected zone, ...). The page is clamped when the
    list shrinks below the current page. */
export function useListPagination<T>(items: T[], pageSize = LIST_PAGE_SIZE, resetKey?: unknown) {
	const [page, setPage] = useState(1);
	const totalPages = Math.max(1, Math.ceil(items.length / pageSize));
	useEffect(() => {
		setPage(1);
	}, [resetKey]);
	useEffect(() => {
		if (page > totalPages) setPage(totalPages);
	}, [page, totalPages]);
	const paged = items.slice((page - 1) * pageSize, page * pageSize);
	return { page, setPage, totalPages, paged, total: items.length };
}

/** Footer with total count + coss Pagination; renders only the count
    when everything fits on one page. */
export function ListPaginationFooter({
	page,
	totalPages,
	total,
	onPage,
}: {
	page: number;
	totalPages: number;
	total: number;
	onPage: (page: number) => void;
}) {
	const { t } = useLocale();
	const goTo = (p: number) => (e: React.MouseEvent) => {
		e.preventDefault();
		onPage(Math.min(Math.max(1, p), totalPages));
	};
	return (
		<div className="flex flex-wrap items-center justify-between gap-3 px-1 pt-2.5">
			<span className="text-[13px] text-muted-foreground tabular-nums">{total}</span>
			{totalPages > 1 && (
				<Pagination className="mx-0 w-auto justify-end">
					<PaginationContent>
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
								className={page >= totalPages ? "pointer-events-none opacity-50" : undefined}
							>
								<ChevronRightIcon className="rtl:rotate-180" />
							</PaginationLink>
						</PaginationItem>
					</PaginationContent>
				</Pagination>
			)}
		</div>
	);
}
