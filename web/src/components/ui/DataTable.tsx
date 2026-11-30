import type { ReactNode } from 'react';
import {
  flexRender, getCoreRowModel, useReactTable, type ColumnDef,
} from '@tanstack/react-table';
import { ArrowDown, ArrowUp, ChevronLeft, ChevronRight } from 'lucide-react';

export interface SortState {
  id: string;
  dir: 'asc' | 'desc';
}

export function DataTable<T>({
  columns,
  data,
  getRowId,
  onRowClick,
  isLoading = false,
  emptyTitle = 'Nothing here yet',
  emptyHint,
  page,
  pageSize,
  total,
  onPageChange,
  sort,
  onSortChange,
  skeletonRows = 6,
}: {
  columns: ColumnDef<T, unknown>[];
  data: T[];
  getRowId?: (row: T, index: number) => string;
  onRowClick?: (row: T) => void;
  isLoading?: boolean;
  emptyTitle?: string;
  emptyHint?: string;
  page?: number;
  pageSize?: number;
  total?: number;
  onPageChange?: (page: number) => void;
  sort?: SortState | null;
  onSortChange?: (id: string) => void;
  skeletonRows?: number;
}) {
  const table = useReactTable({
    data,
    columns,
    getCoreRowModel: getCoreRowModel(),
    getRowId: getRowId ? (row, i) => getRowId(row, i) : undefined,
  });

  const totalPages = page !== undefined && pageSize && total !== undefined ? Math.max(1, Math.ceil(total / pageSize)) : 1;
  const startIndex = page !== undefined && pageSize ? (page - 1) * pageSize : 0;
  const endIndex = total !== undefined ? Math.min(total, startIndex + (pageSize ?? 0)) : data.length;

  return (
    <div>
      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-sm">
          <thead>
            <tr className="border-b border-line">
              {table.getHeaderGroups()[0]?.headers.map((header) => {
                const meta = header.column.columnDef.meta ?? {};
                const sortable = Boolean(meta.sortable && onSortChange);
                const activeSort = sort?.id === header.column.id;
                return (
                  <th
                    key={header.id}
                    className={`px-4 py-2.5 text-left text-xs font-medium text-ink-faint ${meta.headerClassName ?? ''} ${
                      meta.align === 'right' ? 'text-right' : meta.align === 'center' ? 'text-center' : ''
                    }`}
                  >
                    {sortable ? (
                      <button
                        onClick={() => onSortChange?.(header.column.id)}
                        className={`inline-flex items-center gap-1 rounded transition-colors hover:text-ink ${
                          activeSort ? 'text-ink' : ''
                        }`}
                      >
                        {meta.label ?? flexRender(header.column.columnDef.header, header.getContext())}
                        {activeSort ? (
                          sort?.dir === 'asc' ? <ArrowUp className="h-3 w-3" /> : <ArrowDown className="h-3 w-3" />
                        ) : (
                          <span className="inline-block w-3" />
                        )}
                      </button>
                    ) : (
                      meta.label ?? flexRender(header.column.columnDef.header, header.getContext())
                    )}
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {isLoading
              ? Array.from({ length: skeletonRows }).map((_, i) => (
                  <tr key={`sk-${i}`} className="border-b border-line-subtle last:border-0">
                    {table.getHeaderGroups()[0]?.headers.map((h) => (
                      <td key={h.id} className="px-4 py-3">
                        <div className="h-3.5 w-3/4 animate-pulse rounded bg-neutral-soft" />
                      </td>
                    ))}
                  </tr>
                ))
              : table.getRowModel().rows.map((row) => (
                  <tr
                    key={row.id}
                    onClick={onRowClick ? () => onRowClick(row.original) : undefined}
                    className={`border-b border-line-subtle transition-colors last:border-0 hover:bg-[#F8F9FB] ${
                      onRowClick ? 'cursor-pointer' : ''
                    }`}
                  >
                    {row.getVisibleCells().map((cell) => {
                      const meta = cell.column.columnDef.meta ?? {};
                      return (
                        <td
                          key={cell.id}
                          className={`px-4 py-2.5 align-middle ${meta.cellClassName ?? ''} ${
                            meta.align === 'right' ? 'text-right' : meta.align === 'center' ? 'text-center' : ''
                          }`}
                        >
                          {flexRender(cell.column.columnDef.cell, cell.getContext())}
                        </td>
                      );
                    })}
                  </tr>
                ))}
            {!isLoading && data.length === 0 && (
              <tr>
                <td colSpan={columns.length} className="px-4 py-12 text-center">
                  <p className="text-sm font-medium text-ink">{emptyTitle}</p>
                  {emptyHint && <p className="mt-1 text-[13px] text-ink-muted">{emptyHint}</p>}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      {page !== undefined && total !== undefined && total > 0 && (
        <div className="flex items-center justify-between border-t border-line px-4 py-3">
          <p className="text-xs text-ink-muted">
            Showing <span className="font-medium text-ink">{startIndex + 1}–{endIndex}</span> of{' '}
            <span className="font-medium text-ink">{total.toLocaleString('en-US')}</span>
          </p>
          <div className="flex items-center gap-1">
            <button
              onClick={() => onPageChange?.(Math.max(1, page - 1))}
              disabled={page <= 1}
              className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-line text-ink-muted transition-colors hover:bg-neutral-soft disabled:cursor-not-allowed disabled:opacity-40"
              aria-label="Previous page"
            >
              <ChevronLeft className="h-4 w-4" />
            </button>
            <span className="px-2 text-xs font-medium text-ink">
              {page} / {totalPages}
            </span>
            <button
              onClick={() => onPageChange?.(Math.min(totalPages, page + 1))}
              disabled={page >= totalPages}
              className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-line text-ink-muted transition-colors hover:bg-neutral-soft disabled:cursor-not-allowed disabled:opacity-40"
              aria-label="Next page"
            >
              <ChevronRight className="h-4 w-4" />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

export function FilterBar({ children }: { children: ReactNode }) {
  return <div className="flex flex-wrap items-center gap-2 border-b border-line px-4 py-3">{children}</div>;
}
