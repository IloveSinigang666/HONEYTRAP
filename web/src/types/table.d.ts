import type { ReactNode } from 'react';
import type { RowData } from '@tanstack/react-table';

declare module '@tanstack/react-table' {
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  interface ColumnMeta<TData extends RowData, TValue> {
    label?: ReactNode;
    sortable?: boolean;
    align?: 'left' | 'right' | 'center';
    headerClassName?: string;
    cellClassName?: string;
  }
}
