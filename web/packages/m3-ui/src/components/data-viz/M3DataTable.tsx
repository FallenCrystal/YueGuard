import React, { useMemo, useState } from 'react';
import { M3Icon } from '../../icons/M3Icon.tsx';
import { M3TextField } from '../inputs/M3TextField.tsx';
import { M3LinearProgress } from '../communication/M3LinearProgress.tsx';

export interface M3Column<T> {
  key: string;
  header: string;
  align?: 'left' | 'right' | 'center';
  sortable?: boolean;
  sortValue?: (row: T) => string | number;
  render: (row: T) => React.ReactNode;
  width?: string;
}

export interface M3DataTableProps<T> {
  columns: readonly M3Column<T>[];
  rows: readonly T[];
  getRowKey: (row: T) => string;
  onRowClick?: (row: T) => void;
  selectedRowKey?: string | null;
  searchable?: boolean;
  searchPlaceholder?: string;
  searchFilter?: (row: T, query: string) => boolean;
  toolbarActions?: React.ReactNode;
  initialSort?: { key: string; direction: 'asc' | 'desc' };
  loading?: boolean;
  emptyTitle?: string;
  emptyDescription?: string;
  ariaLabel?: string;
  className?: string;
}

export function M3DataTable<T>({
  columns,
  rows,
  getRowKey,
  onRowClick,
  selectedRowKey,
  searchable = false,
  searchPlaceholder = 'Search…',
  searchFilter,
  toolbarActions,
  initialSort,
  loading = false,
  emptyTitle = 'No items found',
  emptyDescription,
  ariaLabel,
  className,
}: M3DataTableProps<T>): React.JSX.Element {
  const [searchQuery, setSearchQuery] = useState('');
  const [sortState, setSortState] = useState<{
    key: string;
    direction: 'asc' | 'desc';
  } | null>(initialSort ?? null);

  const handleSortToggle = (col: M3Column<T>): void => {
    if (!col.sortable) return;
    setSortState((prev) => {
      if (!prev || prev.key !== col.key) {
        return { key: col.key, direction: 'asc' };
      }
      if (prev.direction === 'asc') {
        return { key: col.key, direction: 'desc' };
      }
      return null;
    });
  };

  const processedRows = useMemo(() => {
    let list = [...rows];
    const q = searchQuery.trim().toLowerCase();
    if (searchable && q) {
      if (searchFilter) {
        list = list.filter((row) => searchFilter(row, q));
      } else {
        list = list.filter((row) =>
          JSON.stringify(row).toLowerCase().includes(q),
        );
      }
    }

    if (sortState) {
      const col = columns.find((c) => c.key === sortState.key);
      if (col && col.sortable) {
        const dir = sortState.direction === 'asc' ? 1 : -1;
        list.sort((a, b) => {
          const va = col.sortValue
            ? col.sortValue(a)
            : String((a as Record<string, unknown>)[col.key] ?? '');
          const vb = col.sortValue
            ? col.sortValue(b)
            : String((b as Record<string, unknown>)[col.key] ?? '');
          if (typeof va === 'number' && typeof vb === 'number') {
            return (va - vb) * dir;
          }
          return String(va).localeCompare(String(vb)) * dir;
        });
      }
    }

    return list;
  }, [rows, searchQuery, searchable, searchFilter, sortState, columns]);

  return (
    <div className={['m3-data-table', className ?? ''].filter(Boolean).join(' ')}>
      {(searchable || toolbarActions) && (
        <div className="m3-data-table__toolbar">
          {searchable && (
            <div className="m3-data-table__search">
              <M3TextField
                label={searchPlaceholder}
                type="search"
                leadingIcon="search"
                value={searchQuery}
                onChange={setSearchQuery}
              />
            </div>
          )}
          {toolbarActions && <div className="m3-data-table__actions">{toolbarActions}</div>}
        </div>
      )}

      {loading && <M3LinearProgress indeterminate ariaLabel="Loading table data" />}

      <div className="m3-table-scroll">
        <table className="m3-table" aria-label={ariaLabel}>
          <thead>
            <tr>
              {columns.map((col) => {
                const isSorted = sortState?.key === col.key;
                const ariaSort: 'ascending' | 'descending' | 'none' | undefined = col.sortable
                  ? isSorted
                    ? sortState.direction === 'asc'
                      ? 'ascending'
                      : 'descending'
                    : 'none'
                  : undefined;

                return (
                  <th
                    key={col.key}
                    scope="col"
                    aria-sort={ariaSort}
                    style={col.width ? { width: col.width } : undefined}
                    className={[
                      'm3-table__th',
                      col.align ? `m3-table__cell--${col.align}` : '',
                      col.sortable ? 'm3-table__th--sortable' : '',
                    ]
                      .filter(Boolean)
                      .join(' ')}
                  >
                    {col.sortable ? (
                      <button
                        type="button"
                        className="m3-table__sort-btn"
                        onClick={() => handleSortToggle(col)}
                      >
                        <span>{col.header}</span>
                        <span className="m3-table__sort-icon" aria-hidden="true">
                          {isSorted ? (
                            <M3Icon
                              name={
                                sortState.direction === 'asc'
                                  ? 'arrow_upward'
                                  : 'arrow_downward'
                              }
                              size={16}
                            />
                          ) : (
                            <M3Icon name="arrow_upward" size={16} className="m3-table__sort-idle" />
                          )}
                        </span>
                      </button>
                    ) : (
                      col.header
                    )}
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {processedRows.length === 0 ? (
              <tr>
                <td colSpan={columns.length} className="m3-table__empty">
                  <div className="m3-table__empty-title">{emptyTitle}</div>
                  {emptyDescription && (
                    <div className="m3-table__empty-desc">{emptyDescription}</div>
                  )}
                </td>
              </tr>
            ) : (
              processedRows.map((row) => {
                const key = getRowKey(row);
                const selected = selectedRowKey === key;
                return (
                  <tr
                    key={key}
                    tabIndex={onRowClick ? 0 : undefined}
                    aria-selected={selected || undefined}
                    className={[
                      'm3-table__row',
                      onRowClick ? 'm3-table__row--clickable' : '',
                      selected ? 'm3-table__row--selected' : '',
                    ]
                      .filter(Boolean)
                      .join(' ')}
                    onClick={onRowClick ? () => onRowClick(row) : undefined}
                    onKeyDown={
                      onRowClick
                        ? (ev) => {
                            if (ev.key === 'Enter' || ev.key === ' ') {
                              ev.preventDefault();
                              onRowClick(row);
                            }
                          }
                        : undefined
                    }
                  >
                    {columns.map((col) => (
                      <td
                        key={col.key}
                        className={[
                          'm3-table__td',
                          col.align ? `m3-table__cell--${col.align}` : '',
                        ]
                          .filter(Boolean)
                          .join(' ')}
                      >
                        {col.render(row)}
                      </td>
                    ))}
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
