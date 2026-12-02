import type { ReactNode } from "react";

import { useNearViewport } from "../lib/hooks";
import { num } from "../lib/format";
import { Icon } from "./Icon";
import { Button, Empty, ErrorNote, Skeleton } from "./ui";

export interface Column<T> {
  key: string;
  header: string;
  /** A CSS grid track: "120px", "1fr", "minmax(160px, 2fr)". */
  width: string;
  render: (row: T) => ReactNode;
  align?: "right";
}

interface Props<T> {
  columns: Array<Column<T>>;
  rows: T[];
  rowKey: (row: T) => string;
  label: string;
  onOpen?: (row: T) => void;
  selectedKey?: string | null;
  loading?: boolean;
  error?: unknown;
  onRetry?: () => void;
  empty?: ReactNode;
  // Paging — omit for a table that has all its rows.
  total?: number | null;
  hasMore?: boolean;
  loadingMore?: boolean;
  onLoadMore?: () => void;
  pendingCount?: number;
  onShowPending?: () => void;
  noun?: string;
}

/**
 * A table whose rows are laid out on a CSS grid.
 *
 * It keeps table semantics for assistive technology through ARIA roles, and
 * each row is marked `content-visibility: auto`, so the browser skips layout
 * and paint for rows that are off screen. A list that has grown to thousands
 * of rows by scrolling then costs about as much to render as its visible part,
 * with no windowing library and without removing rows from the page (find-in-
 * page still works).
 *
 * More rows load by themselves when the end of the list comes near; the
 * button does the same for keyboard and screen-reader users.
 */
export function DataTable<T>({
  columns,
  rows,
  rowKey,
  label,
  onOpen,
  selectedKey,
  loading,
  error,
  onRetry,
  empty,
  total,
  hasMore = false,
  loadingMore = false,
  onLoadMore,
  pendingCount = 0,
  onShowPending,
  noun = "row",
}: Props<T>) {
  const template = { gridTemplateColumns: columns.map((c) => c.width).join(" ") };
  const sentinel = useNearViewport(() => onLoadMore?.(), hasMore && !loadingMore && Boolean(onLoadMore));

  if (error && rows.length === 0) return <ErrorNote error={error} onRetry={onRetry} />;
  if (loading && rows.length === 0) return <Skeleton rows={8} />;
  if (rows.length === 0) return <>{empty ?? <Empty title="Nothing here yet" />}</>;

  return (
    <div className="dt-wrap">
      {pendingCount > 0 && (
        <button type="button" className="dt-pending" onClick={onShowPending}>
          <Icon name="arrowUp" size={14} />
          {num(pendingCount)} new {pendingCount === 1 ? noun : `${noun}s`} — show
        </button>
      )}
      <div className="dt-scroll">
        <div className="dt" role="table" aria-label={label} aria-rowcount={total ?? rows.length}>
          <div role="rowgroup" className="dt-head">
            <div role="row" className="dt-row" style={template}>
              {columns.map((c) => (
                <div key={c.key} role="columnheader" className={c.align === "right" ? "dt-cell right" : "dt-cell"}>
                  {c.header}
                </div>
              ))}
            </div>
          </div>
          <div role="rowgroup" className="dt-body">
            {rows.map((row) => {
              const key = rowKey(row);
              const open = onOpen ? () => onOpen(row) : undefined;
              return (
                <div
                  key={key}
                  role="row"
                  className={`dt-row${open ? " clickable" : ""}${selectedKey === key ? " selected" : ""}`}
                  style={template}
                  tabIndex={open ? 0 : undefined}
                  aria-selected={selectedKey === key || undefined}
                  onClick={open}
                  onKeyDown={
                    open
                      ? (e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            open();
                          } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
                            e.preventDefault();
                            const sibling = e.key === "ArrowDown" ? e.currentTarget.nextElementSibling : e.currentTarget.previousElementSibling;
                            (sibling as HTMLElement | null)?.focus();
                          }
                        }
                      : undefined
                  }
                >
                  {columns.map((c) => (
                    <div key={c.key} role="cell" className={c.align === "right" ? "dt-cell right" : "dt-cell"}>
                      {c.render(row)}
                    </div>
                  ))}
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {onLoadMore && (
        <div className="dt-foot" aria-live="polite">
          <span>
            Showing {num(rows.length)}
            {total != null ? ` of ${num(total)}` : ""} {rows.length === 1 && total === 1 ? noun : `${noun}s`}
          </span>
          {hasMore ? (
            <Button small busy={loadingMore} onClick={onLoadMore}>
              {loadingMore ? "Loading…" : "Load more"}
            </Button>
          ) : (
            <span className="dt-end">End of list</span>
          )}
          <div ref={sentinel} className="dt-sentinel" aria-hidden="true" />
        </div>
      )}
    </div>
  );
}
