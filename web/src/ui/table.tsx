// The table of a list page or a tab, with loading, error, empty, and
// "Load more" states.
import { ChevronDown, ChevronUp } from "lucide-react";
import { blockingError, initialLoading, pageMeta, rowsOf } from "../lib/data";
import type { ListPager } from "../lib/hooks";
import { errorText } from "../lib/data";
import { EmptyState, ErrorBox, Loading } from "./core";

export type Column = {
  key: string;
  header: unknown;
  render: (row: any) => unknown;
  className?: string;
  sort?: "asc" | "desc" | "none";
  onSort?: () => void;
};

export function DataTable(props: {
  result: { data?: any; error?: any; loading?: boolean; pager?: ListPager };
  columns: (Column | null | false)[];
  rowKey?: (row: any) => string;
  onRowClick?: (row: any) => void;
  toolbar?: unknown;
  empty?: { icon?: any; title: string; text?: unknown };
  caption?: string;
  hideCount?: boolean;
  rows?: any[];
}) {
  const columns = props.columns.filter(Boolean) as Column[];
  const rows = props.rows ?? rowsOf(props.result);
  const meta = pageMeta(props.result);
  let body: unknown;
  if (initialLoading(props.result)) body = <Loading />;
  else if (blockingError(props.result)) body = <div className="table-error"><ErrorBox error={props.result.error} /></div>;
  else if (!rows.length) body = <EmptyState icon={props.empty?.icon} title={props.empty?.title || "Nothing here yet"}>{props.empty?.text}</EmptyState>;
  else {
    body = (
      <div className="table-scroll">
        <table>
          {props.caption ? <caption className="sr-only">{props.caption}</caption> : null}
          <thead>
            <tr>
              {columns.map((column) => (
                <th
                  key={column.key}
                  className={`${column.className || ""}${column.onSort ? " sortable" : ""}`}
                  aria-sort={column.sort === "asc" ? "ascending" : column.sort === "desc" ? "descending" : undefined}
                >
                  {column.onSort ? (
                    <button type="button" className="th-sort" onClick={column.onSort}>
                      {column.header}
                      {column.sort === "asc" ? <ChevronUp size={13} aria-hidden="true" /> : column.sort === "desc" ? <ChevronDown size={13} aria-hidden="true" /> : null}
                    </button>
                  ) : column.header}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((row: any, index: number) => (
              <tr
                key={props.rowKey ? props.rowKey(row) : row.id || index}
                className={props.onRowClick ? "clickable" : undefined}
                onClick={props.onRowClick ? (e: MouseEvent) => {
                  if ((e.target as HTMLElement).closest("button, a, input, select, textarea, label")) return;
                  props.onRowClick?.(row);
                } : undefined}
              >
                {columns.map((column) => <td key={column.key} className={column.className}>{column.render(row) as any}</td>)}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  }
  const showFoot = !initialLoading(props.result) && !blockingError(props.result) && rows.length > 0 && (!props.hideCount || props.result.pager);
  return (
    <section className="card table-card">
      {props.toolbar ? <div className="toolbar">{props.toolbar}</div> : null}
      {body as any}
      {showFoot ? (
        <div className="table-foot">
          <span>{props.hideCount ? "" : `Showing ${rows.length} of ${meta?.total ?? rows.length}`}</span>
          <ListPagerControl pager={props.result.pager} />
        </div>
      ) : null}
    </section>
  );
}

export function ListPagerControl(props: { pager?: ListPager }) {
  const pager = props.pager;
  if (!pager) return null;
  return (
    <span className="pager">
      {pager.error ? <span className="field-error">{errorText(pager.error)}</span> : null}
      {pager.nextPath ? (
        <button type="button" className="btn sm" disabled={pager.disabled} aria-busy={pager.loading ? "true" : "false"} onClick={pager.loadMore}>
          {pager.loading ? "Loading" : "Load more"}
        </button>
      ) : null}
    </span>
  );
}
