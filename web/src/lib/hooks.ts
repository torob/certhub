// Data-loading hooks. The logic is unchanged from the earlier single-file app.
import { useEffect, useState } from "react";
import { asyncEffectDeps, asyncStateIsStale } from "../async-request";
import {
  addMorePage,
  allPagesLimit,
  failMorePages,
  initialMorePages,
  listRequestKey,
  pagedListView,
  resetMorePages,
  startMorePages,
  type MorePages,
  type PageMeta
} from "../list-pages";
import { pageMeta, rowsOf, withListRows } from "./data";
import { api, clientError, type APIResult, type Session } from "./session";

export type AsyncState<T> = APIResult<T> & {
  loading: boolean;
  path?: string;
};

// The "Load more" control of a list whose first page does not show all rows.
export type ListPager = {
  // The request for the next page, or "" when all rows are shown.
  nextPath: string;
  loading: boolean;
  disabled: boolean;
  error?: APIResult<unknown>;
  loadMore: () => void;
};

export type PagedAsyncState<T> = AsyncState<T> & { pager?: ListPager };

export function useAsync<T>(session: Session | undefined, path: string, deps: unknown[] = []): AsyncState<T> {
  const [state, setState] = useState<AsyncState<T>>({ status: 0, requestID: "", loading: true });
  useEffect(() => {
    let canceled = false;
    if (!path) {
      setState({ status: 0, requestID: "", loading: false });
      return () => {
        canceled = true;
      };
    }
    setState((s) => s.path === path ? { ...s, loading: true } : { status: 0, requestID: "", loading: true, path });
    api<T>(path, session)
      .then((result) => !canceled && setState((s) => ({ ...preserveRefreshData(s, path, result), loading: false, path })))
      .catch((err: Error) => !canceled && setState((s) => ({ ...preserveRefreshData(s, path, clientError(`network error: ${err.message}`, true)), loading: false, path })));
    return () => {
      canceled = true;
    };
  }, asyncEffectDeps(path, deps));
  if (asyncStateIsStale(state.path, path)) return { status: 0, requestID: "", loading: true, path };
  return state;
}

function preserveRefreshData<T>(state: AsyncState<T>, path: string, result: APIResult<T>): APIResult<T> {
  if (!result.error || state.path !== path || state.data === undefined) return result;
  return { ...result, data: state.data };
}

// A list request with a "Load more" pager. useAsync sends the first page
// request with path, as before. The pager requests the next pages with the
// API limit/offset pagination (src/list-pages.ts). A change of path or deps
// (filters, Refresh, row actions that refresh) shows the first page again.
// pageLimit sets the page size of the next pages; the default is the page size
// of the response.
export function usePagedList<T>(session: Session | undefined, path: string, deps: unknown[] = [], pageLimit?: number): PagedAsyncState<T> {
  const first = useAsync<T>(session, path, deps);
  const effectDeps = asyncEffectDeps(path, deps);
  const key = listRequestKey(effectDeps);
  const [more, setMore] = useState<MorePages<any>>(() => initialMorePages(key));
  useEffect(() => {
    setMore((state) => resetMorePages(state, key));
  }, effectDeps);
  const firstPage = first.data === undefined ? undefined : { rows: rowsOf(first), pagination: pageMeta(first as { data?: { pagination?: PageMeta } }) };
  const view = pagedListView(more, key, path, firstPage, pageLimit);
  const disabled = !view.current || first.loading || view.loading;
  const loadMore = () => {
    if (disabled || !view.nextPath) return;
    const generation = more.generation;
    setMore((state) => startMorePages(state, generation));
    api<T>(view.nextPath, session)
      .then((result) => setMore((state) => result.error ? failMorePages(state, generation, result) : addMorePage(state, generation, { rows: rowsOf(result), pagination: pageMeta(result as { data?: { pagination?: PageMeta } }) })))
      .catch((err: Error) => setMore((state) => failMorePages(state, generation, clientError(`network error: ${err.message}`, true))));
  };
  const data = view.extended && first.data !== undefined ? withListRows(first.data, view.rows, view.pagination) : first.data;
  const pager = view.nextPath || view.error ? { nextPath: view.nextPath, loading: view.loading, disabled, error: view.error as APIResult<unknown> | undefined, loadMore } : undefined;
  return { ...first, data, pager };
}

// A list request for choices (selects, label maps) that loads all rows. The
// first request is the same as before; the next pages use allPagesLimit.
// loading stays true until all pages are loaded.
export function useAllPages<T>(session: Session | undefined, path: string, deps: unknown[] = []): AsyncState<T> {
  const { pager, ...list } = usePagedList<T>(session, path, deps, allPagesLimit);
  const pending = Boolean(pager?.nextPath && !pager.error);
  useEffect(() => {
    if (pager?.nextPath && !pager.disabled && !pager.error) pager.loadMore();
  }, [pager?.nextPath, pager?.disabled, pager?.error]);
  return { ...list, loading: list.loading || pending };
}

// A value that follows value after delay ms without changes. Search boxes
// use it so that each key press does not send a request.
export function useDebounced<T>(value: T, delay = 300): T {
  const [current, setCurrent] = useState(value);
  useEffect(() => {
    const timer = window.setTimeout(() => setCurrent(value), delay);
    return () => window.clearTimeout(timer);
  }, [value, delay]);
  return current;
}
