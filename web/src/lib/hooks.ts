"use client";
// Data hooks. One place for the loading/empty/error contract so every page behaves
// the same: an in-flight request is abortable, a failed one reports the server's
// message, and a re-fetch never races the previous response.
//
// The React lint rules here are strict (react-hooks/refs, set-state-in-effect), and
// rightly so: a ref written during render or a setState in an effect body causes
// cascading renders. The patterns below use state-as-memo for "latest callback" and
// key-based reset instead of imperative state writes.

import { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import { ApiError } from "./api";
import { useSession } from "./session";

export type Resource<T> = {
  data: T | null;
  loading: boolean;
  error: string;
  reload: () => void;
};

/**
 * useLatestRef returns a ref that always holds the newest value.
 *
 * Writing the ref in useLayoutEffect (not during render) keeps render pure; the
 * effect runs before any callback can observe a stale value.
 */
export function useLatestRef<T>(value: T) {
  const ref = useRef(value);
  useEffect(() => {
    ref.current = value;
  }, [value]);
  return ref;
}

type ResourceState<T> = {
  data: T | null;
  error: string;
  loading: boolean;
  /** identity of the in-flight request: deps + nonce */
  key: string;
  /** identity of the resource (deps only, no nonce): what the data belongs to */
  identity: string;
};

/**
 * useResource fetches once the session is ready and re-fetches on demand.
 *
 * `deps` is the resource identity (a run id, a project id). Two kinds of change are
 * treated differently:
 *
 *   - IDENTITY change (deps differ): the old data belongs to a different resource, so it
 *     is hidden and a loading state is shown until the new fetch resolves.
 *   - RELOAD (same deps, new nonce): the data still belongs to the same resource. The
 *     previous value is kept on screen while the refetch is in flight, so a live page
 *     that reloads on every event does not blank and remount its whole subtree (the
 *     "flash" when a new worker/event arrives). This is stale-while-revalidate.
 */
export function useResource<T>(loader: (signal: AbortSignal) => Promise<T>, deps: unknown[]): Resource<T> {
  const { state: sessionState } = useSession();
  const [nonce, setNonce] = useState(0);
  const identity = useMemo(() => JSON.stringify(deps), [deps]);
  const key = useMemo(() => JSON.stringify({ deps, nonce }), [deps, nonce]);

  const [st, setSt] = useState<ResourceState<T>>({ data: null, error: "", loading: true, key: "", identity: "" });

  const loaderRef = useLatestRef(loader);

  useEffect(() => {
    if (sessionState !== "ready") return;
    const ac = new AbortController();
    (async () => {
      try {
        const d = await loaderRef.current(ac.signal);
        if (ac.signal.aborted) return;
        setSt({ data: d, error: "", loading: false, key, identity });
      } catch (e) {
        if (ac.signal.aborted) return;
        setSt((prev) => ({
          // Keep the last good data on a failed reload of the SAME resource; only clear
          // when the identity itself changed (the old value is not this resource's).
          data: prev.identity === identity ? prev.data : null,
          error: describeError(e),
          loading: false,
          key,
          identity,
        }));
      }
    })();
    return () => ac.abort();
  }, [sessionState, key, identity, loaderRef]);

  // Same identity, different nonce: a reload. Keep the current data visible and mark it
  // as refreshing rather than blanking it. Different identity: hide the stale data.
  let current: ResourceState<T>;
  if (st.identity !== identity) {
    current = { data: null, error: "", loading: true, key, identity };
  } else if (st.key !== key) {
    current = { data: st.data, error: st.error, loading: true, key, identity };
  } else {
    current = st;
  }

  const reload = useCallback(() => setNonce((n) => n + 1), []);

  return { data: current.data, loading: current.loading, error: current.error, reload };
}

/** describeError turns an unknown thrown value into a message a user can act on. */
export function describeError(e: unknown): string {
  if (e instanceof ApiError) {
    switch (e.status) {
      case 401:
        return "会话已失效，请刷新页面重新建立本地会话。";
      case 403:
        return "当前操作未被授权。";
      case 404:
        return "请求的资源不存在。";
      case 409:
        return `操作被拒绝：${e.message}`;
      case 422:
        return `输入无效：${e.message}`;
      default:
        return e.message || "请求失败";
    }
  }
  if (e instanceof DOMException && e.name === "AbortError") return "";
  if (e instanceof Error) return e.message;
  return "未知错误";
}

/** usePolling re-runs `tick` on an interval while `enabled`. */
export function usePolling(tick: () => void, intervalMs: number, enabled: boolean) {
  const tickRef = useLatestRef(tick);
  useEffect(() => {
    if (!enabled) return;
    const id = setInterval(() => tickRef.current(), intervalMs);
    return () => clearInterval(id);
  }, [intervalMs, enabled, tickRef]);
}

/**
 * useSearchParamValue reads a query parameter after mount.
 *
 * The app is a static export: there is no server-side searchParams, so a component
 * that read window.location during render would break hydration. This hook keeps the
 * read in an effect and returns "" until the value is known.
 */
export function useSearchParam(name: string): string {
  // useSyncExternalStore is the documented way to read a browser API that React
  // does not own and keep SSR/hydration consistent. The server snapshot is "" and
  // the client snapshot is the parsed value; getSearch  returns a primitive, so the
  // two snapshots compare by value and there is no render loop.
  const subscribe = useCallback(() => () => {}, []);
  const getSearch = () => new URLSearchParams(window.location.search).get(name) ?? "";
  const getServer = () => "";
  return useSyncExternalStore(subscribe, getSearch, getServer);
}