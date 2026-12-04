"use client";
// Publication registry for the single top bar.
//
// Extracted from Topbar.tsx so the publish/clear ORDER can be tested without a router:
// a React unit test mounts a fresh consumer and lets the outgoing consumer's cleanup run
// afterwards, which is the order React uses during a navigation.
//
// ## The two rules this file exists to protect
//
//  1. Publishing must depend only on the rendered fields (live / refreshing), never on
//     the identity of the handler. Pages re-render constantly and their handlers are
//     recreated every render, so an effect keyed on handler identity loops:
//     publish -> provider render -> page renders with a new handler -> publish. That
//     loop starved the App Router (sidebar clicks stopped changing the URL).
//  2. A consumer's unmount cleanup must not clear ANOTHER consumer's publication. React
//     runs the outgoing consumer's cleanup AFTER the incoming consumer's effect, so an
//     unconditional clear blanks the bar the moment you navigate.

import {
  createContext,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";

export type TopbarState = {
  live?: boolean;
  onRefresh?: () => void;
  refreshing?: boolean;
  /** internal ownership marker; never rendered */
  stable?: (() => void) | null;
};

export type TopbarSetter = (next: TopbarState | ((prev: TopbarState) => TopbarState)) => void;

export const TopbarCtx = createContext<{
  state: TopbarState;
  setState: TopbarSetter;
}>({ state: {}, setState: () => {} });

export function TopbarProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<TopbarState>({});
  // setState from useState is already stable; memoising on [state] keeps the context
  // value identity from churning on every render.
  const value = useMemo(() => ({ state, setState }), [state]);
  return <TopbarCtx.Provider value={value}>{children}</TopbarCtx.Provider>;
}

/** useTopbarState reads the current publication. */
export function useTopbarState(): TopbarState {
  return useContext(TopbarCtx).state;
}

/**
 * useTopbar publishes a page's refresh/live state to the single top bar.
 *
 * `onRefresh` is read through a ref, so its identity may change freely; `stable` is the
 * identity of THIS consumer's publication, one per component instance.
 */
export function useTopbar(s: TopbarState) {
  const { setState } = useContext(TopbarCtx);
  const { live, onRefresh, refreshing } = s;

  const refreshRef = useRef(onRefresh);
  useEffect(() => {
    refreshRef.current = onRefresh;
  }, [onRefresh]);

  // useMemo (not a ref written during render) gives one stable identity per instance
  // without touching a ref in the render phase.
  const stable = useMemo<() => void>(() => () => refreshRef.current?.(), []);

  useEffect(() => {
    setState((prev) => {
      if (prev.stable === stable && prev.live === live && prev.refreshing === refreshing) {
        return prev;
      }
      return { live, onRefresh: stable, refreshing, stable };
    });
  }, [setState, live, refreshing, stable]);

  // Ownership-scoped cleanup: only clear a publication that is still ours.
  useEffect(() => {
    return () => {
      setState((prev) => (prev.stable === stable ? {} : prev));
    };
  }, [setState, stable]);
}