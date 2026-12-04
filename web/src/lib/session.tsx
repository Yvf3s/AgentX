"use client";
// Session bootstrap: the cockpit is a local single-operator tool. On first load it
// creates a session if none exists; every subsequent request carries the HttpOnly
// cookie the server set. A 401 on the probe is the expected signal to create one,
// not an error — the probe is silenced so it does not paint the console red.
//
// One shared provider: every page needs the same session, and issuing a probe per
// page mount would multiply requests for no benefit.

import { createContext, useContext, useEffect, useState, type ReactNode } from "react";
import { api, ApiError } from "./api";

type SessionState = "loading" | "ready" | "error";
type SessionCtx = { state: SessionState; error: string; retry: () => void };

const Ctx = createContext<SessionCtx>({ state: "loading", error: "", retry: () => {} });

export function SessionProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<SessionState>("loading");
  const [error, setError] = useState("");
  const [nonce, setNonce] = useState(0);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const existing = await probeSession();
        if (!existing) await api.createSession();
        if (!cancelled) setState("ready");
      } catch (e) {
        if (!cancelled) {
          setState("error");
          setError(e instanceof Error ? e.message : "会话建立失败");
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [nonce]);

  return (
    <Ctx.Provider value={{ state, error, retry: () => { setState("loading"); setError(""); setNonce((n) => n + 1); } }}>
      {children}
    </Ctx.Provider>
  );
}

/** probeSession returns true when a valid session already exists. */
async function probeSession(): Promise<boolean> {
  try {
    await api.getSession();
    return true;
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) return false;
    // A non-401 failure (server down, 5xx) must surface, not be read as "no session".
    throw e;
  }
}

export function useSession(): SessionCtx {
  return useContext(Ctx);
}