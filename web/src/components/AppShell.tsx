"use client";
// The application frame: sidebar + top bar + content region, and the session gate.
//
// The TopbarProvider wraps the WHOLE frame, not just the content area. The top bar
// reads state that pages publish, so a provider inside <main> leaves the bar reading
// the default context forever (a real bug: no page ever showed a refresh control).

import type { ReactNode } from "react";
import { Sidebar } from "./Sidebar";
import { Topbar, TopbarProvider } from "./Topbar";
import { useSession } from "@/lib/session";
import { ErrorBox } from "./states";

export function AppShell({ children }: { children: ReactNode }) {
  return (
    <TopbarProvider>
      <Frame>{children}</Frame>
    </TopbarProvider>
  );
}

function Frame({ children }: { children: ReactNode }) {
  const { state, error, retry } = useSession();

  return (
    <>
      <Sidebar />
      <Topbar />
      <main
        className="min-h-screen"
        style={{ marginLeft: "var(--sidebar-w)", paddingTop: "var(--header-h)" }}
      >
        <div className="mx-auto max-w-[1600px] px-5 py-5">
          {state === "error" ? (
            <ErrorBox message={`无法建立本地会话：${error}`} onRetry={retry} />
          ) : state === "loading" ? (
            <div className="flex items-center gap-2 p-6 text-xs" style={{ color: "var(--muted)" }}>
              <span className="skeleton" style={{ width: 12, height: 12, borderRadius: 99 }} />
              正在建立本地会话…
            </div>
          ) : (
            children
          )}
        </div>
      </main>
    </>
  );
}