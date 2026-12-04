"use client";
// Graph view for the asset and exploration graphs.
//
// AntV G6 is imported dynamically on the client only: the app is a static export,
// and pulling a canvas renderer into the first-load bundle for a panel most users
// never open is not a trade worth making. If G6 fails to load (no WebGL, blocked
// chunk), the component degrades to a readable list — a graph is a view of data the
// tables already show, never the only way to see it.

import { useEffect, useMemo, useRef, useState } from "react";
import type { Graph, Anchor } from "@/lib/api";
import { Badge } from "./ui";
import { InlineNote } from "./states";

const KIND_COLOR: Record<string, string> = {
  domain: "#58a6ff",
  ip: "#5d9eca",
  service: "#4d8df7",
  application: "#d6a53a",
  endpoint: "#3fb950",
  fact: "#6f7a8c",
  intent: "#4d8df7",
  action: "#d6a53a",
  evidence: "#3fb950",
  finding: "#f0563f",
};

export function GraphView({
  graph,
  anchors,
  height = 320,
}: {
  graph: Graph;
  anchors: Anchor[];
  height?: number;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [failed, setFailed] = useState(false);

  // Anchors are the exploration→asset links; they are what makes a node "anchored".
  const anchored = useMemo(() => new Set(anchors.map((a) => a.exploration_node_id)), [anchors]);

  useEffect(() => {
    let disposed = false;
    let destroy: (() => void) | undefined;

    (async () => {
      if (!ref.current || graph.nodes.length === 0) return;
      try {
        const { Graph: G6Graph } = await import("@antv/g6");
        if (disposed || !ref.current) return;

        const data = {
          nodes: graph.nodes.map((n) => ({
            id: n.id,
            data: { label: n.label || n.kind, kind: n.kind, anchored: anchored.has(n.id) },
            style: {
              fill: KIND_COLOR[n.kind] ?? "#313b4a",
              stroke: anchored.has(n.id) ? "#e8ecf3" : "#313b4a",
              lineWidth: anchored.has(n.id) ? 2 : 1,
              size: 22,
              labelText: n.label || n.kind,
              labelFill: "#a4adbd",
              labelFontSize: 10,
            },
          })),
          edges: graph.edges.map((e) => ({
            id: e.id,
            source: e.src_id,
            target: e.dst_id,
            data: { relation: e.relation },
            style: { stroke: "#313b4a", endArrow: true },
          })),
        };

        const g = new G6Graph({
          container: ref.current,
          data,
          node: { type: "circle" },
          edge: { type: "line" },
          layout: { type: "force", preventOverlap: true, linkDistance: 90 },
          behaviors: ["drag-canvas", "zoom-canvas", "drag-element"],
          background: "transparent",
        });
        g.on("node:click", (evt: unknown) => {
          const e = evt as { target?: { id?: string } };
          setSelected(e?.target?.id ?? null);
        });
        await g.render();
        destroy = () => g.destroy();
      } catch {
        if (!disposed) setFailed(true);
      }
    })();

    return () => {
      disposed = true;
      destroy?.();
    };
  }, [graph, anchored]);

  const sel = graph.nodes.find((n) => n.id === selected);

  if (graph.nodes.length === 0) return null;

  return (
    <div className="space-y-2">
      {!failed && (
        <div
          ref={ref}
          style={{ height, background: "var(--bg)", borderRadius: "var(--radius-sm)", border: "1px solid var(--border)" }}
          data-testid="graph-canvas"
        />
      )}

      {failed && (
        <div data-testid="graph-fallback">
          <InlineNote tone="warn">图形渲染不可用，已降级为列表。数据本身不受影响。</InlineNote>
          <ul className="mt-1 divide-y" style={{ borderColor: "var(--border)" }}>
            {graph.nodes.map((n) => (
              <li key={n.id} className="flex items-center gap-2 py-1 text-xs">
                <span style={{ width: 7, height: 7, borderRadius: 99, background: KIND_COLOR[n.kind] ?? "#313b4a" }} />
                <Badge tone="neutral">{n.kind}</Badge>
                <span>{n.label}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {sel && (
        <div className="panel-flat panel-body text-xs" data-testid="graph-selected">
          <div className="flex items-center gap-1.5">
            <Badge tone="accent">{sel.kind}</Badge>
            <span className="mono">{sel.label}</span>
            {anchors.some((a) => a.exploration_node_id === sel.id) && <Badge tone="ok">已锚定资产</Badge>}
          </div>
          <div className="muted mono mt-1 text-[10.5px]">{sel.id}</div>
          {Boolean(sel.properties) && (
            <pre className="pre mt-1" style={{ maxHeight: 120 }}>
              {JSON.stringify(sel.properties, null, 2)}
            </pre>
          )}
        </div>
      )}

      <div className="muted flex flex-wrap gap-2 text-[10.5px]">
        {Array.from(new Set(graph.nodes.map((n) => n.kind))).map((k) => (
          <span key={k} className="flex items-center gap-1">
            <span style={{ width: 6, height: 6, borderRadius: 99, background: KIND_COLOR[k] ?? "#313b4a" }} />
            {k}
          </span>
        ))}
        <span className="ml-auto">
          {graph.nodes.length} 节点 · {graph.edges.length} 关系
          {anchors.length > 0 && ` · ${anchors.length} 锚点`}
        </span>
      </div>
    </div>
  );
}