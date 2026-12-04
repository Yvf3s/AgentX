"use client";
// MCP servers: the external tool servers an operator attaches to the platform.
//
// WHAT THIS PAGE DECIDES
// ----------------------
// Three things, and only these three:
//
//   1. whether a server exists (name, command, args)
//   2. whether it is enabled
//   3. which agents may call its tools
//
// The tool LIST is not stored here. A server's tools are its current contract and change
// when it is upgraded, so caching them would mean approving tools that no longer exist and
// missing ones that do. "探测" connects, lists, and disconnects — it exists so an operator
// can verify a command works BEFORE assigning it to an agent, instead of finding out when a
// run fails.
//
// WHAT THIS PAGE DOES NOT DO
// --------------------------
// It never starts a server. Connecting happens inside a run; the only thing a click changes
// is a row. That separation is deliberate: the API must not be a way to spawn a process.

import { useState } from "react";
import { api, type MCPServer, type MCPProbe } from "@/lib/api";
import { useResource, describeError } from "@/lib/hooks";
import { Badge, Button, Dialog, Panel } from "@/components/ui";
import { Empty, InlineNote, Loading } from "@/components/states";
import { useTopbar } from "@/components/Topbar";
import { Icon } from "@/components/Icon";

/** AGENTS is the closed set a server may be assigned to, matching the API. */
const AGENTS: Array<{ key: string; label: string }> = [
  { key: "main", label: "MainAgent" },
  { key: "planner", label: "Planner" },
  { key: "worker", label: "Worker" },
];

export default function MCPPage() {
  const servers = useResource((signal) => api.mcpServers({ signal }), []);
  const [notice, setNotice] = useState<{ tone: "ok" | "err"; text: string } | null>(null);
  const [creating, setCreating] = useState(false);
  const [editing, setEditing] = useState<MCPServer | null>(null);
  const [deleting, setDeleting] = useState<MCPServer | null>(null);
  const [probing, setProbing] = useState<string | null>(null);
  const [probe, setProbe] = useState<Record<string, MCPProbe>>({});

  useTopbar({ onRefresh: servers.reload, refreshing: servers.loading });

  const list = servers.data?.items ?? [];

  const runProbe = async (srv: MCPServer) => {
    setProbing(srv.id);
    setProbe((p) => {
      const next = { ...p };
      delete next[srv.id];
      return next;
    });
    try {
      const result = await api.mcpProbe(srv.id);
      setProbe((p) => ({ ...p, [srv.id]: result }));
    } catch (e) {
      setProbe((p) => ({ ...p, [srv.id]: { ok: false, tools: [], error: describeError(e) } }));
    } finally {
      setProbing(null);
    }
  };

  const toggleEnabled = async (srv: MCPServer) => {
    try {
      await api.mcpUpdate(srv.id, { enabled: !srv.enabled });
      setNotice({ tone: "ok", text: `${srv.name} 已${srv.enabled ? "禁用" : "启用"}。` });
      servers.reload();
    } catch (e) {
      setNotice({ tone: "err", text: describeError(e) });
    }
  };

  return (
    <div className="space-y-2">
      <div className="flex items-center gap-2">
        <h1 className="text-sm font-semibold">MCP 服务器</h1>
        <Badge tone="neutral">{list.length}</Badge>
        <Button size="sm" className="ml-auto" onClick={() => setCreating(true)} testid="mcp-add">
          <Icon name="plus" size={12} /> 接入服务器
        </Button>
      </div>

      <InlineNote>
        接入一个 MCP 服务器只是登记它的启动命令。真正的连接发生在运行内部，
        并且只有被分配的 Agent 才能调用它的工具。工具列表不落库——
        服务器升级后它的工具会变，缓存下来的就是过期契约。
      </InlineNote>

      {notice && (
        <div
          className="panel-body text-[11px]"
          style={{
            background: notice.tone === "ok" ? "var(--ok-dim)" : "var(--err-dim)",
            color: notice.tone === "ok" ? "var(--ok)" : "var(--err)",
          }}
        >
          {notice.text}
        </div>
      )}

      {servers.loading && !servers.data ? (
        <Loading label="正在读取 MCP 服务器…" />
      ) : list.length === 0 ? (
        <Empty
          label="还没有接入任何 MCP 服务器。"
          hint="接入一个服务器后，需要把它分配给至少一个 Agent，否则运行时不会启动它。"
        />
      ) : (
        <div className="space-y-1.5">
          {list.map((srv) => (
            <Panel key={srv.id} flush>
              <div className="panel-body space-y-1.5" data-testid={`mcp-${srv.name}`}>
                <div className="flex flex-wrap items-center gap-2">
                  <Icon name="shield" size={13} className="text-[var(--accent)]" />
                  <span className="text-xs font-medium">{srv.name}</span>
                  {srv.enabled ? (
                    <Badge tone="ok" dot>已启用</Badge>
                  ) : (
                    <Badge tone="neutral">已禁用</Badge>
                  )}
                  {srv.agents.length === 0 ? (
                    <Badge tone="warn">未分配 Agent</Badge>
                  ) : (
                    srv.agents.map((a) => (
                      <Badge key={a} tone="accent">
                        {AGENTS.find((x) => x.key === a)?.label ?? a}
                      </Badge>
                    ))
                  )}
                  <div className="ml-auto flex items-center gap-1">
                    <Button size="sm" variant="ghost" onClick={() => runProbe(srv)} disabled={probing === srv.id}>
                      {probing === srv.id ? "连接中…" : "探测"}
                    </Button>
                    <Button size="sm" variant="ghost" onClick={() => toggleEnabled(srv)}>
                      {srv.enabled ? "禁用" : "启用"}
                    </Button>
                    <Button size="sm" variant="ghost" onClick={() => setEditing(srv)}>
                      编辑
                    </Button>
                    <Button size="sm" variant="ghost" onClick={() => setDeleting(srv)}>
                      删除
                    </Button>
                  </div>
                </div>

                <div className="mono text-[10.5px]" style={{ color: "var(--text-secondary)" }}>
                  {srv.command} {srv.args.join(" ")}
                </div>

                {probe[srv.id] && <ProbeResult result={probe[srv.id]} />}
              </div>
            </Panel>
          ))}
        </div>
      )}

      {creating && (
        <ServerDialog
          onClose={() => setCreating(false)}
          onSaved={() => {
            setCreating(false);
            setNotice({ tone: "ok", text: "已接入。" });
            servers.reload();
          }}
        />
      )}

      {editing && (
        <ServerDialog
          server={editing}
          onClose={() => setEditing(null)}
          onSaved={() => {
            setEditing(null);
            setNotice({ tone: "ok", text: "已保存。" });
            servers.reload();
          }}
        />
      )}

      {deleting && (
        <Dialog
          open
          title="确认删除 MCP 服务器"
          onClose={() => setDeleting(null)}
          testid="mcp-delete-dialog"
          footer={
            <>
              <Button variant="ghost" onClick={() => setDeleting(null)}>取消</Button>
              <Button
                variant="danger"
                testid="mcp-delete-confirm"
                onClick={async () => {
                  try {
                    await api.mcpDelete(deleting.id);
                    setDeleting(null);
                    setNotice({ tone: "ok", text: "已删除。" });
                    servers.reload();
                  } catch (e) {
                    setNotice({ tone: "err", text: describeError(e) });
                  }
                }}
              >
                确认删除
              </Button>
            </>
          }
        >
          <div className="space-y-1 text-xs">
            <div>{deleting.name}</div>
            <InlineNote tone="warn">
              删除只移除这条配置。已经启动的服务器进程随运行结束而退出，不受影响。
            </InlineNote>
          </div>
        </Dialog>
      )}
    </div>
  );
}

/** ProbeResult renders one connect-and-list outcome. */
function ProbeResult({ result }: { result: MCPProbe }) {
  if (!result.ok) {
    return (
      <div
        className="rounded px-2 py-1.5 text-[10.5px]"
        style={{ background: "var(--err-dim)", color: "var(--err)" }}
        data-testid="mcp-probe-error"
      >
        连接失败：{result.error}
      </div>
    );
  }
  return (
    <div className="rounded px-2 py-1.5" style={{ background: "var(--surface-2)" }} data-testid="mcp-probe-ok">
      <div className="muted text-[10.5px]">发现 {result.tools.length} 个工具：</div>
      <ul className="mt-0.5 space-y-0.5">
        {result.tools.map((t) => (
          <li key={t.name} className="text-[10.5px]">
            <span className="mono" style={{ color: "var(--accent)" }}>{t.tool_id}</span>
            {t.description && (
              <span className="muted"> — {t.description.slice(0, 100)}</span>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}

/** ServerDialog creates or edits one server. */
function ServerDialog({
  server,
  onClose,
  onSaved,
}: {
  server?: MCPServer;
  onClose: () => void;
  onSaved: () => void;
}) {
  const [name, setName] = useState(server?.name ?? "");
  const [command, setCommand] = useState(server?.command ?? "");
  const [args, setArgs] = useState((server?.args ?? []).join(" "));
  const [agents, setAgents] = useState<string[]>(server?.agents ?? []);
  const [enabled, setEnabled] = useState(server?.enabled ?? true);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const toggleAgent = (key: string) => {
    setAgents((cur) => (cur.includes(key) ? cur.filter((a) => a !== key) : [...cur, key]));
  };

  const save = async () => {
    setErr(null);
    if (!name.trim()) {
      setErr("名称必填");
      return;
    }
    if (!command.trim()) {
      setErr("启动命令必填");
      return;
    }
    setBusy(true);
    try {
      // Args are whitespace-separated. There is no shell here, so a value containing a
      // space must be quoted by the operator — which is also why the API stores an array
      // and this field is only an editing convenience.
      const argList = args.trim() ? args.trim().split(/\s+/) : [];
      if (server) {
        await api.mcpUpdate(server.id, {
          name: name.trim(), command: command.trim(), args: argList, enabled, agents,
        });
      } else {
        await api.mcpCreate({
          name: name.trim(), command: command.trim(), args: argList, enabled, agents,
          connect_timeout_seconds: 60,
        });
      }
      onSaved();
    } catch (e) {
      setErr(describeError(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open
      title={server ? "编辑 MCP 服务器" : "接入 MCP 服务器"}
      onClose={onClose}
      testid="mcp-server-dialog"
      footer={
        <>
          <Button variant="ghost" onClick={onClose}>取消</Button>
          <Button variant="primary" onClick={save} disabled={busy} testid="mcp-save">
            {busy ? "保存中…" : "保存"}
          </Button>
        </>
      }
    >
      <div className="space-y-2 text-xs">
        <Field label="名称">
          <input
            className="input"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="playwright"
            data-testid="mcp-input-name"
          />
        </Field>

        <Field label="启动命令">
          <input
            className="input mono"
            value={command}
            onChange={(e) => setCommand(e.target.value)}
            placeholder="npx"
            data-testid="mcp-input-command"
          />
        </Field>

        <Field label="参数（空格分隔）">
          <input
            className="input mono"
            value={args}
            onChange={(e) => setArgs(e.target.value)}
            placeholder="@playwright/mcp@latest --headless"
            data-testid="mcp-input-args"
          />
        </Field>

        <Field label="分配给">
          <div className="flex flex-wrap gap-1.5">
            {AGENTS.map((a) => (
              <button
                key={a.key}
                className={`btn btn-sm ${agents.includes(a.key) ? "btn-primary" : ""}`}
                onClick={() => toggleAgent(a.key)}
                data-testid={`mcp-agent-${a.key}`}
              >
                {a.label}
              </button>
            ))}
          </div>
        </Field>

        <Field label="启用">
          <button
            className={`btn btn-sm ${enabled ? "btn-primary" : ""}`}
            onClick={() => setEnabled((v) => !v)}
            data-testid="mcp-toggle-enabled"
          >
            {enabled ? "已启用" : "已禁用"}
          </button>
        </Field>

        <InlineNote>
          没有分配 Agent 的服务器不会被启动——空列表意味着没人能用，不是所有人都能用。
          保存后可以点「探测」验证命令是否真的能跑起来。
        </InlineNote>

        {err && (
          <div className="text-[11px]" style={{ color: "var(--err)" }} data-testid="mcp-form-error">
            {err}
          </div>
        )}
      </div>
    </Dialog>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <label className="block space-y-1">
      <span className="t-label">{label}</span>
      {children}
    </label>
  );
}
