"use client";
// Settings: what the platform is configured to do, and the limits an operator may change.
//
// ## What is editable and what is not
//
// Only LIMITS move at runtime. Provider credentials and the authorization scope are
// restart-only, and the page says so: a running process that could widen its own scope on
// request would make the authorization boundary a suggestion.
//
// ## Why the key is never shown
//
// The API reports only WHETHER a key is configured, never the value. A settings form that
// could display it would need an endpoint that ships the secret to the browser.

import { useCallback, useState } from "react";
import { api, type PlatformConfig } from "@/lib/api";
import { useResource } from "@/lib/hooks";
import { Badge, Panel } from "@/components/ui";
import { InlineNote, Loading } from "@/components/states";
import { useTopbar } from "@/components/Topbar";
import { Icon } from "@/components/Icon";

export default function SettingsPage() {
  const cfg = useResource((signal) => api.config({ signal }), []);
  const [draft, setDraft] = useState<PlatformConfig["limits"] | null>(null);
  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState<{ tone: "ok" | "err"; text: string } | null>(null);

  // `draft` is the operator's in-progress edit; null means "not touched yet", and the
  // inputs then show the server value directly. That removes the seed-on-arrival effect
  // entirely: a background refresh can never clobber a dirty draft because a dirty draft
  // is a real object, and an untouched form simply follows the server.
  const shown = draft ?? cfg.data?.limits ?? null;

  useTopbar({ onRefresh: () => cfg.reload(), refreshing: cfg.loading });

  const save = useCallback(async () => {
    if (!shown) return;
    setSaving(true);
    setNotice(null);
    try {
      const next = await api.setConfig({
        max_cost_usd_per_run: shown.max_cost_usd_per_run,
        max_requests_per_run: shown.max_requests_per_run,
        max_rounds: shown.max_rounds,
        run_timeout_seconds: shown.run_timeout_seconds,
      });
      setDraft(next.limits);
      setNotice({ tone: "ok", text: "已应用：下一次运行生效，无需重启。" });
      cfg.reload();
    } catch (e) {
      setNotice({ tone: "err", text: e instanceof Error ? e.message : "保存失败" });
    } finally {
      setSaving(false);
    }
  }, [shown, cfg]);

  if (!cfg.data) {
    return (
      <div className="space-y-4" data-testid="settings">
        {cfg.error ? (
          <InlineNote tone="warn">无法读取配置：{String(cfg.error)}</InlineNote>
        ) : (
          <Loading rows={4} />
        )}
      </div>
    );
  }

  const c = cfg.data;
  const dirty = shown !== null && JSON.stringify(shown) !== JSON.stringify(c.limits);

  return (
    <div className="space-y-4" data-testid="settings">
      <div>
        <h1 className="t-page">设置</h1>
        <p className="t-small mt-0.5">
          这里显示平台<strong>实际强制</strong>的配置。限额可改；Provider 凭据与授权范围需重启。
        </p>
      </div>

      <Panel title="LLM Provider" flush testid="settings-provider">
        <div className="panel-body space-y-2">
          <div className="grid gap-2 md:grid-cols-2">
            <Fact label="模型" value={c.provider.model || "未配置"} />
            <Fact label="端点" value={c.provider.base_url || "未配置"} />
            <Fact
              label="API Key"
              value={c.provider.key_present ? "已配置（后端独占，不回传）" : "未配置"}
              tone={c.provider.key_present ? "ok" : "err"}
            />
            <Fact label="思考模式" value={c.provider.disable_thinking ? "已禁用" : "启用"} />
          </div>
          <InlineNote tone="warn">
            前端<strong>没有</strong>读取或展示 API Key 的路径，也不提供修改入口。
            改动需在主机上编辑环境变量并重启。
          </InlineNote>
        </div>
      </Panel>

      <Panel title="预算与限额（平台强制）" flush testid="settings-budget">
        <div className="panel-body space-y-3">
          <div className="grid gap-3 md:grid-cols-2">
            <NumberField
              label="Run 总预算上限（USD）"
              hint="0 = 不限。单次运行的花费硬上限。"
              value={shown?.max_cost_usd_per_run ?? c.limits.max_cost_usd_per_run}
              onChange={(v) => setDraft({ ...(shown ?? c.limits), max_cost_usd_per_run: v })}
              testid="cfg-max-cost"
            />
            <NumberField
              label="Run 请求上限"
              hint="0 = 不限。单次运行的 LLM 调用次数上限。"
              value={shown?.max_requests_per_run ?? c.limits.max_requests_per_run}
              onChange={(v) => setDraft({ ...(shown ?? c.limits), max_requests_per_run: v })}
              testid="cfg-max-requests"
            />
            <NumberField
              label="最大轮次"
              hint="1–1000。单个 Agent 的最大轮次。"
              value={shown?.max_rounds ?? c.limits.max_rounds}
              onChange={(v) => setDraft({ ...(shown ?? c.limits), max_rounds: v })}
              testid="cfg-max-rounds"
            />
            <NumberField
              label="Run 超时（秒）"
              hint="30–14400。到时由收尾指令让 Planner 做最后判定。"
              value={shown?.run_timeout_seconds ?? c.limits.run_timeout_seconds}
              onChange={(v) => setDraft({ ...(shown ?? c.limits), run_timeout_seconds: v })}
              testid="cfg-timeout"
            />
          </div>

          <dl className="kv">
            <dt>输入上限</dt>
            <dd className="mono">{c.limits.max_input_tokens} tokens</dd>
            <dt>输出上限</dt>
            <dd className="mono">{c.limits.max_output_tokens} tokens</dd>
            <dt>工具调用上限</dt>
            <dd className="mono">{c.limits.max_tool_calls === 0 ? "不限" : c.limits.max_tool_calls}</dd>
          </dl>

          <InlineNote>
            三层约束全部在 Go 中强制：模型无法突破，前端也无法突破硬上限。
            保存后的值在下一次运行生效。
          </InlineNote>

          <div className="flex items-center gap-2">
            <button
              className="btn btn-primary"
              disabled={!dirty || saving}
              onClick={save}
              data-testid="cfg-save"
            >
              {saving ? "保存中…" : "保存限额"}
            </button>
            {dirty && (
              <button className="btn" onClick={() => setDraft(c.limits)} disabled={saving}>
                撤销
              </button>
            )}
            {notice && (
              <Badge tone={notice.tone === "ok" ? "ok" : "err"} dot>
                {notice.text}
              </Badge>
            )}
          </div>
        </div>
      </Panel>

      <Panel title="侦察与授权（Scope）" flush testid="settings-scope">
        <div className="panel-body space-y-2">
          <dl className="kv">
            <dt>授权来源</dt>
            <dd>服务端 TrustedScope（模型与前端均不可修改）</dd>
            <dt>授权地址</dt>
            <dd className="mono">
              {c.scope.allowed_targets && c.scope.allowed_targets.length > 0
                ? c.scope.allowed_targets.join(", ")
                : "未配置（按运行目标逐个授权）"}
            </dd>
            <dt>Shell</dt>
            <dd>{c.scope.shell_unrestricted ? "不受限（Route B）" : "受限工作区"}</dd>
            <dt>出网</dt>
            <dd>{c.scope.egress_open ? "开放（仅阻断云元数据与宿主网关）" : "白名单"}</dd>
          </dl>
          <InlineNote tone="warn">
            授权范围<strong>不可在运行时修改</strong>：能在运行中给自己扩权的进程，等于把边界变成建议。
          </InlineNote>
        </div>
      </Panel>

      <Panel title="安全策略" flush testid="settings-security">
        <div className="panel-body">
          <ul className="space-y-1.5 text-xs">
            {[
              "所有执行必须满足明确授权范围；权限判定独立于 LLM。",
              "未注册、未授权的操作默认拒绝；人工审批不能覆盖硬禁止或隔离失败。",
              "所有工具经过统一 Tool Gateway，事件经 PostgreSQL Outbox 投递。",
              "审批只由操作员 CLI 创建，一次性消费，重启不复活。",
              "serve 仅允许绑定回环地址；容器例外需环境变量 + 文件系统证据。",
            ].map((t) => (
              <li key={t} className="flex items-start gap-2">
                <Icon name="check" size={12} className="mt-0.5 text-[var(--ok)]" />
                <span style={{ color: "var(--text-secondary)" }}>{t}</span>
              </li>
            ))}
          </ul>
        </div>
      </Panel>
    </div>
  );
}

function Fact({ label, value, tone }: { label: string; value: string; tone?: "ok" | "err" }) {
  return (
    <div className="panel-flat px-2.5 py-2">
      <div className="t-label" style={{ fontSize: 10 }}>{label}</div>
      <div className="mt-0.5 flex items-center gap-1.5 text-xs">
        {tone && <Badge tone={tone} dot>{tone === "ok" ? "已确认" : "缺失"}</Badge>}
        <span className="mono" style={{ color: "var(--text-secondary)", wordBreak: "break-all" }}>
          {value}
        </span>
      </div>
    </div>
  );
}

function NumberField({
  label,
  hint,
  value,
  onChange,
  testid,
}: {
  label: string;
  hint: string;
  value: number;
  onChange: (v: number) => void;
  testid?: string;
}) {
  return (
    <label className="block">
      <span className="t-label">{label}</span>
      <input
        className="input mt-1 w-full mono"
        type="number"
        value={Number.isFinite(value) ? value : 0}
        onChange={(e) => onChange(Number(e.target.value))}
        data-testid={testid}
      />
      <span className="t-small" style={{ color: "var(--text-tertiary)" }}>{hint}</span>
    </label>
  );
}
