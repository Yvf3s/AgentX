"use client";
// Task creation: two-step, because the important moment is not "I filled a form"
// but "the agent understood me correctly".
//
//   Step 1  describe the work and the target in natural language (+ optional
//           project, constraints, acceptance criteria, budget)
//   Step 2  review the structured understanding before anything is dispatched
//
// ## What the preview can and cannot be
//
// The structured Intent is produced by the real MainAgent during a run, and the run
// starts as soon as the API creates it — there is no dry-run endpoint. A preview
// computed in the browser would be a fabricated "the agent understood you" and is
// exactly the kind of lie this product must not tell.
//
// So this page previews the *inputs* it can honestly show — the goal that will be
// sent, the targets the operator named, the scope-authorisation reminder — and shows
// the confirmed Intent where it actually exists: the run workspace, from the
// intent.confirmed journal event.
//
// ## Scope
//
// A target typed here is a request, not an authorisation. The TrustedScope held by
// the server decides; targets outside it are rejected and listed in the workspace as
// rejected_targets. The UI states this instead of implying the text grants access.

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useMemo, useState } from "react";
import { api, type Run } from "@/lib/api";
import { useResource, describeError } from "@/lib/hooks";
import { Field, Panel, Button, Dialog } from "@/components/ui";
import { ErrorBox, InlineNote, Loading } from "@/components/states";
import { Icon } from "@/components/Icon";
import { useTopbar } from "@/components/Topbar";

/** targetTokens pulls URL-ish tokens out of free text for the scope preview. */
export function targetTokens(text: string): string[] {
  const out = new Set<string>();
  const re = /\b(?:https?:\/\/)?(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d{1,5})?\b|\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?\b/gi;
  for (const m of text.matchAll(re)) {
    const t = m[0].trim().replace(/[.,;:]+$/, "");
    if (t.length > 3) out.add(t);
  }
  return [...out];
}

export default function NewTaskPage() {
  const router = useRouter();
  const projects = useResource((signal) => api.listProjects(200, 0, { signal }), []);

  const [description, setDescription] = useState("");
  const [target, setTarget] = useState("");
  const [projectID, setProjectID] = useState("");
  const [constraints, setConstraints] = useState("");
  const [criteria, setCriteria] = useState("");
  const [budget, setBudget] = useState("");
  const [step, setStep] = useState<1 | 2>(1);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [confirmSubmit, setConfirmSubmit] = useState(false);

  const budgetUSD = budget.trim() === "" ? undefined : Number(budget);
  const budgetInvalid = budgetUSD !== undefined && (!Number.isFinite(budgetUSD) || budgetUSD < 0);
  const descriptionInvalid = description.trim().length === 0;
  // The target is optional: the operator may name it in the description instead
  // (测试边界是用户指定的范围). When the field is empty the server
  // derives the origin from the description deterministically; an ambiguous
  // description is refused with the reason rather than guessed at.

  // The goal actually sent to the run: a faithful rendering of the operator's
  // words plus the labelled optional sections. Nothing is invented.
  const composedGoal = useMemo(() => {
    const parts: string[] = [];
    parts.push(description.trim());
    if (target.trim()) parts.push(`Target: ${target.trim()}`);
    if (constraints.trim()) parts.push(`Constraints: ${constraints.trim()}`);
    if (criteria.trim()) parts.push(`Success criteria: ${criteria.trim()}`);
    return parts.filter(Boolean).join("\n\n");
  }, [description, target, constraints, criteria]);

  const namedTargets = useMemo(() => targetTokens(`${target}\n${description}`), [target, description]);

  const submit = async () => {
    // T9: a run MUST belong to a project. Assets, evidence, findings and the goal rows all
    // hang off it — a project-less run fails at add_task_scope ("this run has no project")
    // and then cannot register either its scope or its goals, so it does nothing useful.
    if (!projectID) {
      setError("请先选择项目：任务必须在项目下运行。");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const run: Run = await api.createRun({
        goal: composedGoal,
        target: target.trim() || undefined,
        project_id: projectID || undefined,
        max_budget_usd: budgetUSD,
      });
      router.push(`/tasks/detail/?id=${run.id}`);
    } catch (e) {
      setError(describeError(e));
      setBusy(false);
      setConfirmSubmit(false);
    }
  };

  useTopbar({});
  return (
    <div className="space-y-4" data-testid="new-task">
      

      <div className="flex items-end justify-between gap-3">
        <div>
          <h1 className="t-page">新建任务</h1>
          <p className="t-small mt-0.5">用自然语言说明要做什么、对什么做。Agent 会把它转成结构化意图。</p>
        </div>
        <Link href="/tasks/" className="btn">返回任务列表</Link>
      </div>

      {/* Step indicator */}
      <div className="flex items-center gap-2 text-xs" data-testid="wizard-steps">
        <StepDot n={1} label="描述任务" active={step === 1} done={step === 2} />
        <div style={{ width: 28, height: 1, background: "var(--border-strong)" }} />
        <StepDot n={2} label="确认理解" active={step === 2} done={false} />
      </div>

      {error && <ErrorBox message={error} />}

      {step === 1 && (
        <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_340px]">
          <Panel title="任务描述" testid="step-description">
            <div className="space-y-4">
              <Field
                label="要完成什么工作"
                required
                htmlFor="description"
                error={descriptionInvalid && description.length > 0 ? "请描述任务目标" : undefined}
                hint="例如：分析目标 Web 应用的攻击面，检查常见安全配置问题，识别潜在漏洞，并对有依据的发现进行验证。"
              >
                <textarea
                  id="description"
                  className="textarea"
                  rows={6}
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  data-testid="input-description"
                  placeholder="描述你希望 AgentX 完成的工作…"
                />
              </Field>

              <Field
                label="目标地址（可选）"
                htmlFor="target"
                hint="留空则从上面的描述里自动识别目标；描述里出现多个不同目标时会拒绝，需要在这里明确填写。填了就只授权该地址。"
              >
                <input
                  id="target"
                  className="input"
                  type="text"
                  value={target}
                  onChange={(e) => setTarget(e.target.value)}
                  data-testid="input-target"
                  placeholder="http://example.com:8080/"
                />
              </Field>

              <div className="grid gap-3 md:grid-cols-2">
                <Field label="测试约束（可选）" hint="你明确知道、且希望 Agent 遵守的限制。">
                  <input
                    className="input"
                    value={constraints}
                    onChange={(e) => setConstraints(e.target.value)}
                    data-testid="input-constraints"
                    placeholder="例如：仅只读探测，不发起破坏性请求"
                  />
                </Field>
                <Field label="验收标准（可选）" hint="怎样算完成。会写入目标，供规划器参考。">
                  <input
                    className="input"
                    value={criteria}
                    onChange={(e) => setCriteria(e.target.value)}
                    data-testid="input-criteria"
                    placeholder="例如：对每个有据发现给出可复核的证据"
                  />
                </Field>
              </div>
            </div>
          </Panel>

          <div className="space-y-4">
            <Panel title="归属与预算" testid="step-scope">
              <div className="space-y-3">
                <Field label="项目" hint="必选：任务必须在项目下运行，资产、证据与发现都挂在项目上。">
                  {projects.loading && !projects.data ? (
                    <Loading rows={1} />
                  ) : (
                    <select
                      className="select"
                      value={projectID}
                      onChange={(e) => setProjectID(e.target.value)}
                      data-testid="input-project"
                    >
                      <option value="">请选择项目…</option>
                      {(projects.data?.items ?? []).map((p) => (
                        <option key={p.id} value={p.id}>{p.name}</option>
                      ))}
                    </select>
                  )}
                </Field>

                <Field
                  label="Run 总预算（USD）"
                  hint="留空 = 不限。每个 Worker 仍受规划器额度与平台硬上限约束。"
                  error={budgetInvalid ? "预算必须是非负数" : undefined}
                >
                  <input
                    className="input"
                    type="number"
                    min="0"
                    step="0.01"
                    placeholder="Unlimited"
                    value={budget}
                    onChange={(e) => setBudget(e.target.value)}
                    aria-invalid={budgetInvalid || undefined}
                    data-testid="input-budget"
                  />
                </Field>
              </div>
            </Panel>

            <Panel title="授权范围（重要）" testid="scope-notice" flush>
              <div className="panel-body space-y-2">
                <InlineNote tone="warn">
                  <strong>在「测试对象」里写下的地址不会成为授权范围。</strong>
                  授权由服务端的 TrustedScope 决定，模型与提示词都无法扩大它。
                </InlineNote>
                {namedTargets.length > 0 ? (
                  <div>
                    <div className="t-label mb-1">文本中提到的目标（待服务端判定）</div>
                    <div className="flex flex-wrap gap-1">
                      {namedTargets.map((t) => (
                        <span key={t} className="badge badge-muted mono">{t}</span>
                      ))}
                    </div>
                    <InlineNote>运行开始后，被拒绝的目标会列在工作区的「被拒绝的目标」中。</InlineNote>
                  </div>
                ) : (
                  <InlineNote>未从文本中识别出明确的目标地址。</InlineNote>
                )}
              </div>
            </Panel>
          </div>
        </div>
      )}

      {step === 2 && (
        <Panel title="确认提交" testid="step-confirm">
          <div className="space-y-4">
            <div>
              <div className="t-label mb-1">将发送给 Agent 的任务文本</div>
              <pre className="pre" data-testid="composed-goal">{composedGoal}</pre>
            </div>

            <div className="grid gap-3 md:grid-cols-2">
              <div className="panel-flat panel-body">
                <div className="t-label mb-1.5">执行参数</div>
                <dl className="kv">
                  <dt>项目</dt>
                  <dd>{projectID || "未选择（创建按钮将不可用）"}</dd>
                  <dt>Run 总预算</dt>
                  <dd>{budgetUSD === undefined ? "不限（仍受 Worker 额度与硬上限约束）" : `$${budgetUSD.toFixed(2)}`}</dd>
                  <dt>文本长度</dt>
                  <dd className="mono">{composedGoal.length} / 4096</dd>
                </dl>
              </div>

              <div className="panel-flat panel-body">
                <div className="t-label mb-1.5">提交后会发生什么</div>
                <ol className="muted space-y-1 text-xs" style={{ paddingLeft: 16, listStyle: "decimal" }}>
                  <li>Run 立即创建并进入 RUNNING（后端无 dry-run，无法先“理解”再提交）。</li>
                  <li>MainAgent 解析出结构化意图；若存在未知项，会停下向用户提问。</li>
                  <li>规划器生成计划，按任务分配 Worker 额度。</li>
                  <li>Worker 并执行并回报，规划器按真实状态继续决策。</li>
                </ol>
              </div>
            </div>

            <InlineNote tone="warn">
              提交即产生一次真实运行。若当前配置使用真实 LLM Provider，本次运行将产生费用。
            </InlineNote>
          </div>
        </Panel>
      )}

      <div className="flex items-center gap-2">
        {step === 1 ? (
          <>
            <Button
              variant="primary"
              disabled={descriptionInvalid || budgetInvalid}
              onClick={() => setStep(2)}
              testid="to-confirm"
            >
              下一步：确认理解
            </Button>
            {descriptionInvalid && <span className="muted text-xs">请填写任务描述与测试对象。</span>}
          </>
        ) : (
          <>
            <Button variant="ghost" onClick={() => setStep(1)} disabled={busy}>返回修改</Button>
            <Button variant="primary" onClick={() => setConfirmSubmit(true)} disabled={busy} testid="submit-task">
              {busy ? "创建中…" : "创建并开始运行"}
            </Button>
          </>
        )}
        <span className="muted ml-auto text-xs">
          需要确认的操作会再次询问，不会因为你点过一次就静默执行。
        </span>
      </div>

      <Dialog
        open={confirmSubmit}
        title="确认创建并立即执行"
        onClose={() => setConfirmSubmit(false)}
        footer={
          <>
            <Button variant="ghost" onClick={() => setConfirmSubmit(false)} disabled={busy}>取消</Button>
            <Button variant="primary" onClick={submit} disabled={busy} testid="confirm-submit">
              {busy ? "创建中…" : "确认创建"}
            </Button>
          </>
        }
      >
        <div className="space-y-2 text-xs">
          <p>将创建一个新的运行并立即开始调度。</p>
          <p className="muted">
            目标文本：<span className="mono">{composedGoal.length}</span> 字符 ·
            预算：{budgetUSD === undefined ? "不限" : `$${budgetUSD.toFixed(2)}`}
          </p>
          <InlineNote tone="warn">
            这是真实执行。取消运行使用工作区中的「取消」，并且需要二次确认。
          </InlineNote>
        </div>
      </Dialog>
    </div>
  );


}

function StepDot({ n, label, active, done }: { n: number; label: string; active: boolean; done: boolean }) {
  return (
    <span className="flex items-center gap-1.5">
      <span
        className="mono flex items-center justify-center"
        style={{
          width: 18,
          height: 18,
          borderRadius: 99,
          fontSize: 10,
          border: `1px solid ${active ? "var(--accent)" : "var(--border-strong)"}`,
          background: active ? "var(--accent-dim)" : "var(--surface-2)",
          color: active ? "var(--accent-text)" : "var(--muted)",
        }}
      >
        {done ? <Icon name="check" size={10} /> : n}
      </span>
      <span style={{ color: active ? "var(--text)" : "var(--muted)" }}>{label}</span>
    </span>
  );

}