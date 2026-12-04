"use client";
// Finding report: one vulnerability, with everything that supports it.
//
// Every finding has its OWN report page. It reads GET /findings/{id}, which returns the
// finding together with the evidence rows it cites, so the page never has to guess which
// observation belongs to which claim.
//
// The evidence list is not decorative: a finding marked 'confirmed' is DB-enforced to cite at
// least one evidence row from its own run, so the citations are the difference between
// "supported by observation" and "asserted".

import Link from "next/link";
import { useCallback, useState } from "react";
import { api, type FindingDetail } from "@/lib/api";
import { useResource, useSearchParam, describeError } from "@/lib/hooks";
import { fmtWhenFull, shortDigest, truncate } from "@/lib/format";
import { Badge, Button, Dialog, Panel } from "@/components/ui";
import { ConfidenceBadge, ErrorBox, InlineNote, Loading, SeverityBadge } from "@/components/states";
import { useTopbar } from "@/components/Topbar";
import { Icon } from "@/components/Icon";

const SEVERITIES = ["info", "low", "medium", "high", "critical"] as const;

export default function FindingReportPage() {
  const findingID = useSearchParam("id");
  const data = useResource(async (signal) => {
    if (!findingID) return null;
    return api.findingOne(findingID, { signal });
  }, [findingID]);

  const [editing, setEditing] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  useTopbar({ onRefresh: data.reload, refreshing: data.loading });

  if (!findingID) return <ErrorBox message="缺少漏洞 ID。" />;
  if (data.error) return <ErrorBox message={String(data.error)} onRetry={data.reload} />;
  if (!data.data) return <Loading rows={6} />;

  const f = data.data;

  return (
    <div className="space-y-4" data-testid="finding-report">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <Icon name="report" size={16} className="text-[var(--accent)]" />
            <h1 className="t-page" style={{ margin: 0 }}>{f.title}</h1>
            <SeverityBadge severity={f.severity} />
            <ConfidenceBadge confidence={f.confidence} />
          </div>
          <div className="mono muted mt-1 text-[10.5px]">{f.id}</div>
        </div>
        <div className="flex shrink-0 gap-2">
          <Button size="sm" onClick={() => setEditing(true)} data-testid="finding-edit">
            <Icon name="edit" size={12} /> 编辑
          </Button>
          <Button size="sm" variant="danger" onClick={() => setConfirmDelete(true)} data-testid="finding-remove">
            <Icon name="trash" size={12} /> 删除
          </Button>
        </div>
      </div>

      {notice && <InlineNote tone="info">{notice}</InlineNote>}

      <div className="grid gap-4 lg:grid-cols-3">
        <div className="space-y-4 lg:col-span-2">
          <Panel title="漏洞说明" flush testid="finding-summary">
            <div className="panel-body space-y-2">
              {f.detail ? (
                <p className="whitespace-pre-wrap text-xs" style={{ color: "var(--text-secondary)" }}>
                  {f.detail}
                </p>
              ) : (
                <InlineNote>该漏洞没有填写说明。</InlineNote>
              )}
              {f.basis && (
                <>
                  <div className="t-label mt-2">判定依据</div>
                  <p className="whitespace-pre-wrap text-xs" style={{ color: "var(--text-secondary)" }}>{f.basis}</p>
                </>
              )}
            </div>
          </Panel>

          <Panel title={`证据（${f.evidence.length}）`} flush testid="finding-evidence">
            {f.evidence.length === 0 ? (
              <div className="panel-body">
                <InlineNote tone="warn">
                  该漏洞没有引用任何证据。没有证据的结论只是断言。
                </InlineNote>
              </div>
            ) : (
              <div className="divide-y" style={{ borderColor: "var(--border)" }}>
                {f.evidence.map((e) => (
                  <div key={e.id} className="panel-body space-y-1.5">
                    <div className="flex items-center gap-2 text-[11px]">
                      <Badge tone="neutral">{e.kind}</Badge>
                      <span className="mono muted">{shortDigest(e.digest)}</span>
                      <span className="muted">{e.size_bytes} B</span>
                      <span className="muted">{fmtWhenFull(e.collected_at)}</span>
                      <Link href={`/evidence/detail/?id=${encodeURIComponent(e.id)}`} className="link ml-auto">
                        查看
                      </Link>
                    </div>
                    {e.source && <div className="mono text-[10.5px]" style={{ color: "var(--text-tertiary)" }}>{e.source}</div>}
                    <pre className="pre" style={{ margin: 0, maxHeight: 220, overflow: "auto" }}>
                      {truncate(e.excerpt, 1600)}
                    </pre>
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </div>

        <div className="space-y-4">
          <Panel title="属性" flush testid="finding-attrs">
            <div className="panel-body">
              <dl className="kv">
                <dt>严重级别</dt>
                <dd><SeverityBadge severity={f.severity} /></dd>
                <dt>置信度</dt>
                <dd><ConfidenceBadge confidence={f.confidence} /></dd>
                <dt>漏洞类型</dt>
                <dd className="mono">{f.vuln_type || "—"}</dd>
                <dt>端点</dt>
                <dd className="mono" style={{ wordBreak: "break-all" }}>{f.endpoint || "—"}</dd>
                <dt>根因</dt>
                <dd className="mono" style={{ wordBreak: "break-all" }}>{f.root_cause || "—"}</dd>
                <dt>发现时间</dt>
                <dd className="muted">{fmtWhenFull(f.created_at)}</dd>
              </dl>
            </div>
          </Panel>

          <Panel title="归属" flush testid="finding-owner">
            <div className="panel-body">
              <dl className="kv">
                <dt>运行</dt>
                <dd>
                  <Link href={`/tasks/detail/?id=${encodeURIComponent(f.run_id)}`} className="link mono">
                    {f.run_id}
                  </Link>
                </dd>
                <dt>项目</dt>
                <dd>
                  {f.project_id ? (
                    <Link href={`/projects/detail/?id=${encodeURIComponent(f.project_id)}`} className="link mono">
                      {f.project_id}
                    </Link>
                  ) : (
                    <span className="muted">—</span>
                  )}
                </dd>
              </dl>
            </div>
          </Panel>
        </div>
      </div>

      <EditFindingDialog
        key={`${f.id}-${editing}`}
        open={editing}
        finding={f}
        onClose={() => setEditing(false)}
        onSaved={() => { setEditing(false); setNotice("已保存。"); data.reload(); }}
      />

      <Dialog
        open={confirmDelete}
        title="确认删除漏洞"
        onClose={() => setConfirmDelete(false)}
        testid="finding-delete-dialog"
        footer={
          <>
            <Button variant="ghost" onClick={() => setConfirmDelete(false)}>取消</Button>
            <Button
              variant="danger"
              data-testid="finding-delete-confirm"
              onClick={async () => {
                try {
                  await api.deleteFinding(f.id);
                  window.location.href = "/findings/";
                } catch (e) {
                  setNotice(describeError(e));
                  setConfirmDelete(false);
                }
              }}
            >
              确认删除
            </Button>
          </>
        }
      >
        <div className="space-y-2 text-xs">
          <div>{f.title}</div>
          <InlineNote tone="warn">
            将删除该漏洞及其引用关系。<strong>证据行会保留</strong>——它们是观测记录，
            删除结论不等于删除观测。
          </InlineNote>
        </div>
      </Dialog>
    </div>
  );
}

function EditFindingDialog({
  open,
  finding,
  onClose,
  onSaved,
}: {
  open: boolean;
  finding: FindingDetail;
  onClose: () => void;
  onSaved: () => void;
}) {
  const [title, setTitle] = useState(finding.title);
  const [detail, setDetail] = useState(finding.detail ?? "");
  const [severity, setSeverity] = useState(finding.severity);
  const [vulnType, setVulnType] = useState(finding.vuln_type ?? "");
  const [endpoint, setEndpoint] = useState(finding.endpoint ?? "");
  const [rootCause, setRootCause] = useState(finding.root_cause ?? "");
  const [basis, setBasis] = useState(finding.basis ?? "");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const save = useCallback(async () => {
    if (!title.trim()) {
      setErr("标题必填");
      return;
    }
    setBusy(true);
    setErr(null);
    try {
      await api.updateFinding(finding.id, {
        title: title.trim(),
        detail,
        severity,
        vuln_type: vulnType,
        endpoint,
        root_cause: rootCause,
        basis,
      });
      onSaved();
    } catch (e) {
      setErr(describeError(e));
    } finally {
      setBusy(false);
    }
  }, [finding.id, title, detail, severity, vulnType, endpoint, rootCause, basis, onSaved]);

  return (
    <Dialog
      open={open}
      title="编辑漏洞"
      onClose={onClose}
      testid="finding-edit-dialog"
      footer={
        <>
          <Button variant="ghost" onClick={onClose} disabled={busy}>取消</Button>
          <Button variant="primary" onClick={save} disabled={busy} data-testid="finding-save">
            {busy ? "保存中…" : "保存"}
          </Button>
        </>
      }
    >
      <div className="space-y-2">
        <label className="block">
          <span className="t-label">标题</span>
          <input className="input mt-1 w-full" value={title} onChange={(e) => setTitle(e.target.value)} data-testid="finding-title" />
        </label>
        <label className="block">
          <span className="t-label">严重级别</span>
          <select className="select mt-1 w-full" value={severity} onChange={(e) => setSeverity(e.target.value)} data-testid="finding-severity">
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
        </label>
        <label className="block">
          <span className="t-label">漏洞类型</span>
          <input className="input mt-1 w-full" value={vulnType} onChange={(e) => setVulnType(e.target.value)} />
        </label>
        <label className="block">
          <span className="t-label">端点</span>
          <input className="input mt-1 w-full mono" value={endpoint} onChange={(e) => setEndpoint(e.target.value)} />
        </label>
        <label className="block">
          <span className="t-label">根因</span>
          <input className="input mt-1 w-full mono" value={rootCause} onChange={(e) => setRootCause(e.target.value)} />
        </label>
        <label className="block">
          <span className="t-label">漏洞说明</span>
          <textarea className="input mt-1 w-full" rows={4} value={detail} onChange={(e) => setDetail(e.target.value)} />
        </label>
        <label className="block">
          <span className="t-label">判定依据</span>
          <textarea className="input mt-1 w-full" rows={2} value={basis} onChange={(e) => setBasis(e.target.value)} />
        </label>
        {err && <InlineNote tone="warn">{err}</InlineNote>}
        <InlineNote>
          只能改描述性字段。漏洞归属的运行与证据链不变——那才是它能被复核的原因。
        </InlineNote>
      </div>
    </Dialog>
  );
}
