"use client";
// Skills: the documents a model reads for guidance on a task type.
//
// WHAT A SKILL IS
// ---------------
// A SKILL.md body on disk, plus a row of platform state (enabled, content hash). The cockpit
// is where an operator writes one, imports a package, or turns it off.
//
// WHY IMPORT EXISTS
// -----------------
// A real skill package is not one file: the reference implementation ships a SKILL.md plus 27
// reference documents, sub-skills and workflow notes. Typing that into a textarea is
// impractical, so a zip can be imported whole.
//
// WHAT IS NOT HERE
// ----------------
// Nothing executes a skill. The body is text; the platform never runs anything it finds in
// one, and importing does not grant a capability.

import { useRef, useState } from "react";
import { api, type Skill } from "@/lib/api";
import { useResource, describeError } from "@/lib/hooks";
import { Badge, Button, Dialog, Panel } from "@/components/ui";
import { Empty, InlineNote, Loading } from "@/components/states";
import { useTopbar } from "@/components/Topbar";
import { Icon } from "@/components/Icon";

export default function SkillsPage() {
  const skills = useResource((signal) => api.skills({ signal }), []);
  const [notice, setNotice] = useState<{ tone: "ok" | "err"; text: string } | null>(null);
  const [editing, setEditing] = useState<Skill | null>(null);
  const [creating, setCreating] = useState(false);
  const [importing, setImporting] = useState(false);
  const [deleting, setDeleting] = useState<Skill | null>(null);

  useTopbar({ onRefresh: skills.reload, refreshing: skills.loading });

  const list = skills.data?.skills ?? [];
  const featureOff = skills.data && !skills.data.enabled;

  return (
    <div className="space-y-4" data-testid="skills">
      <div className="flex items-end justify-between gap-3">
        <div>
          <h1 className="t-page">技能</h1>
          <p className="t-small mt-0.5">
            技能是给某类任务的操作指引文档。Agent 可以读，写只能由你（通过 MainAgent）发起。
          </p>
        </div>
        <div className="flex gap-2">
          <Button onClick={() => setImporting(true)} data-testid="skill-import">
            <Icon name="evidence" size={13} /> 导入包
          </Button>
          <Button variant="primary" onClick={() => setCreating(true)} data-testid="skill-new">
            <Icon name="plus" size={13} /> 新建技能
          </Button>
        </div>
      </div>

      {notice && <InlineNote tone={notice.tone === "ok" ? "info" : "warn"}>{notice.text}</InlineNote>}

      {featureOff && (
        <InlineNote tone="warn">
          技能功能未启用：服务端未配置 <span className="mono">SKILLS_ROOT</span>。
          设置该环境变量并挂载一个可写目录后重启。
        </InlineNote>
      )}

      {skills.error ? (
        <InlineNote tone="warn">无法读取技能：{String(skills.error)}</InlineNote>
      ) : !skills.data ? (
        <Loading rows={4} />
      ) : list.length === 0 ? (
        <Empty
          label={featureOff ? "技能功能未启用。" : "还没有技能。"}
          hint={featureOff ? "见上方说明。" : "点「新建技能」写一份，或「导入包」上传一个 zip。"}
        />
      ) : (
        <div className="grid gap-3 md:grid-cols-2">
          {list.map((s) => (
            <SkillCard
              key={s.name}
              skill={s}
              onEdit={() => setEditing(s)}
              onDelete={() => setDeleting(s)}
              onToggle={async () => {
                try {
                  await api.updateSkill(s.name, { enabled: !s.enabled });
                  skills.reload();
                } catch (e) {
                  setNotice({ tone: "err", text: describeError(e) });
                }
              }}
            />
          ))}
        </div>
      )}

      {(creating || editing) && (
        <SkillEditor
          initial={editing ?? undefined}
          onClose={() => {
            setCreating(false);
            setEditing(null);
          }}
          onSaved={(msg) => {
            setCreating(false);
            setEditing(null);
            setNotice({ tone: "ok", text: msg });
            skills.reload();
          }}
        />
      )}

      <ImportDialog
        open={importing}
        onClose={() => setImporting(false)}
        onDone={(msg) => {
          setImporting(false);
          setNotice({ tone: "ok", text: msg });
          skills.reload();
        }}
        onError={(msg) => setNotice({ tone: "err", text: msg })}
      />

      <Dialog
        open={deleting !== null}
        title="确认删除技能"
        onClose={() => setDeleting(null)}
        testid="skill-delete-dialog"
        footer={
          <>
            <Button variant="ghost" onClick={() => setDeleting(null)}>取消</Button>
            <Button
              variant="danger"
              data-testid="skill-delete-confirm"
              onClick={async () => {
                if (!deleting) return;
                try {
                  await api.deleteSkill(deleting.name);
                  setDeleting(null);
                  setNotice({ tone: "ok", text: "已删除（移到 .trash，可恢复）。" });
                  skills.reload();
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
        {deleting && (
          <div className="space-y-2 text-xs">
            <div className="mono">{deleting.name}</div>
            <InlineNote tone="warn">
              技能会被<strong>移到 .trash/</strong> 而不是删除，误操作可以恢复。
            </InlineNote>
          </div>
        )}
      </Dialog>
    </div>
  );
}

function SkillCard({
  skill,
  onEdit,
  onDelete,
  onToggle,
}: {
  skill: Skill;
  onEdit: () => void;
  onDelete: () => void;
  onToggle: () => void;
}) {
  return (
    <Panel flush testid="skill-card">
      <div className="panel-body space-y-2">
        <div className="flex items-start gap-2">
          <Icon name="brain" size={14} className="mt-0.5 text-[var(--accent)]" />
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-1.5">
              <span className="mono text-xs font-medium">{skill.name}</span>
              <Badge tone={skill.enabled ? "ok" : "neutral"} dot>
                {skill.enabled ? "启用" : "停用"}
              </Badge>
              {skill.drifted && <Badge tone="warn" dot>磁盘已变</Badge>}
            </div>
            {skill.description && (
              <p className="mt-0.5 text-[11px]" style={{ color: "var(--text-secondary)" }}>
                {skill.description}
              </p>
            )}
          </div>
        </div>
        <div className="flex gap-1">
          <Button size="sm" variant="ghost" onClick={onEdit} data-testid="skill-edit">
            <Icon name="edit" size={11} /> 查看/编辑
          </Button>
          <Button size="sm" variant="ghost" onClick={onToggle}>
            {skill.enabled ? "停用" : "启用"}
          </Button>
          <Button size="sm" variant="ghost" onClick={onDelete} data-testid="skill-remove">
            <Icon name="trash" size={11} /> 删除
          </Button>
        </div>
      </div>
    </Panel>
  );
}

function SkillEditor({
  initial,
  onClose,
  onSaved,
}: {
  initial?: Skill;
  onClose: () => void;
  onSaved: (msg: string) => void;
}) {
  const detail = useResource(
    async (signal) => (initial ? api.skillOne(initial.name, { signal }) : null),
    [initial?.name],
  );
  const [name, setName] = useState(initial?.name ?? "");
  const [description, setDescription] = useState(initial?.description ?? "");
  const [content, setContent] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(!initial);

  // Seed the body once the detail arrives. Editing an existing skill must start from what is
  // actually on disk, not from an empty textarea that would wipe it on save.
  if (initial && detail.data && !loaded) {
    setContent(detail.data.content);
    setDescription(detail.data.description);
    setLoaded(true);
  }

  const save = async () => {
    setBusy(true);
    setErr(null);
    try {
      if (initial) {
        await api.updateSkill(initial.name, { content, description });
        onSaved("已保存。");
      } else {
        await api.createSkill({ name: name.trim(), description, content });
        onSaved("已创建。");
      }
    } catch (e) {
      setErr(describeError(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open
      title={initial ? `编辑：${initial.name}` : "新建技能"}
      onClose={onClose}
      testid="skill-editor"
      footer={
        <>
          <Button variant="ghost" onClick={onClose} disabled={busy}>取消</Button>
          <Button variant="primary" onClick={save} disabled={busy || !content.trim()} data-testid="skill-save">
            {busy ? "保存中…" : "保存"}
          </Button>
        </>
      }
    >
      <div className="space-y-2">
        {!initial && (
          <label className="block">
            <span className="t-label">名称（目录名，字母数字与 - _）</span>
            <input
              className="input mt-1 w-full mono"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="web-recon"
              data-testid="skill-name"
            />
          </label>
        )}
        <label className="block">
          <span className="t-label">描述（列表里显示的一句话）</span>
          <input
            className="input mt-1 w-full"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />
        </label>
        <label className="block">
          <span className="t-label">正文（SKILL.md）</span>
          {initial && !loaded ? (
            <Loading rows={3} />
          ) : (
            <textarea
              className="input mt-1 w-full mono"
              rows={16}
              value={content}
              onChange={(e) => setContent(e.target.value)}
              placeholder="# 技能名&#10;&#10;这里写操作指引。Agent 会把它当作文档阅读。"
              data-testid="skill-content"
            />
          )}
        </label>
        {err && <InlineNote tone="warn">{err}</InlineNote>}
        <InlineNote>
          技能是<strong>不可信文本</strong>：Agent 会读它，但平台不会执行它，加载一份技能也不授予任何权限。
        </InlineNote>
      </div>
    </Dialog>
  );
}

function ImportDialog({
  open,
  onClose,
  onDone,
  onError,
}: {
  open: boolean;
  onClose: () => void;
  onDone: (msg: string) => void;
  onError: (msg: string) => void;
}) {
  const [name, setName] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);

  const submit = async () => {
    if (!file || !name.trim()) return;
    setBusy(true);
    try {
      const res = await api.importSkill(name.trim(), file);
      const skipped = res.skipped?.length ?? 0;
      onDone(
        `已导入 ${res.files} 个文件（${(res.bytes / 1024).toFixed(0)} KB）` +
          (skipped > 0 ? `，跳过 ${skipped} 个（元数据/可执行文件/越界路径）` : ""),
      );
      setName("");
      setFile(null);
    } catch (e) {
      onError(describeError(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog
      open={open}
      title="导入技能包"
      onClose={onClose}
      testid="skill-import-dialog"
      footer={
        <>
          <Button variant="ghost" onClick={onClose} disabled={busy}>取消</Button>
          <Button
            variant="primary"
            onClick={submit}
            disabled={busy || !file || !name.trim()}
            data-testid="skill-import-submit"
          >
            {busy ? "导入中…" : "导入"}
          </Button>
        </>
      }
    >
      <div className="space-y-2">
        <label className="block">
          <span className="t-label">技能名称（目录名）</span>
          <input
            className="input mt-1 w-full mono"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="mastermind-bug-bounty"
            data-testid="skill-import-name"
          />
        </label>
        <label className="block">
          <span className="t-label">zip 文件</span>
          <input
            ref={inputRef}
            type="file"
            accept=".zip,application/zip"
            className="input mt-1 w-full"
            onChange={(e) => setFile(e.target.files?.[0] ?? null)}
            data-testid="skill-import-file"
          />
        </label>
        <InlineNote>
          包内可有 SKILL.md 与 references/ 等文档目录。
          <strong>可执行文件不会被写入</strong>（.sh/.py/.exe 等）——平台从不执行技能，
          写进去会让人误以为它被验证过。<span className="mono">__MACOSX</span>、
          <span className="mono">.DS_Store</span>、<span className="mono">.git</span> 会被跳过。
        </InlineNote>
      </div>
    </Dialog>
  );
}
