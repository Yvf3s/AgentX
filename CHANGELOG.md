# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **MCP 服务器接入。** 平台可以连接外部 MCP 服务器，把它们的工具交给 Agent 使用。
  界面在「MCP」页：接入、删除、启用禁用、按 Agent 分配、探测。
  工具列表不落库——服务器升级后工具会变，缓存下来就是过期契约。
  管理行不启动进程，连接只发生在运行内部。
- `mcp_servers` 表（迁移 0029）与 `GET/POST/PATCH/DELETE /api/v1/mcp_servers`、
  `POST /api/v1/mcp_servers/{id}/probe`。
- `internal/mcp/stdio.go`：stdio 传输，`exec.Command` 启动子进程，无 shell。
- 镜像加入 Node 运行时与预装 Chromium，Playwright MCP 可直接使用。

### Fixed

- MCP 握手的 `notifications/initialized` 按规范无响应，原实现等待响应导致必然超时。
- `cmd.StdoutPipe()` 与 `Wait()` 竞争：`Wait` 关闭它创建的管道，客户端读不到答案。
- `PATCH /mcp_servers/{id}` 清空未提供的字段：只改超时会丢掉 args 与 agents。
- MCP 服务器名冲突返回 500 而非 409：改用 SQLSTATE 23505 判断。
- probe 的 Duration 重复乘 `time.Second`，90 秒溢出成 1956 年的 deadline。
- 服务器在响应间插入的 notification 被当成错误响应。
- schema 校验器拒绝标准 JSON Schema 关键字（`default` / `anyOf` / `propertyNames`），
  使三个真实 MCP 工具无法注册。

### Fixed

- **证明边从未成功写入。** `prove_goal` 把 `exploration_edges` 的目标指向 `goals.id`、
  把来源写成证据的 seq 数字，而该表对 `exploration_nodes` 有复合外键——每次插入都被
  数据库拒绝。由于边写入失败不会让已落库的判决失败（判决先落地，错误只回传给调用方），
  这个失败在开发库里表现为「12 个已验证目标、0 条边」。现在目标拥有自己的探索节点
  （迁移 0028），边指向该节点，来源使用节点 id。节点重建放在 SAVEPOINT 内，
  避免一次失败污染整个事务。

### Added

- `GET /api/v1/runs/{id}/proofs` —— 把每个目标回溯到证明它的观测记录与关联资产。
  返回五种追溯状态：可追溯、无资产关联、无观测内容、引用失效、未记录引用。
  该接口只陈述平台能证明的事实，不判定证据是否充分。
- 工作区新增「证据复核」面板。
- `record_fact` 与 `report_finding` 现在会为 `asset_ids` 写入 `anchors` 记录，
  使资产覆盖率有可用的分母。未知资产 id 会被计数并回传，不会让整次调用失败。
- `exploration_nodes` 支持 `goal` 类型。

### Changed

- Worker 提示词要求把观测绑定到具体资产。此前模型会调用 `list_assets` 拿到 id
  却不使用：实测一轮 170 轮、8 次 `record_fact` 全部未带 `asset_ids`，锚点为 0。
- 发布仓库纳入测试与 CI。单元测试、24 个集成测试文件、`govulncheck` 与 eval 基线
  在每次 PR 上执行。

## [1.0.0] — 2026-12-03

First public release.

**Multi-arch: `linux/amd64` and `linux/arm64`.** The architecture is derived from the build
platform, not hardcoded. Verified by building both and running the amd64 image under emulation
(`agentx 0.1.0-phase1`).

### The platform

Three roles — MainAgent, Planner, Worker — share one Agent Loop and reach the
target only through a unified Tool Gateway. PostgreSQL is the single source of
authority for business state. The Next.js frontend is exported statically and
embedded in the same Go binary. **linux/arm64 only.**

### Agent workflow

- **Goal-driven scheduling.** Goals are derived once at run creation and carry a
  required flag. A run is `COMPLETED` only when every required goal is VERIFIED
  against evidence in the database — never because a model said so.
- **Concurrent intents.** The Planner dispatches several independent directions
  per turn and they execute in parallel; the USD budget is split across the batch
  with no final-task privilege.
- **Evidence chain.** `record_fact` → `report_finding` → `evidence_record` produce
  graph nodes; `prove_goal` links the proving node to the goal with a `proves`
  edge, so an audit can ask *which observation* proved a target rather than only
  *that* it was proved.
- **Recording is a completion criterion.** A task that probed the target and
  recorded nothing is `UNVERIFIED`: the next round would otherwise re-plan blind.
  The rule is about recording, not about how many attempts were made — in an open
  environment the planner's hypothesis is often wrong, and forcing a worker to
  hammer it wastes budget and creates target-side noise.

### Safety and control

- Authorization is decided by the server from a trusted scope, independent of the
  LLM. Unregistered and unauthorized operations are refused by default.
- **Shell is opt-in.** By default SDK tools are confined to a workspace. Setting
  `AGENT_SHELL_UNRESTRICTED=true` gives the Worker an unrestricted shell; the only
  network boundary is then the container egress allow-list. Use it only on targets
  you are authorized to test.
- Per-run ceilings on cost, requests, rounds and wall clock; every external call
  has a timeout and a cancel path.
- Transient provider failures are retried with backoff; a truncated model reply is
  retried once with an instruction to be shorter.

### Skills

- **CRUD over skills.** A skill is a `SKILL.md` document under `SKILLS_ROOT`; the `skills`
  table holds only platform state (enabled, content hash, timestamps). The write path reuses
  the loader's own guards — the same name pattern, the same containment test, the same
  symlink refusal — so a write cannot land outside the root by a path the read path would
  refuse.
- **Deleting a skill moves it to `.trash/`, not out of existence.** A skill is hand-written
  prose; losing one to a mis-click is unrecoverable, and a rename is not.
- **Writing is the operator's channel.** `create_skill` / `update_skill` / `delete_skill`
  are bound to the MainAgent only; the Planner and Worker may read. A role that could
  rewrite a skill could edit its own instructions, which is self-escalation by
  documentation.
- Writes are atomic (temp file + rename), so a reader never sees a half-written body.
- **Import a skill PACKAGE (zip).** A real skill is not one file: the reference implementation
  ships a `SKILL.md` plus 27 reference documents, sub-skills and workflow notes. The importer
  strips the single top-level directory, drops `__MACOSX`/`.DS_Store`/`.git`, and **refuses to
  write executables** — this platform never runs a skill, so shipping a `.sh` or `.py` would
  imply it had been vetted. Every skipped entry is reported.
- Traversal is checked on the RAW entry name, before `path.Clean`: cleaning resolves
  `pkg/../../../escape.md` into `/escape.md`, which then passes a containment test because it
  lands inside the skill directory. The attempt is dropped and reported instead of silently
  relocated.
- YAML front matter is parsed for the name and description, so the cockpit shows the sentence
  the author wrote rather than the raw `---` header block.
- The upload endpoint gets its own 64 MiB body limit. The global 1 MiB default is right for
  every JSON endpoint and wrong for a documentation archive — and it failed with a misleading
  "archive too large" for a 1.3 MiB file.
- `content_hash` detects drift: a `SKILL.md` edited on disk outside the cockpit shows as
  drifted rather than silently serving stale metadata. It is a drift detector, not a
  signature.

### Workspace structure

The navigation follows the operator's loop, not the data model:

| Destination | What it is |
|---|---|
| **会话** | the agent conversations; expandable to MainAgent / Planner / Worker |
| 总览 | the state of everything |
| 发现 | what was found |
| **复测** | findings that can be verified again |
| 攻击面 | what is known about the target |
| 拦截审批 | what the platform refused, or a human must decide |
| **报告** | the deliverable, grouped by severity |

- **Clicking an agent opens that agent's full stream** — chain of thought, every tool call with
  its arguments and output, and the messages exchanged. The per-agent link carries the run id,
  so it lands on the right workspace instead of the default view.
- The old "推理过程" lane, which sat as a *sibling of the agents* inside the workspace, is gone.
  Reasoning is a property of each agent, not a fourth participant: it is shown inside that
  agent's own stream.
- A collapsed summary panel (intent/chat for MainAgent, plan for Planner) sits above the stream.
  A chat box alone hides what the agent DID; a plan table alone hides what it THOUGHT.
- 复测 deliberately shows no "retest pass rate": the platform does not compute one, and a
  derived number would imply a verification the records do not support.
- 报告 has no executive summary. It is the findings, their severity and their evidence — the
  same rows the rest of the cockpit reads. Generating prose would put a model's wording
  between the operator and the records.

### Cockpit

- Three-column workspace: agent navigator, execution trace, run context.
- **Planner situational awareness** in the middle column: facts, findings, goals,
  untested assets and the planner's last decision, all read from durable rows.
- **Every tool call shows its round's chain of thought.** The model's reasoning is
  journaled as a `model.reasoning` row before that round's tools run, so the record reads
  think → act in the order it happened. The card shows three things an operator actually
  reads — 【命令】 (the arguments as sent), 【输出】 (what came back, verbatim), 【推理】 (the
  round's reasoning) — with the audit detail folded below them.
- Reasoning is attached to the FIRST call of its round, not repeated on every card: a round
  can dispatch several tools, and the paragraph explains the round.
- The provider's `reasoning_content` is used when present, otherwise the message content. It
  is DISPLAY DATA: never sent back to the provider, never consulted for authorization.
- **Every finding has its own report page**, with the evidence rows it cites.
- Project and task CRUD; finding CRUD. Deleting a project removes its findings,
  evidence, graph and runs — the cascade is spelled out in the confirmation.
- Settings shows the configuration the platform actually enforces and lets the
  operator change the limits. Provider credentials and the authorization scope are
  restart-only on purpose: a running process that could widen its own scope on
  request would make the boundary a suggestion.

### Known limitations

- **No multi-arch manifest.** `make docker-build` builds one image for the host's own
  architecture; publishing both at once needs `docker buildx` and a registry.
- No real remote MCP (in-process simulation only).
- Approvals are created by the operator CLI, not from the cockpit.
- No packet capture, no model hidden-chain-of-thought display.
- No remote access, no broad CORS, no multi-user RBAC.
- No PITR, replication or HA; backup is logical.
- Evidence rows carry no cryptographic signature, so anyone with database write
  access can fabricate a self-consistent observation.
