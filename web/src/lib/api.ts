// Typed client for the AgentX Go API.
//
// Ground rules this module enforces:
//
//   - Same-origin, cookie-authenticated. The frontend never holds a credential.
//   - The API is the only source of truth. Nothing here fabricates a value: a field
//     that the backend does not return is optional and the UI renders "unknown",
//     never a plausible-looking default.
//   - Enumerations mirror the Go/Postgres vocabularies exactly (run status, task
//     status, finding confidence, severity, graph kinds). Adding a value the
//     backend cannot produce would be a lie rendered in colour.

export type Page = { limit: number; offset: number; total: number };
export type List<T> = { items: T[]; page: Page };

/** engine.Status — the run lifecycle. PARTIAL is a real terminal state. */
export type RunStatus = "CREATED" | "RUNNING" | "PARTIAL" | "COMPLETED" | "FAILED" | "CANCELLED";
/** control.State — what the operator asked for, independent of status. */
export type ControlState = "ACTIVE" | "PAUSED" | "CANCELLED";

export type RunScope = { scheme: string; host: string; port: number };

export type Run = {
  id: string;
  goal: string;
  target?: string;
  scope?: RunScope;
  status: string;
  control_state: string;
  terminal_reason?: string;
  project_id?: string;
  round_count: number;
  tool_call_count: number;
  created_at: string;
  updated_at: string;
  archived_at?: string;
};

export type Project = {
  id: string;
  name: string;
  scope_note?: string;
  created_at: string;
};

export type Intent = {
  id: string;
  run_id: string;
  key: string;
  goal: string;
  status: string;
  depends_on?: string[];
  created_at: string;
};

export type Message = { id: string; run_id: string; role: string; content: string; created_at: string };

export type Event = {
  id: number;
  run_id: string;
  seq: number;
  kind: string;
  payload: unknown;
  event_id?: string;
  created_at: string;
};

/** WorkerBudget is the planner's assignment for one worker plus what it consumed. */
export type WorkerBudget = {
  allocated_requests: number;
  used_requests: number;
  allocated_cost_usd: number;
  used_cost_usd: number;
  allocated_tool_calls: number;
  used_tool_calls: number;
  allocated_seconds: number;
  elapsed_seconds: number;
  remaining_seconds: number;
  stopped_by?: string;
};

/** work.TaskStatus — closed vocabulary, enforced by the backend. */
export type TaskStatus = "PENDING" | "RUNNING" | "SUCCEEDED" | "FAILED" | "CANCELLED" | "UNVERIFIED" | "BLOCKED";

export type Task = {
  id: string;
  intent_id: string;
  run_id: string;
  key: string;
  kind: string;
  status: string;
  attempts: number;
  max_attempts: number;
  lease_owner?: string;
  last_error?: string;
  created_at: string;
  updated_at: string;
  budget?: WorkerBudget;
};

export type RunBudget = {
  ceiling_usd: number;
  unlimited: boolean;
  spent_usd: number;
  remaining_usd: number;
};

/** The structured understanding the MainAgent confirmed. */
export type ConfirmedIntent = {
  goals?: string[];
  constraints?: string[];
  success_criteria?: string[];
  targets?: string[];
  rejected_targets?: string[];
  unknowns?: string[];
};

export type PlannerReview = { round: number; action: string; assessment: string; reason?: string };

/** The structured handoff a worker gives the planner. Mirrors worker_report.go. */
export type WorkerReport = {
  task_id: string;
  key: string;
  status: string;
  completed?: string[];
  observations?: string[];
  evidence_ids?: string[];
  finding_ids?: string[];
  unfinished?: string[];
  stop_reason?: string;
  stopped_by?: string;
  follow_up_hint?: string;
  tool_calls: number;
  requests: number;
  cost_usd: number;
  elapsed_seconds: number;
  suggests_follow_up: boolean;
};

export type PlanProgress = { total: number; succeeded: number; failed: number; pending: number; percent: number };

export type TaskStats = { pending: number; running: number; succeeded: number; failed: number; other: number };

export type RunDetail = {
  run: Run;
  intents: Intent[];
  tasks: Task[];
  messages: Message[];
  task_stats: TaskStats;
  budget: RunBudget;
  intent?: ConfirmedIntent;
  planner_reviews?: PlannerReview[];
  worker_reports?: WorkerReport[];
  progress: PlanProgress;
};

/** asset_nodes.kind — closed vocabulary from migration 0007. */
export type AssetKind = "domain" | "ip" | "service" | "endpoint" | "application";

export type GraphNode = {
  id: string;
  graph: string;
  kind: string;
  label: string;
  project_id?: string;
  run_id?: string;
  properties?: unknown;
  observed_at?: string;
};
export type GraphEdge = { id: string; graph: string; src_id: string; dst_id: string; relation: string };
export type Graph = { nodes: GraphNode[]; edges: GraphEdge[] };

export type Anchor = {
  id: string;
  run_id: string;
  project_id: string;
  exploration_node_id: string;
  asset_id: string;
  relation: string;
  created_at: string;
};

/**
 * findings.confidence — the closed vocabulary in migration 0004:
 * 'hypothesis' | 'supported' | 'confirmed'.
 *
 * There is no VERIFIED / FALSE_POSITIVE state in this system, and 'confirmed' is
 * DB-enforced to require a cited evidence row from the same run. The UI labels them
 * 推测 / 有据 / 已确认 and never upgrades one to another.
 */
export type FindingConfidence = "hypothesis" | "supported" | "confirmed";
/** findings.severity — closed vocabulary in migration 0004. */
export type Severity = "info" | "low" | "medium" | "high" | "critical";

export type Finding = {
  id: string;
  run_id: string;
  project_id?: string;
  title: string;
  detail?: string;
  confidence: string;
  severity: string;
  basis?: string;
  created_at: string;
};

/** FindingDetail is one finding with everything a report needs. */
export type FindingDetail = Finding & {
  endpoint?: string;
  vuln_type?: string;
  root_cause?: string;
  evidence: Evidence[];
};

/** FindingInput is what PATCH /findings/{id} accepts. */
export type FindingInput = {
  title: string;
  detail?: string;
  severity: string;
  endpoint?: string;
  vuln_type?: string;
  root_cause?: string;
  basis?: string;
};

/** AgentStep is one journaled reasoning step of one agent. */
export type AgentStep = {
  seq: number;
  round?: number;
  agent: string;
  task_key?: string;
  phase?: string;
  objective?: string;
  hypothesis?: string;
  decision?: string;
  summary?: string;
  next_action?: string[];
  at: string;
};

/** AgentReasoning is one agent's whole chain in a run. */
export type AgentReasoning = {
  agent: string;
  steps: AgentStep[];
  model_turns: number;
  tool_calls: number;
};

/** Situation is the planner's situational awareness. */
export type Situation = {
  facts: SituationNode[];
  findings: SituationNode[];
  goals: SituationGoal[];
  decisions: PlannerReview[];
  untested_assets: number;
  last_decision?: string;
};

export type SituationNode = {
  seq: number;
  kind: string;
  label: string;
  confidence?: string;
  at: string;
};

export type SituationGoal = {
  seq: number;
  key: string;
  status: string;
  required: boolean;
};


/** ProofSource is the exploration node a verified goal cites. */
export type ProofSource = {
  seq: number;
  node_id: string;
  kind: string;
  label: string;
  confidence?: string;
  excerpt?: string;
  excerpt_truncated: boolean;
  at: string;
};

/** ProofAsset is one asset the proving observation was anchored to. */
export type ProofAsset = { id: string; kind: string; key: string };

/**
 * Proof traces one goal back to the observation that proved it.
 *
 * `trace` is what the platform can prove about its OWN records — it is not a review verdict:
 *   traceable        node resolved, has an excerpt, and is anchored to assets
 *   no_anchor        node resolved with an excerpt, but no asset link (pre-anchor runs)
 *   no_excerpt       node resolved, but carries no observation text
 *   unresolved       the citation names a node that is not in this run
 *   citation_missing the goal is VERIFIED but cites nothing
 *   not_verified     the goal is still open, so there is nothing to review
 */
export type Proof = {
  goal_seq: number;
  goal_key: string;
  status: string;
  required: boolean;
  citation?: string;
  source?: ProofSource;
  proves_edge: boolean;
  assets: ProofAsset[];
  trace: string;
  note?: string;
};

export type Proofs = { items: Proof[]; summary: Record<string, number> };


/** MCPServer is one configured external tool server. */
export type MCPServer = {
  id: string;
  name: string;
  command: string;
  args: string[];
  /** Only the KEYS are returned: a server's environment may carry a token. */
  env_keys: string[];
  enabled: boolean;
  /** Agents allowed to call this server's tools. Empty means nobody. */
  agents: string[];
  connect_timeout_seconds: number;
  created_at: string;
  updated_at: string;
};

/** MCPTool is one tool a server advertises at connect time. */
export type MCPTool = {
  name: string;
  description: string;
  input_schema?: unknown;
  tool_id: string;
};

/** MCPProbe is the result of one connect-and-list. */
export type MCPProbe = { ok: boolean; tools: MCPTool[]; error?: string };

/** Skill is one skill's metadata plus its drift state. */
export type Skill = {
  name: string;
  description: string;
  enabled: boolean;
  content_hash?: string;
  on_disk_hash?: string;
  drifted: boolean;
  updated_at?: string;
};

/** SkillDetail is one skill with its body. */
export type SkillDetail = Skill & {
  content: string;
  references?: string[];
};

/** PlatformConfig is what the backend ENFORCES. It never carries the provider key. */
export type PlatformConfig = {
  provider: {
    model: string;
    base_url: string;
    key_present: boolean;
    disable_thinking: boolean;
  };
  limits: {
    max_rounds: number;
    max_tool_calls: number;
    run_timeout_seconds: number;
    max_input_tokens: number;
    max_output_tokens: number;
    max_cost_usd_per_run: number;
    max_requests_per_run: number;
  };
  scope: {
    allowed_targets: string[] | null;
    shell_unrestricted: boolean;
    egress_open: boolean;
  };
};

export type Evidence = {
  id: string;
  run_id: string;
  project_id?: string;
  source: string;
  kind: string;
  digest: string;
  size_bytes: number;
  excerpt: string;
  metadata?: unknown;
  collected_at: string;
};

export type Approval = {
  id: string;
  run_id: string;
  tool_id: string;
  args_digest: string;
  granted_by: string;
  expires_at: string;
  consumed_at?: string;
  revoked: boolean;
};

/** Derived approval state. The backend stores the three primitives below. */
export type ApprovalState = "PENDING" | "CONSUMED" | "REVOKED" | "EXPIRED";

export type Overview = {
  projects: number;
  active_runs: number;
  total_runs: number;
  findings: number;
  tasks_by_state: Record<string, number>;
  recent_runs: Run[];
};

/**
 * ControlResult is what pause/resume/cancel return.
 *
 * `control_state=CANCELLED` is the operator's REQUEST; it is not proof that every
 * in-flight model or tool call has stopped. `executing` and `status` are the run's state
 * at the moment of the response, and they are optional because the server omits them
 * when it cannot read the run — a client must render "unknown" rather than assume.
 */
export type ControlResult = {
  control_state: string;
  status?: string;
  executing?: boolean;
};

/** One journal row inside a trace lane. */
export type TraceEvent = {
  seq: number;
  kind: string;
  /** The producer's own payload; the fields differ per kind by design. */
  payload: unknown;
  at: string;
};

export type TraceLane = {
  /** "main" | "planner" | "worker:<task_key>" — the server's identity, not a UI guess. */
  key: string;
  agent: string;
  task_key?: string;
  title: string;
  steps: TraceEvent[];
  tool_calls: TraceEvent[];
};

export type Trace = {
  run_id: string;
  lanes: TraceLane[];
  events: TraceEvent[];
  truncated: boolean;
};

export class ApiError extends Error {
  constructor(public code: string, message: string, public status: number) {
    super(message);
  }
}

type RequestOptions = {
  signal?: AbortSignal;
};

async function req<T>(method: string, path: string, body?: unknown, opts?: RequestOptions): Promise<T> {
  // FormData must be sent as-is: setting Content-Type would drop the multipart boundary and
  // the server would fail to parse it. Everything else is JSON.
  const isForm = typeof FormData !== "undefined" && body instanceof FormData;
  const res = await fetch(path, {
    method,
    credentials: "same-origin",
    headers: body && !isForm ? { "Content-Type": "application/json" } : undefined,
    body: body ? (isForm ? (body as FormData) : JSON.stringify(body)) : undefined,
    signal: opts?.signal,
  });
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  const data = text ? JSON.parse(text) : undefined;
  if (!res.ok) {
    const err = data?.error ?? {};
    throw new ApiError(err.code ?? "error", err.message ?? res.statusText, res.status);
  }
  return data as T;
}

function qs(params: Record<string, string | number | undefined>): string {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== "") p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : "";
}

export const api = {
  // --- session ------------------------------------------------------------
  createSession: () => req<{ expires_at: string }>("POST", "/api/v1/session"),
  getSession: () => req<{ expires_at: string }>("GET", "/api/v1/session"),

  // --- overview -----------------------------------------------------------
  overview: (opts?: RequestOptions) => req<Overview>("GET", "/api/v1/overview", undefined, opts),

  // --- projects -----------------------------------------------------------
  listProjects: (limit = 100, offset = 0, opts?: RequestOptions) =>
    req<List<Project>>("GET", `/api/v1/projects${qs({ limit, offset })}`, undefined, opts),
  createProject: (input: { name: string; scope_note?: string }) =>
    req<Project>("POST", "/api/v1/projects", input),
  updateProject: (id: string, input: { name: string; scope_note?: string }) =>
    req<void>("PATCH", `/api/v1/projects/${id}`, input),
  /** Deleting a project removes its findings, evidence, graph and runs. The confirmation
   *  belongs to the caller: this only performs what was asked. */
  deleteProject: (id: string) => req<void>("DELETE", `/api/v1/projects/${id}`),

  // --- runs ---------------------------------------------------------------
  /** listRuns supports server-side project/status filters; search is client-side
   *  because the API has no text-search endpoint (see the gap report). */
  listRuns: (params?: { projectID?: string; status?: string; limit?: number; offset?: number }, opts?: RequestOptions) =>
    req<List<Run>>(
      "GET",
      `/api/v1/runs${qs({
        project_id: params?.projectID,
        status: params?.status,
        limit: params?.limit ?? 100,
        offset: params?.offset ?? 0,
      })}`,
      undefined,
      opts,
    ),
  createRun: (input: { goal: string; target?: string; project_id?: string; max_budget_usd?: number }) =>
    req<Run>("POST", "/api/v1/runs", {
      goal: input.goal,
      // target is the operator's authorized origin; the server derives the run scope
      // from it. Sent as a structured field, not folded into the goal text.
      target: input.target || undefined,
      project_id: input.project_id || undefined,
      max_budget_usd: input.max_budget_usd || undefined,
    }),
  getRun: (id: string, opts?: RequestOptions) => req<RunDetail>("GET", `/api/v1/runs/${id}`, undefined, opts),
  sendMessage: (id: string, content: string) =>
    req<{ status: string }>("POST", `/api/v1/runs/${id}/messages`, { content }),
  pause: (id: string) => req<ControlResult>("POST", `/api/v1/runs/${id}/pause`),
  resume: (id: string) => req<ControlResult>("POST", `/api/v1/runs/${id}/resume`),
  cancel: (id: string) => req<ControlResult>("POST", `/api/v1/runs/${id}/cancel`),
  updateRun: (id: string, input: { goal: string }) =>
    req<void>("PATCH", `/api/v1/runs/${id}`, input),
  deleteRun: (id: string) => req<void>("DELETE", `/api/v1/runs/${id}`),
  /** The backend caps limit at 200 (api.maxLimit); asking for more is a 400. */
  /** Execution trace: per-agent lanes assembled SERVER-side, so the client never has to
   *  infer which worker a tool call belongs to. */
  trace: (id: string, opts?: RequestOptions) =>
    req<Trace>("GET", `/api/v1/runs/${id}/trace`, undefined, opts),
  events: (id: string, limit = 200, opts?: RequestOptions) =>
    req<List<Event>>("GET", `/api/v1/runs/${id}/events${qs({ limit: Math.min(limit, 200) })}`, undefined, opts),

  // --- graphs -------------------------------------------------------------
  assetGraph: (projectID: string, opts?: RequestOptions) =>
    req<Graph>("GET", `/api/v1/projects/${projectID}/asset-graph`, undefined, opts),
  explorationGraph: (runID: string, opts?: RequestOptions) =>
    req<Graph>("GET", `/api/v1/runs/${runID}/exploration-graph`, undefined, opts),
  anchors: (runID: string, opts?: RequestOptions) =>
    req<List<Anchor>>("GET", `/api/v1/runs/${runID}/anchors`, undefined, opts),

  // --- artifacts ----------------------------------------------------------
  findings: (runID: string, opts?: RequestOptions) =>
    req<List<Finding>>("GET", `/api/v1/runs/${runID}/findings`, undefined, opts),
  evidence: (runID: string, opts?: RequestOptions) =>
    req<List<Evidence>>("GET", `/api/v1/runs/${runID}/evidence`, undefined, opts),
  evidenceOne: (id: string, opts?: RequestOptions) =>
    req<Evidence>("GET", `/api/v1/evidence/${id}`, undefined, opts),
  /** One finding with everything a report needs: PoC, endpoint, root cause, cited evidence. */
  findingOne: (id: string, opts?: RequestOptions) =>
    req<FindingDetail>("GET", `/api/v1/findings/${id}`, undefined, opts),
  updateFinding: (id: string, input: FindingInput) =>
    req<void>("PATCH", `/api/v1/findings/${id}`, input),
  deleteFinding: (id: string) => req<void>("DELETE", `/api/v1/findings/${id}`),

  // --- reasoning and situation -------------------------------------------
  /** Every agent's reasoning chain: the steps each one journaled, in order. */
  reasoning: (runID: string, opts?: RequestOptions) =>
    req<{ agents: AgentReasoning[] }>("GET", `/api/v1/runs/${runID}/reasoning`, undefined, opts),
  /** The planner's situational awareness, assembled from graph rows and decisions. */
  situation: (runID: string, opts?: RequestOptions) =>
    req<Situation>("GET", `/api/v1/runs/${runID}/situation`, undefined, opts),
  /** Each goal traced back to the observation that proved it (P0 proof review). */
  proofs: (runID: string, opts?: RequestOptions) =>
    req<Proofs>("GET", `/api/v1/runs/${runID}/proofs`, undefined, opts),

  // --- MCP servers --------------------------------------------------------
  mcpServers: (opts?: RequestOptions) =>
    req<{ items: MCPServer[] }>("GET", "/api/v1/mcp_servers", undefined, opts),
  mcpCreate: (body: {
    name: string;
    command: string;
    args?: string[];
    env?: Record<string, string>;
    enabled?: boolean;
    agents?: string[];
    connect_timeout_seconds?: number;
  }) => req<MCPServer>("POST", "/api/v1/mcp_servers", body),
  mcpUpdate: (
    id: string,
    body: {
      name?: string;
      command?: string;
      args?: string[];
      env?: Record<string, string>;
      enabled?: boolean;
      agents?: string[];
    },
  ) => req<MCPServer>("PATCH", `/api/v1/mcp_servers/${encodeURIComponent(id)}`, body),
  mcpDelete: (id: string) => req<void>("DELETE", `/api/v1/mcp_servers/${encodeURIComponent(id)}`),
  mcpProbe: (id: string, opts?: RequestOptions) =>
    req<MCPProbe>("POST", `/api/v1/mcp_servers/${encodeURIComponent(id)}/probe`, undefined, opts),

  // --- skills -------------------------------------------------------------
  skills: (opts?: RequestOptions) =>
    req<{ enabled: boolean; count: number; skills: Skill[]; reason?: string }>("GET", "/api/v1/skills", undefined, opts),
  skillOne: (name: string, opts?: RequestOptions) =>
    req<SkillDetail>("GET", `/api/v1/skills/${encodeURIComponent(name)}`, undefined, opts),
  createSkill: (input: { name: string; description?: string; content: string }) =>
    req<Skill>("POST", "/api/v1/skills", input),
  updateSkill: (name: string, input: { content?: string; description?: string; enabled?: boolean }) =>
    req<Skill>("PATCH", `/api/v1/skills/${encodeURIComponent(name)}`, input),
  deleteSkill: (name: string) => req<void>("DELETE", `/api/v1/skills/${encodeURIComponent(name)}`),
  /** Import a zipped skill package (SKILL.md + references/ + sub-skills). */
  importSkill: (name: string, file: File) => {
    const form = new FormData();
    form.append("name", name);
    form.append("archive", file);
    return req<{ name: string; files: number; bytes: number; skipped?: string[] }>(
      "POST",
      "/api/v1/skills/import",
      form,
    );
  },

  // --- configuration ------------------------------------------------------
  /** What the platform enforces. Never includes the provider key — only whether one is set. */
  config: (opts?: RequestOptions) => req<PlatformConfig>("GET", "/api/v1/config", undefined, opts),
  /** Only LIMITS are editable at runtime; credentials and scope are restart-only. */
  setConfig: (patch: Partial<PlatformConfig["limits"]>) =>
    req<PlatformConfig>("PATCH", "/api/v1/config", patch),

  // --- approvals ----------------------------------------------------------
  /** Approvals can only be CREATED by the operator CLI. This endpoint is read-only
   *  by design; the UI must never claim to grant one. */
  approvals: (runID: string, opts?: RequestOptions) =>
    req<List<Approval>>("GET", `/api/v1/runs/${runID}/approvals`, undefined, opts),
};

// --- derived helpers (pure, no fabrication) --------------------------------

/** approvalState derives the display state from the three stored primitives. */
export function approvalState(a: Approval, now: number = Date.now()): ApprovalState {
  if (a.revoked) return "REVOKED";
  if (a.consumed_at) return "CONSUMED";
  if (new Date(a.expires_at).getTime() < now) return "EXPIRED";
  return "PENDING";
}

/** isTerminalRun mirrors api/sse.go runTerminal. */
export function isTerminalRun(status: string): boolean {
  return status === "COMPLETED" || status === "PARTIAL" || status === "FAILED" || status === "CANCELLED";
}

/** isActiveTask is what the workspace counts as "a worker is working now". */
export function isActiveTask(status: string): boolean {
  return status === "RUNNING";
}