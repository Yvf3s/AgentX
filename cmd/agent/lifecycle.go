package main

// Production three-role lifecycle (T6-01 D1).
//
// The defect this closes: `run` and `serve` only ever ran PartyMainAgent, and the
// MainAgent role policy advertises zero tools, so a production run could never
// reach a tool at all. Planner and Worker existed and were tested, but nothing in
// the real runtime invoked them.
//
// The lifecycle implemented here is deliberately the smallest one that is honest:
//
//	MainAgent   → talks to the operator, gets a plan or an answer, records the plan
//	Planner     → emits a structured plan; the runtime persists it as Intent + Task
//	Worker      → claims a task, executes the tools, records evidence and findings
//	MainAgent   → closes the run with the WORKER's verified progress, not with an
//	              independent story it invented
//
// Ownership of state:
//
//	main_agent_plan  the MainAgent's operator-facing text (a message row)
//	intents/tasks    the plan, written only by the runtime from the Planner's output
//	run_events       every state change, through the existing journal path
//
// Tool visibility is unchanged and still enforced by roles.SpecFor: only the Worker
// sees recon tools. Passing a plan to the MainAgent through a message row keeps the
// MainAgent unable to call a tool while still letting it browse the board, which is
// the same split ADR-0006 P2-7 established.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Yvf3s/agentx/internal/acceptance"
	"github.com/Yvf3s/agentx/internal/agent"
	"github.com/Yvf3s/agentx/internal/attack"
	"github.com/Yvf3s/agentx/internal/engine"
	"github.com/Yvf3s/agentx/internal/llm"
	"github.com/Yvf3s/agentx/internal/llm/runbudget"
	scopepkg "github.com/Yvf3s/agentx/internal/policy/scope"
	"github.com/Yvf3s/agentx/internal/redact"
	"github.com/Yvf3s/agentx/internal/roles"
	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/tools"
	"github.com/Yvf3s/agentx/internal/tools/domain"
	"github.com/Yvf3s/agentx/internal/tools/recon/netbudget"
	"github.com/Yvf3s/agentx/internal/work"
)

// Errors reported by the lifecycle.
var (
	// ErrPlanInvalid reports a Planner reply that is not a usable plan.
	ErrPlanInvalid = errors.New("run: planner output is not a valid plan")
	// ErrNoPlan reports a Planner reply with no tasks.
	ErrNoPlan = errors.New("run: planner produced no tasks")
)

// maxTasksPerPlan bounds one plan. An unbounded plan is a resource problem, not a
// capability: the tool-call budget would still stop the run, but the board would be
// left with phantom tasks.
const maxTasksPerPlan = 8

// taskHints are OPTIONAL suggestions from the Planner to the Worker.
//
// T6-03 Phase 3: this replaced the old mandatory `tools []taskTool` execution list. A hint
// carries tool IDS ONLY - never a URL, never an argument - and the Worker is free to
// ignore it entirely.
//
// The distinction is the whole point of the phase: a hint says "these tools might be
// useful"; a tool call says "do exactly this". The former is advice the Worker may weigh,
// the latter is a script it must follow, and the scripts were what made five of six real
// runs probe only "/".
type taskHints struct {
	// SuggestedTools are tool ids the Worker MAY use. They carry no arguments, so they
	// cannot smuggle a fixed target into the Worker.
	SuggestedTools []string `json:"suggested_tools,omitempty"`
	// Notes is free-text guidance for the Worker.
	Notes string `json:"notes,omitempty"`
	// suggested carries the legacy `tools` field when a plan still sends one, so the
	// arguments can be DISCARDED rather than executed. See normalizeLegacyTools.
	suggested []legacyTaskTool
}

// legacyTaskTool is the pre-T6-03 `tools[]` entry, accepted ONLY so its arguments can be
// dropped. Nothing reads its Args for execution.
type legacyTaskTool struct {
	ToolID string          `json:"tool"`
	Args   json.RawMessage `json:"args"`
}

// plannedTask is one task the Planner asked for: a GOAL and its acceptance conditions.
//
// T6-03 Phase 3: a task is a contract about WHAT must be achieved, not a script of HOW.
// The platform - not the Planner model - decides whether it was achieved (internal/
// acceptance).
type plannedTask struct {
	Key string `json:"key"`
	// Objective replaces the old Goal: what this task must achieve.
	Objective string `json:"objective"`
	// AcceptanceCriteria are the conditions the task must satisfy. They are reported to
	// the operator and to the Worker; the platform cannot evaluate free text, so it never
	// treats them as met without observation (see internal/acceptance).
	AcceptanceCriteria []string `json:"acceptance_criteria,omitempty"`
	// Priority orders the tasks within a plan (higher runs first).
	Priority int `json:"priority,omitempty"`
	// DependsOn names other task keys that must finish first.
	DependsOn []string `json:"depends_on,omitempty"`
	// Hints are optional suggestions, never a mandatory execution sequence.
	Hints *taskHints `json:"hints,omitempty"`
	// Budget is the allowance the planner assigns to this task's worker.
	//
	// It is a REQUEST, not an authority: runbudget clamps every field to the code's
	// hard ceilings and to what the run can afford, so a plan asking for an hour and a
	// million requests gets the hard cap instead.
	Budget *taskBudget `json:"budget,omitempty"`
}

// ObjectiveText returns the task's stated objective.
//
// T9 removed the legacy `goal` fallback: the plan format that carried it is gone (the
// Planner answers with a decision object, not a plan), so a task with no Objective is a
// programming error, not a migrated input.
func (t plannedTask) ObjectiveText() string {
	return t.Objective
}

// SuggestedTools returns the tool ids the Worker MAY use, from either contract shape.
//
// Legacy `tools[]` entries contribute their tool ID only: their arguments are dropped, so
// an old plan cannot pin a URL into the Worker.
func (t plannedTask) SuggestedTools() []string {
	seen := map[string]bool{}
	out := make([]string, 0, 4)
	if t.Hints != nil {
		for _, id := range t.Hints.SuggestedTools {
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// taskBudget is the planner's resource assignment for one worker.
type taskBudget struct {
	// MaxRequests bounds the worker's provider calls.
	MaxRequests int `json:"max_requests,omitempty"`
	// MaxCostUSD bounds the worker's estimated spend.
	MaxCostUSD float64 `json:"max_cost_usd,omitempty"`
	// MaxToolCalls bounds the worker's tool executions.
	MaxToolCalls int `json:"max_tool_calls,omitempty"`
	// MaxDurationSeconds bounds the worker's wall-clock time.
	MaxDurationSeconds int `json:"max_duration_seconds,omitempty"`
}

// limits converts the plan's assignment into a runbudget allowance.
func (b *taskBudget) limits() runbudget.Limits {
	if b == nil {
		// No assignment: the worker gets no extra limit, but the run ceiling and the
		// hard caps still apply. This keeps an older plan working unchanged.
		return runbudget.Limits{}
	}
	return runbudget.Limits{
		MaxRequests:  b.MaxRequests,
		MaxCostUSD:   b.MaxCostUSD,
		MaxToolCalls: b.MaxToolCalls,
		MaxDuration:  time.Duration(b.MaxDurationSeconds) * time.Second,
	}
}

// plan is the Planner's structured output.
type plan struct {
	Intent string        `json:"intent"`
	Tasks  []plannedTask `json:"tasks"`
}

// taskKeyPattern keeps a task key safe in a query, a log line and a URL.
var taskKeyPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// T9: ParsePlan is REMOVED. The Planner no longer produces a one-shot plan; both its first
// turn and every later turn answer with a decision object (ParseDecision), which the
// lifecycle turns into exactly one task. Keeping a second parser meant two contracts, and a
// real run failed with "planner output is not a valid plan: EOF" precisely because the
// prompt and the parser disagreed about which one was in force.

// placeholderAngles are the shapes a model uses to mark an unfilled value.
var placeholderPattern = regexp.MustCompile(`<[^>]{1,80}>`)

// placeholderIn returns the first placeholder-shaped value in the arguments, or "".
//
// Only the ARGUMENT STRINGS are inspected, so a legitimate value that happens to be
// wrapped in angle brackets elsewhere in a JSON structure is unaffected; the check is
// deliberately about values, which is where a model puts "<call_id>".
func placeholderIn(args json.RawMessage) string {
	if len(args) == 0 {
		return ""
	}
	var v any
	if err := json.Unmarshal(args, &v); err != nil {
		return ""
	}
	var found string
	var walk func(any)
	walk = func(node any) {
		if found != "" {
			return
		}
		switch t := node.(type) {
		case string:
			if m := placeholderPattern.FindString(t); m != "" {
				found = m
			}
		case []any:
			for _, item := range t {
				walk(item)
			}
		case map[string]any:
			for _, item := range t {
				walk(item)
			}
		}
	}
	walk(v)
	return found
}

// lifecycle is the three-role run: one objective, driven end to end.
type lifecycle struct {
	store  *store.Store
	tasks  *work.Repository
	engine *engine.Repository
	// onStep observes every emitted step. Tests set it; production leaves it nil and the
	// step goes to the journal only.
	onStep func(map[string]any)
	roles  *roles.Assembler
	stderr io.Writer
	// budget is the process-wide recon budget registry; the lifecycle releases this
	// run's entry when the run ends, so a long-lived process does not accumulate one
	// budget per run forever.
	budget *netbudget.Registry
	// roleObserver is the shared run observer. It is told which party is running
	// before each role turn so the journal labels every model.turn row with its role.
	roleObserver interface{ SetRole(role, taskKey string) }
	// workerCost prices one model reply for a worker's own cost allowance. nil means
	// the provider has no pricing (fake), in which case only request counts are enforced
	// at the worker level and the run pool still carries the cost.
	workerCost func(llm.Usage) float64
	// authorized reports whether a target the model named is inside the operator's
	// TrustedScope. It is supplied by the assembly step and is the ONLY thing that can
	// make a parsed target usable: a model cannot widen it.
	authorized func(string) bool
	// pool is the run's spending pool. Worker allowances are reserved from it, and the
	// limit the user sets in the cockpit is enforced here rather than in a prompt.
	// nil means "no run-level budget configured" (tests, --no-db).
	pool budgetPool
	// snapshots is the Run-scoped attack-surface state (T6-02-C2d). nil is allowed (tests,
	// --no-db): the planner/worker then get no attack-surface block.
	snapshots *attack.Registry
	// candidates is the Run-scoped candidate-probe-target ledger.
	candidates *attack.CandidateLedger
	// maxToolCalls is the run's total tool-call budget, shared by the WORKER tasks.
	// The MainAgent and Planner have no tool visibility today, so their turns are not
	// part of the ledger. The final conclusion task keeps a reservation out of the
	// workers' share (see finalTaskToolReserve).
	maxToolCalls int
	// overviewFP dedupes the graph_overview block injected into the planner's status:
	// runID -> fingerprint of the last posture. When the posture is unchanged between
	// planning rounds, the block is not repeated (T7-04 §三: avoid re-reading with no
	// state change). Guarded by overviewMu.
	overviewMu sync.Mutex
	overviewFP map[string]string
	// collabOptimized gates the T7-08 collaboration-efficiency signals (A/B switch). When
	// false, the planner/worker get NO existing-task/coverage/probed-url/evidence hints.
	collabOptimized bool
	// toolExec lets the lifecycle call a tool OUTSIDE a worker turn (T9: prove_goal is a
	// Planner action). It is the same Gateway the workers use, so the call is validated,
	// authorized and audited like any other — the goal proof is not a privileged side
	// channel. nil means "no executor wired" (tests), and proveGoal reports that clearly.
	toolExec tools.Executor
	// intentProvider is the model that parses the operator's natural language into the
	// structured intent (T9). It is the SAME provider the roles use, but called directly:
	// intent parsing is a platform step, not a role turn, so it does not appear as a
	// MainAgent message.
	intentProvider llm.Provider
	// intentTimeout bounds one intent-parsing call.
	intentTimeout time.Duration
}

// Reasons a worker can end early, reported back to the planner.
const (
	// reasonRunBudget: the run's total budget could not fund the worker.
	reasonRunBudget = "run_budget_exhausted"
	// reasonWorkerTimeout: the worker's own wall clock ran out.
	reasonWorkerTimeout = "worker_timeout"
	// reasonWorkerAllowance: the worker used up its own allowance (requests or cost).
	reasonWorkerAllowance = "worker_allowance_exhausted"
	// reasonWorkerToolCalls: the worker used up its tool-call allowance.
	reasonWorkerToolCalls = "worker_tool_calls_exhausted"
	// reasonWorkerRounds: the worker used up its model turns.
	reasonWorkerRounds = "worker_rounds_exhausted"
)

// finalTaskToolReserve is the tool-call allowance held back for the final conclusion
// task.
//
// The planner emits its conclusion task last, and each task instance gets a fresh loop
// with its own tool counter, so before this reservation the earlier tasks consumed the
// whole run budget and the concluding task never executed: three live runs stored
// evidence and produced no finding, with the conclusion task left PENDING every time.
//
// The reservation is carved OUT of the run budget, never added to it, and only the
// final task may draw on it.
const finalTaskToolReserve = 3

// recordTaskKeys are tasks that PERSIST an artifact the run already produced. Each is a
// distinct work item, so a plan with record-evidence AND record-finding reserves for BOTH.
// Missing record-evidence here was the live failure: it was starved while record-finding
// was protected.
var recordTaskKeys = map[string]bool{
	"record-evidence":    true,
	"record-observation": true,
	"record-findings":    true,
	"record-finding":     true,
}

// conclusionTaskKeys are alternative names for the ONE closing summary. Only the LAST one
// in the plan keeps the conclusion reserve: a planner may emit an incidental "report"
// before the real "record-findings", and the incidental one must not claim the reserve (F3).
var conclusionTaskKeys = map[string]bool{
	"conclude":        true,
	"conclusion":      true,
	"summarise":       true,
	"report":          true,
	"report-findings": true,
	"final-report":    true,
}

// isFinalTask reports whether task i is the run's concluding task.
//
// A named conclusion wins over position; if the plan names none, the last task is
// treated as the conclusion, which is what the planner normally produces.
func isFinalTask(tasks []plannedTask, i int) bool {
	if len(tasks) == 0 || i < 0 || i >= len(tasks) {
		return false
	}
	key := strings.ToLower(strings.TrimSpace(tasks[i].Key))

	// A record task is ALWAYS a finalization task: it persists an artifact and needs its
	// own reserve. A plan may have several (record-evidence + record-finding).
	if recordTaskKeys[key] {
		return true
	}

	// If the plan has any RECORD task, the record tasks are the real finalization
	// tasks; a bare "report"/"conclude" alongside them is bookkeeping and keeps no
	// reserve. This is what stops an incidental "report" before "record-findings" from
	// claiming the reserve (F3).
	hasRecord := false
	for _, t := range tasks {
		if recordTaskKeys[strings.ToLower(strings.TrimSpace(t.Key))] {
			hasRecord = true
			break
		}
	}
	if hasRecord {
		return false
	}

	// No record task: a conclusion task is finalization only if it is the LAST conclusion
	// task in the plan (an incidental "report" before the real conclusion must not claim
	// the reserve).
	lastConclusion := -1
	for idx, t := range tasks {
		if conclusionTaskKeys[strings.ToLower(strings.TrimSpace(t.Key))] {
			lastConclusion = idx
		}
	}
	if lastConclusion >= 0 {
		return i == lastConclusion
	}
	// No named finalization task at all: the last task is the conclusion by position.
	return i == len(tasks)-1
}

// availableToolsBlock renders the registered tool ids and their argument schemas for
// the Planner prompt.
//
// It reads the executor's descriptors, so it can only ever describe tools that exist:
// a plan that names something else is visibly off-list rather than plausible.
func (l *lifecycle) availableToolsBlock() string {
	if l.roles == nil {
		return ""
	}
	return toolsBlockFrom(l.roles.Descriptors())
}

// toolsBlockFrom renders the tool list for a descriptor set, or "" when empty.
func toolsBlockFrom(descs []tools.ToolDescriptor) string {
	if len(descs) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("\n\n# Tools that exist (workers can call ONLY these)\n")
	for _, d := range descs {
		if !d.Enabled {
			continue
		}
		fmt.Fprintf(&sb, "- %s: %s\n  args: %s\n", d.ID, oneLine(d.Description, 220), string(d.InputSchema))
	}
	sb.WriteString("A task's \"tool\" value MUST be one of the ids above. Do not invent tool names or argument names.\n")
	return sb.String()
}

// oneLine collapses whitespace and bounds a description for a prompt.
func oneLine(s string, limit int) string {
	out := strings.Join(strings.Fields(s), " ")
	if len(out) <= limit {
		return out
	}
	cut := limit
	for cut > 0 && out[cut]&0xC0 == 0x80 {
		cut--
	}
	return out[:cut] + "…"
}

// allowanceProvider charges a worker's own LLM allowance before each model call.
//
// The Run pool is checked separately (runProvider), so a call is refused when EITHER
// the worker is out of allowance OR the run is out of money.
type allowanceProvider struct {
	inner     llm.Provider
	allowance *runbudget.Allowance
	// cost computes the USD estimate of one reply. nil means "not priced here", which
	// is correct for providers that have no pricing (fake).
	cost func(llm.Usage) float64
}

// Name implements llm.Provider.
func (p *allowanceProvider) Name() string { return p.inner.Name() }

// Chat implements llm.Provider.
func (p *allowanceProvider) Chat(ctx context.Context, req llm.Request) (llm.Reply, error) {
	// ChargeLLM checks BOTH the request count and the accumulated cost BEFORE the call,
	// so an exhausted allowance stops the network call rather than merely recording it.
	// The cost of THIS call is added afterwards (AddCost), because the price is unknown
	// until the reply arrives; the check above covers the next one.
	if err := p.allowance.ChargeLLM(0); err != nil {
		return llm.Reply{}, err
	}
	// Tell the run provider that this call spends the Worker's own reservation.
	reply, err := p.inner.Chat(withWorkerCall(ctx), req)
	if err != nil {
		return llm.Reply{}, err
	}
	// The actual cost is added on top of the request already counted. The Run pool is
	// charged by runProvider, which wraps the outer provider, so this is the worker's
	// own ledger only.
	if p.cost != nil {
		workerCost := p.cost(reply.Usage)
		p.allowance.AddCost(workerCost)
	}
	return reply, nil
}

// runRoleWithBudgets runs a party with an instance-scoped provider wrapper.
//
// extra, when non-nil, is an additional observer composed alongside the journal observer
// so a caller can watch this role instance's tool outcomes (used by the worker to judge
// task success on what the tools actually did). It cannot alter dispatch or authorization.
func (l *lifecycle) runRoleWithBudgets(ctx context.Context, runID string, party agent.Party, goal, contextRole, taskKey string, toolBudget int, wrap func(llm.Provider) llm.Provider, extra agent.Observer) (agent.AgentOutput, error) {
	if l.roleObserver != nil {
		l.roleObserver.SetRole(string(party), taskKey)
	}
	ctx = l.withActorFor(ctx, party)
	return l.roles.RunWithBudgetsObserved(ctx, runID, party, goal, l.context(ctx, runID, contextRole), toolBudget, wrap, extra)
}

// runRoleWithToolBudget runs a party with this instance's tool-call cap.
func (l *lifecycle) runRoleWithToolBudget(ctx context.Context, runID string, party agent.Party, goal, contextRole, taskKey string, toolBudget int) (agent.AgentOutput, error) {
	if l.roleObserver != nil {
		l.roleObserver.SetRole(string(party), taskKey)
	}
	ctx = l.withActorFor(ctx, party)
	return l.roles.RunWithToolBudget(ctx, runID, party, goal, l.context(ctx, runID, contextRole), toolBudget)
}

// runRole runs one party and labels the journal for the turn in flight.
func (l *lifecycle) runRole(ctx context.Context, runID string, party agent.Party, goal, contextRole, taskKey string) (agent.AgentOutput, error) {
	if l.roleObserver != nil {
		l.roleObserver.SetRole(string(party), taskKey)
	}
	ctx = l.withActorFor(ctx, party)
	return l.roles.Run(ctx, runID, party, goal, l.context(ctx, runID, contextRole))
}

// taskOutcome is the result of one Worker task.
type taskOutcome struct {
	Key       string
	Goal      string
	Status    string
	ToolCalls int
	FinalText string
	Err       error
	// StoppedBy names the limit that ended this worker early, if any, so the planner
	// and the cockpit can tell "ran out of time" from "ran out of tool calls".
	StoppedBy string
	// Budget is the worker's allocation and consumption, for the API and the report.
	Budget runbudget.Result
	// EvidenceIDs and FindingIDs are what this worker actually produced, taken from the
	// rows it wrote. They are the authority for the report; the worker's prose is not.
	EvidenceIDs []string
	FindingIDs  []string
	// suggestedTools is what the plan SUGGESTED this worker might use, kept so a stopped
	// worker can report which tools it never touched. It is advice, not a checklist: the
	// platform does not require these to have been called (T6-03 Phase 3).
	suggestedTools []string
	// toolOutcomes records, per executed tool call, whether it actually succeeded. It is
	// derived from the worker's transcript (the loop's own record of each dispatch), so a
	// task's success can be judged on what the tools DID, not on the model's say-so.
	toolOutcomes []toolOutcome
	// FindingsWithoutEvidence is how many findings this task recorded that cite no
	// evidence row. A finding without evidence is an assertion, and the platform refuses
	// to accept it as work done (T6-03 Phase 3).
	FindingsWithoutEvidence int
	// probes and factsRecorded feed the "did it look AND write it down" criterion.
	probes        int
	factsRecorded int
}

// toolOutcome is the platform's record of one tool call the worker attempted.
type toolOutcome struct {
	ToolID   string
	CallID   string
	OK       bool
	Category string // "" on success; else timeout|denied|out_of_scope|handler_error|...
	Detail   string // bounded, redacted failure detail
	// Recoverable marks a failure the MODEL can fix by calling again differently
	// (T7-07-A6): a bad argument, an evidence/candidate id that does not exist, an id
	// collision. Such a failure is fed back to the worker (which may retry/adjust) and
	// does NOT by itself fail the task. Non-recoverable failures (timeout, cancel,
	// scope/deny, handler fault) still count against the task.
	Recoverable bool
}

// toolFailureKinds classifies a failed tool call for the task status decision.
const (
	toolFailTimeout      = "timeout"
	toolFailOutOfScope   = "out_of_scope"
	toolFailDenied       = "denied"
	toolFailHandlerError = "handler_error"
	toolFailCancelled    = "cancelled"
)

// plannerDispatchNudge is injected into the Planner's loop once it has made this many tool
// calls WITHOUT dispatching anything.
//
// Why a nudge and not a cap: the owner's rule is that the Planner must not be capped — it
// plans in rounds, and a cap turns a genuinely hard reconnaissance into a truncated one.
// What went wrong on run-28dd1da07cfadb31 was not too many tools, it was the Planner doing
// the WORKER's job: it wrote fifty-payload loops against a filter instead of dispatching.
//
// So this does not stop it. It tells it, in its own context, that the looking is done and
// the next move is a worker. The tool budget stays unlimited; only the PURPOSE is corrected.
const plannerDispatchNudge = 6

// toolOutcomeCollector is an agent.Observer that records one toolOutcome per dispatch.
// It is read after the worker returns; it never influences execution.
type toolOutcomeCollector struct {
	mu   sync.Mutex
	recs []toolOutcome
	// factsRecorded counts successful record_fact dispatches.
	//
	// It is tracked because a worker that probed and recorded NOTHING has thrown away the
	// only thing the next round can build on. Measured on run-0a92eb9da4032782: the worker
	// tried seven glob variants, learned "length 15-17 returns an empty body", and wrote
	// none of it down — so the planner could not refine the payload and the run timed out.
	factsRecorded int
	// probes counts tool calls that actually reached the target (a probe or a shell call).
	probes int
	// recordState drives the in-turn "record what you learned" reminder.
	recordState *workerRecordState
}

// OnModelTurn implements agent.Observer (no-op).
func (c *toolOutcomeCollector) OnModelTurn(context.Context, int) {}

// OnFinish implements agent.Observer (no-op).
func (c *toolOutcomeCollector) OnFinish(context.Context, agent.AgentOutput) {}

// OnToolCall implements agent.Observer: record the dispatch outcome.
func (c *toolOutcomeCollector) OnToolCall(_ context.Context, rec agent.ToolRecord) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := toolOutcome{ToolID: rec.ToolID, CallID: rec.CallID}
	if rec.Err == nil {
		out.OK = true
	} else {
		out.Category, out.Detail = classifyToolFailure(rec.Err)
		out.Recoverable = isRecoverableToolError(rec.Err)
	}
	c.recs = append(c.recs, out)
	if rec.Err == nil {
		switch rec.ToolID {
		case recordFactToolID:
			c.factsRecorded++
		}
	}
	switch rec.ToolID {
	case "Bash", "http_probe", "endpoint_discover", "dns_lookup", "tls_inspect":
		c.probes++
	}
	if c.recordState != nil {
		c.recordState.OnToolCall(context.Background(), rec)
	}
}

// outcomes returns a copy of the recorded outcomes.
func (c *toolOutcomeCollector) outcomes() []toolOutcome {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]toolOutcome(nil), c.recs...)
}

// classifyToolFailure maps a tool error to a stable failure kind plus a bounded, redacted
// detail string. The detail is redacted with the same producer used for the journal, so a
// failure reason can be shown without leaking credentials or target-side text.
func classifyToolFailure(err error) (kind, detail string) {
	msg := err.Error()
	switch {
	case errors.Is(err, tools.ErrTimeout):
		kind = toolFailTimeout
	case errors.Is(err, tools.ErrHandler):
		kind = toolFailHandlerError
	case errors.Is(err, tools.ErrDenied):
		// OUT_OF_SCOPE is reported by the Guard as ErrDenied with a scope reason; keep it
		// distinct from a plain policy denial so the operator can tell "wrong target" from
		// "not permitted".
		if strings.Contains(msg, "not authorized") || strings.Contains(msg, "authorized origin") ||
			strings.Contains(msg, "out of scope") || strings.Contains(msg, "outside the deployment scope") {
			kind = toolFailOutOfScope
		} else {
			kind = toolFailDenied
		}
	case errors.Is(err, tools.ErrArgsInvalid):
		kind = toolFailDenied
	case errors.Is(err, context.Canceled):
		kind = toolFailCancelled
	default:
		kind = toolFailHandlerError
	}
	detail = bound(redact.ToolArgs(msg), 300)
	return kind, detail
}

// isRecoverableToolError reports whether a tool failure is one the MODEL can recover
// from by calling again differently (T7-07-A6). These are input-shaped errors raised by
// a tool handler: a missing/invalid argument, an evidence or candidate id that does not
// exist, or an id collision. They are fed back to the worker and do NOT fail the task.
//
// Non-recoverable (timeout, cancel, deny, scope, handler fault/panic, provider) are NOT
// listed here and still count against the task.
func isRecoverableToolError(err error) bool {
	if err == nil {
		return false
	}
	// A scope / timeout / cancellation is never "recover by retrying".
	if errors.Is(err, tools.ErrTimeout) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, tools.ErrDenied) {
		// A GUARD denial for a MISSING ARGUMENT ("target missing from arguments") is an
		// input error the model can fix by supplying url+host — recoverable. A real
		// policy/scope denial is not.
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "target missing") || strings.Contains(msg, "missing from arguments") {
			return true
		}
		return false
	}
	// Only handler-shaped errors are candidates; a schema rejection is also recoverable
	// (the model can fix the arguments), but a panic-derived handler fault is not.
	if !errors.Is(err, tools.ErrHandler) && !errors.Is(err, tools.ErrArgsInvalid) {
		return false
	}
	msg := strings.ToLower(err.Error())
	// Input-shaped, model-fixable failures raised by our domain tools.
	for _, marker := range []string{
		"does not exist",        // evidence / candidate / finding id not found
		"already exists",        // finding id collision
		"not valid identifier",  // bad id format
		"is not valid json",     // malformed json argument
		"is required",           // missing argument
		"not found",             // generic lookup miss
		"at least one evidence", // report_finding needs an evidence id
		"is not the run's project",
		"no run in context",
		"rejected", // candidate_disposition rejection (recoverable: pick another)
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

// requiredToolFailures returns the tool calls that FAILED and that the platform counts as
// required, paired by CALL ID rather than aggregated by tool name.
//
// T6-03 P1-2/P1-3 replacement for requiredToolFailure. Three defects are closed here:
//
//  1. Pairing by call id. The old code grouped outcomes by tool id and passed if ANY
//     attempt succeeded, so "http_probe succeeded, then http_probe timed out" was a PASS.
//     Every failed dispatch is now its own fact.
//  2. The Planner model no longer decides what counts. `"required": false` is gone from the
//     contract; the platform treats every executed tool call as load-bearing, because a
//     call the Worker chose to make is a call whose result it acted on.
//  3. Authorization and budget refusals are classified by TYPED ERROR, never by matching
//     message text, so a database outage cannot be recorded as a scope rejection.
//
// A call that was never MADE is not a failure: choosing not to call a tool is a strategy
// decision, and the candidate/evidence criteria in internal/acceptance are what hold the
// task to account for unfinished work.
func requiredToolFailures(outcomes []toolOutcome) []string {
	var failures []string
	for _, o := range outcomes {
		if o.OK {
			continue
		}
		// T7-07-A6: a recoverable failure (bad arg / missing id / id collision) is
		// reported to the worker, not counted as a task-blocking failure.
		if o.Recoverable {
			continue
		}
		kind := o.Category
		if kind == "" {
			kind = toolFailHandlerError
		}
		key := o.ToolID
		if o.CallID != "" && o.CallID != o.ToolID {
			// Call-id pairing: two calls to the same tool appear as two distinct rows.
			key = o.ToolID + "@" + o.CallID
		}
		failures = append(failures, key+"="+kind)
	}
	return failures
}

// validateTasks checks the task contracts themselves, independent of how they were decoded.
//
// It is the ONE place plan rules live, called both by ParsePlan (first plan) and by
// ParseDecision (re-plans). Extracting it removed a JSON round-trip that lost the legacy
// `goal` field (T6-03 Phase 3).
func validateTasks(tasks []plannedTask) error {
	seen := make(map[string]struct{}, len(tasks))
	for i := range tasks {
		t := &tasks[i]
		if !taskKeyPattern.MatchString(t.Key) {
			return fmt.Errorf("%w: task %d has an invalid key %q", ErrPlanInvalid, i, t.Key)
		}
		if _, dup := seen[t.Key]; dup {
			return fmt.Errorf("%w: duplicate task key %q", ErrPlanInvalid, t.Key)
		}
		seen[t.Key] = struct{}{}
		// T9: a task is defined by its OBJECTIVE, full stop. The legacy `goal` field and the
		// pre-T6-03 tools[] are gone: the Planner answers with a decision object now, so
		// there is no old plan shape left to migrate.
		if strings.TrimSpace(t.Objective) == "" {
			return fmt.Errorf("%w: task %q has no objective", ErrPlanInvalid, t.Key)
		}
		// Tool ids in hints are validated, but a hint carries NO arguments.
		for _, id := range t.SuggestedTools() {
			if !taskKeyPattern.MatchString(id) {
				return fmt.Errorf("%w: task %q has an invalid tool id %q", ErrPlanInvalid, t.Key, id)
			}
		}
	}
	return nil
}

// runResult is what the lifecycle hands back to the caller for persistence.
type runResult struct {
	Reason    agent.TerminationReason
	FinalText string
	Rounds    int
	ToolCalls int
	Plan      plan
	Tasks     []taskOutcome
	Err       error
	// Intent is the confirmed structured intent the planner worked from.
	Intent intentSpec
	// Assessments are the planner's periodic reads of progress, newest last.
	Assessments []string
	// DoneReason explains a planner "done" decision.
	DoneReason string
	// PlannerRounds is how many scheduling rounds the loop took.
	PlannerRounds int
	// AwaitingOperator reports that the run stopped to ask the operator a question
	// instead of planning on a guess.
	AwaitingOperator bool
	// AllGoalsMet reports that every required goal was VERIFIED. It is the ONLY condition
	// that lets a run finish as COMPLETED (T9): the rows decide, not the model's prose.
	AllGoalsMet bool
}

// Execute drives one objective through MainAgent → Planner → Worker → MainAgent.
//
// It is the production path for both `run` and `serve`; there is no second copy.
func (l *lifecycle) Execute(ctx context.Context, runID, goal string) runResult {
	// The run's network budget entry is dropped when the run ends: the registry is
	// process-wide and the cockpit creates a run per request, so retaining every
	// budget would grow without bound. The defer runs on every return path.
	defer l.budget.Release(runID)

	var res runResult

	// --- 1. Intent parsing: natural language -> structured contract ------------
	//
	// T9: the model reads the operator's sentence; the PLATFORM validates the result.
	// The old path had the MainAgent emit JSON itself, and the target was derived by a
	// regex before that — which silently produced "no target" for
	// "测试http://h:PORT并且拿到flag" (the URL swallowed the Chinese), so the run was
	// created with no boundary and the operator's own target was then "rejected".
	//
	// Parsing is a platform step, not a role turn: it does not appear as a MainAgent
	// message, and the MainAgent's job is now to RELAY the structured result.
	spec, specErr := l.parseIntentWithLLM(ctx, runID, goal)
	if specErr != nil {
		res.Reason = agent.ReasonInvalidResponse
		res.Err = specErr
		res.FinalText = "无法理解任务目标：" + specErr.Error()
		l.saveMessage(ctx, runID, "system", res.FinalText)
		return res
	}

	// The scope decision, made in Go: a target the model named that the operator did not
	// authorize is dropped and recorded. This is the "parsing cannot widen scope" rule.
	if l.authorized != nil {
		spec = spec.filterTargets(l.authorized)
	}
	res.Intent = spec

	// T9: NO AUTHORIZED TARGET = NO RUN.
	//
	// The run row is already created by the API before the lifecycle starts, so this cannot
	// refuse creation — but it CAN refuse to dispatch. Previously the run continued with an
	// empty scope: the planner produced an empty_scope NOTE and then dispatched a worker
	// anyway, the worker's every network call was OUT_OF_SCOPE, and the operator saw
	// "worker stopped after a few seconds" with no explanation. Stopping here makes the
	// cause the visible outcome.
	if len(spec.Targets) == 0 && len(spec.RejectedTargets) > 0 {
		res.Reason = agent.ReasonScopeRejected
		res.Err = fmt.Errorf("目标 %s 不在服务端授权范围内", strings.Join(spec.RejectedTargets, "、"))
		res.FinalText = "目标不在授权范围内，未发起任何网络请求：" + strings.Join(spec.RejectedTargets, "、")
		l.appendEvent(ctx, runID, engine.KindPlannerDecision, map[string]any{
			"round": 0, "action": "scope_rejected",
			"reason": res.FinalText,
		})
		l.saveMessage(ctx, runID, "system", res.FinalText)
		return res
	}
	if len(spec.Targets) == 0 {
		res.Reason = agent.ReasonScopeRejected
		res.Err = fmt.Errorf("未识别到授权目标")
		res.FinalText = "未能从任务描述中识别出目标地址。请在「目标地址」字段显式填写，例如 http://host:port"
		l.appendEvent(ctx, runID, engine.KindPlannerDecision, map[string]any{
			"round": 0, "action": "no_target", "reason": res.FinalText,
		})
		l.saveMessage(ctx, runID, "system", res.FinalText)
		return res
	}
	l.appendEvent(ctx, runID, engine.KindIntentConfirmed, map[string]any{
		"goals": spec.Goals, "constraints": spec.Constraints,
		"success_criteria": spec.SuccessCriteria, "targets": spec.Targets,
		"rejected_targets": spec.RejectedTargets, "unknowns": spec.Unknowns,
		"parsed_by": "llm",
	})

	// The MainAgent relays what was understood. It is the operator's interface, not the
	// parser: it may rephrase for clarity, but it cannot add a target or a goal.
	intentPrompt := goal +
		"\n\nThe platform has already parsed this task into the structured contract below. " +
		"Do NOT re-parse it and do NOT invent targets.\n" +
		string(spec.intentSpecJSON()) +
		"\n\nWrite a short message to the operator in Simplified Chinese stating: what you " +
		"understood the goal to be, which target address is authorized, and anything still " +
		"unclear. Keep it under 120 characters."

	mainOut, err := l.runRole(ctx, runID, agent.PartyMainAgent, intentPrompt, "main", "")
	res.Rounds += mainOut.Rounds
	res.ToolCalls += mainOut.ToolCalls
	if err != nil {
		res.Reason, res.Err = mainOut.Reason, err
		return res
	}
	if mainOut.Reason != agent.ReasonCompleted {
		// A run the operator-facing agent could not finish is not a plan.
		res.Reason, res.Err = mainOut.Reason, mainOut.Err
		res.FinalText = mainOut.FinalText
		return res
	}

	// The MainAgent's step for the trace: what it understood and what it is handing over.
	// Every field is the parsed spec, not a retelling of it.
	l.appendStep(ctx, runID, stepAgent{
		Agent:     "main",
		Phase:     "turn",
		Objective: goal,
		Decision: "意图已确认：目标 " + countStr(len(spec.Goals)) +
			" 条，约束 " + countStr(len(spec.Constraints)) +
			" 条，验收标准 " + countStr(len(spec.SuccessCriteria)) +
			" 条，命名目标 " + countStr(len(spec.Targets)) +
			" 条" + rejectedNote(len(spec.RejectedTargets)),
		Hypothesis: firstOf(spec.Goals),
		NextAction: []string{"planner.plan"},
		Summary:    unknownsSummary(spec.Unknowns),
	})

	// An intent with unresolved unknowns is NOT planned: the operator is asked first.
	if !spec.complete() {
		// AwaitingOperator is NOT completion. Recording it as completed made an empty run
		// (zero tools, zero tasks) indistinguishable in the database from a run that
		// finished its task; a benchmark reading that row scores it as a success.
		// It is not a failure either — nothing went wrong, the operator has not answered.
		res.Reason = agent.ReasonAwaitingOperator
		res.Err = nil
		res.FinalText = "需要确认：" + strings.Join(spec.questions(), "; ")
		res.AwaitingOperator = true
		l.saveMessage(ctx, runID, "main_agent", res.FinalText)
		return res
	}

	if err := l.saveMessage(ctx, runID, "main_agent", spec.renderForOperator()); err != nil {
		res.Reason, res.Err = agent.ReasonProviderError, err
		return res
	}

	// --- 1b. Register the scope and the goals AS ROWS -------------------------
	//
	// The workflow's round 0 is not prose: it REGISTERS the authorized asset and the final
	// goal, and those rows are what later rounds read and what prove_goal verifies. Doing
	// this through the tools (rather than trusting the parsed JSON) means the same
	// validation, audit and Guard path applies, and the run can never claim a goal that was
	// never written down.
	if l.toolExec != nil {
		l.registerScopeAndGoals(ctx, runID, spec)
	}

	// --- 2. Planner: the FIRST planning turn -----------------------------------
	//
	// T9: the first turn uses the SAME decision protocol as every later round. It used to
	// use the old one-shot plan format ({"intent":..,"tasks":[..]}) while the re-assessment
	// loop used the new action protocol ({"action":"add_intent|prove_goal|done"}). The
	// Planner therefore received two contradictory contracts, and on a real run it spent
	// its turns doing reconnaissance and then answered in neither shape — the platform saw
	// an empty body and failed the run with invalid_response ("planner output is not a
	// valid plan: EOF"). One contract, both turns.
	// The MainAgent's relay is part of the handoff, not decoration: it is the operator's
	// interface, and whatever it says about the task reaches the Planner as an instruction.
	// T9 keeps the MainAgent's SDK empty (it is a conversation surface), but it still
	// DISPATCHES to the Planner — that is the one action the role has.
	firstGoal := goal + "\n\n" + spec.render()
	if relay := strings.TrimSpace(mainOut.FinalText); relay != "" {
		firstGoal += "\n\n# MainAgent 转述（供规划参考）\n" + bound(relay, 800)
	}
	firstGoal += l.availableToolsBlock()
	// HARD CAP on the planner's reconnaissance. The prompt asks for "a handful" of commands
	// and the model still ran nine, so guidance alone is not enough: without a cap the
	// planner spends the run's budget on probing and then answers with nothing because its
	// turn is full of tool output. The cap is deliberately small — reconnaissance is a
	// glance, not an assessment.
	// The dispatch counter is per TURN: reset it, then let the Planner's loop accumulate.
	pc := plannerCounter(runID)
	pc.Reset()
	defer releasePlannerCounter(runID)
	firstOut, err := l.runRoleWithBudgets(ctx, runID, agent.PartyPlanner, firstGoal, "planner", "", -1, nil, pc)
	res.Rounds += firstOut.Rounds
	res.ToolCalls += firstOut.ToolCalls
	if err != nil {
		res.Reason, res.Err = firstOut.Reason, err
		return res
	}
	if firstOut.Reason != agent.ReasonCompleted {
		res.Reason, res.Err = firstOut.Reason, firstOut.Err
		res.FinalText = firstOut.FinalText
		return res
	}
	firstDecision, derr := ParseDecision(firstOut.FinalText)
	// ONE RETRY ON AN EMPTY REPLY.
	//
	// An empty answer after reconnaissance is a formatting failure, not a decision: the
	// planner has the facts and stops without writing the JSON object. Measured twice —
	// run-23c8b47db368d407 and run-1819a176f551d1a0, where the planner had already written
	// "参数取自 $_POST，必须放在请求体里，GET 查询串无效" to a fact and then answered with
	// nothing. Ending the run there throws away correct analysis.
	//
	// Bounded to one attempt: a second empty reply means the model genuinely has nothing to
	// add, which stays PARTIAL.
	if derr != nil && strings.TrimSpace(firstOut.FinalText) == "" {
		retryOut, retryErr := l.runRole(ctx, runID, agent.PartyPlanner,
			firstGoal+"\n\n你的上一条回复是空的。现在必须只输出那个 JSON 决策对象"+
				"（action/intents/prove/reason 之一），不要输出任何其它内容。", "planner", "")
		res.Rounds += retryOut.Rounds
		res.ToolCalls += retryOut.ToolCalls
		if retryErr == nil {
			if d, derr2 := ParseDecision(retryOut.FinalText); derr2 == nil {
				firstOut, firstDecision, derr = retryOut, d, nil
			} else {
				firstOut = retryOut
			}
		}
	}
	if derr != nil {
		// An EMPTY reply is not the same failure as a malformed one.
		//
		// After a long reconnaissance the planner sometimes answers with nothing: the tool
		// outputs fill the turn and the model stops instead of concluding. Treating that as
		// invalid_response ends the run with no work done and no explanation the operator can
		// act on. It is reported as a stop with the reconnaissance preserved, so the operator
		// sees what was learned and why nothing was dispatched.
		if strings.TrimSpace(firstOut.FinalText) == "" {
			res.Reason = agent.ReasonPartial
			res.DoneReason = "规划器完成侦察后未给出动作（空回复），调度停止"
			res.FinalText = l.summarise(res) + l.terminationReport(res)
			l.appendEvent(ctx, runID, engine.KindPlannerDecision, map[string]any{
				"round": 0, "action": "empty_reply", "reason": res.DoneReason,
			})
			l.saveMessage(ctx, runID, "system", res.DoneReason)
			return res
		}
		res.Reason = agent.ReasonInvalidResponse
		res.Err = derr
		res.FinalText = firstOut.FinalText
		l.saveMessage(ctx, runID, "system",
			"规划器首次输出无法解析："+bound(derr.Error(), 300))
		return res
	}

	// Convert the first decision into the plan the rest of the lifecycle expects.
	// "add_intent" is the only action that produces work; "done"/"prove_goal" on the first
	// turn means the planner believes nothing needs doing (or the goal is already met),
	// which is recorded rather than silently turned into an empty plan.
	p := plan{Intent: spec.firstGoalText()}
	switch firstDecision.Action {
	case actionAddIntent:
		// One task per intent. The Planner dispatches several independent directions at
		// once; executePlan runs them CONCURRENTLY, which is what removes the serial wait
		// that dominated a real run (12m34s, 38 sequential worker rounds).
		for _, in := range firstDecision.Intents {
			p.Tasks = append(p.Tasks, plannedTask{
				Key:                fmt.Sprintf("%s-r0", intentKeyFromSummary(in.Summary)),
				Objective:          in.Summary,
				Priority:           in.Priority,
				AcceptanceCriteria: in.Verifications,
			})
		}
	case actionProveGoal:
		// A goal claimed met before any work: verify it through the tool, which will refuse
		// without a real citation. Then stop — there is nothing to dispatch.
		outcome, perr := l.proveGoal(ctx, runID, firstDecision.Prove)
		if perr == nil && outcome.TaskComplete {
			res.AllGoalsMet = true
			l.stopWorkersOnGoalMet(ctx, runID)
			res.Reason = agent.ReasonCompleted
			res.DoneReason = "规划器在首轮即验证目标达成"
			res.FinalText = l.summarise(res) + l.terminationReport(res)
			return res
		}
		res.Reason = agent.ReasonPartial
		res.DoneReason = "规划器在首轮要求验证目标，但证据不足"
		res.FinalText = l.summarise(res) + l.terminationReport(res)
		return res
	case actionDone:
		// "done" stops the loop; it does NOT by itself decide the verdict. The ROWS decide:
		// if every required goal is already VERIFIED, the run is COMPLETED — the planner
		// proved the goal and then said "nothing more to do", which is success. Reporting
		// that as PARTIAL was a real defect: run-df02f3aa4dbf6fb0 had both goals VERIFIED
		// and was still reported as unfinished, so the operator could not tell a proven
		// result from an empty one.
		verified, verr := l.allRequiredGoalsVerified(ctx, runID)
		if verr == nil && verified {
			res.AllGoalsMet = true
			l.stopWorkersOnGoalMet(ctx, runID)
			res.Reason = agent.ReasonCompleted
			res.DoneReason = firstDecision.Reason
			if res.DoneReason == "" {
				res.DoneReason = "所有目标已验证达成"
			}
			res.FinalText = l.summarise(res) + l.terminationReport(res)
			l.appendEvent(ctx, runID, engine.KindPlannerDecision, map[string]any{
				"round": 0, "action": "done", "reason": res.DoneReason, "all_goals_met": true,
			})
			return res
		}
		res.Reason = agent.ReasonPartial
		res.DoneReason = firstDecision.Reason
		if res.DoneReason == "" {
			res.DoneReason = "规划器首轮判定无需执行"
		}
		res.FinalText = l.summarise(res) + l.terminationReport(res)
		l.appendEvent(ctx, runID, engine.KindPlannerDecision, map[string]any{
			"round": 0, "action": "done", "reason": res.DoneReason,
		})
		return res
	}
	res.Plan = p
	// The FIRST planning turn is a reasoning step too: without it the cockpit's planner lane
	// began at round 1, hiding the decision that set the whole direction.
	l.appendStep(ctx, runID, stepAgent{
		Agent:      "planner",
		Phase:      "start",
		Round:      0,
		Objective:  p.Intent,
		Hypothesis: firstDecision.Assessment,
		Decision:   plannerDecisionLine(firstDecision),
		NextAction: plannerNextActions(firstDecision),
	})

	// --- 3. Persist the plan as Intent + Task ---------------------------------
	intentID, err := l.persistPlan(ctx, runID, p)
	if err != nil {
		res.Reason, res.Err = agent.ReasonInvalidResponse, err
		return res
	}
	if err := l.saveMessage(ctx, runID, "system",
		fmt.Sprintf("已规划 %d 个任务：%s", len(p.Tasks), strings.Join(taskKeys(p), ", "))); err != nil {
		res.Reason, res.Err = agent.ReasonProviderError, err
		return res
	}

	// --- 4. Planner-driven scheduling loop -------------------------------------
	//
	// The planner is no longer a one-shot call. Each round: execute the current tasks,
	// hand their reports back to the planner, and let it decide whether the goal is met,
	// whether more tasks are needed, or whether to keep going. The loop is bounded by
	// maxPlannerRounds AND by the run's LLM budget, so "check periodically" cannot
	// become "spend the budget on status meetings".
	res.Tasks = l.executePlan(ctx, runID, intentID, p, 0)
	for _, out := range res.Tasks {
		res.ToolCalls += out.ToolCalls
	}

	rounds := 1
	// stalledRounds counts consecutive planner rounds that added neither an intent nor a
	// fact. It is the convergence test, not a budget: see noProgressLimit.
	stalledRounds := 0
	plannerStopped := false
	usedKeys := make(map[string]bool, len(p.Tasks))
	for _, t := range p.Tasks {
		usedKeys[t.Key] = true
	}

	for rounds < maxPlannerRounds {
		if stopScheduling(ctx) {
			// Pause/cancel reach the scheduler too, not only the workers.
			res.Reason, res.Err = schedulingStopReason(ctx), ctx.Err()
			res.FinalText = l.summarise(res) + l.terminationReport(res)
			res.PlannerRounds = rounds
			return res
		}

		reports := l.collectReports(ctx, runID, res.Tasks)
		l.journalReports(ctx, runID, reports)

		d, derr := l.assess(ctx, runID, res.Intent, rounds, reports, &res)
		// ONE RETRY ON AN EMPTY ASSESSMENT.
		//
		// The planner sometimes answers an assessment with nothing at all: it has the
		// reports, it knows the goal is provable, and it writes no JSON. Ending scheduling
		// there throws the run away — measured on run-03f360e2909a4fa8, where the worker had
		// already captured the flag and the run was reported PARTIAL with
		// "planner assessment failed: decision: not a valid decision object: EOF".
		//
		// Bounded to one attempt, same rule as the first turn: a second empty reply means
		// the planner genuinely has nothing to add.
		if derr != nil && isEmptyDecisionErr(derr) {
			retryD, retryErr := l.assess(ctx, runID, res.Intent, rounds, reports, &res)
			if retryErr == nil {
				d, derr = retryD, nil
			}
		}
		if derr != nil {
			// A planner that cannot produce a usable decision ends the SCHEDULING, not the
			// run: the work already done is real, and the operator still gets a report.
			// The reason is recorded, so the cockpit can tell "converged" from "the
			// planner stopped answering".
			l.warnf("run %s: planner assessment failed: %v\n", runID, derr)
			res.DoneReason = "规划器评估失败：" + bound(derr.Error(), 300)
			l.appendEvent(ctx, runID, engine.KindPlannerDecision, map[string]any{
				"round": rounds, "action": "stop", "reason": res.DoneReason,
			})
			break
		}
		res.Assessments = append(res.Assessments, d.Assessment)

		// JOURNAL THE PLANNER'S REASONING AS A STEP.
		//
		// The planner wrote decisions and assessments from the beginning, but never a
		// step.agent event — so the cockpit's per-agent reasoning view showed "planner: 0
		// steps" while the planner had in fact reasoned every round. The data existed as
		// planner.decision rows; what was missing was the step shape the view reads.
		//
		// Every field here is taken from the decision the planner actually produced, never
		// from a summary of it.
		l.appendStep(ctx, runID, stepAgent{
			Agent:      "planner",
			Phase:      "turn",
			Round:      rounds,
			Objective:  res.Plan.Intent,
			Hypothesis: d.Assessment,
			Decision:   plannerDecisionLine(d),
			NextAction: plannerNextActions(d),
		})

		// T9 progress tracking: a round that adds neither an intent nor a fact is a round
		// the planner spent without moving. Three in a row means it has run out of ideas,
		// and stopping is more honest (and cheaper) than looping.
		progressed := false

		switch d.Action {
		case actionDone:
			// "done" stops the loop; the ROWS decide the verdict (same rule as the first
			// turn). If every required goal is VERIFIED the run is COMPLETED, because the
			// planner proved it and then had nothing left to dispatch. Otherwise PARTIAL:
			// calling unproven work a success is the one thing the completion rule prevents.
			res.DoneReason = d.Reason
			rounds++
			plannerStopped = true
			if verified, verr := l.allRequiredGoalsVerified(ctx, runID); verr == nil && verified {
				res.AllGoalsMet = true
				l.stopWorkersOnGoalMet(ctx, runID)
			}

		case actionProveGoal:
			// The ONLY success path: cite a real node for a real goal. The tool decides the
			// verdict and reports whether every required goal is now verified.
			rounds++
			outcome, perr := l.proveGoal(ctx, runID, d.Prove)
			if perr != nil {
				l.warnf("run %s: prove_goal failed: %v\n", runID, perr)
				res.DoneReason = "目标验证失败：" + bound(perr.Error(), 300)
				l.appendEvent(ctx, runID, engine.KindPlannerDecision, map[string]any{
					"round": rounds, "action": "prove_goal_failed", "reason": res.DoneReason,
				})
				plannerStopped = true
				break
			}
			l.appendEvent(ctx, runID, engine.KindPlannerDecision, map[string]any{
				"round": rounds, "action": "prove_goal",
				"goal_id": d.Prove.GoalID, "verdict": outcome.Verdict,
				"task_complete": outcome.TaskComplete,
			})
			if outcome.TaskComplete {
				res.DoneReason = "所有目标已验证达成"
				res.AllGoalsMet = true
				l.stopWorkersOnGoalMet(ctx, runID)
				plannerStopped = true
				break
			}
			// A verified-but-not-final proof IS progress: it narrowed what is left.
			if outcome.Verdict == "verified" {
				progressed = true
			}

		case actionAddIntent:
			// The Planner's only way to create work: one task per dispatched direction, run
			// CONCURRENTLY by executePlan.
			rounds++
			batch := make([]plannedTask, 0, len(d.Intents))
			for _, in := range d.Intents {
				// The key carries the ROUND so a re-stated direction can be dispatched again.
				// The workflow legitimately repeats an area with a new approach ("probe with
				// http_probe", then "probe with Bash because http_probe errored"); a key
				// derived from the text alone would make the second one a silent no-op.
				batch = append(batch, plannedTask{
					Key:                fmt.Sprintf("%s-r%d", intentKeyFromSummary(in.Summary), rounds),
					Objective:          in.Summary,
					Priority:           in.Priority,
					AcceptanceCriteria: in.Verifications,
				})
			}
			added, aerr := l.addTasks(ctx, runID, intentID, batch, usedKeys)
			if aerr != nil {
				l.warnf("run %s: planner could not add intent: %v\n", runID, aerr)
				res.DoneReason = "规划器无法新增意图：" + bound(aerr.Error(), 300)
				plannerStopped = true
				break
			}
			if len(added) == 0 {
				// The planner repeated an intent key it already used. That is a dead end and
				// must be visible: "converged" and "went in a circle" must not look alike.
				res.DoneReason = "规划器只提出了已存在的意图（无新增）"
				l.appendEvent(ctx, runID, engine.KindPlannerDecision, map[string]any{
					"round": rounds, "action": "no_new_intent", "reason": res.DoneReason,
				})
				plannerStopped = true
				break
			}
			progressed = true
			p.Tasks = added
			more := l.executePlan(ctx, runID, intentID, plan{Intent: p.Intent, Tasks: added}, res.ToolCalls)
			res.Tasks = append(res.Tasks, more...)
			for _, out := range more {
				res.ToolCalls += out.ToolCalls
			}
			if factsAdded(more) {
				progressed = true
			}
		}

		if plannerStopped {
			break
		}
		if progressed {
			stalledRounds = 0
		} else {
			stalledRounds++
			if stalledRounds >= noProgressLimit {
				res.DoneReason = "连续 " + fmt.Sprint(stalledRounds) + " 轮无新增事实或意图，判定为未收敛"
				l.appendEvent(ctx, runID, engine.KindPlannerDecision, map[string]any{
					"round": rounds, "action": "no_progress", "reason": res.DoneReason,
				})
				break
			}
		}
		if plannerStopped {
			break
		}
		// Re-check AFTER a round that dispatched work. A cancel that arrived while the
		// workers ran must stop the NEXT planning decision, not go through it: otherwise
		// the operator's cancel still buys one more model call and one more round of
		// dispatch, which is precisely the "burned budget after cancel" symptom.
		if stopScheduling(ctx) {
			res.Reason, res.Err = schedulingStopReason(ctx), ctx.Err()
			res.FinalText = l.summarise(res) + l.terminationReport(res)
			res.PlannerRounds = rounds
			return res
		}
	}

	// A cancel that lands after the last planning decision must not be followed by the
	// MainAgent closing call or by a "no task completed" verdict: the operator stopped
	// the run, and the honest outcome is CANCELLED with whatever was already done.
	if stopScheduling(ctx) {
		res.Reason, res.Err = schedulingStopReason(ctx), ctx.Err()
		res.FinalText = l.summarise(res) + l.terminationReport(res)
		res.PlannerRounds = rounds
		return res
	}

	// A run whose plan could not be executed at all is not a success, even when the
	// MainAgent can describe it: the work was not done. The REASON is classified from
	// what actually failed, so a scope rejection is not mislabelled as a provider error.
	//
	// T9 exception: when the PLANNER itself decided to stop and said why (DoneReason set by
	// "done"), that is a deliberate verdict — "the target is unreachable, further work cannot
	// help". Reporting it as provider_error blames the model for a correct decision, and the
	// operator loses the reason. It is PARTIAL: no goal was proven, and nothing failed.
	if succeeded(res.Tasks) == 0 {
		// ORDER MATTERS: a TASK that failed for a classifiable reason wins over "the planner
		// chose to stop". A scope refusal must stay scope_rejected even when the planner then
		// said done — otherwise a genuine authorization refusal is reported as a neutral
		// "partial", and the operator cannot tell a blocked target from an unfinished one.
		classified, cerr := classifyRunFailure(res.Tasks)
		// A concrete attribution (scope refusal, tool failure) always wins.
		if classified == agent.ReasonScopeRejected || classified == agent.ReasonToolFailed {
			res.Reason, res.Err = classified, cerr
			res.FinalText = l.summarise(res) + l.terminationReport(res)
			res.PlannerRounds = rounds
			return res
		}
		// Nothing failed and nothing succeeded: the planner stopped deliberately.
		if res.DoneReason != "" && res.Plan.Intent != "" {
			res.Reason = agent.ReasonPartial
			res.FinalText = l.summarise(res) + l.terminationReport(res)
			res.PlannerRounds = rounds
			return res
		}
		res.Reason, res.Err = classified, cerr
		res.FinalText = l.summarise(res) + l.terminationReport(res)
		res.PlannerRounds = rounds
		return res
	}
	res.PlannerRounds = rounds

	// --- 5. MainAgent closes the run with verified progress -------------------
	closing := goal + "\n\nVerified progress (do not invent anything beyond this):\n" +
		l.progressReport(res) + "\n" + finishReport(res, rounds)
	closeOut, err := l.runRole(ctx, runID, agent.PartyMainAgent, closing, "main", "")
	res.Rounds += closeOut.Rounds
	res.ToolCalls += closeOut.ToolCalls
	// T9 completion rule: a run is COMPLETED only when every required goal is VERIFIED.
	// Work that ran but did not prove its goal is PARTIAL — "we did things" is not "we
	// succeeded", and conflating them is exactly the lie this rule exists to prevent.
	if !res.AllGoalsMet {
		res.Reason = agent.ReasonPartial
		if res.DoneReason == "" {
			res.DoneReason = "目标未全部验证通过"
		}
		res.FinalText = l.summarise(res) + l.terminationReport(res)
		if err == nil && closeOut.Reason == agent.ReasonCompleted {
			if serr := l.saveMessage(ctx, runID, "main_agent", closeOut.FinalText); serr != nil {
				l.warnf("run %s: save closing message: %v\n", runID, serr)
			}
			res.FinalText = closeOut.FinalText
		}
		return res
	}

	if err != nil || closeOut.Reason != agent.ReasonCompleted {
		// The goals ARE verified; a failed closing message is a degraded report, not a
		// failed run.
		res.Reason = agent.ReasonCompleted
		res.FinalText = l.summarise(res) + l.terminationReport(res)
		return res
	}
	if err := l.saveMessage(ctx, runID, "main_agent", closeOut.FinalText); err != nil {
		l.warnf("run %s: save closing message: %v\n", runID, err)
	}
	res.Reason = agent.ReasonCompleted
	res.FinalText = closeOut.FinalText
	return res
}

// allowanceFor returns the tool-call cap for task i of the plan.
//
// It is the single implementation: the reservation arithmetic lives here and nowhere
// else, so what the tests pin is what the runtime runs.
func allowanceFor(tasks []plannedTask, total, spent, i int) int {
	// T7-04-R2: the tool-call limit is REMOVED across the whole platform. A worker is
	// never bounded by a tool-call count. -1 means "no cap"; the run's tool count is no
	// longer apportioned across tasks (that apportionment WAS the hidden per-worker cap).
	return -1
}

// reserveFor scales the reservation to the run budget.
//
// The reserve is a fixed 3 by design, but a run configured with a tiny budget would
// otherwise hand every earlier task an allowance of 0 and starve the whole plan. Below
// twice the reserve, keep half the budget for the conclusion instead.
// apportionUSD splits the run's remaining USD across the remaining tasks so an early
// exploration task cannot spend the whole run and starve a later verification/record
// task (T7-04-R1). A non-final task gets at most remaining/tasksLeft; a final task gets
// the whole remaining (so the plan can always conclude).
func apportionUSD(remaining float64, tasksLeft int, final bool) float64 {
	if remaining <= 0 {
		return 0
	}
	if final || tasksLeft <= 1 {
		return remaining
	}
	return remaining / float64(tasksLeft)
}

func reserveFor(total int) int {
	if total <= 0 {
		return 0
	}
	if total < 2*finalTaskToolReserve {
		return total / 2
	}
	return finalTaskToolReserve
}

// collectReports builds the planner-facing report for every finished task of the round.
//
// The report is derived from the platform's own records (outcome status, usage, the rows
// the worker wrote), so it cannot overstate the work. It is what the planner reads in the
// next round, which is why a worker writing to the database is not enough on its own.
func (l *lifecycle) collectReports(ctx context.Context, runID string, outcomes []taskOutcome) []workerReport {
	reports := make([]workerReport, 0, len(outcomes))
	for _, o := range outcomes {
		reports = append(reports, buildWorkerReport("task-"+o.Key, o.Key, o, o.suggestedTools))
	}
	return reports
}

// journalReports persists each worker's report and hands it to the planner.
//
// Two things happen here, and both are required for the handoff to be reliable:
//   - the report row is attached to the task (task.result), so the board shows it and a
//     restart does not lose it;
//   - a worker.report event is journalled, so the cockpit streams it and the operator can
//     see the handoff actually happened.
func (l *lifecycle) journalReports(ctx context.Context, runID string, reports []workerReport) {
	for _, r := range reports {
		// The payload is the report itself (r.envelope()), not a hand-written subset:
		// the hand-written map this replaced silently omitted completed, observations,
		// stop_reason and follow_up_hint, so the cockpit showed an empty audit panel
		// while the API claimed to decode them.
		l.appendEvent(ctx, runID, engine.KindWorkerReport, r.envelope())
	}
}

// artifacts returns the evidence and finding ids of a run.
//
// It is the authority for a worker report: a worker cannot claim it recorded evidence
// that has no row.
func (l *lifecycle) artifacts(ctx context.Context, runID string) (evidenceIDs, findingIDs []string) {
	if l.store == nil || runID == "" {
		return nil, nil
	}
	read := func(query string) []string {
		rows, err := l.store.Pool().Query(ctx, query, runID)
		if err != nil {
			return nil
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var id string
			if rows.Scan(&id) == nil && id != "" {
				out = append(out, id)
			}
			if len(out) >= 20 {
				break
			}
		}
		return out
	}
	evidenceIDs = read(`select id from evidence where run_id = $1 order by collected_at desc limit 20`)
	findingIDs = read(`select id from findings where run_id = $1 order by created_at desc limit 20`)
	return evidenceIDs, findingIDs
}

// toolBudget returns the run's total tool-call budget, or 0 when unset.
func (l *lifecycle) toolBudget() int { return l.maxToolCalls }

// executePlan claims and runs every task of the plan, in plan order, apportioning the
// run's tool-call budget between them (see allowanceFor).
func (l *lifecycle) executePlan(ctx context.Context, runID, intentID string, p plan, spentArg ...int) []taskOutcome {
	spentSoFar := 0
	if len(spentArg) > 0 {
		spentSoFar = spentArg[0]
	}
	outcomes := make([]taskOutcome, 0, len(p.Tasks))

	// No board: run each planned task without a lease. This keeps --no-db working
	// while production always goes through Claim/Complete.
	if l.tasks == nil {
		total := l.toolBudget()
		spent := spentSoFar
		for i, t := range p.Tasks {
			allowance := allowanceFor(p.Tasks, total, spent, i)
			out := l.runTaskInline(ctx, runID, t, allowance)
			spent += out.ToolCalls
			outcomes = append(outcomes, out)
		}
		return outcomes
	}

	// Budget ledger for the run's tool calls.
	//
	// Each task runs in its own loop with its own counter, so the run budget must be
	// apportioned here. The FINAL task keeps finalTaskToolReserve out of it: the
	// earlier tasks may spend the rest, and whatever they leave unspent is added to
	// the final task's allowance (so an economical plan still ends with a conclusion).
	total := l.toolBudget()

	// PLAN THE BATCH, THEN RUN IT CONCURRENTLY.
	//
	// The loop used to be strictly sequential: task i+1 could not start until task i
	// finished. Measured on run-60b69efae3cf6d4f that cost 12m34s across 38 worker rounds,
	// where the wall clock was dominated by waiting, not by thinking.
	//
	// The intents the Planner dispatches are INDEPENDENT by construction (that is the point
	// of dispatching several), so they are claimed and run in parallel. Two things are still
	// computed sequentially and up front, because both need a stable view of the budget:
	//
	//   1. each task's tool allowance (allowanceFor), and
	//   2. each task's USD cap (apportionUSD), which depends on how many tasks remain.
	//
	// Claiming stays one key at a time (see the comment on claimOne): a batch claim with
	// SKIP LOCKED would lease stale PENDING rows from an older plan and strand them.
	type prepared struct {
		idx       int
		task      plannedTask
		lease     *work.Lease
		allowance int
		err       error
		status    string
	}

	prep := make([]prepared, len(p.Tasks))
	for i, t := range p.Tasks {
		prep[i] = prepared{idx: i, task: t, allowance: allowanceFor(p.Tasks, total, 0, i)}
		if err := ctx.Err(); err != nil {
			prep[i].status = string(work.TaskCancelled)
			prep[i].err = err
			continue
		}
		lease, claimErr := l.claimOne(ctx, runID, intentID, t)
		if claimErr != nil {
			prep[i].status = "unclaimed"
			prep[i].err = claimErr
			continue
		}
		if lease == nil {
			prep[i].status = "unclaimed"
			prep[i].err = errors.New("run: task was not claimable")
			continue
		}
		prep[i].lease = lease

		// Apportion the run's remaining USD so one task cannot spend the whole run and
		// starve its siblings.
		//
		// CONCURRENCY CHANGES THE ARITHMETIC. The old rule ("remaining / tasksLeft") was
		// written for a sequential loop, where task i had already spent its share before
		// task i+1 reserved. With the batch claimed up front, all N reservations are taken
		// BEFORE any of them spends, so each one asks for remaining/N and they collectively
		// fill the ceiling — leaving the next reservation (a retry, or a later round) with
		// exactly 0. That is what produced
		//   run ceiling would be exceeded: 0.0000 USD uncommitted of 15.00
		// on a run that had spent under $1 (run-ae3d0a24a30bdd59).
		//
		// So the batch is split by the number of tasks in THIS batch, and each share is
		// capped at what is actually still uncommitted. A task that cannot get its share
		// gets a small floor instead of zero, so it still runs and can report.
		if l.pool != nil {
			rep := l.pool.Report()
			if !rep.Unlimited {
				uncommitted := rep.RemainingUSD
				if uncommitted < 0 {
					uncommitted = 0
				}
				// NO "FINAL TASK GETS EVERYTHING" IN A CONCURRENT BATCH.
				//
				// apportionUSD's final-task rule exists for a SEQUENTIAL loop: the last task
				// starts after the others have spent, so giving it the remainder lets the
				// plan conclude. In a concurrent batch nothing has spent yet, so the final
				// task taking the whole remainder fills the ceiling and leaves its siblings
				// with zero — the exact inverse of the intent.
				//
				// Measured on run-fccdb74e3d8f1dde: $0.95 spent of $10, five tasks, and
				// "run ceiling would be exceeded: 0.0000 USD uncommitted of 10.00".
				capUSD := apportionUSD(uncommitted, len(p.Tasks), false)
				if capUSD < minTaskUSD && uncommitted >= minTaskUSD {
					// Never hand a worker an allowance it cannot make a single call with:
					// zero turns a budget split into a silent "this direction never ran".
					capUSD = minTaskUSD
				}
				if t.Budget == nil {
					t.Budget = &taskBudget{}
				}
				if t.Budget.MaxCostUSD <= 0 || capUSD < t.Budget.MaxCostUSD {
					t.Budget.MaxCostUSD = capUSD
				}
				prep[i].task = t
			}
		}
	}

	// Concurrent fan-out, bounded by the number of claimed tasks. Each worker already has
	// its own allowance reservation, its own wall clock and its own cancel func, so running
	// them together needs no extra coordination here.
	results := make([]taskOutcome, len(prep))
	var wg sync.WaitGroup
	for i := range prep {
		pr := prep[i]
		if pr.lease == nil {
			results[i] = taskOutcome{
				Key: pr.task.Key, Goal: pr.task.ObjectiveText(),
				Status: pr.status, Err: pr.err,
			}
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[pr.idx] = l.runTask(ctx, runID, pr.lease.Task, pr.task, pr.allowance)
		}()
	}
	wg.Wait()

	// Preserve the plan's order in the returned outcomes: the planner reads them as a list
	// of what each direction produced, and a shuffled order makes that unreadable.
	return append(outcomes, results...)
}

// claimOne claims the exact task this plan created for one key.
//
// It claims by (intent, key) — the board's uniqueness pair — so it can never lease a
// row it does not intend to run. That matters because every disposition available for
// an unwanted lease is destructive: Fail is terminal (it would kill unrelated
// retryable work), and there is no release-to-PENDING. Filtering in the query is the
// only non-destructive option.
//
// A task this plan owns but another worker holds is NOT ours: the claim returns
// nothing, and the caller records the task as unrun rather than stealing it.
func (l *lifecycle) claimOne(ctx context.Context, runID, intentID string, t plannedTask) (*work.Lease, error) {
	leases, err := l.tasks.Claim(ctx, work.ClaimOptions{
		RunID:    runID,
		IntentID: intentID,
		TaskKey:  t.Key,
		Owner:    "worker",
		LeaseFor: time.Minute,
		Limit:    1,
	})
	if err != nil {
		return nil, err
	}
	if len(leases) == 0 {
		return nil, fmt.Errorf(
			"run: task %q is not claimable (already running, terminal, or out of attempts)", t.Key)
	}
	return &leases[0], nil
}

// runTaskInline runs one planned task without a task board (the --no-db mode).
//
// It shares the whole Worker path with runTask except the lease, so the role
// boundary, the tool visibility and the Gateway authorization are identical.
func (l *lifecycle) runTaskInline(ctx context.Context, runID string, planned plannedTask, toolBudget int) taskOutcome {
	out := taskOutcome{Key: planned.Key, Goal: planned.ObjectiveText(), suggestedTools: planned.SuggestedTools()}

	// The inline path (no task board) must emit the SAME closing step the board path does,
	// on every outcome. Missing it on the failure paths left a --no-db worker lane ending at
	// "start", where a reader cannot tell a dead worker from one still running — the exact
	// ambiguity the board path's comment exists to remove. The defer guarantees it once,
	// for whichever way this function returns.
	//
	// Cover note: --no-db persists NOTHING (there is no store, so appendStep journals
	// nowhere). The closing step therefore matters only when this path runs with a store,
	// and it is not observable from the CLI's stdout. It is asserted indirectly by the
	// board-path tests plus this symmetric emission; no test drives --no-db's steps, and
	// that gap is recorded in PROGRESS rather than papered over.
	var finalText string
	defer func() {
		rep := buildWorkerReport("", planned.Key, out, planned.SuggestedTools())
		l.appendStep(ctx, runID, stepAgent{
			Agent: "worker", TaskKey: planned.Key, Phase: "end",
			Objective: planned.ObjectiveText(), Hypothesis: planned.ObjectiveText(),
			Decision: rep.traceDecision(),
			Summary:  stepBound(finalText, 800),
		})
	}()

	workerOut, err := l.runWorker(ctx, runID, planned, toolBudget, &out)
	// Refresh the candidate ledger from whatever discovery produced during this task, BEFORE
	// the platform verdict reads it. It used to happen only on the success path (inside
	// noteDiscoveryCoverage), so a task that made progress but then failed its evidence step
	// left the ledger empty and the verdict saw "no candidates" instead of the real surface.
	l.refreshCandidates(runID)
	finalText = workerOut.FinalText
	// The final text is a FACT the platform judges a conclusion task against, so it must
	// live on the outcome, not only in this function's scope (T6-03 Phase 3).
	out.FinalText = workerOut.FinalText
	if err != nil {
		out.Status, out.Err = string(work.TaskFailed), err
		return out
	}
	if workerOut.Reason != agent.ReasonCompleted {
		out.Status = string(work.TaskFailed)
		out.Err = fmt.Errorf("worker ended with %s", workerOut.Reason)
		return out
	}
	// The model claimed completion; the PLATFORM decides whether it is true (T6-03 Phase 3).
	// The verdict is built from real records: the worker's termination reason, every tool
	// dispatch outcome (paired by call id), the candidate ledger, and whether the findings
	// cite evidence. A completed-looking closing text cannot substitute for any of them.
	if verdict := l.judgeTask(ctx, runID, planned, &out, ""); verdict.Verdict != acceptance.Passed {
		out.Status = string(work.TaskFailed)
		out.Err = fmt.Errorf("task 未通过平台验收（%s）：%s", verdict.Verdict, verdict.Reason)
		return out
	}
	// A task whose discovery was truncated is marked with an explicit coverage status (as a
	// journal event) rather than failed: failing the task would kill the whole run, while
	// the honest outcome is "the run completed but its attack surface was not fully
	// established". The evaluator reads this flag; the planner sees it in the report.
	l.noteDiscoveryCoverage(ctx, runID)
	out.Status = string(work.TaskSucceeded)
	return out
}

// classifyWorkerStop names the limit that ended a worker, keeping an existing reason
// when one was already identified.
func classifyWorkerStop(err error, current string) string {
	if current != "" {
		return current
	}
	switch {
	case errors.Is(err, runbudget.ErrReservationExhausted):
		return reasonWorkerAllowance
	case isRunBudgetExhausted(err):
		return reasonRunBudget
	case errors.Is(err, runbudget.ErrRunCeiling):
		return reasonRunBudget
	case errors.Is(err, agent.ErrToolCallsBudget):
		// The tool-call cap is a worker limit just as much as the request cap: a worker
		// stopped by it must say so, or the planner only sees "max_tool_calls" and
		// cannot decide whether to grant more or change approach.
		return reasonWorkerToolCalls
	case errors.Is(err, agent.ErrRoundsBudget):
		return reasonWorkerRounds
	default:
		return current
	}
}

// runWorker runs one planned task with the Worker role under its own allowance.
//
// It is the single place a Worker is started, so the reservation, the wall clock and
// the accounting cannot drift between the board path and the --no-db path.
func (l *lifecycle) runWorker(ctx context.Context, runID string, planned plannedTask, toolBudget int, out *taskOutcome) (agent.AgentOutput, error) {
	// FIRST: publish this worker's plan-local key on its context, before any derived context
	// is captured from it. workerCtx below is built from this value, so a stamp applied
	// later would never reach the tool calls (that was a real bug: the label was set, then
	// the derived context ignored it and every call arrived unattributed).
	ctx = withWorkerTask(ctx, planned.Key)

	// Reserve this Worker's own allowance BEFORE it starts, so concurrent workers
	// cannot together claim more than the run can afford. A refused reservation (the
	// run is already spent) fails the task with that reason.
	var allowance *runbudget.Allowance
	if l.pool != nil {
		reserved, rerr := l.pool.Reserve(planned.Budget.limits())
		if rerr != nil {
			out.StoppedBy = reasonRunBudget
			return agent.AgentOutput{}, rerr
		}
		allowance = reserved
		defer allowance.Close()
	}

	// T7-04-R2: the tool-call limit is removed. toolBudget stays -1 (no cap); the
	// worker's USD/duration allowance still applies (those are not tool-call limits),
	// but its MaxToolCalls is NOT used to cap the worker.
	_ = toolBudget

	// The Worker's own wall clock. Cancelling this context is what actually stops a
	// worker: the loop sees ctx.Done and returns, and every in-flight call inherits it.
	//
	// T7-01-E: every worker gets a cancel func registered in the process registry so
	// the Planner's kill_work can stop ONE worker without touching the run. The
	// optional duration timeout composes on top.
	workerCtx, workerCancel := context.WithCancel(ctx)
	defer workerCancel()
	unregister := processWorkerControl.registerWorker(runID, planned.Key, workerCancel)
	defer unregister()
	if allowance != nil {
		if d := allowance.Limits().MaxDuration; d > 0 {
			var dCancel context.CancelFunc
			workerCtx, dCancel = context.WithTimeout(workerCtx, d)
			defer dCancel()
		}
	}

	started := time.Now()
	// T6-03 Phase 3 §3.3: the fixed execution script is GONE.
	//
	// The previous line was:
	//   goal := planned.Objective + "\n\nExecute exactly these tool calls, in order:\n" + ...
	//
	// That sentence is why five of six real runs probed only "/": the Planner wrote a URL
	// into the task and the Worker was instructed to execute it verbatim. The Worker now
	// receives its OBJECTIVE, its acceptance criteria, the live attack surface, the
	// candidate ledger with budget state, and the evidence it already has. It decides what
	// to call, in what order, and with what parameters.
	//
	// The only fixed instructions left are about HONESTY (record what you observed, do not
	// describe what you did not) and LANGUAGE. Neither constrains strategy.
	goal := workerGoal(planned)
	// Inject the Run's attack surface (T6-02-C2d): the Worker must see the discovered
	// endpoints and the candidate probe targets, so it probes them instead of only the
	// root. This is run STATE appended to the task goal; the prompt template is unchanged.
	goal += l.attackSurfaceBlock(runID)
	// T7-06-B: tell the worker which URLs this run has ALREADY probed, so it does not
	// re-issue the same request. This is state, not a restriction: the worker still
	// decides what to probe; it just sees what is already done. A genuinely different
	// request (new parameter/value/identity) is not in this list and stays fair game.
	goal += l.probedURLsBlock(runID)

	// The worker's own LLM allowance is enforced INSIDE the assembler: a wrapper around
	// the provider charges and checks every model call the worker makes, including the
	// ones between tool turns. Wrapping outside would miss those.
	var wrap func(llm.Provider) llm.Provider
	if allowance != nil {
		wrap = func(inner llm.Provider) llm.Provider {
			return &allowanceProvider{inner: inner, allowance: allowance, cost: l.workerCost}
		}
	}

	// START step: the worker's objective and the tools the plan SUGGESTED. Both are facts
	// the platform holds before any model call happens. The suggestions are shown as
	// options, not as a checklist the worker owes (T6-03 Phase 3).
	startTools := planned.SuggestedTools()
	l.appendStep(ctx, runID, stepAgent{
		Agent:      "worker",
		TaskKey:    planned.Key,
		Phase:      "start",
		Objective:  planned.ObjectiveText(),
		Hypothesis: planned.ObjectiveText(),
		NextAction: startTools,
		Decision:   "Worker 已启动：建议工具 " + countStr(len(planned.SuggestedTools())) + " 个（可自选）",
	})

	// Collect this worker's tool outcomes so the task's success can be judged on what
	// the tools actually did, not on the model's closing text. The collector is an
	// observer: it sees each dispatch's ToolRecord (with the real wrapped error) without
	// touching dispatch or authorization.
	collector := &toolOutcomeCollector{}
	// The same dispatches also drive the recording reminder: it must fire DURING the turn,
	// while the worker still has budget to write down what it learned. Registering it here
	// (rather than as a second observer) keeps one observer path.
	recState := workerRecordStateFor(runID, planned.Key)
	defer releaseWorkerRecordState(runID, planned.Key)
	collector.recordState = recState
	// T7-04-R2: pass 0 = NO tool-call cap to the worker loop. The tool-call limit is
	// removed entirely; only the wall clock (and the worker's USD/duration allowance)
	// bound the worker.
	workerOut, err := l.runRoleWithBudgets(workerCtx, runID, agent.PartyWorker, goal, "worker", planned.Key, 0, wrap, collector)
	out.toolOutcomes = collector.outcomes()
	out.probes, out.factsRecorded = collector.counts()

	// The outcome always reports what the worker did, whether or not a pool is
	// configured; only the allowance accounting is conditional.
	out.ToolCalls = workerOut.ToolCalls

	// A limit that stopped the worker surfaces as the loop's termination error, not as
	// the returned err (which is nil on a normal termination). Classify it HERE so the
	// planner is told which limit ran out.
	if workerOut.Err != nil {
		out.StoppedBy = classifyWorkerStop(workerOut.Err, out.StoppedBy)
		// The worker's termination error is the only evidence of WHY it stopped. Without
		// this line a provider failure is reported as "run_budget_exhausted" with an
		// exhausted=false budget, which reads as a platform lie (run-7609629690d3a338:
		// allocated $7.92, used $0, stopped_by=run_budget_exhausted).
		l.warnf("run %s: worker %q ended reason=%s stopped_by=%s err=%v\n",
			runID, planned.Key, workerOut.Reason, out.StoppedBy, workerOut.Err)
	}

	if allowance != nil {
		allowance.SetElapsed(time.Since(started))
		for i := 0; i < workerOut.ToolCalls; i++ {
			_ = allowance.ChargeTool()
		}
		// A worker stopped by its own clock reports that, so the planner learns why.
		if workerOut.Reason == agent.ReasonCancelled || workerOut.Reason == agent.ReasonTimeout {
			if ctx.Err() == nil && workerCtx.Err() != nil {
				out.StoppedBy = reasonWorkerTimeout
			}
		}
		out.Budget = allowance.Result(out.StoppedBy)
	}
	if l.engine != nil {
		// Record the assignment and what the worker actually consumed, so the cockpit
		// can show "planner gave 8 calls / used 5" for each worker.
		payload, _ := json.Marshal(map[string]any{
			"task_key": planned.Key,
			"budget":   out.Budget,
			"status":   out.Status,
		})
		if _, err := l.engine.AppendEvent(context.Background(), runID, engine.KindWorkerBudget, payload, engine.Counters{}); err != nil {
			l.warnf("run %s: worker budget journal: %v\n", runID, err)
		}
	}
	return workerOut, err
}

// runTask executes one claimed task with the Worker role.
func (l *lifecycle) runTask(ctx context.Context, runID string, task work.Task, planned plannedTask, toolBudget int) taskOutcome {
	out := taskOutcome{Key: planned.Key, Goal: planned.ObjectiveText(), suggestedTools: planned.SuggestedTools()}

	workerOut, err := l.runWorker(ctx, runID, planned, toolBudget, &out)
	out.FinalText = workerOut.FinalText
	// What the worker actually produced, read from the rows rather than its prose.
	out.EvidenceIDs, out.FindingIDs = l.artifacts(ctx, runID)
	out.FindingsWithoutEvidence = l.findingsWithoutEvidence(ctx, runID, out.FindingIDs)

	if err != nil {
		// Classify WHY the worker stopped, so the planner learns something usable
		// instead of a generic provider_error. The re-planning step depends on it.
		out.StoppedBy = classifyWorkerStop(err, out.StoppedBy)
		out.Status = string(work.TaskFailed)
		out.Err = err
		// A FAILED worker must still hand the planner a structured report: "it failed" is
		// not a handoff. Fail() records the reason, and the report is journalled by the
		// scheduler loop, which reads every outcome including failed ones.
		failRep := buildWorkerReport(task.ID, planned.Key, out, planned.SuggestedTools())
		if _, ferr := l.tasks.Fail(ctx, task.ID, task.LeaseToken,
			bound(failRep.summary(), 500)); ferr != nil {
			l.warnf("run %s: fail task %s: %v\n", runID, task.Key, ferr)
		}
		// A failed worker is still part of the trace: without this row its lane would end
		// at "start" and an operator could not tell "still running" from "died here".
		l.appendStep(ctx, runID, stepAgent{
			Agent: "worker", TaskKey: planned.Key, Phase: "end",
			Objective: planned.ObjectiveText(), Hypothesis: planned.ObjectiveText(),
			Decision: failRep.traceDecision(),
			Summary:  stepBound(out.FinalText, 800),
		})
		return out
	}
	if workerOut.Reason != agent.ReasonCompleted {
		reason := string(workerOut.Reason)
		out.Status = string(work.TaskFailed)
		out.Err = fmt.Errorf("worker ended with %s", reason)
		stopRep := buildWorkerReport(task.ID, planned.Key, out, planned.SuggestedTools())
		if _, ferr := l.tasks.Fail(ctx, task.ID, task.LeaseToken,
			bound(stopRep.summary(), 500)); ferr != nil {
			l.warnf("run %s: fail task %s: %v\n", runID, task.Key, ferr)
		}
		l.appendStep(ctx, runID, stepAgent{
			Agent: "worker", TaskKey: planned.Key, Phase: "end",
			Objective: planned.ObjectiveText(), Hypothesis: planned.ObjectiveText(),
			Decision: stopRep.traceDecision(),
			Summary:  stepBound(workerOut.FinalText, 800),
		})
		return out
	}

	// The model claimed completion; the PLATFORM decides whether it is true (T6-03 §3.6).
	// Judged on real records only, and failed here — with the concrete reason — before any
	// success is recorded.
	if verdict := l.judgeTask(ctx, runID, planned, &out, ""); verdict.Verdict != acceptance.Passed {
		out.Status = string(work.TaskFailed)
		out.Err = fmt.Errorf("task 未通过平台验收（%s）：%s", verdict.Verdict, verdict.Reason)
		failRep := buildWorkerReport(task.ID, planned.Key, out, planned.SuggestedTools())
		if _, ferr := l.tasks.Fail(ctx, task.ID, task.LeaseToken,
			bound(failRep.summary(), 500)); ferr != nil {
			l.warnf("run %s: fail task %s: %v\n", runID, task.Key, ferr)
		}
		l.appendStep(ctx, runID, stepAgent{
			Agent: "worker", TaskKey: planned.Key, Phase: "end",
			Objective: planned.ObjectiveText(), Hypothesis: planned.ObjectiveText(),
			Decision: failRep.traceDecision(),
			Summary:  stepBound(out.FinalText, 800),
		})
		return out
	}

	// A truncated discovery is recorded as an explicit coverage status (see
	// noteDiscoveryCoverage) rather than failing the task: the run completed, but its
	// attack surface was not fully established. The evaluator uses this to avoid marking a
	// truncated run as a clean TN/FN.
	l.noteDiscoveryCoverage(ctx, runID)

	// Persist the STRUCTURED report, not just the prose: the planner and the cockpit read
	// this row, and a restart must not lose the handoff.
	//
	// Reaching this point means the worker completed: the failure paths returned earlier.
	// Saying so here keeps the report honest even though out.Status is only set by the
	// caller afterwards.
	out.Status = string(work.TaskSucceeded)
	report := buildWorkerReport(task.ID, planned.Key, out, planned.SuggestedTools())
	completed, ferr := l.tasks.Complete(ctx, task.ID, task.LeaseToken, report.marshal())
	if ferr != nil {
		l.warnf("run %s: complete task %s: %v\n", runID, task.Key, ferr)
		out.Status = string(work.TaskFailed)
		out.Err = ferr
		return out
	}
	out.Status = string(completed.Status)

	// END step for the trace, emitted with the REAL task id so a step can never be
	// attributed to a different worker's lane.
	l.appendStep(ctx, runID, stepAgent{
		Agent:      "worker",
		TaskKey:    planned.Key,
		Phase:      "end",
		Objective:  planned.ObjectiveText(),
		Hypothesis: planned.ObjectiveText(),
		Decision:   report.traceDecision(),
		Summary:    stepBound(out.FinalText, 800),
	})
	return out
}

// persistPlan writes the Planner's plan as one intent and its tasks.
//
// A new intent is created per plan, keyed by task count rather than by model text,
// so the same run stays queryable and a re-plan does not collide with an older one.
func (l *lifecycle) persistPlan(ctx context.Context, runID string, p plan) (string, error) {
	// No store: there is no board to write, and executePlan runs the tasks inline.
	if l.store == nil || l.tasks == nil {
		return "", nil
	}
	// The intent id must be unique even if two lifecycles run the same run id (a
	// cockpit retry racing a slow original): a count-derived id would collide on the
	// primary key and kill the run.
	suffix, err := newRunID()
	if err != nil {
		return "", err
	}
	intentID := "intent-" + runID + "-" + strings.TrimPrefix(suffix, "run-")

	if _, err := l.tasks.CreateIntent(ctx, work.Intent{
		ID: intentID, RunID: runID, Key: "plan-" + strings.TrimPrefix(suffix, "run-"), Goal: bound(p.Intent, 500),
	}); err != nil {
		return "", fmt.Errorf("run: create intent: %w", err)
	}

	for _, t := range p.Tasks {
		// T6-03 Phase 3: the task row carries the OBJECTIVE and its acceptance criteria.
		// It no longer carries a tools[] execution list: a stored task is a contract, and a
		// contract that contained literal tool arguments would reintroduce the fixed script
		// the phase removes. Suggested tool ids are stored as hints only.
		payload, err := json.Marshal(map[string]any{
			"objective":           t.ObjectiveText(),
			"acceptance_criteria": t.AcceptanceCriteria,
			"priority":            t.Priority,
			"depends_on":          t.DependsOn,
			"suggested_tools":     t.SuggestedTools(),
		})
		if err != nil {
			return "", fmt.Errorf("run: task payload: %w", err)
		}
		if _, _, err := l.tasks.CreateTask(ctx, work.Task{
			ID:          fmt.Sprintf("task-%s-%s", intentID, t.Key),
			IntentID:    intentID,
			RunID:       runID,
			Key:         t.Key,
			Kind:        "worker.execute",
			Payload:     payload,
			RetryPolicy: work.NoRetryOnExpiry,
		}); err != nil {
			return "", fmt.Errorf("run: create task %s: %w", t.Key, err)
		}
	}
	return intentID, nil
}

// context builds the role context block, tolerating a run without a project.
//
// A run created without a project has no graph scope; the context builder requires
// one, and a missing block is correct rather than an error.
func (l *lifecycle) context(ctx context.Context, runID, role string) string {
	if l.store == nil {
		return ""
	}
	// The ctx is the RUN's: a cancelled run must not keep querying between role
	// turns, and a cancelled context makes the queries below return promptly.
	if err := ctx.Err(); err != nil {
		return ""
	}
	projectID := runProject(ctx, l.store, runID)
	if projectID == "" {
		// No project: there is no graph scope, so there is no context. This is a
		// legitimate state (the CLI and POST /api/v1/runs both allow it), not a
		// failure to suppress.
		return ""
	}
	block, err := buildRoleContext(ctx, l.store, projectID, runID, role)
	if err != nil {
		// Only the no-project case is legitimate; anything else is a real fault and
		// is reported as such rather than silently swallowed.
		l.warnf("run %s: %s context: %v\n", runID, role, err)
		return ""
	}
	return block
}

// saveMessage persists one conversation row for the WebUI.
func (l *lifecycle) saveMessage(ctx context.Context, runID, role, content string) error {
	// `run --no-db` has no store: the lifecycle still runs (the operator wanted an
	// offline smoke), it simply persists nothing. Degrading here is the documented
	// mode, not a silent failure.
	if l.store == nil {
		return nil
	}
	content = bound(strings.TrimSpace(content), 8000)
	if content == "" {
		return nil
	}
	id, err := newRunID()
	if err != nil {
		return err
	}
	// The role vocabulary is closed by a schema check: operator, main_agent, system.
	if _, err := l.store.Pool().Exec(ctx, `
		insert into run_messages (id, run_id, role, content) values ($1, $2, $3, $4)`,
		"msg-"+strings.TrimPrefix(id, "run-"), runID, role, content); err != nil {
		return fmt.Errorf("run: save message: %w", err)
	}
	return nil
}

// summarise renders a factual summary from task outcomes alone.
//
// It exists for the case where the closing MainAgent call fails: the operator still
// needs to know what happened, and a summary derived from recorded task status is
// verifiable in a way that a model's retelling is not.
func (l *lifecycle) summarise(res runResult) string {
	var sb strings.Builder
	sb.WriteString("运行摘要（依据任务记录生成）：\n")
	for _, t := range res.Tasks {
		fmt.Fprintf(&sb, "- %s: %s", t.Key, t.Status)
		if t.Err != nil {
			fmt.Fprintf(&sb, " (%v)", t.Err)
		} else if t.FinalText != "" {
			fmt.Fprintf(&sb, ": %s", bound(t.FinalText, 300))
		}
		sb.WriteString("\n")
	}
	return sb.String()
}

// progressReport renders what the workers verified, for the closing turn.
func (l *lifecycle) progressReport(res runResult) string {
	var sb strings.Builder
	for _, t := range res.Tasks {
		fmt.Fprintf(&sb, "task %s (%s): ", t.Key, t.Status)
		if t.Err != nil {
			fmt.Fprintf(&sb, "failed: %v\n", t.Err)
			continue
		}
		fmt.Fprintf(&sb, "%s\n", bound(t.FinalText, 500))
	}
	return sb.String()
}

// warnf reports a degraded (but non-fatal) condition.
func (l *lifecycle) warnf(format string, args ...any) {
	if l.stderr != nil {
		fmt.Fprintf(l.stderr, format, args...)
	}
}

// taskKeys lists the plan's keys in order.
func taskKeys(p plan) []string {
	out := make([]string, 0, len(p.Tasks))
	for _, t := range p.Tasks {
		out = append(out, t.Key)
	}
	return out
}

// refreshCandidates rebuilds the run's candidate ledger from its current discovery
// snapshots.
//
// It is idempotent and preserves decided states (see CandidateLedger.Set), so calling it
// after every task is safe and keeps the ledger in step with the attack surface. It is a
// no-op when the lifecycle has no snapshot registry (the CLI's --no-db path).
func (l *lifecycle) refreshCandidates(runID string) {
	if l == nil || l.snapshots == nil || l.candidates == nil || runID == "" {
		return
	}
	for _, snap := range l.snapshots.ForRun(runID) {
		l.candidates.Set(runID, attack.CandidatesFromSnapshot(snap))
	}
}

// noteDiscoveryCoverage journals the discovery coverage status (COMPLETE or TRUNCATED)
// for the run, so the cockpit/evaluator can tell a fully-established attack surface from
// a truncated one without parsing tool output.
func (l *lifecycle) noteDiscoveryCoverage(ctx context.Context, runID string) {
	if l.store == nil || runID == "" {
		return
	}
	var content string
	err := l.store.Pool().QueryRow(ctx, `
		select payload->>'content' from run_events
		 where run_id = $1 and kind = 'tool.result' and payload->>'tool' = 'endpoint_discover'
		 order by seq desc limit 1`, runID).Scan(&content)
	if err != nil || content == "" {
		return
	}
	var r struct {
		Complete  bool     `json:"complete"`
		Truncated bool     `json:"truncated"`
		Pending   []string `json:"pending"`
		Remaining int      `json:"remaining_budget"`
	}
	if json.Unmarshal([]byte(content), &r) != nil {
		return
	}
	status := "COMPLETE"
	if r.Truncated || !r.Complete {
		status = "TRUNCATED"
	}
	// Refresh the candidate-probe-target ledger from the Run-scoped snapshot so the next
	// Worker/Planner turn sees the discovered endpoints as probe targets (T6-02-C2d).
	l.refreshCandidates(runID)
	payload, _ := json.Marshal(map[string]any{
		"action": "discovery_coverage", "status": status,
		"pending": len(r.Pending), "remaining_budget": r.Remaining,
	})
	if l.engine != nil {
		if _, aerr := l.engine.AppendEvent(ctx, runID, engine.KindPlannerDecision, payload, engine.Counters{}); aerr != nil {
			l.warnf("run %s: discovery coverage note: %v\n", runID, aerr)
		}
	}
}

// discoveryIncomplete reports whether the run's latest endpoint_discover result was
// TRUNCATED with candidates still pending. When it is, a task that only did discovery did
// NOT establish the attack surface, and must not be marked SUCCEEDED: the planner then sees
// an unfinished task and continues, rather than concluding "no vulnerability" from a
// partial inventory. This is a task-completion-condition fix, not a prompt change.
//
// It reads the journal (tool.result of endpoint_discover) so the judgement is on what the
// tool actually returned, not on the model's description.
func (l *lifecycle) discoveryIncomplete(ctx context.Context, runID string) bool {
	if l.store == nil || runID == "" {
		return false
	}
	var content string
	err := l.store.Pool().QueryRow(ctx, `
		select payload->>'content' from run_events
		 where run_id = $1 and kind = 'tool.result' and payload->>'tool' = 'endpoint_discover'
		 order by seq desc limit 1`, runID).Scan(&content)
	if err != nil || content == "" {
		return false
	}
	var r struct {
		Truncated bool     `json:"truncated"`
		Complete  bool     `json:"complete"`
		Pending   []string `json:"pending"`
	}
	if json.Unmarshal([]byte(content), &r) != nil {
		return false
	}
	// Incomplete when truncated (or not explicitly complete) AND candidates remain.
	return (r.Truncated || !r.Complete) && len(r.Pending) > 0
}

// succeeded counts tasks that completed.
func succeeded(outcomes []taskOutcome) int {
	n := 0
	for _, o := range outcomes {
		if o.Status == string(work.TaskSucceeded) {
			n++
		}
	}
	return n
}

// classifyRunFailure decides WHY a run with no successful task ended, so the persisted
// terminal_reason is semantically honest:
//
//   - scope_rejected  — every failure was an authorization refusal (OUT_OF_SCOPE). The
//     model and tools worked; the target was not authorized.
//   - tool_failed     — a required tool failed for a non-scope reason (timeout, handler
//     error, ...). The model worked; the tool did not.
//   - provider_error  — the failure is a model/provider problem (or none of the above can
//     be attributed to scope/tool), which is the honest fallback.
//
// It looks at each task's recorded tool outcomes. A task that failed with an out_of_scope
// tool outcome counts as a scope failure; a task that failed with any other tool failure
// counts as a tool failure. Provider failures (no tool outcome, or a provider termination)
// fall through to provider_error.
func classifyRunFailure(outcomes []taskOutcome) (agent.TerminationReason, error) {
	var sawScope, sawTool bool
	for _, o := range outcomes {
		if o.Status == string(work.TaskSucceeded) {
			continue
		}
		if len(o.toolOutcomes) == 0 {
			// No tool was attempted: the failure is above the tool layer (provider,
			// planning, or a worker that never ran). It is neither a scope nor a tool
			// failure, so it falls through to the provider_error umbrella.
			continue
		}
		for _, t := range o.toolOutcomes {
			if t.OK {
				continue
			}
			switch t.Category {
			case toolFailOutOfScope:
				sawScope = true
			case toolFailTimeout, toolFailHandlerError, toolFailDenied, toolFailCancelled:
				sawTool = true
			default:
				// Unknown category: treat as a tool failure (it was a tool dispatch).
				sawTool = true
			}
		}
	}
	switch {
	case sawScope:
		// A scope rejection is the ROOT cause: the target was not authorized. Downstream
		// handler errors (e.g. evidence_record cannot cite a refused probe) are
		// CONSEQUENCES of that refusal, not independent tool failures, so a scope
		// rejection dominates the classification.
		return agent.ReasonScopeRejected, fmt.Errorf("run: no task completed: target was outside the authorized scope")
	case sawTool:
		return agent.ReasonToolFailed, fmt.Errorf("run: no task completed: a required tool failed")
	default:
		// No tool-level attribution: provider-side failure is the honest umbrella.
		return agent.ReasonProviderError, fmt.Errorf("run: no task completed (see task reports)")
	}
}

// bound truncates on a rune boundary.
func bound(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	cut := limit
	for cut > 0 && s[cut]&0xC0 == 0x80 {
		cut--
	}
	return s[:cut] + "…"
}

// UnmarshalJSON decodes a task.
//
// T9 removed the legacy compatibility layer: the pre-T6-03 `tools[]` (with literal
// arguments) and the `goal` field. The Planner no longer produces a plan at all — it
// answers with a decision object whose intent becomes one task — so there is no old shape
// left to migrate, and keeping the migration code would leave a path that quietly accepts
// executable tool sequences.
//
// Two synonyms are still accepted because models emit both and they are harmless: `id` for
// `key`, and `dependencies` for `depends_on`. They are validated by the same rules, so a
// synonym cannot widen what a field may contain.
func (t *plannedTask) UnmarshalJSON(data []byte) error {
	var raw struct {
		Key                string      `json:"key"`
		ID                 string      `json:"id"`
		Objective          string      `json:"objective"`
		AcceptanceCriteria []string    `json:"acceptance_criteria"`
		Priority           int         `json:"priority"`
		DependsOn          []string    `json:"depends_on"`
		Dependencies       []string    `json:"dependencies"`
		Hints              *taskHints  `json:"hints"`
		Budget             *taskBudget `json:"budget"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	t.Key = raw.Key
	if t.Key == "" {
		t.Key = raw.ID
	}
	t.Objective = raw.Objective
	t.AcceptanceCriteria = raw.AcceptanceCriteria
	t.Priority = raw.Priority
	t.DependsOn = raw.DependsOn
	if len(t.DependsOn) == 0 {
		t.DependsOn = raw.Dependencies
	}
	t.Hints = raw.Hints
	t.Budget = raw.Budget
	return nil
}

// evidenceRecordToolID is the tool id whose failure breaks the evidence pipeline. It is a
// local constant so this file's judgement logic does not depend on the domain package's
// import graph; a test asserts it matches domain.EvidenceRecordToolID.
const evidenceRecordToolID = "evidence_record"

// recordFactToolID is record_fact's id, kept local for the same reason as
// evidenceRecordToolID: this file's judgement logic must not depend on the domain package's
// import graph. A test asserts it matches domain.RecordFactToolID.
const recordFactToolID = "record_fact"

// judgeTask is the PLATFORM's decision about whether a task achieved its objective
// (T6-03 Phase 3 §3.6).
//
// It replaces the model's self-assessment. The inputs are all records the platform owns:
//
//   - the worker's real termination reason (not its closing prose);
//   - every tool dispatch outcome, paired by call id;
//   - the candidate ledger for the run (what is still unhandled);
//   - the findings the task recorded and whether each cites evidence.
//
// The acceptance_criteria the Planner wrote are carried into the result as information for
// the operator. They are NOT treated as satisfied: the platform cannot evaluate free text,
// and pretending otherwise would put the model's vocabulary back in charge of the verdict.
func (l *lifecycle) judgeTask(ctx context.Context, runID string, planned plannedTask, out *taskOutcome, stopped string) acceptance.Result {
	crit := acceptance.Criteria{
		ExecutionStopped:            stopped,
		RequiredToolFailures:        requiredToolFailures(out.toolOutcomes),
		ToolCalls:                   out.ToolCalls,
		Probes:                      out.probes,
		FactsRecorded:               out.factsRecorded,
		AcceptanceCriteria:          planned.AcceptanceCriteria,
		EvidenceRecordAttemptFailed: false,
		ConclusionOnly:              isConclusionTask(planned),
		ProducedText:                out.FinalText,
	}
	// Evidence pipeline: a failed evidence_record call means observations could not be
	// persisted. That is a system fault, reported as such.
	for _, o := range out.toolOutcomes {
		if o.ToolID == evidenceRecordToolID && !o.OK {
			crit.EvidenceRecordAttemptFailed = true
		}
	}
	// Unhandled candidates: read from the ledger, which only the harness writes.
	if l.candidates != nil && runID != "" {
		crit.UnresolvedCandidates = len(l.candidates.Unresolved(runID))
	}
	// Findings without evidence: a finding row that cites nothing is an assertion.
	crit.FindingsWithoutEvidence = out.FindingsWithoutEvidence
	return acceptance.Judge(crit)
}

// findingsWithoutEvidence counts how many of the given findings cite at least one evidence
// row. It reads the join table, so a finding whose citation was never written counts as
// unsupported.
func (l *lifecycle) findingsWithoutEvidence(ctx context.Context, runID string, findingIDs []string) int {
	if l.store == nil || runID == "" || len(findingIDs) == 0 {
		return 0
	}
	unsupported := 0
	for _, id := range findingIDs {
		var n int
		err := l.store.Pool().QueryRow(ctx, `
			select count(*) from finding_evidence
			 where finding_id = $1 and run_id = $2`, id, runID).Scan(&n)
		if err != nil {
			// An unreadable citation is not evidence of support: count it as unsupported.
			unsupported++
			continue
		}
		if n == 0 {
			unsupported++
		}
	}
	return unsupported
}

// workerGoal renders the Worker's task instruction (T6-03 Phase 3 §3.4).
//
// The contract with the model is deliberately narrow:
//
//	objective            what must be achieved (the Planner's text, unchanged)
//	acceptance criteria  what a reviewer will check (the Planner's text, unchanged)
//	autonomy             an explicit grant of HOW: which targets, which tools, what order
//	honesty              record only what you observed; do not claim a probe you did not
//	                     make, and do not skip a candidate without recording why
//
// What it does NOT contain, on purpose:
//   - no tool call sequence (the old "Execute exactly these tool calls, in order");
//   - no URL and no arguments (those came from the Planner and pinned the Worker to "/");
//   - no "MUST probe every candidate" (skipping is legitimate; leaving it unrecorded is
//     what the platform refuses).
//
// Suggested tool ids appear as a short list of available options with no arguments, so a
// Worker that is unsure has a starting point without being told exactly what to run.
func workerGoal(planned plannedTask) string {
	var b strings.Builder
	b.WriteString(planned.ObjectiveText())

	if len(planned.AcceptanceCriteria) > 0 {
		b.WriteString("\n\n验收条件（完成后平台会按真实执行记录核对）：\n")
		for i, c := range planned.AcceptanceCriteria {
			fmt.Fprintf(&b, "%d. %s\n", i+1, c)
		}
	}

	b.WriteString("\n\n你可以自主决定怎么做：选择探测哪些已发现的候选端点、调用哪些工具、")
	b.WriteString("用什么参数、按什么顺序、是否继续发现、以及是否改变策略。")
	b.WriteString("已发现的候选端点用 target_id 引用（把 target_id 传给 http_probe，")
	b.WriteString("参数值放在 query_params），不需要自己拼装 URL。")
	b.WriteString("某个端点不值得探测时，可以用 candidate_disposition 记录跳过原因；")
	b.WriteString("不记录原因的候选会被平台视为未处理，任务不会被判定完成。")

	// T7-04-R1: parameter exploration is TWO phases. Discovering a parameter NAME is
	// not verification; you must then explore VALUES. This is method guidance, not an
	// answer: no specific parameter or value is given here.
	b.WriteString("\n\n参数探索分两步，不要停在第一步：")
	b.WriteString("① 参数名发现：先确定端点接受哪个参数名（可尝试常见参数名，观察响应是否变化）。")
	b.WriteString("② 参数值探索：一旦某个参数名让响应发生变化，就针对该参数继续尝试有意义的候选值")
	b.WriteString("（例如针对路径/文件类参数尝试目录穿越序列、针对查询类参数尝试引号/布尔表达式），")
	b.WriteString("并对比基线与候选响应的差异。仅用普通占位值（如 test）得到 200 不代表漏洞成立；")
	b.WriteString("只有响应出现与基线不同的、指向漏洞的真实信号，才可作为证据。已试过的值不要重复测试。")

	if suggested := planned.SuggestedTools(); len(suggested) > 0 {
		b.WriteString("\n\n可用工具（建议，非必须，可按需选择其他已授权工具）：")
		b.WriteString(strings.Join(suggested, "、"))
	}
	if planned.Hints != nil && strings.TrimSpace(planned.Hints.Notes) != "" {
		b.WriteString("\n\n规划者备注：" + stepBound(planned.Hints.Notes, 400))
	}

	b.WriteString("\n\n完成后用 evidence_record 记录你实际观测到的结果，")
	b.WriteString("传入被你引用的那次观测调用的 call_id（不是 evidence_record 自己的 call_id）。")
	b.WriteString("然后如实报告结果：不要描述你没有观测到的内容，")
	b.WriteString("也不要声称调用过你没有调用的工具。")
	b.WriteString("报告用简体中文书写；命令、URL、IP、代码、JSON 与原始工具输出保持原文。")
	return b.String()
}

// isConclusionTask reports whether a task's PRODUCT is a conclusion rather than an
// execution.
//
// T6-03 Phase 3: a reporting/analysis step legitimately calls no tool, so the platform must
// be able to tell it apart from a task that simply did nothing. The rule is structural, not
// a model claim:
//   - the task declares no executable acceptance requirement of its own beyond writing, and
//   - its objective is recognisably a synthesis step (report/summarise/conclude).
//
// It is deliberately narrow: an objective that mentions probing, discovering, verifying or
// recording is an execution task even if it also says "report", because those verbs mean the
// platform can check the work against real records.
func isConclusionTask(t plannedTask) bool {
	obj := strings.ToLower(t.ObjectiveText())
	if obj == "" {
		return false
	}
	// An objective that names an action the platform can observe is an execution task.
	for _, verb := range []string{
		"probe", "探测", "discover", "发现", "扫描", "verify", "验证", "核对",
		"record", "记录", "写入", "exploit", "利用", "attack", "攻击",
	} {
		if strings.Contains(obj, verb) {
			return false
		}
	}
	for _, verb := range []string{
		"report", "报告", "summar", "总结", "汇总", "conclu", "结论",
		"analyz", "analys", "分析", "review", "评估结论", "state what",
	} {
		if strings.Contains(obj, verb) {
			return true
		}
	}
	return false
}

// intentKeyFromSummary derives a stable, bounded task key from an intent summary.
//
// The Planner dispatches intents by prose, not by inventing keys, so the key must come
// from the text: the same direction re-proposed gets the same key (and is therefore
// recognised as a duplicate instead of dispatched twice).
func intentKeyFromSummary(summary string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range summary {
		switch {
		case r == ' ' || r == '\t' || r == '\n' || r == '\r':
			if !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
		case r < 0x20 || r == '/' || r == '\\' || r == ':' || r == '?' || r == '&' || r == '=':
			// Keep keys filesystem- and log-safe: they appear in directory names and events.
			if !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
		default:
			b.WriteRune(r)
			lastDash = false
		}
	}
	k := strings.Trim(b.String(), "-")
	r := []rune(k)
	if len(r) > 60 {
		k = string(r[:60])
	}
	if k == "" {
		k = "intent"
	}
	return k
}

// factsAdded reports whether a worker round produced any new fact. It is how the loop
// tells "the planner is working" from "the planner is spinning".
func factsAdded(outs []taskOutcome) bool {
	for _, o := range outs {
		if len(o.EvidenceIDs) > 0 || len(o.FindingIDs) > 0 {
			return true
		}
		if strings.Contains(o.FinalText, "fact_id") {
			return true
		}
	}
	return false
}

// goalProofOutcome is what prove_goal reported.
type goalProofOutcome struct {
	Verdict      string
	TaskComplete bool
}

// proveGoal runs the prove_goal tool through the Gateway and reports the verdict.
//
// It goes through the Gateway like any other tool call: the goal proof is not a privileged
// side channel, and the audit row it produces is what lets the operator see WHY the run
// decided it was finished.
func (l *lifecycle) proveGoal(ctx context.Context, runID string, p *goalProof) (goalProofOutcome, error) {
	if p == nil {
		return goalProofOutcome{}, fmt.Errorf("prove_goal: no proof supplied")
	}
	args, _ := json.Marshal(map[string]any{
		"goal_id": p.GoalID, "evidence_id": p.EvidenceID, "reason": p.Reason,
	})
	exec := l.toolExec
	if exec == nil {
		return goalProofOutcome{}, fmt.Errorf("prove_goal: no executor wired")
	}
	ctx = domain.WithRunID(ctx, runID)
	res, err := exec.Execute(ctx, tools.ToolRequest{
		RunID: runID, ToolID: "prove_goal", Args: args, Agent: "planner",
	})
	if err != nil {
		return goalProofOutcome{}, err
	}
	var out struct {
		Verdict      string `json:"verdict"`
		TaskComplete bool   `json:"task_complete"`
	}
	if jerr := json.Unmarshal([]byte(res.Content), &out); jerr != nil {
		return goalProofOutcome{}, fmt.Errorf("prove_goal: unreadable result: %w", jerr)
	}
	return goalProofOutcome{Verdict: out.Verdict, TaskComplete: out.TaskComplete}, nil
}

// registerScopeAndGoals performs round 0's writes: the authorized asset scope and one goal
// per deliverable the intent named.
//
// Failures are logged, not fatal: a run whose registration half-failed can still do useful
// work, and prove_goal will simply find no goal to verify (so the run ends PARTIAL rather
// than falsely COMPLETED). That is the honest failure mode.
func (l *lifecycle) registerScopeAndGoals(ctx context.Context, runID string, spec intentSpec) {
	// Domain write tools read the run from the CONTEXT (domain.WithRunID), not from
	// ToolRequest.RunID: the Gateway passes ctx through, and a write tool without a run in
	// context refuses with "write tool requires a run". Wrapping here is what makes the
	// round-0 registration actually land.
	ctx = domain.WithRunID(ctx, runID)
	// Scope: one entry per target the operator authorized (the parser already dropped
	// anything outside it).
	for _, t := range spec.Targets {
		kind, value, port := assetScopeFromTarget(t)
		if value == "" {
			continue
		}
		payload := map[string]any{
			"kind": kind, "value": value,
			"reason": "由操作者在任务目标中指定",
		}
		// Omit port entirely when unknown: the schema's minimum is 1, so sending 0 is a
		// validation error, not "unspecified".
		if port > 0 {
			payload["port"] = port
		}
		args, _ := json.Marshal(payload)
		if _, err := l.toolExec.Execute(ctx, tools.ToolRequest{
			RunID: runID, ToolID: "add_task_scope", Args: args, Agent: "main",
		}); err != nil {
			l.warnf("run %s: register scope %q: %v\n", runID, t, err)
		}
	}
	// Goals: one row per goal. Sub-steps are deliberately NOT goals — only deliverables.
	for _, g := range spec.Goals {
		args, _ := json.Marshal(map[string]any{"text": g})
		if _, err := l.toolExec.Execute(ctx, tools.ToolRequest{
			RunID: runID, ToolID: "set_goals", Args: args, Agent: "main",
		}); err != nil {
			l.warnf("run %s: register goal %q: %v\n", runID, g, err)
		}
	}
}

// assetScopeFromTarget turns one authorized target string into an add_task_scope entry.
func assetScopeFromTarget(target string) (kind, value string, port int) {
	t := strings.TrimSpace(target)
	if t == "" {
		return "", "", 0
	}
	if strings.Contains(t, "://") {
		if o, err := scopepkg.ParseOrigin(t); err == nil {
			return "url", o.Scheme + "://" + net.JoinHostPort(o.Host, fmt.Sprint(o.Port)), 0
		}
		return "", "", 0
	}
	if strings.Contains(t, "/") {
		return "cidr", t, 0
	}
	if _, err := netip.ParseAddr(t); err == nil {
		return "ip", t, 0
	}
	return "domain", strings.ToLower(t), 0
}

// stopWorkersOnGoalMet cancels every worker still running for this run and records it.
//
// Called at each point the platform concludes the goal is met. The workers are cancelled
// rather than left to finish: their question has been answered, so anything they do now
// costs budget and may write facts about a target the run has finished with. They are
// reported as STOPPED, not FAILED — nothing went wrong.
func (l *lifecycle) stopWorkersOnGoalMet(ctx context.Context, runID string) {
	n := processWorkerControl.killAllWorkers(runID)
	if n == 0 {
		return
	}
	l.appendEvent(ctx, runID, engine.KindPlannerDecision, map[string]any{
		"action": "workers_stopped_on_goal_met", "stopped": n,
		"reason": "目标已验证达成，终止仍在运行的 worker（状态记为 stopped，不是 failed）",
	})
}

// allRequiredGoalsVerified reports whether every required goal is VERIFIED.
//
// It is the platform's completion test, read from the rows prove_goal wrote — never from
// what the model said. A run with no goals at all is NOT complete: nothing was promised, so
// nothing was proven.
func (l *lifecycle) allRequiredGoalsVerified(ctx context.Context, runID string) (bool, error) {
	if l.store == nil {
		return false, nil
	}
	var total, open int
	if err := l.store.Pool().QueryRow(ctx, `
		select count(*), count(*) filter (where status <> 'VERIFIED')
		  from goals where run_id = $1 and required`, runID).Scan(&total, &open); err != nil {
		return false, err
	}
	return total > 0 && open == 0, nil
}

// plannerNudgeSteer returns the messages to inject into the Planner's next round.
//
// It is called through the loop's Steer seam at the start of each round. The counter is
// per-turn (reset by the caller), so a Planner that legitimately re-plans after a worker
// reports back starts clean.
func plannerNudgeSteer(calls int) []llm.Message {
	if calls < plannerDispatchNudge {
		return nil
	}
	return []llm.Message{{
		Role: llm.RoleUser,
		Content: "你已经连续调用了 " + fmt.Sprint(calls) + " 次工具而还没有派发任何 worker。" +
			"如果这些调用是在确认入口、试 payload、绕过滤或提取数据，那已经超出侦察范围——" +
			"那是 worker 的工作。请现在停止探测，用 add_intent 把「打哪个入口、试什么」派给 worker；" +
			"只有在你已经直接拿到交付物时才改用 record_fact + prove_goal。",
	}}
}

// minTaskUSD is the smallest allowance a worker is given.
//
// Below this a worker cannot afford even one model call, so the task would start, fail on
// its first request, and report "budget exhausted" — which reads as a platform fault rather
// than as "the run is nearly out of money". A floor makes the outcome honest: the task runs
// and produces something, or the RUN pauses for lack of budget, which is the real condition.
const minTaskUSD = 0.02

// counts returns the probe and record_fact totals this collector observed.
func (c *toolOutcomeCollector) counts() (probes, facts int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.probes, c.factsRecorded
}

// isEmptyDecisionErr reports whether a decision error is "the reply was empty" rather than
// "the reply was wrong".
//
// Only the former is worth retrying: an empty answer is a formatting lapse the model can fix
// when told, while a malformed answer usually repeats. The distinction is made on the wrapped
// error, not on the text, so a wording change cannot silently widen it.
func isEmptyDecisionErr(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, io.EOF) || strings.Contains(err.Error(), ": EOF")
}

// terminationReport renders WHY the run stopped, in the operator's terms.
//
// THE PROBLEM IT SOLVES
// ---------------------
// A run that stopped for a reason other than success used to return its summary directly, so
// the workspace showed a list of task statuses and nothing about the cause. The operator could
// see "PARTIAL" and had no sentence telling them what happened — the reason lived in a
// warnf line in the server log.
//
// This is the same information, assembled from the same records, in the form the workspace
// displays. It is NOT a model's account: every clause names a row.
func (l *lifecycle) terminationReport(res runResult) string {
	var sb strings.Builder
	sb.WriteString("运行结束原因：")
	sb.WriteString(string(res.Reason))
	if res.DoneReason != "" {
		sb.WriteString(" —— ")
		sb.WriteString(res.DoneReason)
	}
	sb.WriteString("\n")

	switch res.Reason {
	case agent.ReasonCompleted:
		sb.WriteString("所有必需目标均已通过证据验证。\n")
	case agent.ReasonPartial:
		sb.WriteString("做了实际工作，但没有全部目标被证据证明；不计为成功。\n")
	case agent.ReasonScopeRejected:
		sb.WriteString("目标不在授权范围内，平台拒绝了执行。\n")
	case agent.ReasonToolFailed:
		sb.WriteString("必需的工具调用失败，任务无法完成。\n")
	case agent.ReasonTimeout:
		sb.WriteString("运行超出墙钟预算而停止。\n")
	case agent.ReasonCancelled:
		sb.WriteString("运行被操作者取消。\n")
	case agent.ReasonProviderError:
		sb.WriteString("模型服务不可用或返回不可用结果。\n")
	case agent.ReasonInvalidResponse:
		sb.WriteString("模型返回了无法解析的回复。\n")
	}

	if res.Err != nil {
		sb.WriteString("底层错误：")
		sb.WriteString(bound(res.Err.Error(), 400))
		sb.WriteString("\n")
	}

	// What was actually produced, so the reason is actionable rather than terminal.
	if n := len(res.Tasks); n > 0 {
		ok := 0
		for _, t := range res.Tasks {
			if t.Status == "SUCCEEDED" {
				ok++
			}
		}
		fmt.Fprintf(&sb, "任务：%d 个，成功 %d 个。\n", n, ok)
	}
	return sb.String()
}

// plannerDecisionLine renders one planner decision as a single line for the reasoning view.
//
// It names the ACTION and, where there is one, the direction — which is what an operator needs
// to follow the chain. It never paraphrases: each clause comes from a field of the decision.
func plannerDecisionLine(d plannerDecision) string {
	switch d.Action {
	case actionAddIntent:
		parts := make([]string, 0, len(d.Intents))
		for _, in := range d.Intents {
			parts = append(parts, in.Summary)
		}
		return "派发意图：" + strings.Join(parts, "；")
	case actionProveGoal:
		if d.Prove != nil {
			return fmt.Sprintf("验证目标 #%d：%s", d.Prove.GoalID, d.Prove.Reason)
		}
		return "验证目标"
	case actionDone:
		if d.Reason != "" {
			return "停止：" + d.Reason
		}
		return "停止"
	default:
		if d.Action != "" {
			return d.Action
		}
		return "（未给出动作）"
	}
}

// plannerNextActions lists what the decision will trigger, for the step's next-action row.
func plannerNextActions(d plannerDecision) []string {
	switch d.Action {
	case actionAddIntent:
		return []string{"dispatch_intents"}
	case actionProveGoal:
		return []string{"prove_goal"}
	case actionDone:
		return []string{"stop"}
	default:
		return nil
	}
}
