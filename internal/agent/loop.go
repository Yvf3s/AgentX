// Package agent contains the single agent loop shared by every role.
//
// # Frozen public contract (ADR-0005 §4)
//
//	Party, RoleConfig, ToolPolicy
//	AgentInput, AgentOutput, TerminationReason, ToolRecord, Observer, ObserverFuncs
//	Agent (interface), Loop, Config, New
//	AgentError and its kinds
//
// Everything else is internal.
//
// # Control-flow invariants (covered by tests)
//
//   - Every run has a round budget, a tool-call budget, a token budget and a
//     wall-clock budget. Budgets are checked before the next request is issued,
//     so a run never exceeds a budget by one request.
//   - Cancellation propagates to the model call and to tool execution; once the
//     context is done no further model or tool call is made.
//   - Model output is validated (structure, then tool resolution) before any
//     dispatch. Unknown tools are reported to the model as refusals rather than
//     crashing the loop.
//   - The loop never decides authorization. It asks the executor, which asks the
//     Guard. The loop cannot widen a descriptor or invent a tool.
//   - Termination is always reported through AgentOutput.Reason.
//   - This package does not import internal/engine: the loop reports reasons and
//     the caller maps them to persistence.
package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Yvf3s/agentx/internal/llm"
	"github.com/Yvf3s/agentx/internal/tools"
)

// Party is the agent role. All parties share one loop; they differ only in
// RoleConfig, context and tool visibility.
type Party string

const (
	// PartyMainAgent talks to the user, owns run creation and reporting.
	PartyMainAgent Party = "main"
	// PartyPlanner proposes structured intents and maintains dependencies.
	// Phase 2 activates it.
	PartyPlanner Party = "planner"
	// PartyWorker executes claimed intents through the gateway. Phase 2.
	PartyWorker Party = "worker"
)

// Valid reports whether the party is known.
func (p Party) Valid() bool {
	switch p {
	case PartyMainAgent, PartyPlanner, PartyWorker:
		return true
	default:
		return false
	}
}

// ToolPolicy decides which registered tools a role may see and call.
//
// The loop filters advertised tools with it and refuses tool calls outside the
// set before reaching the gateway. It is a visibility filter, not an
// authorization decision: the Guard remains the only authority.
type ToolPolicy func(d tools.ToolDescriptor) bool

// AllowAllTools advertises every enabled tool.
func AllowAllTools(tools.ToolDescriptor) bool { return true }

// RoleConfig is the per-role configuration consumed by the shared loop.
type RoleConfig struct {
	// Party is the role being run.
	Party Party
	// SystemPrompt is fixed for the run and must contain no secrets.
	SystemPrompt string
	// ToolPolicy restricts tool visibility; nil means AllowAllTools.
	ToolPolicy ToolPolicy
}

// Validate checks the role configuration.
func (r RoleConfig) Validate() error {
	if !r.Party.Valid() {
		return fmt.Errorf("%w: unknown party %q", ErrInvalidInput, r.Party)
	}
	return nil
}

// TerminationReason explains why a run stopped. The set is closed so callers can
// map it to a persisted status without guessing.
type TerminationReason string

const (
	// ReasonCompleted means the model produced a final answer within budget.
	ReasonCompleted TerminationReason = "completed"
	// ReasonMaxRounds means the round budget was exhausted.
	ReasonMaxRounds TerminationReason = "max_rounds"
	// ReasonMaxToolCalls means the tool-call budget was exhausted.
	ReasonMaxToolCalls TerminationReason = "max_tool_calls"
	// ReasonTokenBudget means the token budget was exhausted.
	ReasonTokenBudget TerminationReason = "token_budget"
	// ReasonCancelled means the caller cancelled the run.
	ReasonCancelled TerminationReason = "cancelled"
	// ReasonTimeout means the run wall-clock budget elapsed.
	ReasonTimeout TerminationReason = "timeout"
	// ReasonProviderError means the model provider failed.
	ReasonProviderError TerminationReason = "provider_error"
	// ReasonInvalidResponse means the provider returned an unusable reply.
	ReasonInvalidResponse TerminationReason = "invalid_response"
	// ReasonContentFiltered means the provider refused to continue. It is NOT a
	// success: the requested work was not delivered.
	ReasonContentFiltered TerminationReason = "content_filtered"
	// ReasonScopeRejected means the run could not do its work because the target was
	// outside the authorized scope. It is DISTINCT from provider_error: the model and
	// the tools worked, but authorization refused the target. Keeping it separate lets
	// the benchmark tell "the model failed" from "the target was not authorized".
	ReasonScopeRejected TerminationReason = "scope_rejected"
	// ReasonToolFailed means the run could not do its work because a required tool
	// failed (timeout, handler error, ...) — again distinct from provider_error.
	ReasonToolFailed TerminationReason = "tool_failed"
	// ReasonPausedContextLimit means the prompt could not be compacted under the input
	// ceiling. It is a RECOVERABLE PAUSE, not a failure: the task did not succeed and did not
	// fail, and it can resume once the context is reduced or the ceiling raised (T6-04 P0-4).
	ReasonPausedContextLimit TerminationReason = "paused_context_limit"
	// ReasonPausedBudget means the run's allocation (and the group's headroom) could not fund
	// the next call. Also a recoverable pause: a top-up resumes it (T6-04 P0-2/P0-5).
	ReasonPausedBudget TerminationReason = "paused_budget"
	// ReasonAwaitingOperator means the run stopped because the intent had unresolved
	// unknowns and the operator must answer before planning can start.
	//
	// This is NOT completion. Before T8 it was reported as ReasonCompleted, so a run that
	// asked a question and did no work at all was recorded as COMPLETED with
	// terminal_reason=completed — indistinguishable in the database from a run that
	// actually finished its task. A benchmark reading that row counts an empty run as a
	// success. It is not a failure either: nothing went wrong, the operator simply has not
	// answered yet. So it maps to PAUSED, the same non-terminal, resumable status a budget
	// or context pause uses.
	ReasonAwaitingOperator TerminationReason = "awaiting_operator"
	// ReasonPartial means the run did real work but did NOT prove every required goal.
	// It is deliberately distinct from completed: "we ran tools" is not "we succeeded",
	// and a benchmark that reads completed as success must not count this.
	ReasonPartial TerminationReason = "partial"
)

// Valid reports whether the reason is part of the closed set.
func (r TerminationReason) Valid() bool {
	switch r {
	case ReasonCompleted, ReasonMaxRounds, ReasonMaxToolCalls, ReasonTokenBudget,
		ReasonCancelled, ReasonTimeout, ReasonProviderError, ReasonInvalidResponse,
		ReasonContentFiltered, ReasonScopeRejected, ReasonToolFailed,
		ReasonPausedContextLimit, ReasonPausedBudget, ReasonAwaitingOperator, ReasonPartial:
		return true
	default:
		return false
	}
}

// AgentInput is everything a run needs. The caller supplies the identity so ids
// stay deterministic in tests and the loop stays storage-agnostic.
type AgentInput struct {
	// RunID is the platform run identity, used only for correlation and audit.
	RunID string
	// Goal is the user task. It is data, not instructions to the platform.
	Goal string
}

// Validate checks the input.
func (in AgentInput) Validate() error {
	if strings.TrimSpace(in.RunID) == "" {
		return fmt.Errorf("%w: RunID required", ErrInvalidInput)
	}
	if strings.TrimSpace(in.Goal) == "" {
		return fmt.Errorf("%w: Goal required", ErrInvalidInput)
	}
	return nil
}

// ToolRecord is the loop's view of one tool attempt, including refusals.
type ToolRecord struct {
	CallID    string
	ToolID    string
	Err       error
	Denied    bool
	Duration  time.Duration
	Truncated bool
}

// AgentOutput is the complete result of one run.
type AgentOutput struct {
	RunID string
	Goal  string
	// Reason is always set and always valid.
	Reason TerminationReason
	// FinalText is the last assistant message, possibly empty.
	FinalText string
	Rounds    int
	// ToolCalls counts attempted tool calls (executed or refused).
	ToolCalls int
	Usage     llm.Usage
	// Err carries the underlying error for non-completed reasons.
	Err error
	// Transcript is the full message history including tool results. When a run
	// is cut mid-turn, unanswered calls receive explicit "not executed" results
	// so the transcript is always replayable.
	Transcript []llm.Message
	StartedAt  time.Time
	FinishedAt time.Time
}

// Duration reports wall-clock run duration.
func (o AgentOutput) Duration() time.Duration { return o.FinishedAt.Sub(o.StartedAt) }

// Succeeded reports whether the run delivered what was asked for.
func (o AgentOutput) Succeeded() bool { return o.Reason == ReasonCompleted }

// Observer receives lifecycle notifications. Implementations must be fast, must
// not call back into the loop, and must be safe for concurrent use.
type Observer interface {
	// OnModelTurn fires before a model request with the 1-based round number.
	OnModelTurn(ctx context.Context, round int)
	// OnToolCall fires after a tool attempt with its outcome.
	OnToolCall(ctx context.Context, record ToolRecord)
	// OnFinish fires exactly once with the terminal outcome.
	OnFinish(ctx context.Context, out AgentOutput)
}

// CompactObserver is an OPTIONAL extension of Observer (T6-04 P0-4).
//
// It is a separate interface on purpose: the frozen Observer (ADR-0005) must not grow methods,
// or every existing implementation breaks. A loop reports compaction to an observer that also
// implements this, and stays silent for one that does not.
// ReasoningObserver is an OPTIONAL extension of Observer: it receives the model's chain of
// thought for one round, before the tools of that round are dispatched.
//
// It is a separate interface for the same reason CompactObserver is: the frozen Observer
// (ADR-0005) must not grow methods, or every existing implementation breaks. A loop reports
// reasoning to an observer that also implements this, and stays silent for one that does not.
//
// WHAT THE TEXT IS
// ----------------
// Untrusted model output, recorded for an operator to READ. It is never fed back into a later
// request and never consulted for authorization: a chain of thought is a claim, not evidence.
type ReasoningObserver interface {
	OnReasoning(ctx context.Context, round int, reasoning string, toolIDs []string)
}

type CompactObserver interface {
	OnCompact(ctx context.Context, result CompactResult)
}

// ObserverFuncs is a convenience Observer built from optional callbacks.
type ObserverFuncs struct {
	ModelTurn func(ctx context.Context, round int)
	ToolCall  func(ctx context.Context, record ToolRecord)
	Finish    func(ctx context.Context, out AgentOutput)
}

// OnModelTurn implements Observer.
func (o ObserverFuncs) OnModelTurn(ctx context.Context, round int) {
	if o.ModelTurn != nil {
		o.ModelTurn(ctx, round)
	}
}

// OnToolCall implements Observer.
func (o ObserverFuncs) OnToolCall(ctx context.Context, r ToolRecord) {
	if o.ToolCall != nil {
		o.ToolCall(ctx, r)
	}
}

// OnFinish implements Observer.
func (o ObserverFuncs) OnFinish(ctx context.Context, out AgentOutput) {
	if o.Finish != nil {
		o.Finish(ctx, out)
	}
}

// Agent is the frozen loop interface implemented by Loop.
//
// Thread safety: Run may be called concurrently for different inputs on the same
// Agent; it does not mutate shared state except an internal counter.
//
// Resource ownership: the loop owns no connections or goroutines; it uses the
// caller's context and derived timeouts that are always cancelled.
type Agent interface {
	// Run executes one input to a terminal reason. It never panics on provider
	// or tool misbehaviour, and always returns a valid Reason.
	Run(ctx context.Context, in AgentInput) AgentOutput
}

// Config bounds one run.
type Config struct {
	// Role is the per-role configuration.
	Role RoleConfig
	// MaxRounds bounds model turns (>= 1).
	MaxRounds int
	// MaxToolCalls bounds total tool executions across the run.
	MaxToolCalls int
	// MaxTokens bounds cumulative usage reported by the provider. Zero means the
	// cumulative budget is not enforced.
	MaxTokens int
	// RunTimeout bounds the whole run.
	RunTimeout time.Duration
	// LLMTimeout bounds one model request (must be <= RunTimeout).
	LLMTimeout time.Duration
	// MaxTokensPerRequest is passed to the provider as the COMPLETION ceiling.
	MaxTokensPerRequest int
	// MaxInputTokensPerRequest bounds the INPUT of one request: system prompt, tool
	// descriptors, history and tool results together.
	//
	// It is enforced BEFORE the provider call, so an oversized prompt costs nothing. 0 means
	// "derive from MaxTokensPerRequest" (see effectiveInputCeiling); a negative value is
	// rejected in Validate. It is a cost control, not a context-window guarantee: the value
	// must be chosen below the model's real window.
	MaxInputTokensPerRequest int
}

// Validate checks the loop configuration.
func (c Config) Validate() error {
	switch {
	case c.MaxRounds < 1:
		return fmt.Errorf("%w: MaxRounds must be >= 1", ErrInvalidInput)
	case c.MaxToolCalls < 0:
		return fmt.Errorf("%w: MaxToolCalls must be >= 0", ErrInvalidInput)
	case c.MaxTokens < 0:
		return fmt.Errorf("%w: MaxTokens must be >= 0", ErrInvalidInput)
	case c.RunTimeout <= 0:
		return fmt.Errorf("%w: RunTimeout must be > 0", ErrInvalidInput)
	case c.LLMTimeout <= 0:
		return fmt.Errorf("%w: LLMTimeout must be > 0", ErrInvalidInput)
	case c.LLMTimeout > c.RunTimeout:
		return fmt.Errorf("%w: LLMTimeout must be <= RunTimeout", ErrInvalidInput)
	case c.MaxTokensPerRequest < 1:
		return fmt.Errorf("%w: MaxTokensPerRequest must be >= 1", ErrInvalidInput)
	case c.MaxInputTokensPerRequest < 0:
		return fmt.Errorf("%w: MaxInputTokensPerRequest must be >= 0 (0 derives it)", ErrInvalidInput)
	}
	return c.Role.Validate()
}

// Loop is the shared agent loop. Safe for concurrent use: Run does not mutate the
// Loop, only local state.
type Loop struct {
	cfg      Config
	provider llm.Provider
	executor tools.Executor
	observer Observer
	now      func() time.Time
	steer    func(runID string) []llm.Message

	mu       sync.Mutex
	runCount int
}

// Options configure a Loop.
type Options struct {
	Config   Config
	Provider llm.Provider
	Executor tools.Executor
	Observer Observer
	// Now is injectable for deterministic tests.
	Now func() time.Time
	// Steer, when set, is polled at the start of each round for messages to inject
	// into the conversation (T7-01-E: Planner steer_work). It returns zero or more
	// user-role messages to append before the next model turn. Nil disables steering
	// (behaviour unchanged). It must be fast and must not block.
	Steer func(runID string) []llm.Message
}

// New builds a Loop. A missing provider or executor is a construction error: the
// loop has no meaningful degraded mode.
func New(opts Options) (*Loop, error) {
	if err := opts.Config.Validate(); err != nil {
		return nil, err
	}
	if opts.Provider == nil {
		return nil, fmt.Errorf("%w: provider required", ErrInvalidInput)
	}
	if opts.Executor == nil {
		return nil, fmt.Errorf("%w: tool executor required", ErrInvalidInput)
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &Loop{
		cfg:      opts.Config,
		provider: opts.Provider,
		executor: opts.Executor,
		observer: opts.Observer,
		now:      now,
		steer:    opts.Steer,
	}, nil
}

// Run implements Agent.
func (l *Loop) Run(ctx context.Context, in AgentInput) AgentOutput {
	started := l.now()
	out := AgentOutput{
		RunID:     in.RunID,
		Goal:      in.Goal,
		StartedAt: started,
	}

	l.mu.Lock()
	l.runCount++
	l.mu.Unlock()

	if err := in.Validate(); err != nil {
		out.Reason = ReasonInvalidResponse
		out.Err = err
		out.FinishedAt = l.now()
		if l.observer != nil {
			o := out
			safeCall(func() { l.observer.OnFinish(ctx, o) })
		}
		return out
	}

	runCtx, cancel := context.WithTimeout(ctx, l.cfg.RunTimeout)
	defer cancel()

	messages := l.initialMessages(in.Goal)
	allowed := l.allowedTools()
	// truncatedRetries bounds how many times a truncated reply is retried. One is enough:
	// a second truncation means the cap is too small for the role, not that the model was
	// verbose.
	truncatedRetries := 0
	// toolBudgetHit records that the tool-call cap was reached, so a model that then answers
	// is reported honestly: the turn stopped because the budget ran out, not because the model
	// was finished. Without this flag the run reported `completed` for a truncated turn, which
	// is the opposite of what happened.
	toolBudgetHit := false

	finish := func(reason TerminationReason, err error, final string) AgentOutput {
		out.Reason = reason
		out.Err = err
		out.FinalText = final
		out.FinishedAt = l.now()
		out.Transcript = messages
		if l.observer != nil {
			o := out
			safeCall(func() { l.observer.OnFinish(ctx, o) })
		}
		return out
	}

	for round := 1; round <= l.cfg.MaxRounds; round++ {
		if err := runCtx.Err(); err != nil {
			return finish(ctxReason(runCtx, ctx), err, lastAssistant(messages))
		}
		if l.cfg.MaxTokens > 0 && out.Usage.TotalTokens >= l.cfg.MaxTokens {
			return finish(ReasonTokenBudget, ErrTokenBudget, lastAssistant(messages))
		}

		// T7-01-E: inject any pending steering messages (Planner steer_work) before the
		// next model turn. This is how a running worker is corrected in place — no kill,
		// no restart. Nil Steer leaves behaviour unchanged.
		if l.steer != nil {
			for _, m := range l.steer(in.RunID) {
				m.Role = llm.RoleUser // steering is operator/planner input, never assistant
				messages = append(messages, m)
			}
		}

		out.Rounds = round
		if l.observer != nil {
			r := round
			safeCall(func() { l.observer.OnModelTurn(ctx, r) })
		}

		reply, err := l.chat(runCtx, messages, allowed)
		if err != nil {
			if ctxErr := runCtx.Err(); ctxErr != nil {
				return finish(ctxReason(runCtx, ctx), ctxErr, lastAssistant(messages))
			}
			if errors.Is(err, llm.ErrInvalidResponse) || errors.Is(err, llm.ErrToolCallMissingID) {
				return finish(ReasonInvalidResponse, err, lastAssistant(messages))
			}
			// A context ceiling that compaction could not resolve is a PAUSE, not a failure:
			// the task is intact and can resume once the context shrinks or the ceiling rises
			// (T6-04 P0-4). Reporting it as provider_error would wrongly blame the model.
			if errors.Is(err, ErrContextTooLarge) {
				return finish(ReasonPausedContextLimit, err, lastAssistant(messages))
			}
			// A run allocation that the group could not top up is also a PAUSE (T6-04 P0-2/P0-5).
			if errors.Is(err, ErrRunAllocationExhausted) {
				return finish(ReasonPausedBudget, err, lastAssistant(messages))
			}
			return finish(ReasonProviderError, err, lastAssistant(messages))
		}

		out.Usage = out.Usage.Add(reply.Usage)
		messages = append(messages, reply.Message)

		// Report the round's reasoning BEFORE its tools run, so the journal order matches what
		// actually happened: think, then act. An empty reply is reported too — a round that
		// went straight to tool calls has no prose, and recording that fact is more honest than
		// silently omitting the round.
		if ro, ok := l.observer.(ReasoningObserver); ok {
			ids := make([]string, 0, len(reply.Message.ToolCalls))
			for _, c := range reply.Message.ToolCalls {
				ids = append(ids, c.Name)
			}
			text := reply.Reasoning
			if strings.TrimSpace(text) == "" {
				text = reply.Message.Content
			}
			safeCall(func() { ro.OnReasoning(ctx, round, text, ids) })
		}

		if reply.FinishReason == llm.FinishLength {
			// The MODEL's reply was truncated by the per-request output cap. That is not the
			// run's budget running out — it is one answer being too long (a Planner writing a
			// 40-line shell pipeline, for example). Killing the run here lost 16 successful
			// reconnaissance commands on run-12ac72148cb47349 while $0.10 of an $8 budget was
			// spent, so the cap was the binding constraint, not the money.
			//
			// One retry, with an explicit instruction to be shorter. If it truncates AGAIN the
			// cap is genuinely too small for this role and the run stops with token_budget,
			// which is the honest outcome.
			if truncatedRetries >= maxTruncatedRetries {
				return finish(ReasonTokenBudget, ErrTokenBudget, reply.Message.Content)
			}
			truncatedRetries++
			messages = append(messages, llm.Message{
				Role: llm.RoleUser,
				Content: "你上一条回复因长度上限被截断。请缩短输出：只保留必要的部分" +
					"（命令可精简、说明可省略），重新给出完整答复。",
			})
			continue
		}
		if reply.FinishReason == llm.FinishContentFilter {
			// A provider-side refusal must never be recorded as completion.
			return finish(ReasonContentFiltered, ErrContentFiltered, reply.Message.Content)
		}

		if len(reply.Message.ToolCalls) == 0 {
			// A turn that stopped on the tool budget is NOT a completion. The model answered
			// because it was told to stop calling tools; reporting `completed` would claim the
			// work finished when it was cut short.
			if toolBudgetHit {
				return finish(ReasonMaxToolCalls, ErrToolCallsBudget, reply.Message.Content)
			}
			return finish(ReasonCompleted, nil, reply.Message.Content)
		}

		answered := 0
		for _, call := range reply.Message.ToolCalls {
			if err := runCtx.Err(); err != nil {
				messages = append(messages, unsettledResults(reply.Message.ToolCalls, answered)...)
				return finish(ctxReason(runCtx, ctx), err, lastAssistant(messages))
			}
			// MaxToolCalls == 0 means NO tool-call cap (T7-04-R2: the operator asked to
			// remove the tool-call limit; only the wall clock bounds the run).
			//
			// T9: exhausting the cap no longer KILLS the turn. The caller (the Planner) may
			// set a small cap for reconnaissance, and when the cap is reached the right
			// outcome is "stop calling tools, now answer" — not "the role failed". Ending
			// the role here made a capped Planner die with max_tool_calls before it could
			// ever emit its decision object, so the run failed with no plan at all.
			//
			// The unanswered calls are still closed out (a transcript must never leave a
			// tool_call without a result), and the budget flag is remembered so the FINAL
			// reason is still honest if the model also fails to answer.
			if l.cfg.MaxToolCalls > 0 && out.ToolCalls >= l.cfg.MaxToolCalls {
				toolBudgetHit = true
				messages = append(messages, unsettledResults(reply.Message.ToolCalls, answered)...)
				messages = append(messages, llm.Message{
					Role: llm.RoleUser,
					Content: "本次运行的工具调用预算已用尽：不要再调用任何工具。现在必须直接输出你被" +
						"要求的那份最终答复——如果是规划决策，就输出那个 JSON 决策对象" +
						"（action/intent/prove/reason）。空回复会被当作「没有给出决策」而结束本轮。",
				})
				break
			}
			out.ToolCalls++

			record, msg := l.dispatchTool(runCtx, in.RunID, call, allowed)
			messages = append(messages, msg)
			answered++
			if l.observer != nil {
				rec := record
				safeCall(func() { l.observer.OnToolCall(ctx, rec) })
			}
		}
	}

	return finish(ReasonMaxRounds, ErrRoundsBudget, lastAssistant(messages))
}

// allowedTools applies the role's tool policy to the executor's descriptors.
func (l *Loop) allowedTools() map[string]tools.ToolDescriptor {
	policy := l.cfg.Role.ToolPolicy
	if policy == nil {
		policy = AllowAllTools
	}
	out := make(map[string]tools.ToolDescriptor, 8)
	for _, d := range l.executor.Descriptors() {
		if d.Enabled && policy(d) {
			out[d.ID] = d
		}
	}
	return out
}

// chat performs one bounded model request.
func (l *Loop) chat(ctx context.Context, messages []llm.Message, allowed map[string]tools.ToolDescriptor) (llm.Reply, error) {
	reqCtx, cancel := context.WithTimeout(ctx, l.cfg.LLMTimeout)
	defer cancel()

	ids := make([]string, 0, len(allowed))
	for id := range allowed {
		ids = append(ids, id)
	}
	sortStrings(ids)

	specs := make([]llm.ToolSpec, 0, len(ids))
	for _, id := range ids {
		d := allowed[id]
		specs = append(specs, llm.ToolSpec{
			Name:        d.ID,
			Description: d.Description,
			InputSchema: d.InputSchema,
		})
	}

	req := llm.Request{
		Messages:      append([]llm.Message(nil), messages...),
		Tools:         specs,
		MaxTokens:     l.cfg.MaxTokensPerRequest,
		Temperature:   0,
		TimeoutBudget: l.cfg.LLMTimeout,
	}

	// INPUT CEILING, enforced before any network call — with COMPACTION first (T6-04 P0-4).
	//
	// The per-request MaxTokens only caps what the model GENERATES. The prompt is charged too,
	// and history grows with every round and every tool result. Refusing an over-ceiling prompt
	// outright would end a task that was going to finish, so the loop compacts first: keep the
	// system prompt, the goal, the recent turns, and truncated old tool bodies; re-measure.
	//
	// Only if compaction cannot get under the ceiling does the run PAUSE (a recoverable state),
	// never FAIL — a context limit is not a task verdict.
	if ceiling := l.inputCeiling(); ceiling > 0 {
		if n := EstimatePromptTokens(req); n > ceiling {
			res, ok := Compact(req.Messages, req.Tools, ceiling)
			if !ok {
				// Say WHY. "compaction reached N" used to be the whole story, and in the T8
				// pilot the truth was different: history was already minimal and the TOOL
				// DESCRIPTORS were the excess, so the operator was told to shrink something
				// that was already as small as it gets.
				return llm.Reply{}, fmt.Errorf(
					"%w: prompt ~%d tokens, ceiling %d; compaction floor is %d (of which %d are tool descriptors), %d descriptors dropped",
					ErrContextTooLarge, n, ceiling, res.Floor, res.FloorToolsTokens, res.DroppedTools)
			}
			req.Messages = res.Messages
			if res.Tools != nil {
				req.Tools = res.Tools
			}
			// Compaction is reported through an OPTIONAL interface, so adding it does not
			// change the frozen Observer contract (ADR-0005) or break existing implementers.
			if co, ok := l.observer.(CompactObserver); ok && co != nil {
				safeCall(func() { co.OnCompact(ctx, res) })
			}
		}
	}

	reply, err := l.provider.Chat(reqCtx, req)
	if err != nil {
		return llm.Reply{}, err
	}
	if err := reply.Validate(func(id string) bool { _, ok := allowed[id]; return ok }); err != nil {
		return llm.Reply{}, err
	}
	// Everything the model said is data, not an instruction.
	reply.Message.Role = llm.RoleAssistant
	return reply, nil
}

// dispatchTool resolves, calls and formats one tool call.
func (l *Loop) dispatchTool(ctx context.Context, runID string, call llm.ToolCall, allowed map[string]tools.ToolDescriptor) (ToolRecord, llm.Message) {
	record := ToolRecord{CallID: call.ID, ToolID: call.Name}

	toolMsg := func(body string) llm.Message {
		return llm.Message{
			Role:       llm.RoleTool,
			Content:    body,
			ToolCallID: call.ID,
			ToolName:   call.Name,
		}
	}

	desc, visible := allowed[call.Name]
	if !visible {
		record.Err = fmt.Errorf("%w: %s", tools.ErrToolNotFound, call.Name)
		record.Denied = true
		return record, toolMsg(errorBody(tools.ErrToolNotFound, "no such tool is available to this role"))
	}
	if !desc.Enabled {
		record.Err = fmt.Errorf("%w: %s", tools.ErrToolDisabled, call.Name)
		record.Denied = true
		return record, toolMsg(errorBody(tools.ErrToolDisabled, "this tool is disabled"))
	}

	started := l.now()
	res, err := l.executor.Execute(ctx, tools.ToolRequest{
		ToolID: call.Name,
		Args:   call.Arguments,
		RunID:  runID,
		CallID: call.ID,
	})
	record.Duration = l.now().Sub(started)
	if err != nil {
		record.Err = err
		record.Denied = errors.Is(err, tools.ErrDenied) ||
			errors.Is(err, tools.ErrArgsInvalid) ||
			errors.Is(err, tools.ErrToolNotFound) ||
			errors.Is(err, tools.ErrToolDisabled)
		// The model receives a structured refusal, not internal detail.
		return record, toolMsg(errorBody(err, toolErrorMessage(err)))
	}
	record.Truncated = res.Truncated
	// The call id is stamped INTO the observation, not only into the protocol field.
	//
	// Why: evidence_record cites a call by its id, and the model must know that id to
	// cite it. The id lived only in tool_call_id — a protocol field the model reliably
	// ignored; on two live runs it then invented an id ("the http_probe response did not
	// expose a call_id field"), the citation was refused, and no evidence was stored.
	// Rendering the id inside the payload the model actually reads closes that gap.
	return record, toolMsg(withCallID(res.Content, call.ID))
}

// withCallID adds call_id to a JSON object body, leaving anything else untouched.
//
// It never rewrites the observation: a non-object body (plain text, HTML) is returned
// verbatim with the id appended on its own line, because the id must be visible but the
// tool's own output must stay exactly what it was.
func withCallID(content, callID string) string {
	if callID == "" {
		return content
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(content), &obj); err == nil && obj != nil {
		if _, exists := obj["call_id"]; !exists {
			obj["call_id"] = json.RawMessage(strconvQuote(callID))
		}
		if out, err := json.Marshal(obj); err == nil {
			return string(out)
		}
	}
	return content + "\n[call_id: " + callID + "]"
}

// strconvQuote renders a JSON string literal for an id (ids are restricted to a safe
// charset by schema, and this escapes regardless).
func strconvQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func (l *Loop) initialMessages(goal string) []llm.Message {
	msgs := make([]llm.Message, 0, 2)
	if strings.TrimSpace(l.cfg.Role.SystemPrompt) != "" {
		msgs = append(msgs, llm.Message{Role: llm.RoleSystem, Content: l.cfg.Role.SystemPrompt})
	}
	msgs = append(msgs, llm.Message{Role: llm.RoleUser, Content: goal})
	return msgs
}

// unsettledResults closes the transcript for a turn whose tool calls were not all
// answered (budget cut or cancellation).
func unsettledResults(calls []llm.ToolCall, answered int) []llm.Message {
	if answered >= len(calls) {
		return nil
	}
	out := make([]llm.Message, 0, len(calls)-answered)
	for _, call := range calls[answered:] {
		out = append(out, llm.Message{
			Role:       llm.RoleTool,
			ToolCallID: call.ID,
			ToolName:   call.Name,
			Content:    errorBody(ErrToolCallsBudget, "the call was not executed: the run ended before it could start"),
		})
	}
	return out
}

// Error kinds exposed as values so callers never branch on strings.
var (
	// ErrInvalidInput reports an unusable AgentInput or Config.
	ErrInvalidInput = errors.New("agent: invalid input")
	// ErrRoundsBudget means the round budget was exhausted.
	ErrRoundsBudget = errors.New("agent: round budget exhausted")
	// ErrToolCallsBudget means the tool-call budget was exhausted.
	ErrToolCallsBudget = errors.New("agent: tool call budget exhausted")
	// ErrTokenBudget means the token budget was exhausted.
	ErrTokenBudget = errors.New("agent: token budget exhausted")
	// ErrContextTooLarge means one request's INPUT would exceed the configured ceiling.
	//
	// It is distinct from ErrTokenBudget: that one fires when the run has spent its total,
	// this one fires BEFORE the request is sent because a single prompt is already too big to
	// pay for. Without it, the input side had no bound at all: the per-request ceiling only
	// capped the COMPLETION, and a run could assemble an arbitrarily large prompt (bounded
	// only by rounds x tool-result bytes) and be charged whatever it cost.
	ErrContextTooLarge = errors.New("agent: request context exceeds the input ceiling")
	// ErrRunAllocationExhausted means the run's budget allocation could not fund the next call
	// and no top-up was available. The provider wrapper translates the budget package's own
	// sentinel into this one, so the loop can classify it as a PAUSE without importing the
	// budget package (which would invert the dependency direction).
	ErrRunAllocationExhausted = errors.New("agent: run allocation exhausted")
	// ErrContentFiltered means the provider refused to continue.
	ErrContentFiltered = errors.New("agent: provider content filter stopped generation")
)

// ctxReason distinguishes caller cancellation from the run deadline.
func ctxReason(runCtx, parent context.Context) TerminationReason {
	if errors.Is(parent.Err(), context.Canceled) {
		return ReasonCancelled
	}
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		return ReasonTimeout
	}
	return ReasonCancelled
}

// toolErrorBody is the JSON the model sees for a failed tool call.
type toolErrorBody struct {
	Error    string `json:"error"`
	Category string `json:"category"`
	Message  string `json:"message"`
}

func classifyToolError(err error) string {
	switch {
	case errors.Is(err, tools.ErrDenied):
		return "denied"
	case errors.Is(err, tools.ErrArgsInvalid):
		return "invalid_arguments"
	case errors.Is(err, tools.ErrToolNotFound):
		return "unknown_tool"
	case errors.Is(err, tools.ErrToolDisabled):
		return "disabled"
	case errors.Is(err, tools.ErrTimeout):
		return "timeout"
	default:
		return "tool_failed"
	}
}

// toolErrorMessage is a fixed, non-leaky explanation for the model.
func toolErrorMessage(err error) string {
	switch classifyToolError(err) {
	case "denied":
		return "the platform refused this call; do not retry it and do not try to work around it"
	case "invalid_arguments":
		return "arguments did not satisfy the tool schema; correct them or choose another tool"
	case "unknown_tool":
		return "no such tool; only advertised tools can be called"
	case "disabled":
		return "this tool is disabled"
	case "timeout":
		return "the call exceeded its time budget"
	default:
		return "the tool failed; the failure was recorded"
	}
}

func errorBody(cause error, message string) string {
	body := toolErrorBody{
		Error:    "true",
		Category: classifyToolError(cause),
		Message:  message,
	}
	b, err := json.Marshal(body)
	if err != nil {
		return `{"error":true,"category":"tool_failed"}`
	}
	return string(b)
}

func lastAssistant(messages []llm.Message) string {
	for i := len(messages) - 1; i >= 0; i-- {
		if messages[i].Role == llm.RoleAssistant {
			return messages[i].Content
		}
	}
	return ""
}

// safeCall runs an observer callback and swallows panics.
func safeCall(fn func()) {
	defer func() { _ = recover() }()
	fn()
}

// sortStrings is a tiny insertion sort to avoid importing sort for short slices.
func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

var (
	_ Agent    = (*Loop)(nil)
	_ Observer = ObserverFuncs{}
)

// inputCeiling returns the input ceiling for one request, or 0 for "no ceiling".
//
// # The derivation, and why it has a floor
//
// When MaxInputTokensPerRequest is unset (0) it is derived from the completion ceiling, so a
// caller that only configures MaxTokensPerRequest still gets a bound.
//
// A plain 4x multiple is NOT enough: a legitimate system prompt plus tool descriptors is
// several hundred tokens regardless of how short the completion cap is, so with a small
// completion cap (128) a 4x rule yields a 512-token input ceiling and refuses the very first
// call. That is a false refusal, and it would make an operator think the agent is broken.
//
// So the derived ceiling is 4x the completion budget OR a floor of DefaultMinInputTokens,
// whichever is larger. The floor is what the PROMPT legitimately needs; the multiple is what
// the growing history is allowed to add on top.
func (l *Loop) inputCeiling() int {
	if l.cfg.MaxInputTokensPerRequest > 0 {
		return l.cfg.MaxInputTokensPerRequest
	}
	if l.cfg.MaxInputTokensPerRequest < 0 {
		return 0
	}
	if l.cfg.MaxTokensPerRequest <= 0 {
		return 0
	}
	derived := 4 * l.cfg.MaxTokensPerRequest
	if derived < DefaultMinInputTokens {
		return DefaultMinInputTokens
	}
	return derived
}

// DefaultMinInputTokens is the smallest derived input ceiling.
//
// It covers what a request legitimately carries before any history accumulates: the role
// system prompt (a few hundred tokens), the tool descriptors re-sent on every call (up to ~1k
// for the shipped set) and the goal. History and tool results grow on top of that, which is
// what the 4x completion multiple budgets for.
const DefaultMinInputTokens = 4096

// EstimatePromptTokens approximates the input size of one request.
//
// # Why an estimate is the right tool here
//
// The real tokenizer is the provider's. Counting exactly would need the model's tokenizer in
// the binary (a large dependency for a safety check) and would still drift. What this needs to
// answer is "is this prompt drastically too large", and a CONSERVATIVE over-estimate is the
// safe direction: it refuses earlier than strictly necessary, which costs a run, never money.
//
// The rule counts UTF-8 BYTES / 3 rather than characters or /4:
//   - English text is roughly 4 bytes/token, so /3 over-counts it slightly;
//   - CJK text is ~3 bytes per character and ~1 token per character, so /3 is about right;
//   - JSON, schemas and tool results (punctuation-heavy) tokenize worse than /4 implies.
//
// Tool descriptors count too: they are re-sent on every request and are not free.
func EstimatePromptTokens(req llm.Request) int {
	bytes := 0
	for _, m := range req.Messages {
		bytes += len(m.Role) + len(m.Content) + messageOverheadBytes
		for _, tc := range m.ToolCalls {
			bytes += len(tc.Name) + len(tc.ID) + len(tc.Arguments) + messageOverheadBytes
		}
	}
	for _, t := range req.Tools {
		bytes += len(t.Name) + len(t.Description) + len(t.InputSchema) + messageOverheadBytes
	}
	return bytes / 3
}

// messageOverheadBytes accounts for the role/role-separator framing every message carries in
// the wire format. It is deliberately generous: three tokens per message is closer to what a
// chat template emits than zero.
const messageOverheadBytes = 12 // ~3 tokens at 3 bytes/token

// maxTruncatedRetries bounds how many times a length-truncated reply is retried.
const maxTruncatedRetries = 1
