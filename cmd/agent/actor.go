package main

// Agent attribution for tool calls.
//
// A tool.call row must say WHICH agent made the call. Without a label the only available
// signal is position in the journal, and position is wrong the moment two workers run at
// once: an integration test with two interleaved workers proved the trace put each call in
// the OTHER worker's lane. A trace that confidently misattributes a dangerous action is
// worse than one that omits it.
//
// The label travels on the context: the executor that fronts the gateway knows the run,
// and the lifecycle knows which party (and which task) is executing. Wrapping the
// per-role executor makes "who is calling" a property of the call itself rather than
// something a reader has to infer afterwards.

import (
	"context"

	"github.com/Yvf3s/agentx/internal/agent"
	"github.com/Yvf3s/agentx/internal/engine"
	"github.com/Yvf3s/agentx/internal/tools"
)

// actor is the party making a tool call. It is carried on the context so the audit hook —
// which only sees the gateway event — can label the journal row.
type actor struct {
	// Agent is main | planner | worker.
	Agent string
	// TaskKey is the plan-local task for a worker; empty otherwise.
	TaskKey string
}

type actorKeyType struct{}

var actorKey actorKeyType

// withActor stamps the context with the calling party.
func withActor(ctx context.Context, a actor) context.Context {
	return context.WithValue(ctx, actorKey, a)
}

// actorOf reads the calling party, if one was stamped.
func actorOf(ctx context.Context) (actor, bool) {
	a, ok := ctx.Value(actorKey).(actor)
	return a, ok
}

// actorExecutor stamps every tool call it forwards with the calling party.
//
// It sits between the role's executor and the gateway, so a call is labelled by the code
// that dispatched it, not by whatever the gateway happened to observe around it.
type actorExecutor struct {
	inner tools.Executor
	act   actor
}

// stampingExecutor labels every call with whatever actor the CURRENT CONTEXT carries.
//
// This is the wrapper that actually reaches the gateway: internal/roles builds its own
// limitedExecutor around the executor it is given, so wrapping here is the only place that
// covers every role's calls. The per-party label is put on the context by withActorFor.
func stampingExecutor(inner tools.Executor) tools.Executor { return &stampFromCtx{inner: inner} }

type stampFromCtx struct{ inner tools.Executor }

func (s *stampFromCtx) Execute(ctx context.Context, req tools.ToolRequest) (tools.ToolResult, error) {
	if a, ok := actorOf(ctx); ok {
		if req.Agent == "" {
			req.Agent = a.Agent
		}
		if req.TaskKey == "" {
			req.TaskKey = a.TaskKey
		}
	}
	return s.inner.Execute(ctx, req)
}

func (s *stampFromCtx) Descriptors() []tools.ToolDescriptor { return s.inner.Descriptors() }

// WithActor labels every tool call made through inner.
func WithActor(inner tools.Executor, agentName, taskKey string) tools.Executor {
	return &actorExecutor{inner: inner, act: actor{Agent: agentName, TaskKey: taskKey}}
}

// Execute implements tools.Executor.
//
// It stamps BOTH: the request carries the label to the audit hook (which never sees this
// context), and the context carries it for code that runs during the call.
func (e *actorExecutor) Execute(ctx context.Context, req tools.ToolRequest) (tools.ToolResult, error) {
	if req.Agent == "" {
		req.Agent = e.act.Agent
	}
	if req.TaskKey == "" {
		req.TaskKey = e.act.TaskKey
	}
	return e.inner.Execute(withActor(ctx, e.act), req)
}

// Descriptors implements tools.Executor.
func (e *actorExecutor) Descriptors() []tools.ToolDescriptor { return e.inner.Descriptors() }

// actorFields renders the attribution for a journal row, or empty values when the call was
// made without a stamped context (the CLI's own pre-flight checks, tests).
func actorFields(ctx context.Context) (agentName, taskKey string) {
	if a, ok := actorOf(ctx); ok {
		return a.Agent, a.TaskKey
	}
	return "", ""
}

// WithActorFields copies the caller's attribution onto an audit event.
//
// The audit event is built inside the Gateway, which must not learn about agents: it knows
// a tool call, not a team. So the caller merges what its OWN context says onto the event
// right before journalling it. A call made outside any agent (pre-flight, tests) leaves
// both fields empty rather than guessing.
func applyActor(ctx context.Context, e *tools.AuditEvent) {
	// Only a fallback: the gateway already filled these from the request, which is the
	// channel that reaches the audit hook. An empty audit label means the call was made
	// without a stamped request, and this recovers the context's label when there is one.
	if e.Agent != "" {
		return
	}
	if a, ok := actorOf(ctx); ok {
		e.Agent, e.TaskKey = a.Agent, a.TaskKey
	}
}

// withActorFor stamps the context with the party about to run, and with the plan-local task
// when the lifecycle knows it.
//
// It is set on the CONTEXT rather than pushed into the assembler because attribution is a
// cmd/agent concern: internal/roles runs a party and does not know or care which task of a
// plan that party is working on. The Lifecycle sets taskKey for the duration of a worker.
func (l *lifecycle) withActorFor(ctx context.Context, party agent.Party) context.Context {
	a := actor{Agent: string(party)}
	if party == agent.PartyWorker {
		// Read from the CONTEXT: concurrent workers each carry their own key, so this can
		// never attribute one worker's tool call to another's lane.
		a.TaskKey = workerTask(ctx)
	}
	return withActor(ctx, a)
}

// workerTaskKey carries the plan-local task of the worker whose context this is.
type workerTaskKeyType struct{}

var workerTaskKey workerTaskKeyType

// withWorkerTask stamps the context with the plan-local task the worker is executing.
func withWorkerTask(ctx context.Context, key string) context.Context {
	return context.WithValue(ctx, workerTaskKey, key)
}

// workerTask reads the plan-local task from the context, if any.
func workerTask(ctx context.Context) string {
	k, _ := ctx.Value(workerTaskKey).(string)
	return k
}

// lifecycleEngine returns the journal repository for the lifecycle, or nil.
//
// `run --no-db` has no store and therefore no writer: the lifecycle still runs (that is the
// documented offline mode), it simply persists nothing. Dereferencing the writer here
// panicked that mode outright, which is why this is a named function rather than an inline
// field expression — the nil case is the one that breaks.
func lifecycleEngine(w *journalWriter) *engine.Repository {
	if w == nil {
		return nil
	}
	return w.repo
}
