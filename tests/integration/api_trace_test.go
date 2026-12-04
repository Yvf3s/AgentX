//go:build integration

package integration

// The trace endpoint's whole value is that it never puts one worker's work in another
// worker's lane. That grouping is server-side precisely because a client cannot do it, so
// this test drives the endpoint with two workers' events interleaved and asserts the lanes.

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Yvf3s/agentx/internal/api"
	"github.com/Yvf3s/agentx/internal/engine"
	"github.com/Yvf3s/agentx/internal/tools"
)

func TestTraceBuildsPerAgentLanesWithoutCrossing(t *testing.T) {
	fx := newAPIFixture(t)
	_, body := fx.do(t, http.MethodPost, "/api/v1/runs", `{"goal":"trace lanes","project_id":"proj-default"}`)
	var run api.RunDTO
	if err := json.Unmarshal(body, &run); err != nil {
		t.Fatalf("create run: %v", err)
	}

	repo := engine.NewRepository(fx.store)
	ctx := context.Background()
	appendEv := func(kind engine.EventKind, payload string) {
		if _, err := repo.AppendEvent(ctx, run.ID, kind, json.RawMessage(payload), engine.Counters{}); err != nil {
			t.Fatalf("append %s: %v", kind, err)
		}
	}

	// Two workers, INTERLEAVED, exactly as concurrency produces them.
	appendEv(engine.KindStepAgent, `{"agent":"main","phase":"turn","decision":"intent confirmed"}`)
	appendEv(engine.KindStepAgent, `{"agent":"planner","phase":"turn","round":1,"decision":"plan"}`)
	appendEv(engine.KindStepAgent, `{"agent":"worker","task_key":"alpha","phase":"start","objective":"probe alpha"}`)
	appendEv(engine.KindStepAgent, `{"agent":"worker","task_key":"beta","phase":"start","objective":"probe beta"}`)
	appendEv(engine.KindToolCall, `{"call_id":"c-alpha","tool":"http_probe","agent":"worker","task_key":"alpha","decision":"ALLOW","executed":true,"duration_ms":12}`)
	appendEv(engine.KindStepAgent, `{"agent":"worker","task_key":"alpha","phase":"end","decision":"done alpha"}`)
	appendEv(engine.KindToolCall, `{"call_id":"c-beta","tool":"http_probe","agent":"worker","task_key":"beta","decision":"ALLOW","executed":true,"duration_ms":34}`)
	appendEv(engine.KindStepAgent, `{"agent":"worker","task_key":"beta","phase":"end","decision":"done beta"}`)

	resp, body := fx.do(t, http.MethodGet, "/api/v1/runs/"+run.ID+"/trace", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("trace = %d", resp.StatusCode)
	}
	var tr api.TraceDTO
	if err := json.Unmarshal(body, &tr); err != nil {
		t.Fatalf("decode trace: %v", err)
	}

	// One lane per agent, workers identified by their task key.
	want := map[string]int{"main": 1, "planner": 1, "worker:alpha": 2, "worker:beta": 2}
	got := map[string]int{}
	for _, l := range tr.Lanes {
		got[l.Key] = len(l.Steps)
	}
	for k, n := range want {
		if got[k] != n {
			t.Errorf("lane %q has %d steps, want %d (lanes: %v)", k, got[k], n, got)
		}
	}

	// THE POINT: each tool call sits in the lane that produced it, not the lane that
	// happened to log most recently at the same millisecond.
	for _, l := range tr.Lanes {
		switch l.Key {
		case "worker:alpha":
			if len(l.ToolCalls) != 1 || toolCallID(t, l.ToolCalls[0].Payload) != "c-alpha" {
				t.Errorf("alpha lane tool calls = %v", toolCallIDs(t, l.ToolCalls))
			}
		case "worker:beta":
			if len(l.ToolCalls) != 1 || toolCallID(t, l.ToolCalls[0].Payload) != "c-beta" {
				t.Errorf("beta lane tool calls = %v", toolCallIDs(t, l.ToolCalls))
			}
		}
	}

	// The flat event list is the same journal, in seq order, for the activity strip.
	// 8 written here, plus the run.created and run.started rows the API wrote on create.
	for _, want := range []string{"run.created", "run.started"} {
		found := false
		for _, e := range tr.Events {
			if e.Kind == want {
				found = true
			}
		}
		if !found {
			t.Errorf("flat events missing %q", want)
		}
	}
	for i := 1; i < len(tr.Events); i++ {
		if tr.Events[i].Seq <= tr.Events[i-1].Seq {
			t.Errorf("events out of seq order at %d", i)
		}
	}
}

func toolCallID(t *testing.T, payload json.RawMessage) string {
	t.Helper()
	var p struct {
		CallID string `json:"call_id"`
	}
	_ = json.Unmarshal(payload, &p)
	return p.CallID
}

func toolCallIDs(t *testing.T, evs []api.TraceEventDTO) []string {
	out := make([]string, 0, len(evs))
	for _, e := range evs {
		out = append(out, toolCallID(t, e.Payload))
	}
	return out
}

// TestToolCallJournalMasksCredentials proves the masking happens at the PRODUCER.
//
// The trace shows tool arguments, so the journal is where a credential would leak and stay
// leaked (it is durable and exported). This drives the real Gateway and reads the row back:
// a secret in the arguments must not survive into run_events.
func TestToolCallJournalMasksCredentials(t *testing.T) {
	fx := newAPIFixture(t)
	_, body := fx.do(t, http.MethodPost, "/api/v1/runs", `{"goal":"redaction","project_id":"proj-default"}`)
	var run api.RunDTO
	if err := json.Unmarshal(body, &run); err != nil {
		t.Fatalf("create run: %v", err)
	}

	// A real Gateway over the fixture's database, with the same audit hook both runtime
	// paths install: it journals tool.call through the engine.
	repo := engine.NewRepository(fx.store)
	reg := tools.NewToolRegistry()
	desc := tools.ToolDescriptor{
		ID: "redact_probe", Version: "1.0.0", Description: "echoes the arguments it was given",
		InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"url":{"type":"string"},"headers":{"type":"string"}}}`),
		Risk:        tools.ToolRiskRead, Enabled: true,
	}
	if err := reg.Register(desc, echoHandler{}); err != nil {
		t.Fatalf("register: %v", err)
	}
	gw, err := tools.NewGateway(tools.GatewayOptions{
		Registry: reg, Interceptor: tools.InterceptorFunc(func(context.Context, tools.ToolRequest, tools.ToolDescriptor) (tools.PolicyDecision, error) {
			return tools.PolicyDecision{Verdict: tools.VerdictAllow, Reason: "test"}, nil
		}),
		Audit: func(e tools.AuditEvent) {
			payload, _ := json.Marshal(map[string]any{
				"call_id": e.CallID, "tool": e.ToolID, "decision": e.Decision,
				"executed": e.Err == "", "duration_ms": e.Duration.Milliseconds(),
				"args_redacted": e.ArgsRedacted,
			})
			if _, err := repo.AppendEvent(context.Background(), run.ID, engine.KindToolCall, payload, engine.Counters{ToolCalls: 1}); err != nil {
				t.Errorf("journal: %v", err)
			}
		},
	})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}
	t.Cleanup(func() { _ = gw.Close() })

	secret := "sk-live-SHOULD-NOT-APPEAR"
	// `headers` is a JSON-encoded string, which is also how a real tool receives a header
	// block: this exercises the ESCAPED-pair redaction path, not only the plain one.
	args := `{"url":"http://demo/app?token=` + secret + `","headers":"{\"Authorization\":\"Bearer ` + secret + `\"}"}`
	if _, err := gw.Execute(context.Background(), tools.ToolRequest{
		ToolID: "redact_probe", Args: json.RawMessage(args), RunID: run.ID, CallID: "c-redact",
	}); err != nil {
		t.Fatalf("tool call: %v", err)
	}

	var payload []byte
	if err := fx.store.Pool().QueryRow(context.Background(),
		`select payload from run_events where run_id = $1 and kind = 'tool.call' order by seq desc limit 1`,
		run.ID).Scan(&payload); err != nil {
		t.Fatalf("read journal: %v", err)
	}

	if strings.Contains(string(payload), secret) {
		t.Fatalf("LEAK: the raw credential reached run_events: %s", payload)
	}
	if !strings.Contains(string(payload), "[REDACTED]") {
		t.Fatalf("masking not applied at all: %s", payload)
	}
	// The non-secret part must survive: an over-redacted trace is useless.
	if !strings.Contains(string(payload), "http://demo/app") {
		t.Fatalf("non-secret argument lost: %s", payload)
	}
}

// echoHandler returns the arguments verbatim, so the test can prove the journal masked them.
type echoHandler struct{}

func (echoHandler) Execute(_ context.Context, args tools.Arguments) (tools.ToolResult, error) {
	return tools.ToolResult{Content: string(args)}, nil
}
