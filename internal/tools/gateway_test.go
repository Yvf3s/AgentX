package tools_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Yvf3s/agentx/internal/tools"
	"github.com/Yvf3s/agentx/internal/tools/simulated"
)

// countingHandler records how many times it actually ran. Every negative test
// asserts zero: a refusal must produce no side effect.
type countingHandler struct {
	runs   atomic.Int64
	result tools.ToolResult
	err    error
	delay  time.Duration
	panics bool
}

func (h *countingHandler) Execute(ctx context.Context, in tools.Arguments) (tools.ToolResult, error) {
	h.runs.Add(1)
	if h.panics {
		panic("handler exploded")
	}
	if h.delay > 0 {
		select {
		case <-ctx.Done():
			return tools.ToolResult{}, ctx.Err()
		case <-time.After(h.delay):
		}
	}
	return h.result, h.err
}

const simpleSchema = `{
	"type": "object",
	"additionalProperties": false,
	"properties": {
		"target": {"type": "string", "minLength": 1, "maxLength": 64},
		"count":  {"type": "integer", "minimum": 1, "maximum": 5},
		"mode":   {"type": "string", "enum": ["read", "list"]},
		"flag":   {"type": "boolean"}
	},
	"required": ["target"]
}`

func newDesc(id string) tools.ToolDescriptor {
	return tools.ToolDescriptor{
		ID:            id,
		Version:       "1.0.0",
		Description:   "test tool",
		InputSchema:   json.RawMessage(simpleSchema),
		Risk:          tools.ToolRiskRead,
		Timeout:       2 * time.Second,
		Enabled:       true,
		RequiredPerms: nil,
	}
}

func allowAll() tools.Interceptor {
	return tools.InterceptorFunc(func(context.Context, tools.ToolRequest, tools.ToolDescriptor) (tools.PolicyDecision, error) {
		return tools.PolicyDecision{Verdict: tools.VerdictAllow}, nil
	})
}

func TestRegistryRegisterValidation(t *testing.T) {
	long := &countingHandler{}

	cases := []struct {
		name   string
		mutate func(*tools.ToolDescriptor, *tools.ToolHandler)
		want   error
	}{
		{"missing handler", func(_ *tools.ToolDescriptor, h *tools.ToolHandler) { *h = nil }, tools.ErrHandlerMissing},
		{"empty id", func(d *tools.ToolDescriptor, _ *tools.ToolHandler) { d.ID = "" }, tools.ErrSchemaInvalid},
		{"empty version", func(d *tools.ToolDescriptor, _ *tools.ToolHandler) { d.Version = "" }, tools.ErrSchemaInvalid},
		{"bad risk", func(d *tools.ToolDescriptor, _ *tools.ToolHandler) { d.Risk = "maybe" }, tools.ErrSchemaInvalid},
		{"negative timeout", func(d *tools.ToolDescriptor, _ *tools.ToolHandler) { d.Timeout = -time.Second }, tools.ErrSchemaInvalid},
		{"empty schema", func(d *tools.ToolDescriptor, _ *tools.ToolHandler) { d.InputSchema = nil }, tools.ErrSchemaInvalid},
		{"non-object schema", func(d *tools.ToolDescriptor, _ *tools.ToolHandler) {
			d.InputSchema = json.RawMessage(`{"type":"string"}`)
		}, tools.ErrSchemaInvalid},
		{"open schema", func(d *tools.ToolDescriptor, _ *tools.ToolHandler) {
			d.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":true,"properties":{}}`)
		}, tools.ErrSchemaInvalid},
		{"unsupported keyword", func(d *tools.ToolDescriptor, _ *tools.ToolHandler) {
			// A keyword that does not exist in JSON Schema. Annotation keywords such as
			// "format" and "default" are accepted on purpose: an MCP server publishes a
			// standard schema and uses them, and refusing one made a real tool
			// unregisterable.
			d.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"a":{"type":"string","x-not-a-keyword":1}}}`)
		}, tools.ErrSchemaInvalid},
		{"unknown property type", func(d *tools.ToolDescriptor, _ *tools.ToolHandler) {
			d.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"a":{"type":"array"}}}`)
		}, tools.ErrSchemaInvalid},
		{"required but undeclared", func(d *tools.ToolDescriptor, _ *tools.ToolHandler) {
			d.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{},"required":["ghost"]}`)
		}, tools.ErrSchemaInvalid},
		{"bad pattern", func(d *tools.ToolDescriptor, _ *tools.ToolHandler) {
			d.InputSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"a":{"type":"string","pattern":"("}}}`)
		}, tools.ErrSchemaInvalid},
		{"empty permission", func(d *tools.ToolDescriptor, _ *tools.ToolHandler) { d.RequiredPerms = []string{""} }, tools.ErrSchemaInvalid},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			desc := newDesc("x")
			var h tools.ToolHandler = long
			tc.mutate(&desc, &h)
			reg := tools.NewToolRegistry()
			err := reg.Register(desc, h)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Register() = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestRegistryRejectsDuplicate(t *testing.T) {
	reg := tools.NewToolRegistry()
	h := &countingHandler{}
	if err := reg.Register(newDesc("dup"), h); err != nil {
		t.Fatalf("first register: %v", err)
	}
	if err := reg.Register(newDesc("dup"), h); !errors.Is(err, tools.ErrDuplicateTool) {
		t.Fatalf("second register = %v, want ErrDuplicateTool", err)
	}
}

func TestGatewayRequiresInterceptor(t *testing.T) {
	reg := tools.NewToolRegistry()
	if _, err := tools.NewGateway(tools.GatewayOptions{Registry: reg}); !errors.Is(err, tools.ErrNoGuard) {
		t.Fatalf("NewGateway without interceptor = %v, want ErrNoGuard", err)
	}
	if _, err := tools.NewGateway(tools.GatewayOptions{Interceptor: allowAll()}); !errors.Is(err, tools.ErrNoGuard) {
		t.Fatalf("NewGateway without registry = %v, want ErrNoGuard", err)
	}
}

func TestGatewaySchemaRejectionsProduceNoSideEffects(t *testing.T) {
	cases := []struct {
		name string
		args string
	}{
		{"missing required", `{}`},
		{"unexpected property", `{"target":"a","extra":1}`},
		{"wrong type", `{"target":42}`},
		{"too long", `{"target":"` + strings.Repeat("a", 65) + `"}`},
		{"empty string", `{"target":""}`},
		{"below minimum", `{"target":"a","count":0}`},
		{"above maximum", `{"target":"a","count":6}`},
		{"float for integer", `{"target":"a","count":1.5}`},
		{"string for integer", `{"target":"a","count":"2"}`},
		{"enum violation", `{"target":"a","mode":"write"}`},
		{"bool as string", `{"target":true}`},
		{"not an object", `["target"]`},
		{"invalid json", `{"target":`},
		{"trailing data", `{"target":"a"} {"b":1}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &countingHandler{}
			reg := tools.NewToolRegistry()
			if err := reg.Register(newDesc("t"), h); err != nil {
				t.Fatalf("register: %v", err)
			}
			gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: allowAll()})
			if err != nil {
				t.Fatalf("gateway: %v", err)
			}

			_, callErr := gw.Call(context.Background(), tools.ToolRequest{ToolID: "t", Args: json.RawMessage(tc.args)})
			if !errors.Is(callErr, tools.ErrArgsInvalid) {
				t.Fatalf("Call() = %v, want ErrArgsInvalid", callErr)
			}
			if n := h.runs.Load(); n != 0 {
				t.Fatalf("handler ran %d time(s) for schema-invalid arguments; must be 0", n)
			}
		})
	}
}

func TestGatewayUnknownAndDisabledToolsNeverExecute(t *testing.T) {
	h := &countingHandler{}
	reg := tools.NewToolRegistry()
	if err := reg.Register(newDesc("known"), h); err != nil {
		t.Fatalf("register: %v", err)
	}
	gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: allowAll()})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}

	_, err = gw.Call(context.Background(), tools.ToolRequest{ToolID: "rm_rf", Args: json.RawMessage(`{"target":"/"}`)})
	if !errors.Is(err, tools.ErrToolNotFound) {
		t.Fatalf("unknown tool = %v, want ErrToolNotFound", err)
	}

	if err := reg.SetEnabled("known", false); err != nil {
		t.Fatalf("disable: %v", err)
	}
	_, err = gw.Call(context.Background(), tools.ToolRequest{ToolID: "known", Args: json.RawMessage(`{"target":"a"}`)})
	if !errors.Is(err, tools.ErrToolDisabled) {
		t.Fatalf("disabled tool = %v, want ErrToolDisabled", err)
	}
	if n := h.runs.Load(); n != 0 {
		t.Fatalf("handler ran %d time(s); must be 0", n)
	}

	// Disabled tools must not be advertised to the model.
	for _, d := range gw.Descriptors() {
		if d.ID == "known" {
			t.Fatal("disabled tool still advertised")
		}
	}
}

func TestGatewayPolicyVerdicts(t *testing.T) {
	cases := []struct {
		name    string
		verdict tools.Verdict
		decErr  error
	}{
		{"deny", tools.VerdictDeny, nil},
		{"out of scope", tools.VerdictOutOfScope, nil},
		{"require approval (no approval store in phase 1)", tools.VerdictRequireApproval, nil},
		{"unknown verdict", tools.Verdict("ALLOW_MAYBE"), nil},
		{"interceptor error", tools.VerdictAllow, errors.New("policy backend down")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &countingHandler{}
			reg := tools.NewToolRegistry()
			if err := reg.Register(newDesc("t"), h); err != nil {
				t.Fatalf("register: %v", err)
			}
			interceptor := tools.InterceptorFunc(func(context.Context, tools.ToolRequest, tools.ToolDescriptor) (tools.PolicyDecision, error) {
				if tc.decErr != nil {
					return tools.PolicyDecision{}, tc.decErr
				}
				return tools.PolicyDecision{Verdict: tc.verdict, Reason: "test verdict"}, nil
			})
			gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: interceptor})
			if err != nil {
				t.Fatalf("gateway: %v", err)
			}

			_, callErr := gw.Call(context.Background(), tools.ToolRequest{ToolID: "t", Args: json.RawMessage(`{"target":"a"}`)})
			if !errors.Is(callErr, tools.ErrDenied) {
				t.Fatalf("Call() = %v, want ErrDenied", callErr)
			}
			if n := h.runs.Load(); n != 0 {
				t.Fatalf("handler ran %d time(s) after refusal; must be 0", n)
			}
			if st := gw.Stats(); st.Executed != 0 || st.Refused != 1 {
				t.Fatalf("stats = %+v, want executed=0 refused=1", st)
			}
		})
	}
}

func TestGatewayAllowExecutesAndAudits(t *testing.T) {
	h := &countingHandler{result: tools.ToolResult{Content: "ok"}}
	reg := tools.NewToolRegistry()
	if err := reg.Register(newDesc("t"), h); err != nil {
		t.Fatalf("register: %v", err)
	}

	var events []tools.AuditEvent
	gw, err := tools.NewGateway(tools.GatewayOptions{
		Registry:    reg,
		Interceptor: allowAll(),
		Audit:       func(e tools.AuditEvent) { events = append(events, e) },
	})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}

	res, err := gw.Call(context.Background(), tools.ToolRequest{ToolID: "t", Args: json.RawMessage(`{"target":"a"}`), RunID: "run-1", CallID: "call-1"})
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if res.Content != "ok" {
		t.Errorf("content = %q", res.Content)
	}
	if n := h.runs.Load(); n != 1 {
		t.Fatalf("handler ran %d times, want 1", n)
	}
	if len(events) != 1 {
		t.Fatalf("audit events = %d, want 1", len(events))
	}
	e := events[0]
	if e.Decision != string(tools.VerdictAllow) || e.ToolID != "t" || e.RunID != "run-1" || e.CallID != "call-1" {
		t.Errorf("audit event = %+v", e)
	}
	if !strings.HasPrefix(e.ArgsDigest, "sha256:") {
		t.Errorf("args digest = %q", e.ArgsDigest)
	}
}

// TestGatewayAuditCoversRefusals: an operator must be able to see attempted
// but refused calls, not only executed ones.
func TestGatewayAuditCoversRefusals(t *testing.T) {
	reg := tools.NewToolRegistry()
	var events []tools.AuditEvent
	gw, err := tools.NewGateway(tools.GatewayOptions{
		Registry:    reg,
		Interceptor: allowAll(),
		Audit:       func(e tools.AuditEvent) { events = append(events, e) },
	})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}
	_, _ = gw.Call(context.Background(), tools.ToolRequest{ToolID: "ghost"})
	if len(events) != 1 || events[0].Decision != string(tools.VerdictDeny) {
		t.Fatalf("expected one DENY audit event, got %+v", events)
	}
}

func TestGatewayTimeoutAndCancellation(t *testing.T) {
	t.Run("descriptor timeout", func(t *testing.T) {
		h := &countingHandler{delay: 200 * time.Millisecond}
		desc := newDesc("slow")
		desc.Timeout = 20 * time.Millisecond
		reg := tools.NewToolRegistry()
		if err := reg.Register(desc, h); err != nil {
			t.Fatalf("register: %v", err)
		}
		gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: allowAll()})
		if err != nil {
			t.Fatalf("gateway: %v", err)
		}
		_, callErr := gw.Call(context.Background(), tools.ToolRequest{ToolID: "slow", Args: json.RawMessage(`{"target":"a"}`)})
		if !errors.Is(callErr, tools.ErrTimeout) {
			t.Fatalf("Call() = %v, want ErrTimeout", callErr)
		}
	})

	t.Run("caller cancellation", func(t *testing.T) {
		h := &countingHandler{delay: 2 * time.Second}
		reg := tools.NewToolRegistry()
		if err := reg.Register(newDesc("slow"), h); err != nil {
			t.Fatalf("register: %v", err)
		}
		gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: allowAll()})
		if err != nil {
			t.Fatalf("gateway: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			time.Sleep(10 * time.Millisecond)
			cancel()
		}()
		start := time.Now()
		_, callErr := gw.Call(ctx, tools.ToolRequest{ToolID: "slow", Args: json.RawMessage(`{"target":"a"}`)})
		if !errors.Is(callErr, tools.ErrTimeout) {
			t.Fatalf("Call() = %v, want ErrTimeout", callErr)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("cancellation took %s, expected prompt return", elapsed)
		}
	})

	t.Run("cancelled before call", func(t *testing.T) {
		h := &countingHandler{}
		reg := tools.NewToolRegistry()
		if err := reg.Register(newDesc("t"), h); err != nil {
			t.Fatalf("register: %v", err)
		}
		gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: allowAll()})
		if err != nil {
			t.Fatalf("gateway: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, callErr := gw.Call(ctx, tools.ToolRequest{ToolID: "t", Args: json.RawMessage(`{"target":"a"}`)})
		if !errors.Is(callErr, tools.ErrTimeout) {
			t.Fatalf("Call() = %v, want ErrTimeout", callErr)
		}
		if n := h.runs.Load(); n != 0 {
			t.Fatalf("handler ran %d times with a cancelled context", n)
		}
	})
}

func TestGatewayRecoversHandlerPanic(t *testing.T) {
	h := &countingHandler{panics: true}
	reg := tools.NewToolRegistry()
	if err := reg.Register(newDesc("boom"), h); err != nil {
		t.Fatalf("register: %v", err)
	}
	gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: allowAll()})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}
	_, callErr := gw.Call(context.Background(), tools.ToolRequest{ToolID: "boom", Args: json.RawMessage(`{"target":"a"}`)})
	if !errors.Is(callErr, tools.ErrHandler) {
		t.Fatalf("Call() = %v, want ErrHandler", callErr)
	}
}

func TestGatewayTruncatesLargeResults(t *testing.T) {
	h := &countingHandler{result: tools.ToolResult{Content: strings.Repeat("x", 5000)}}
	reg := tools.NewToolRegistry()
	if err := reg.Register(newDesc("big"), h); err != nil {
		t.Fatalf("register: %v", err)
	}
	gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: allowAll(), MaxResultBytes: 100})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}
	res, callErr := gw.Call(context.Background(), tools.ToolRequest{ToolID: "big", Args: json.RawMessage(`{"target":"a"}`)})
	if callErr != nil {
		t.Fatalf("Call: %v", callErr)
	}
	if !res.Truncated {
		t.Error("expected Truncated=true")
	}
	if len(res.Content) > 120 {
		t.Errorf("content length = %d, expected bounded", len(res.Content))
	}
}

func TestSimulatedToolsThroughGateway(t *testing.T) {
	echoDesc, echoHandler := simulated.NewEcho()
	lookupDesc, lookupHandler := simulated.NewAssetLookup()

	reg := tools.NewToolRegistry()
	if err := reg.Register(echoDesc, echoHandler); err != nil {
		t.Fatalf("register echo: %v", err)
	}
	if err := reg.Register(lookupDesc, lookupHandler); err != nil {
		t.Fatalf("register asset_lookup: %v", err)
	}
	gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: allowAll()})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}

	t.Run("echo", func(t *testing.T) {
		res, callErr := gw.Call(context.Background(), tools.ToolRequest{
			ToolID: simulated.EchoToolID,
			Args:   json.RawMessage(`{"message":"hello"}`),
		})
		if callErr != nil {
			t.Fatalf("Call: %v", callErr)
		}
		if !strings.Contains(res.Content, "hello") {
			t.Errorf("content = %q", res.Content)
		}
	})

	t.Run("asset lookup hit", func(t *testing.T) {
		res, callErr := gw.Call(context.Background(), tools.ToolRequest{
			ToolID: simulated.AssetLookupToolID,
			Args:   json.RawMessage(`{"query":"demo.example.invalid"}`),
		})
		if callErr != nil {
			t.Fatalf("Call: %v", callErr)
		}
		var payload struct {
			Count int `json:"count"`
		}
		if err := json.Unmarshal([]byte(res.Content), &payload); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if payload.Count != 1 {
			t.Errorf("count = %d, want 1", payload.Count)
		}
	})

	t.Run("asset lookup rejects shell metacharacters", func(t *testing.T) {
		_, callErr := gw.Call(context.Background(), tools.ToolRequest{
			ToolID: simulated.AssetLookupToolID,
			Args:   json.RawMessage(`{"query":"demo; rm -rf /"}`),
		})
		if !errors.Is(callErr, tools.ErrArgsInvalid) {
			t.Fatalf("Call() = %v, want ErrArgsInvalid", callErr)
		}
	})

	t.Run("asset lookup miss", func(t *testing.T) {
		res, callErr := gw.Call(context.Background(), tools.ToolRequest{
			ToolID: simulated.AssetLookupToolID,
			Args:   json.RawMessage(`{"query":"absent.example.invalid"}`),
		})
		if callErr != nil {
			t.Fatalf("Call: %v", callErr)
		}
		if !strings.Contains(res.Content, `"count":0`) {
			t.Errorf("content = %q", res.Content)
		}
	})
}

func TestReadFixtureConfinement(t *testing.T) {
	dir := t.TempDir()
	writeFixture(t, dir, "notes.txt", "fixture body")

	desc, handler, err := simulated.NewReadFixture(dir)
	if err != nil {
		t.Fatalf("NewReadFixture: %v", err)
	}
	reg := tools.NewToolRegistry()
	if err := reg.Register(desc, handler); err != nil {
		t.Fatalf("register: %v", err)
	}
	gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: allowAll()})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}

	t.Run("reads inside root", func(t *testing.T) {
		res, callErr := gw.Call(context.Background(), tools.ToolRequest{
			ToolID: simulated.ReadFixtureToolID,
			Args:   json.RawMessage(`{"name":"notes.txt"}`),
		})
		if callErr != nil {
			t.Fatalf("Call: %v", callErr)
		}
		if res.Content != "fixture body" {
			t.Errorf("content = %q", res.Content)
		}
	})

	for _, bad := range []string{
		`{"name":"../../etc/passwd"}`,
		`{"name":"/etc/passwd"}`,
		`{"name":".."}`,
		`{"name":"a/b"}`,
		`{"name":""}`,
	} {
		t.Run("rejects "+bad, func(t *testing.T) {
			_, callErr := gw.Call(context.Background(), tools.ToolRequest{
				ToolID: simulated.ReadFixtureToolID,
				Args:   json.RawMessage(bad),
			})
			if callErr == nil {
				t.Fatalf("expected refusal for %s", bad)
			}
			if !errors.Is(callErr, tools.ErrArgsInvalid) && !errors.Is(callErr, tools.ErrHandler) {
				t.Fatalf("Call() = %v, want schema/handler refusal", callErr)
			}
		})
	}
}

func TestReadFixtureRequiresExistingDirectory(t *testing.T) {
	if _, _, err := simulated.NewReadFixture("/nonexistent-fixture-dir-xyz"); err == nil {
		t.Fatal("expected error for missing fixture root")
	}
}

func TestRegistryConcurrentRegistrationIsSafe(t *testing.T) {
	reg := tools.NewToolRegistry()
	const n = 32
	done := make(chan struct{})
	for i := 0; i < n; i++ {
		go func(i int) {
			defer func() { done <- struct{}{} }()
			id := "tool-" + string(rune('a'+i%26)) + "-" + string(rune('a'+i/26))
			_ = reg.Register(newDesc(id), &countingHandler{})
		}(i)
	}
	for i := 0; i < n; i++ {
		<-done
	}
	if len(reg.Descriptors()) == 0 {
		t.Fatal("registry empty after concurrent registration")
	}
}

func writeFixture(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := writeFile(dir, name, body); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
}
func writeFile(dir, name, body string) error {
	return os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600)
}

// TestGatewayRefusesWhenCancelledDuringPolicyHook pins the reviewer-found
// defect: a policy hook may outlive the run deadline, and an ALLOW decision
// that arrives after cancellation must not start a side effect.
func TestGatewayRefusesWhenCancelledDuringPolicyHook(t *testing.T) {
	h := &countingHandler{}
	reg := tools.NewToolRegistry()
	if err := reg.Register(newDesc("t"), h); err != nil {
		t.Fatalf("register: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	interceptor := tools.InterceptorFunc(func(context.Context, tools.ToolRequest, tools.ToolDescriptor) (tools.PolicyDecision, error) {
		cancel() // the run deadline fires while policy is deciding
		return tools.PolicyDecision{Verdict: tools.VerdictAllow}, nil
	})
	gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: interceptor})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}

	_, callErr := gw.Call(ctx, tools.ToolRequest{ToolID: "t", Args: json.RawMessage(`{"target":"a"}`)})
	if !errors.Is(callErr, tools.ErrTimeout) {
		t.Fatalf("Call() = %v, want ErrTimeout", callErr)
	}
	if n := h.runs.Load(); n != 0 {
		t.Fatalf("handler ran %d time(s) after cancellation during policy; must be 0", n)
	}
}

// TestPatternIsAnchored pins whole-string pattern semantics.
func TestPatternIsAnchored(t *testing.T) {
	desc := newDesc("p")
	desc.InputSchema = json.RawMessage(`{
		"type":"object",
		"additionalProperties":false,
		"properties":{"digits":{"type":"string","pattern":"[0-9]+"}},
		"required":["digits"]
	}`)
	h := &countingHandler{}
	reg := tools.NewToolRegistry()
	if err := reg.Register(desc, h); err != nil {
		t.Fatalf("register: %v", err)
	}
	gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: allowAll()})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}

	if _, callErr := gw.Call(context.Background(), tools.ToolRequest{
		ToolID: "p", Args: json.RawMessage(`{"digits":"abc123def"}`),
	}); !errors.Is(callErr, tools.ErrArgsInvalid) {
		t.Fatalf("unanchored match accepted: %v", callErr)
	}
	if n := h.runs.Load(); n != 0 {
		t.Fatalf("handler ran %d time(s); must be 0", n)
	}
	if _, callErr := gw.Call(context.Background(), tools.ToolRequest{
		ToolID: "p", Args: json.RawMessage(`{"digits":"123"}`),
	}); callErr != nil {
		t.Fatalf("anchored value rejected: %v", callErr)
	}
}

// TestTruncateHonoursBound keeps the documented bound exact.
func TestTruncateHonoursBound(t *testing.T) {
	h := &countingHandler{result: tools.ToolResult{Content: strings.Repeat("é", 500)}}
	reg := tools.NewToolRegistry()
	if err := reg.Register(newDesc("big"), h); err != nil {
		t.Fatalf("register: %v", err)
	}
	gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: allowAll(), MaxResultBytes: 40})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}
	res, callErr := gw.Call(context.Background(), tools.ToolRequest{ToolID: "big", Args: json.RawMessage(`{"target":"a"}`)})
	if callErr != nil {
		t.Fatalf("Call: %v", callErr)
	}
	if !res.Truncated {
		t.Fatal("expected truncation")
	}
	if len(res.Content) > 40 {
		t.Fatalf("content length %d exceeds the bound of 40", len(res.Content))
	}
	if !utf8.ValidString(res.Content) {
		t.Fatal("truncation split a rune")
	}
}
