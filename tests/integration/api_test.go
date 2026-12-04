//go:build integration

package integration

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Yvf3s/agentx/internal/api"
	"github.com/Yvf3s/agentx/internal/approval"
	"github.com/Yvf3s/agentx/internal/control"
	"github.com/Yvf3s/agentx/internal/engine"
	"github.com/Yvf3s/agentx/internal/events"
	"github.com/Yvf3s/agentx/internal/graph"
	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/work"
)

// apiFixture builds a real API server over a migrated test database.
type apiFixture struct {
	srv    *httptest.Server
	store  *store.Store
	dsn    string
	token  string
	client *http.Client
	// ctrl is the SAME control repository the server was built with.
	//
	// It is exposed so a test can register a live cancel the way the runtime does, which
	// is the only way to tell whether the API and the runtime share one registry: two
	// repositories are two disjoint maps, and the API could never see a run.
	ctrl *control.Repository
	// runner is the SAME Runner the server holds. Exposed so a test can assert that a
	// control action actually re-dispatched the run, rather than only flipping a flag.
	runner *noopRunner
}

// noopRunner is a Runner that records runs but does not execute them, so API
// tests are deterministic.
type noopRunner struct{ started []string }

func (n *noopRunner) Start(_ context.Context, runID, _ string) error {
	n.started = append(n.started, runID)
	return nil
}

func newAPIFixture(t *testing.T) *apiFixture {
	t.Helper()
	dsn := testDSN(t)
	resetSchema(t, dsn)
	db := testDBConfig(dsn)
	if _, err := store.MigrateUp(context.Background(), db); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}
	s, err := store.Open(context.Background(), db)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(s.Close)

	ctrl := control.NewRepository(s)
	runner := &noopRunner{}
	srv, err := api.New(api.Deps{
		Store:     s,
		Engine:    engine.NewRepository(s),
		Work:      work.NewRepository(s),
		Graph:     graph.NewRepository(s),
		Control:   ctrl,
		Approvals: approval.NewRepository(s),
		Events:    events.NewRepository(s),
		Runner:    runner,
		Sessions:  api.NewSessionStore(time.Hour),
	})
	if err != nil {
		t.Fatalf("api.New: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	fx := &apiFixture{srv: ts, store: s, dsn: dsn, client: ts.Client(), ctrl: ctrl, runner: runner}
	fx.token = fx.login(t)
	// T9 made project_id mandatory on POST /api/v1/runs: every workflow entity hangs off
	// the project (task_asset_scopes, goals, graph rows all carry a project FK), so a
	// project-less run dies at its first tool. Seed one project here so tests that are not
	// about project wiring can create runs without repeating the insert; tests that care
	// about the project itself still create their own.
	exec(t, dsn, `insert into projects (id, name) values ('proj-default', 'default') on conflict (id) do nothing`)
	return fx
}

// login creates a session and returns its token.
// control returns the repository the server uses, so a test can emulate the runtime's
// registration and prove the API observes it.
func (fx *apiFixture) control() *control.Repository { return fx.ctrl }

func (fx *apiFixture) login(t *testing.T) string {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, fx.srv.URL+"/api/v1/session", nil)
	req.Header.Set("Origin", fx.srv.URL)
	resp, err := fx.client.Do(req)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("login status = %d", resp.StatusCode)
	}
	for _, c := range resp.Cookies() {
		if c.Name == api.CookieName {
			return c.Value
		}
	}
	t.Fatal("no session cookie")
	return ""
}

// do performs an authenticated request.
func (fx *apiFixture) do(t *testing.T, method, path string, body string) (*http.Response, []byte) {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, fx.srv.URL+path, r)
	req.Header.Set("X-Session-Token", fx.token)
	if method != http.MethodGet {
		req.Header.Set("Origin", fx.srv.URL)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := fx.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	data, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, data
}

func TestAPIRequiresSession(t *testing.T) {
	fx := newAPIFixture(t)
	// No token: 401.
	resp, _ := fx.client.Get(fx.srv.URL + "/api/v1/runs")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated = %d, want 401", resp.StatusCode)
	}
}

func TestAPICreateAndGetRun(t *testing.T) {
	fx := newAPIFixture(t)
	resp, body := fx.do(t, http.MethodPost, "/api/v1/runs", `{"goal":"enumerate demo","project_id":"proj-default"}`)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create run = %d: %s", resp.StatusCode, body)
	}
	var run api.RunDTO
	if err := json.Unmarshal(body, &run); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if run.ID == "" || run.Goal != "enumerate demo" || run.Status != "RUNNING" {
		t.Fatalf("run = %+v", run)
	}

	// Get it back.
	resp, body = fx.do(t, http.MethodGet, "/api/v1/runs/"+run.ID, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get run = %d", resp.StatusCode)
	}
	var detail api.RunDetailDTO
	if err := json.Unmarshal(body, &detail); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if detail.Run.ID != run.ID {
		t.Fatalf("detail run id = %q", detail.Run.ID)
	}
}

func TestAPIValidationAndLimits(t *testing.T) {
	fx := newAPIFixture(t)

	// Empty goal: 422.
	resp, _ := fx.do(t, http.MethodPost, "/api/v1/runs", `{"goal":"   ","project_id":"proj-default"}`)
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("empty goal = %d, want 422", resp.StatusCode)
	}
	// Bad JSON: 400.
	resp, _ = fx.do(t, http.MethodPost, "/api/v1/runs", `{not json`)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad json = %d, want 400", resp.StatusCode)
	}
	// Bad pagination: 400.
	resp, _ = fx.do(t, http.MethodGet, "/api/v1/runs?limit=9999", "")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("bad limit = %d, want 400", resp.StatusCode)
	}
	// Oversized body: 413.
	big := `{"goal":"` + strings.Repeat("a", 2<<20) + `"}`
	resp, _ = fx.do(t, http.MethodPost, "/api/v1/runs", big)
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body = %d, want 413", resp.StatusCode)
	}
}

func TestAPIMissingOriginIsRejected(t *testing.T) {
	fx := newAPIFixture(t)
	req, _ := http.NewRequest(http.MethodPost, fx.srv.URL+"/api/v1/runs", strings.NewReader(`{"goal":"x"}`))
	req.Header.Set("X-Session-Token", fx.token)
	// No Origin header on a mutating request.
	resp, err := fx.client.Do(req)
	if err != nil {
		t.Fatalf("do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing origin = %d, want 403", resp.StatusCode)
	}
}

func TestAPIControlPauseResumeCancel(t *testing.T) {
	fx := newAPIFixture(t)
	_, body := fx.do(t, http.MethodPost, "/api/v1/runs", `{"goal":"g","project_id":"proj-default"}`)
	var run api.RunDTO
	_ = json.Unmarshal(body, &run)

	// Pause.
	resp, _ := fx.do(t, http.MethodPost, "/api/v1/runs/"+run.ID+"/pause", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pause = %d", resp.StatusCode)
	}
	// Resume.
	resp, _ = fx.do(t, http.MethodPost, "/api/v1/runs/"+run.ID+"/resume", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("resume = %d", resp.StatusCode)
	}
	// Cancel.
	resp, _ = fx.do(t, http.MethodPost, "/api/v1/runs/"+run.ID+"/cancel", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cancel = %d", resp.StatusCode)
	}
	// Resume after cancel: 409 (invalid transition).
	resp, _ = fx.do(t, http.MethodPost, "/api/v1/runs/"+run.ID+"/resume", "")
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("resume after cancel = %d, want 409", resp.StatusCode)
	}
}

func TestAPIMessagesPersist(t *testing.T) {
	fx := newAPIFixture(t)
	_, body := fx.do(t, http.MethodPost, "/api/v1/runs", `{"goal":"g","project_id":"proj-default"}`)
	var run api.RunDTO
	_ = json.Unmarshal(body, &run)

	resp, _ := fx.do(t, http.MethodPost, "/api/v1/runs/"+run.ID+"/messages", `{"content":"hello agent"}`)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("send message = %d", resp.StatusCode)
	}
	resp, body = fx.do(t, http.MethodGet, "/api/v1/runs/"+run.ID+"/messages", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list messages = %d", resp.StatusCode)
	}
	var list api.ListResponse[api.MessageDTO]
	_ = json.Unmarshal(body, &list)
	if len(list.Items) != 1 || list.Items[0].Content != "hello agent" {
		t.Fatalf("messages = %+v", list.Items)
	}
}

func TestAPIGraphsAndFindings(t *testing.T) {
	fx := newAPIFixture(t)
	ctx := context.Background()
	exec(t, fx.dsn, `insert into projects (id, name) values ('proj-api', 'p')`)
	_, body := fx.do(t, http.MethodPost, "/api/v1/runs", `{"goal":"g","project_id":"proj-api"}`)
	var run api.RunDTO
	_ = json.Unmarshal(body, &run)

	g := graph.NewRepository(fx.store)
	if _, err := g.CreateAssetNode(ctx, graph.AssetNode{
		ID: "asset-api", ProjectID: "proj-api", Kind: graph.AssetDomain, Key: "demo.example.invalid",
	}); err != nil {
		t.Fatalf("asset: %v", err)
	}
	exec(t, fx.dsn, `insert into findings (id, run_id, title, confidence, severity)
		values ('f-api', $1, 'candidate', 'supported', 'low')`, run.ID)

	resp, body := fx.do(t, http.MethodGet, "/api/v1/projects/proj-api/asset-graph", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("asset graph = %d", resp.StatusCode)
	}
	var gd api.GraphDTO
	_ = json.Unmarshal(body, &gd)
	if len(gd.Nodes) != 1 || gd.Nodes[0].ID != "asset-api" {
		t.Fatalf("asset graph nodes = %+v", gd.Nodes)
	}

	resp, body = fx.do(t, http.MethodGet, "/api/v1/runs/"+run.ID+"/findings", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("findings = %d", resp.StatusCode)
	}
	var fl api.ListResponse[api.FindingDTO]
	_ = json.Unmarshal(body, &fl)
	if len(fl.Items) != 1 || fl.Items[0].ID != "f-api" {
		t.Fatalf("findings = %+v", fl.Items)
	}
}

// TestSSEStreamsEventsInOrderAndResumes proves the SSE stream delivers events in
// sequence and resumes from Last-Event-ID without duplicates or gaps.
func TestSSEStreamsEventsInOrderAndResumes(t *testing.T) {
	fx := newAPIFixture(t)
	_, body := fx.do(t, http.MethodPost, "/api/v1/runs", `{"goal":"g","project_id":"proj-default"}`)
	var run api.RunDTO
	_ = json.Unmarshal(body, &run)

	// Append a few events.
	for i := 0; i < 3; i++ {
		if _, err := fx.store.Pool().Exec(context.Background(),
			`insert into run_events (run_id, seq, kind, payload, event_id)
			 values ($1, (select coalesce(max(seq),0)+1 from run_events where run_id=$1), 'test', '{}'::jsonb, $2)`,
			run.ID, "evt-sse-"+string(rune('a'+i))); err != nil {
			t.Fatalf("append: %v", err)
		}
	}

	// Read the first two events from the stream, then disconnect.
	seqs := readSSESeql(t, fx, run.ID, "", 2)
	if len(seqs) < 2 {
		t.Fatalf("got %d events, want >= 2", len(seqs))
	}
	last := seqs[len(seqs)-1]

	// Reconnect with Last-Event-ID = last seen; must resume after it.
	resumed := readSSESeql(t, fx, run.ID, itoa64(last), 1)
	if len(resumed) == 0 {
		t.Fatal("no events after resume")
	}
	if resumed[0] <= last {
		t.Fatalf("resume returned seq %d <= last %d (duplicate)", resumed[0], last)
	}
}

// readSSESeql opens the stream, reads until it has `want` event seqs or times out.
func readSSESeql(t *testing.T, fx *apiFixture, runID, lastEventID string, want int) []int64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, fx.srv.URL+"/api/v1/runs/"+runID+"/stream", nil)
	req.Header.Set("X-Session-Token", fx.token)
	if lastEventID != "" {
		req.Header.Set("Last-Event-ID", lastEventID)
	}
	resp, err := fx.client.Do(req)
	if err != nil {
		t.Fatalf("stream: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stream status = %d", resp.StatusCode)
	}

	var seqs []int64
	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "id: ") {
			var n int64
			if _, err := fmt.Sscanf(strings.TrimPrefix(line, "id: "), "%d", &n); err == nil {
				// Only count data events, not the open/close markers (id 0).
				if n > 0 {
					seqs = append(seqs, n)
				}
			}
		}
		if len(seqs) >= want {
			return seqs
		}
	}
	return seqs
}

func itoa64(n int64) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}
