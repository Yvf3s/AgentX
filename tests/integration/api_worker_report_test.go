//go:build integration

package integration

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/Yvf3s/agentx/internal/api"
	"github.com/Yvf3s/agentx/internal/engine"
)

// TestAPIWorkerReportCarriesEveryField proves the workspace receives the WHOLE
// worker handoff, not just its status.
//
// The report is the only place an operator can audit what a worker actually did
// ("it ran" is not a handoff). The API decodes the journaled envelope into
// WorkerReportDTO, and a decoder that silently drops completed/observations/
// unfinished turns the workspace into a status list while every test still passes.
// This pins each field end to end: journal row in, HTTP JSON out.
func TestAPIWorkerReportCarriesEveryField(t *testing.T) {
	fx := newAPIFixture(t)
	_, body := fx.do(t, http.MethodPost, "/api/v1/runs", `{"goal":"worker report fields","project_id":"proj-default"}`)
	var run api.RunDTO
	if err := json.Unmarshal(body, &run); err != nil {
		t.Fatalf("create run: %v", err)
	}

	// The envelope below is exactly what cmd/agent journals (worker_report.go).
	payload := json.RawMessage(`{
		"task_id":"task-scan-1","key":"scan","status":"COMPLETED",
		"completed":["probed /","probed /login"],
		"observations":["Server: Apache/2.4.51 (Debian)","status 200 on /"],
		"evidence_ids":["ev-1"],"finding_ids":["f-1"],
		"unfinished":["did not enumerate /api"],
		"stop_reason":"","stopped_by":"worker_timeout","follow_up_hint":"try /api/v1",
		"suggests_follow_up":true,
		"usage":{"requests":7,"tool_calls":5,"cost_usd":0.0123,"elapsed_seconds":42.5}
	}`)
	repo := engine.NewRepository(fx.store)
	if _, err := repo.AppendEvent(context.Background(), run.ID, engine.KindWorkerReport, payload, engine.Counters{}); err != nil {
		t.Fatalf("append worker.report: %v", err)
	}

	resp, body := fx.do(t, http.MethodGet, "/api/v1/runs/"+run.ID, "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get run = %d", resp.StatusCode)
	}
	var detail api.RunDetailDTO
	if err := json.Unmarshal(body, &detail); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if len(detail.WorkerReports) != 1 {
		t.Fatalf("worker_reports = %d, want 1", len(detail.WorkerReports))
	}
	got := detail.WorkerReports[0]

	if got.TaskID != "task-scan-1" || got.Key != "scan" || got.Status != "COMPLETED" {
		t.Errorf("identity = %q/%q/%q", got.TaskID, got.Key, got.Status)
	}
	if len(got.Completed) != 2 || got.Completed[0] != "probed /" {
		t.Errorf("completed = %v, want the worker's two finished steps", got.Completed)
	}
	if len(got.Observations) != 2 || got.Observations[0] != "Server: Apache/2.4.51 (Debian)" {
		t.Errorf("observations = %v, want the real observations", got.Observations)
	}
	if len(got.EvidenceIDs) != 1 || got.EvidenceIDs[0] != "ev-1" {
		t.Errorf("evidence_ids = %v", got.EvidenceIDs)
	}
	if len(got.FindingIDs) != 1 || got.FindingIDs[0] != "f-1" {
		t.Errorf("finding_ids = %v", got.FindingIDs)
	}
	if len(got.Unfinished) != 1 || got.Unfinished[0] != "did not enumerate /api" {
		t.Errorf("unfinished = %v", got.Unfinished)
	}
	if got.StoppedBy != "worker_timeout" {
		t.Errorf("stopped_by = %q, want worker_timeout", got.StoppedBy)
	}
	if got.FollowUpHint != "try /api/v1" || !got.SuggestsFollowUp {
		t.Errorf("follow-up = %q/%v", got.FollowUpHint, got.SuggestsFollowUp)
	}
	if got.ToolCalls != 5 || got.Requests != 7 {
		t.Errorf("usage = %d tool calls / %d requests, want 5/7", got.ToolCalls, got.Requests)
	}
	if got.CostUSD != 0.0123 {
		t.Errorf("cost_usd = %v, want 0.0123", got.CostUSD)
	}
	if got.ElapsedSeconds != 42.5 {
		t.Errorf("elapsed_seconds = %v, want 42.5", got.ElapsedSeconds)
	}
}
