// Package attack holds the run-scoped attack-surface state the Planner and Worker read:
// the DiscoverySnapshot produced by endpoint_discover and the CandidateLedger derived
// from it (T6-02-C2d, extended by T6-03).
package attack

// Bounds for everything that derives from an UNTRUSTED source.
//
// Discovery data comes from real HTTP responses, so its size, shape and URL forms are
// controlled by the target, not by us. Before T6-03 these values were unbounded: a page
// with 100k hrefs would inflate Snapshot.Pending, the candidate list, and every Planner
// and Worker prompt built from them. Every limit here is applied at the point the data
// ENTERS the snapshot/ledger, not only when rendering a prompt.
//
// These are intentionally declared together: a limit that lives next to one call site
// drifts when a second call site is added.
const (
	// MaxLinksPerEndpoint bounds the links taken from ONE response body.
	MaxLinksPerEndpoint = 64
	// MaxEndpoints bounds how many endpoints a snapshot keeps.
	MaxEndpoints = 256
	// MaxPendingPaths bounds the "not yet probed" continuation set.
	MaxPendingPaths = 128
	// MaxAttemptedPaths bounds the cumulative probed-path list.
	MaxAttemptedPaths = 512
	// MaxParamsPerEndpoint bounds GET parameter names recorded for one endpoint.
	MaxParamsPerEndpoint = 16
	// MaxSnapshotParams bounds the union of parameter names on a snapshot.
	MaxSnapshotParams = 32

	// MaxPathLen bounds one path (with query) recorded or proposed as a candidate.
	MaxPathLen = 512
	// MaxURLPathLen bounds the path portion of a normalized candidate URL.
	// It is deliberately smaller than MaxPathLen: a candidate is a URL the Worker will
	// hand to a tool, so it must stay well inside every tool's own argument bound.
	MaxURLPathLen = 384
	// MaxParamNameLen bounds one GET parameter NAME.
	MaxParamNameLen = 64
	// MaxParamValueLen bounds one GET parameter VALUE.
	MaxParamValueLen = 256
	// MaxQueryParams bounds how many query parameters a normalized candidate keeps.
	MaxQueryParams = 16

	// MaxCandidatesPerRun hard-caps the candidate ledger for one run.
	MaxCandidatesPerRun = 64

	// MaxPlannerEndpoints / MaxPlannerCandidates bound the attack-surface block that is
	// rendered into Planner and Worker prompts. They are separate from the storage caps
	// above: storage may hold more than a single prompt should carry.
	MaxPlannerEndpoints  = 20
	MaxPlannerCandidates = 20
	// MaxPlannerPending bounds the pending list rendered into a prompt.
	MaxPlannerPending = 8
	// MaxParamTokens bounds the parameter names rendered per candidate line.
	MaxParamTokens = 4
)

// Truncation records that a bound was hit while ingesting untrusted data.
//
// It is threaded through the snapshot so a truncated inventory is NEVER reported as
// complete: discovery that silently dropped half a page's links would otherwise look
// like a fully established attack surface.
type Truncation struct {
	// LinksDropped counts links discarded by MaxLinksPerEndpoint.
	LinksDropped int `json:"links_dropped,omitempty"`
	// EndpointsDropped counts endpoints discarded by MaxEndpoints.
	EndpointsDropped int `json:"endpoints_dropped,omitempty"`
	// PendingDropped counts continuation paths discarded by MaxPendingPaths.
	PendingDropped int `json:"pending_dropped,omitempty"`
	// AttemptedDropped counts probed paths discarded by MaxAttemptedPaths.
	AttemptedDropped int `json:"attempted_dropped,omitempty"`
	// ParamsDropped counts parameter names discarded by the per-endpoint/union caps.
	ParamsDropped int `json:"params_dropped,omitempty"`
	// InvalidPaths counts paths rejected outright by normalization (not just truncated).
	InvalidPaths int `json:"invalid_paths,omitempty"`
	// CandidatesDropped counts candidates discarded by MaxCandidatesPerRun.
	CandidatesDropped int `json:"candidates_dropped,omitempty"`
}

// Any reports whether anything was truncated or rejected.
func (t Truncation) Any() bool {
	return t.LinksDropped > 0 || t.EndpointsDropped > 0 || t.PendingDropped > 0 ||
		t.AttemptedDropped > 0 || t.ParamsDropped > 0 || t.InvalidPaths > 0 ||
		t.CandidatesDropped > 0
}

// add accumulates another truncation record.
func (t *Truncation) add(o Truncation) {
	t.LinksDropped += o.LinksDropped
	t.EndpointsDropped += o.EndpointsDropped
	t.PendingDropped += o.PendingDropped
	t.AttemptedDropped += o.AttemptedDropped
	t.ParamsDropped += o.ParamsDropped
	t.InvalidPaths += o.InvalidPaths
	t.CandidatesDropped += o.CandidatesDropped
}

// boundStrings returns at most max values and how many were dropped.
// BoundStrings returns at most max values and how many were dropped.
func BoundStrings(in []string, max int) ([]string, int) {
	if max <= 0 || len(in) <= max {
		return in, 0
	}
	return in[:max], len(in) - max
}

// boundParams truncates a parameter-name list and reports the drop count.
// BoundParams truncates a parameter-name list and reports the drop count.
func BoundParams(in []string, max int) ([]string, int) {
	if max <= 0 || len(in) <= max {
		return in, 0
	}
	return in[:max], len(in) - max
}
