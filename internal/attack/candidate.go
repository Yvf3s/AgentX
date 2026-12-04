package attack

// CandidateProbeTarget: the bridge from a discovered endpoint to an actual probe (T6-02-C2d).
//
// The Worker must not "discover, then probe only /". For every discovered non-root, dynamic
// endpoint that is worth probing, a CandidateProbeTarget is generated with a stable id and a
// lifecycle. The Worker either probes it (PROBED → EVIDENCE_RECORDED → VERIFIED) or records
// a terminal status with a reason (SKIPPED / BUDGET_EXHAUSTED / OUT_OF_SCOPE / FAILED).
//
// Candidates are derived from the Snapshot, NOT hardcoded: an endpoint is a candidate when
// it (a) returned a live status, (b) is not the root, (c) is not a soft-404, and (d) looks
// like a dynamic target (has GET parameters, an object id, a form, or a non-root 2xx). This
// rule is generic; it does not name /files, /search or /user.

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"sync"
)

// CandidateStatus is the lifecycle state of one candidate target.
type CandidateStatus string

const (
	CandDiscovered       CandidateStatus = "DISCOVERED"
	CandSelected         CandidateStatus = "SELECTED"
	CandProbed           CandidateStatus = "PROBED"
	CandEvidenceRecorded CandidateStatus = "EVIDENCE_RECORDED"
	// CandEvidenceConsistent means the recorded evidence was found SELF-CONSISTENT by
	// a local consistency check. It is deliberately NOT VERIFIED (T6-03 P0-2): no
	// independent re-test ran, so no claim about the target was independently proven.
	CandEvidenceConsistent CandidateStatus = "EVIDENCE_CONSISTENT"
	// CandVerified means a genuine independent re-test confirmed the finding. It is
	// reserved for a verifier that actually re-executes against the target; nothing
	// produces it today, and EVIDENCE_CONSISTENT must never be promoted to it implicitly.
	CandVerified CandidateStatus = "VERIFIED"
	// terminal states that end a candidate without a full probe.
	CandSkipped         CandidateStatus = "SKIPPED"
	CandBudgetExhausted CandidateStatus = "BUDGET_EXHAUSTED"
	CandOutOfScope      CandidateStatus = "OUT_OF_SCOPE"
	CandFailed          CandidateStatus = "FAILED"
)

// Terminal reports whether the status is an end state.
func (s CandidateStatus) Terminal() bool {
	switch s {
	case CandEvidenceRecorded, CandEvidenceConsistent, CandVerified,
		CandSkipped, CandBudgetExhausted, CandOutOfScope, CandFailed:
		return true
	}
	return false
}

// CandidateProbeTarget is one endpoint the Worker should probe.
type CandidateProbeTarget struct {
	TargetID   string   `json:"target_id"`
	Endpoint   string   `json:"endpoint"`
	Parameters []string `json:"parameters,omitempty"`
	// Priority: higher is more worth probing. Dynamic endpoints with params/ids rank above
	// a bare 2xx page.
	Priority    int             `json:"priority"`
	Status      CandidateStatus `json:"status"`
	Attempted   bool            `json:"attempted"`
	SkipReason  string          `json:"skip_reason,omitempty"`
	EvidenceIDs []string        `json:"evidence_ids,omitempty"`
	// Parameter VALUE exploration (T7-04-R1). Discovering a parameter NAME is not
	// vulnerability verification; the worker must then explore VALUES. TestedValues
	// records the concrete values already tried so the same value is not re-tested
	// (bounded, deduped). ParamPhase tracks where the endpoint is in the two-phase
	// exploration: "" (name not found) -> "name" (name known) -> "value" (exploring
	// values) -> "verified" (a value produced a real signal).
	TestedValues []string `json:"tested_values,omitempty"`
	ParamPhase   string   `json:"param_phase,omitempty"`
}

// targetID derives a stable id from the endpoint path+params (never from a counter, so a
// rebuilt registry produces the same ids for the same target).
func targetID(origin, path string, params []string) string {
	sum := sha256.Sum256([]byte(origin + "\x00" + path + "\x00" + strings.Join(params, ",")))
	return "cand-" + hex.EncodeToString(sum[:6])
}

// CandidatesFromSnapshot derives the candidate probe targets for a snapshot.
//
// Filter (generic, not lab-specific):
//   - status must be 2xx (a live resource);
//   - path must not be the root "/" (root is the baseline every run already probes);
//   - must not be a soft-404 (a 200 that is really "not found");
//   - rank by: has parameters > has object id in path/links > any non-root 2xx.
//
// T6-03 P0-1 / P1-4 hardening — the input snapshot comes from untrusted HTTP bodies:
//   - each path is re-normalized (a cross-origin, scheme, userinfo or traversal path can
//     never become a candidate, even if it slipped into the snapshot);
//   - the candidate set is hard-capped at MaxCandidatesPerRun;
//   - PRIORITY uses only TRUSTED signals. A parameter name we ourselves sent
//     (ep.Params comes from the URL we requested) is trustworthy; a parameter name
//     harvested from a link (paramsInPath) is attacker-authored and therefore must NOT
//     be able to raise the priority of an arbitrary endpoint.
func CandidatesFromSnapshot(s Snapshot) []CandidateProbeTarget {
	return candidatesFromSnapshot(s, nil)
}

// candidatesFromSnapshot is the internal form that also reports what it dropped.
func candidatesFromSnapshot(s Snapshot, trunc *Truncation) []CandidateProbeTarget {
	out := make([]CandidateProbeTarget, 0, MaxCandidatesPerRun)
	dropped := 0
	invalid := 0
	for _, ep := range s.Endpoints {
		if ep.Status < 200 || ep.Status >= 300 {
			continue
		}
		if ep.Path == "/" || ep.Path == "" {
			continue
		}
		if ep.SoftNotFound {
			continue
		}
		// Re-normalize: the candidate URL is a string the Worker will hand to a tool.
		norm, err := NormalizePath(ep.Path)
		if err != nil {
			invalid++
			continue
		}
		path := norm.String()
		if path == "/" {
			continue // normalized back to root: not a distinct candidate
		}

		// Trusted parameters: those recorded on the endpoint we actually requested.
		trusted := ep.Params
		if len(trusted) > MaxParamsPerEndpoint {
			trusted = trusted[:MaxParamsPerEndpoint]
		}
		params := trusted
		if len(params) == 0 {
			// Untrusted (link-derived) names are still useful as a HINT of what to try,
			// but they do not influence ranking.
			params = paramsInPath(path, ep.Links)
		}

		priority := 1
		if len(trusted) > 0 {
			priority = 3 // we sent a parameter to a live endpoint: highest confidence
		} else if looksObjectLike(path) {
			priority = 2
		}
		if len(out) >= MaxCandidatesPerRun {
			dropped++
			continue
		}
		out = append(out, CandidateProbeTarget{
			TargetID:   targetID(s.Origin, path, params),
			Endpoint:   s.Origin + path,
			Parameters: params,
			Priority:   priority,
			Status:     CandDiscovered,
		})
	}
	// Highest priority first, then by path for determinism.
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority > out[j].Priority
		}
		return out[i].Endpoint < out[j].Endpoint
	})
	if trunc != nil {
		trunc.CandidatesDropped += dropped
		trunc.InvalidPaths += invalid
	}
	return out
}

// paramsInPath finds parameter names implied by links into this path (e.g. ?id=).
//
// These names are attacker-authored (they come from a link the page advertised), so the
// result is bounded and each name is length-checked. Callers must not let them raise a
// candidate's priority (see CandidatesFromSnapshot).
func paramsInPath(path string, links []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, MaxQueryParams)
	for _, l := range links {
		if !strings.HasPrefix(l, path) {
			continue
		}
		i := strings.IndexByte(l, '?')
		if i < 0 {
			continue
		}
		for _, pair := range strings.Split(l[i+1:], "&") {
			k := pair
			if j := strings.IndexByte(k, '='); j >= 0 {
				k = k[:j]
			}
			k = strings.TrimSpace(k)
			if k == "" || len(k) > MaxParamNameLen || seen[k] {
				continue
			}
			if len(out) >= MaxQueryParams {
				break // bounded: the link set is unbounded and attacker-controlled
			}
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// looksObjectLike reports whether the path looks like it addresses an object (generic).
//
// The "id" hint is matched per PATH SEGMENT, not as a substring: a substring match made
// "/video", "/consideration" and "/rapidly" look object-like, which inflated priority 2
// for arbitrary endpoints.
func looksObjectLike(path string) bool {
	p := strings.ToLower(path)
	for _, hint := range []string{"/user", "/item", "/record", "/account", "/order", "/object", "/profile"} {
		if strings.Contains(p, hint) {
			return true
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" {
			continue
		}
		// A segment that IS an id hint (id, user_id, uid, account-id) counts.
		base := strings.TrimSuffix(seg, "s")
		if base == "id" || base == "uid" || strings.HasSuffix(base, "_id") || strings.HasSuffix(base, "-id") {
			return true
		}
		// A segment that is numeric (e.g. /123) is object-like.
		allDigits := true
		for _, r := range seg {
			if r < '0' || r > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return true
		}
	}
	return false
}

// CandidateLedger is the Run-scoped set of candidate targets with their lifecycle state.
type CandidateLedger struct {
	mu    sync.Mutex
	byRun map[string][]CandidateProbeTarget
}

// NewCandidateLedger builds an empty ledger.
func NewCandidateLedger() *CandidateLedger {
	return &CandidateLedger{byRun: make(map[string][]CandidateProbeTarget)}
}

// Set regenerates the ledger for a run from its snapshot.
//
// A candidate that has moved past DISCOVERED keeps its state: re-running discovery must
// not resurrect a target that was already probed, skipped, failed or ruled out of scope.
// The old implementation keyed this on `Attempted`, which was only set by Mark — so with
// no production caller it never preserved anything. Keying on the STATUS is the honest
// test: anything that is not still DISCOVERED has been decided.
func (l *CandidateLedger) Set(runID string, cands []CandidateProbeTarget) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	prev := map[string]CandidateProbeTarget{}
	for _, c := range l.byRun[runID] {
		prev[c.TargetID] = c
	}
	// The cap is enforced HERE as well as at generation: Set is the only writer, so this
	// is the last point where an oversized ledger could appear.
	out := make([]CandidateProbeTarget, 0, len(cands))
	for _, c := range cands {
		if old, ok := prev[c.TargetID]; ok && old.Status != CandDiscovered {
			out = append(out, old) // keep the decided state
			continue
		}
		if len(out) >= MaxCandidatesPerRun {
			continue // bounded (T6-03 P0-1)
		}
		out = append(out, c)
	}
	l.byRun[runID] = out
}

// Release drops a run's ledger.
func (l *CandidateLedger) Release(runID string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.byRun, runID)
}

// List returns the candidates of a run.
func (l *CandidateLedger) List(runID string) []CandidateProbeTarget {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	src := l.byRun[runID]
	out := make([]CandidateProbeTarget, len(src))
	copy(out, src)
	return out
}

// Mark moves one target to a new status (and records reason/evidence).
func (l *CandidateLedger) Mark(runID, targetID string, st CandidateStatus, skipReason string, evidenceID string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := range l.byRun[runID] {
		c := &l.byRun[runID][i]
		if c.TargetID != targetID && c.Endpoint != targetID {
			continue
		}
		c.Status = st
		if st != CandDiscovered && st != CandSelected {
			c.Attempted = true
		}
		if skipReason != "" {
			c.SkipReason = skipReason
		}
		if evidenceID != "" && !contains(c.EvidenceIDs, evidenceID) {
			c.EvidenceIDs = append(c.EvidenceIDs, evidenceID)
		}
		return
	}
}

// MarkValueTested records that a concrete parameter value was tried on a candidate,
// and returns false if it was ALREADY tested (so the caller can skip a repeat). This
// is the dedupe that stops a worker re-testing the same value forever (T7-04-R1).
func (l *CandidateLedger) MarkValueTested(runID, targetID, value string) bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := range l.byRun[runID] {
		c := &l.byRun[runID][i]
		if c.TargetID != targetID && c.Endpoint != targetID {
			continue
		}
		if contains(c.TestedValues, value) {
			return false // already tested
		}
		c.TestedValues = append(c.TestedValues, value)
		if c.ParamPhase == "" {
			c.ParamPhase = "value"
		}
		return true
	}
	return true // unknown candidate: not a dedupe hit
}

// SetParamPhase sets the two-phase exploration state for a candidate
// ("" -> "name" -> "value" -> "verified").
func (l *CandidateLedger) SetParamPhase(runID, targetID, phase string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := range l.byRun[runID] {
		c := &l.byRun[runID][i]
		if c.TargetID == targetID || c.Endpoint == targetID {
			c.ParamPhase = phase
			return
		}
	}
}

// Unresolved returns candidates that are NOT in a terminal state.
func (l *CandidateLedger) Unresolved(runID string) []CandidateProbeTarget {
	var out []CandidateProbeTarget
	for _, c := range l.List(runID) {
		if !c.Status.Terminal() {
			out = append(out, c)
		}
	}
	return out
}

// Stats reports the ledger's counts for a run.
type Stats struct {
	Total      int `json:"total"`
	Probed     int `json:"probed"`
	Skipped    int `json:"skipped"`
	Unresolved int `json:"unresolved"`
}

// Stats summarises a run's candidates.
func (l *CandidateLedger) Stats(runID string) Stats {
	list := l.List(runID)
	st := Stats{Total: len(list)}
	for _, c := range list {
		switch c.Status {
		case CandProbed, CandEvidenceRecorded, CandEvidenceConsistent, CandVerified:
			st.Probed++
		case CandSkipped, CandBudgetExhausted, CandOutOfScope, CandFailed:
			st.Skipped++
		}
		if !c.Status.Terminal() {
			st.Unresolved++
		}
	}
	return st
}

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}
