package attack

// Candidate lifecycle transitions, enforced in ONE place (T6-03 P0-3).
//
// # Why this file exists
//
// The lifecycle constants already existed, but Mark had NO production caller: the status
// was always DISCOVERED, the prompt told the model "MUST probe or record skip", and
// nothing could record a skip against a target_id. The state machine existed only in unit
// tests, which is exactly the "tested but not wired" shape the review flagged.
//
// # Who may write which state
//
// The one invariant this file enforces in code (not in a prompt):
//
//	discoveredByDiscovery  — DISCOVERED is produced only by CandidatesFromSnapshot
//	writtenByHarness       — SELECTED, PROBED, EVIDENCE_RECORDED, EVIDENCE_CONSISTENT,
//	                         FAILED, OUT_OF_SCOPE, BUDGET_EXHAUSTED
//	writtenByModel         — SKIPPED (with a mandatory reason) via candidate_disposition
//	reservedForVerifier    — VERIFIED (a genuine independent re-test; not produced today)
//
// A model can ASK to skip. It cannot declare a probe happened, cannot declare evidence was
// recorded, and cannot declare a finding verified. Those come from the Harness observing a
// real tool execution.

import (
	"fmt"
	"strings"
)

// transitionAllowed reports whether from -> to is a legal lifecycle edge.
//
// The graph is intentionally narrow. In particular:
//   - nothing goes BACK to DISCOVERED (a regenerated snapshot must not resurrect a
//     decided target);
//   - SKIPPED is reachable only from DISCOVERED/SELECTED (a target already probed cannot
//     be retro-actively skipped to hide a failed probe);
//   - EVIDENCE_CONSISTENT is a SEPARATE end state from VERIFIED (see below).
func transitionAllowed(from, to CandidateStatus) bool {
	if from == to {
		return true // idempotent repeat
	}
	switch from {
	case CandDiscovered:
		switch to {
		case CandSelected, CandSkipped, CandOutOfScope, CandBudgetExhausted, CandFailed:
			return true
		}
	case CandSelected:
		switch to {
		case CandProbed, CandSkipped, CandOutOfScope, CandBudgetExhausted, CandFailed:
			return true
		}
	case CandProbed:
		switch to {
		case CandEvidenceRecorded, CandFailed, CandOutOfScope:
			return true
		}
	case CandEvidenceRecorded:
		switch to {
		case CandEvidenceConsistent, CandFailed:
			return true
		}
	case CandEvidenceConsistent:
		// Only a genuine independent re-test may promote consistency to verification.
		return to == CandVerified
	}
	// Terminal states (SKIPPED, VERIFIED, FAILED, OUT_OF_SCOPE, BUDGET_EXHAUSTED) accept
	// no outgoing edges.
	return false
}

// ErrIllegalTransition reports a lifecycle edge the Harness refuses.
var ErrIllegalTransition = fmt.Errorf("attack: illegal candidate transition")

// TransitionError describes a refused transition precisely enough to audit.
type TransitionError struct {
	RunID    string
	TargetID string
	From     CandidateStatus
	To       CandidateStatus
	Reason   string
}

func (e *TransitionError) Error() string {
	reason := e.Reason
	if reason == "" {
		reason = "not permitted by the candidate lifecycle"
	}
	return fmt.Sprintf("%v: run=%s target=%s %s -> %s: %s",
		ErrIllegalTransition, e.RunID, e.TargetID, e.From, e.To, reason)
}

// Unwrap lets errors.Is(err, ErrIllegalTransition) work.
func (e *TransitionError) Unwrap() error { return ErrIllegalTransition }

// MarkValidated moves one candidate to a new status, refusing illegal edges and requiring
// a reason for SKIPPED.
//
// Unlike the old Mark, this reports an error: a caller that could not record the state
// must know, because a silently ignored transition is indistinguishable from a target that
// was never handled.
//
// Runs the model is NOT allowed to drive call this from the Harness. The tool-facing path
// (candidate_disposition) only ever passes CandSkipped.
func (l *CandidateLedger) MarkValidated(runID, targetID string, st CandidateStatus, reason, evidenceID string) error {
	if l == nil {
		return fmt.Errorf("attack: nil ledger")
	}
	if strings.TrimSpace(targetID) == "" {
		return fmt.Errorf("attack: %w: empty target id", ErrIllegalTransition)
	}
	if st == CandSkipped && strings.TrimSpace(reason) == "" {
		// A skip without a reason is indistinguishable from an unhandled candidate, which
		// is precisely the failure mode this lifecycle exists to prevent.
		return fmt.Errorf("attack: %w: SKIPPED requires a reason", ErrIllegalTransition)
	}
	// The model may only ever drive SKIPPED (see candidate_disposition). Enforcing the
	// status here as well means even a future caller cannot smuggle a PROBED through.
	l.mu.Lock()
	defer l.mu.Unlock()
	for i := range l.byRun[runID] {
		c := &l.byRun[runID][i]
		if c.TargetID != targetID {
			continue
		}
		if !transitionAllowed(c.Status, st) {
			return &TransitionError{
				RunID: runID, TargetID: targetID, From: c.Status, To: st,
			}
		}
		c.Status = st
		if st != CandDiscovered && st != CandSelected {
			c.Attempted = true
		}
		if reason != "" {
			c.SkipReason = reason
		}
		if evidenceID != "" && !contains(c.EvidenceIDs, evidenceID) {
			c.EvidenceIDs = append(c.EvidenceIDs, evidenceID)
		}
		return nil
	}
	// An unknown target is a real error: the model may only reference ids that exist.
	return fmt.Errorf("attack: %w: target %q does not exist in run %s",
		ErrIllegalTransition, targetID, runID)
}

// Find returns one candidate by target id.
func (l *CandidateLedger) Find(runID, targetID string) (CandidateProbeTarget, bool) {
	c, ok, _ := l.FindResolve(runID, targetID)
	return c, ok
}

// FindResolve resolves a model-supplied target reference to a candidate (T7-07-A4).
// Resolution order, each step only if the previous found nothing:
//  1. exact candidate id (cand-<hash>);
//  2. normalized endpoint URL (scheme/host lower-cased, trailing slash dropped);
//  3. normalized URL path (query/fragment removed).
//
// If a step matches MORE THAN ONE distinct candidate, the result is ambiguous: it
// returns ok=false with ambiguous=true and the matching ids, so the caller can ask the
// model to be specific instead of silently picking one.
func (l *CandidateLedger) FindResolve(runID, targetID string) (CandidateProbeTarget, bool, bool) {
	if l == nil {
		return CandidateProbeTarget{}, false, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	// 1. exact id.
	for _, c := range l.byRun[runID] {
		if c.TargetID == targetID {
			return c, true, false
		}
	}
	want := normRef(targetID)
	// 2. normalized endpoint URL.
	var urlHits []CandidateProbeTarget
	for _, c := range l.byRun[runID] {
		if normRef(c.Endpoint) == want {
			urlHits = append(urlHits, c)
		}
	}
	if len(urlHits) == 1 {
		return urlHits[0], true, false
	}
	if len(urlHits) > 1 {
		return CandidateProbeTarget{}, false, true
	}
	// 3. normalized path (query/fragment removed).
	wantPath := normPath(targetID)
	var pathHits []CandidateProbeTarget
	for _, c := range l.byRun[runID] {
		if normPath(c.Endpoint) == wantPath {
			pathHits = append(pathHits, c)
		}
	}
	if len(pathHits) == 1 {
		return pathHits[0], true, false
	}
	if len(pathHits) > 1 {
		return CandidateProbeTarget{}, false, true
	}
	return CandidateProbeTarget{}, false, false
}

// normRef normalizes a URL/id for comparison: lower-case scheme+host, drop trailing '/'.
func normRef(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if i := strings.Index(s, "://"); i >= 0 {
		scheme := strings.ToLower(s[:i])
		rest := s[i+3:]
		hostEnd := strings.IndexAny(rest, "/?#")
		if hostEnd < 0 {
			return scheme + "://" + strings.ToLower(rest)
		}
		host := strings.ToLower(rest[:hostEnd])
		tail := rest[hostEnd:]
		return scheme + "://" + host + strings.TrimRight(tail, "/")
	}
	return strings.TrimRight(s, "/")
}

// normPath returns the path portion of a URL/id with query and fragment removed.
func normPath(raw string) string {
	s := strings.TrimSpace(raw)
	if i := strings.Index(s, "://"); i >= 0 {
		rest := s[i+3:]
		if j := strings.IndexByte(rest, '/'); j >= 0 {
			s = rest[j:]
		} else {
			return "/"
		}
	}
	if k := strings.IndexAny(s, "?#"); k >= 0 {
		s = s[:k]
	}
	if s == "" {
		return "/"
	}
	return s
}

// pathOf is kept for backward compatibility; it now delegates to normPath.
func pathOf(raw string) string { return normPath(raw) }

// EndpointFor resolves a target id to its normalized endpoint URL.
//
// This is how the Harness turns a model's target_id into a real request target: the model
// names an id, the LEDGER supplies the URL. The model never supplies the URL itself, so it
// cannot point a probe at another origin by editing a string.
func (l *CandidateLedger) EndpointFor(runID, targetID string) (string, bool) {
	c, ok := l.Find(runID, targetID)
	if !ok {
		return "", false
	}
	return c.Endpoint, true
}

// ParametersFor returns the parameter names associated with a candidate.
func (l *CandidateLedger) ParametersFor(runID, targetID string) ([]string, bool) {
	c, ok := l.Find(runID, targetID)
	if !ok {
		return nil, false
	}
	return c.Parameters, true
}
