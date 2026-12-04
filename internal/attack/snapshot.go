// Package attack holds the Run-scoped attack-surface state that the Planner and Worker
// read directly (T6-02-C2d).
//
// # Why this exists
//
// T6-02-C2c showed discovery finding /files, /search, /user (recall 1.0) while the Worker
// still probed only "/": the discovery result lived in the tool's JSON output and a journal
// event, neither of which was in the Planner's or Worker's decision context. A journal
// event is for audit; it is not state an agent can act on.
//
// Snapshot is that state: a Run+Origin isolated view of what discovery found, updated
// incrementally by the real endpoint_discover execution (never by arguments), and read
// directly by plannerStatus and the Worker's candidate targets.
//
// # Boundaries
//
//   - A Snapshot is produced ONLY from a real DiscoverResult the tool returned. Nothing
//     here accepts caller-supplied endpoints, so a model cannot forge the inventory.
//   - Snapshots are isolated per (run, origin): a run never sees another run's surface.
//   - Journal rows continue to be written by the tool; this package is the in-memory
//     state the agents consult, and it is rebuilt from the tool result, not from user input.
package attack

import (
	"sort"
	"sync"
)

// Endpoint is one discovered endpoint, as it appears in the snapshot.
type Endpoint struct {
	Path         string   `json:"path"`
	Status       int      `json:"status"`
	ContentType  string   `json:"content_type,omitempty"`
	Length       int64    `json:"content_length"`
	Fingerprint  string   `json:"fingerprint"`
	SoftNotFound bool     `json:"soft_not_found,omitempty"`
	Params       []string `json:"params,omitempty"`
	Links        []string `json:"links,omitempty"`
	Source       string   `json:"source"`
}

// Snapshot is the Run-scoped attack-surface state for one origin.
type Snapshot struct {
	RunID     string     `json:"run_id"`
	Origin    string     `json:"origin"`
	Endpoints []Endpoint `json:"endpoints"`
	// Params is the union of GET parameter names across endpoints.
	Params []string `json:"params"`
	// Attempted are the paths discovery has probed so far (cumulative).
	Attempted []string `json:"attempted"`
	// Pending are candidate paths discovery has NOT probed yet.
	Pending []string `json:"pending,omitempty"`
	// Complete is true only when discovery exhausted its candidate list.
	Complete bool `json:"complete"`
	// Truncated is the inverse of Complete.
	Truncated bool `json:"truncated"`
	// DiscoveryPhaseRemaining / GlobalNetworkRemaining are the budgets left when the
	// snapshot was last updated.
	DiscoveryPhaseRemaining int `json:"discovery_phase_remaining"`
	GlobalNetworkRemaining  int `json:"global_network_remaining"`
	// Requested is the number of discovery HTTP requests made in the LAST call.
	Requested int `json:"requested"`
	// Truncation records every bound that was hit while ingesting untrusted data
	// (T6-03 P0-1). A non-zero value means the inventory is INCOMPLETE even when
	// Complete is true: the candidate list was cut short, not exhausted.
	Truncation Truncation `json:"truncation,omitempty"`
}

// Incomplete reports whether the inventory is partial for ANY reason: budget
// truncation, unprobed pending paths, or a data bound was hit.
//
// Callers use this instead of Complete alone so a silently dropped link cannot be
// mistaken for a fully established attack surface (T6-03 P0-1).
func (s Snapshot) Incomplete() bool {
	return s.Truncated || !s.Complete || len(s.Pending) > 0 || s.Truncation.Any()
}

// Registry holds one Snapshot per (run, origin). Safe for concurrent use.
type Registry struct {
	mu sync.Mutex
	m  map[string]Snapshot
}

// NewRegistry builds an empty registry.
func NewRegistry() *Registry { return &Registry{m: make(map[string]Snapshot)} }

func key(runID, origin string) string { return runID + "\x00" + origin }

// Update stores (replace) the snapshot for (run, origin). It is called by the discovery
// tool after each real execution, so the snapshot always reflects the latest inventory.
func (r *Registry) Update(s Snapshot) {
	if r == nil || s.RunID == "" || s.Origin == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.m[key(s.RunID, s.Origin)] = s
}

// Get returns the snapshot for (run, origin).
func (r *Registry) Get(runID, origin string) (Snapshot, bool) {
	if r == nil {
		return Snapshot{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.m[key(runID, origin)]
	return s, ok
}

// ForRun returns all snapshots of a run (usually one origin).
func (r *Registry) ForRun(runID string) []Snapshot {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Snapshot
	for k, s := range r.m {
		if len(k) > len(runID) && k[:len(runID)] == runID && k[len(runID)] == 0 {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Origin < out[j].Origin })
	return out
}

// Release drops a run's snapshots (called when the run ends).
func (r *Registry) Release(runID string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for k := range r.m {
		if len(k) > len(runID) && k[:len(runID)] == runID && k[len(runID)] == 0 {
			delete(r.m, k)
		}
	}
}
