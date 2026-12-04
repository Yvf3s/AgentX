package main

// T7-08-C1: process-level coordination of duplicate in-flight HTTP probes across the
// workers of one run. It is the implementation of recon.ProbeClaimer.
//
// Granularity: (run, method + fully-resolved URL incl. query). Two probes that differ in
// method, path, parameter value or identity are DIFFERENT fingerprints and run in
// parallel. Only an IDENTICAL concurrent probe is suppressed. The claim is released when
// the probe finishes, so a later deliberate re-probe is allowed (this coordinates
// concurrency; it does not forbid re-testing).

import "sync"

type probeClaimRegistry struct {
	mu   sync.Mutex
	runs map[string]map[string]int // runID -> fingerprint -> in-flight count
}

func newProbeClaimRegistry() *probeClaimRegistry {
	return &probeClaimRegistry{runs: make(map[string]map[string]int)}
}

var processProbeClaims = newProbeClaimRegistry()

// Claim implements recon.ProbeClaimer.
func (r *probeClaimRegistry) Claim(runID, fingerprint string) (bool, func()) {
	if runID == "" || fingerprint == "" {
		return true, func() {} // no run/fp: do not coordinate
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.runs[runID] == nil {
		r.runs[runID] = make(map[string]int)
	}
	if r.runs[runID][fingerprint] > 0 {
		return false, nil // identical probe already in flight
	}
	r.runs[runID][fingerprint]++
	released := false
	return true, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if released {
			return
		}
		released = true
		if m := r.runs[runID]; m != nil {
			if m[fingerprint] > 0 {
				m[fingerprint]--
			}
			if m[fingerprint] == 0 {
				delete(m, fingerprint)
			}
			if len(m) == 0 {
				delete(r.runs, runID)
			}
		}
	}
}

// releaseRun drops all in-flight claims for a finished run.
func (r *probeClaimRegistry) releaseRun(runID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.runs, runID)
}
