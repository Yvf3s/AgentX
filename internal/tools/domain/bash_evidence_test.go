package domain

// T9 regression: under Route B every observation comes from Bash, so Bash must be citable.
//
// The citable set was the four structured recon tools, which existed when the map was
// written and were the only way a worker could touch the target. Route B gives the worker an
// unrestricted shell, so a worker that finds the flag with curl had no way to cite it:
//
//   evidence_record: call "..." was Bash, which produces no citable observation
//
// run-fccdb74e3d8f1dde: flag captured, finding unreportable, task judged FAILED.
//
// Widening WHICH tools can be cited does not change what "cited" means: the excerpt is still
// the Gateway's recorded output for that call id, so the citation stays attributable.

import "testing"

func TestBashIsCitable(t *testing.T) {
	kind, ok := evidenceKinds["Bash"]
	if !ok {
		t.Fatal("Bash must be citable: under Route B it is where every observation comes from")
	}
	if kind == "" {
		t.Fatal("Bash must map to a non-empty evidence kind")
	}
}

func TestStructuredReconToolsStayCitable(t *testing.T) {
	for _, id := range []string{"http_probe", "dns_lookup", "tls_inspect", "endpoint_discover"} {
		if _, ok := evidenceKinds[id]; !ok {
			t.Errorf("%q must stay citable", id)
		}
	}
}

func TestNonObservationToolsStayUncitable(t *testing.T) {
	// A bookkeeping tool produces no observation. Citing one would let a worker manufacture
	// evidence out of a lookup, which is the abuse the map exists to prevent.
	for _, id := range []string{"asset_lookup", "list_assets", "record_fact", "graph_overview"} {
		if _, ok := evidenceKinds[id]; ok {
			t.Errorf("%q must NOT be citable", id)
		}
	}
}
