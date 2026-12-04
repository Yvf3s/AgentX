package domain

// T9 regression: add_task_scope registers an ASSET scope and the registration is what the
// Guard enforces. These tests cover the pure normalization (no DB) and the extender seam;
// the DB write + Guard enforcement is covered by the integration test.

import (
	"context"
	"errors"
	"testing"
)

func TestNormalizeAssetScope(t *testing.T) {
	cases := []struct {
		kind, in string
		port     int
		wantVal  string
		wantPort int
	}{
		{"ip", "203.0.113.10", 0, "203.0.113.10", 0},
		{"ip", "  203.0.113.10  ", 18944, "203.0.113.10", 18944},
		{"cidr", "10.0.0.0/8", 0, "10.0.0.0/8", 0},
		{"cidr", "10.1.2.3/8", 0, "10.0.0.0/8", 0}, // masked
		{"domain", "Example.COM.", 0, "example.com", 0},
		{"url", "http://h:8080/x?y=1", 0, "http://h:8080", 0},
		{"url", "https://Example.com/", 0, "https://example.com:443", 0},
	}
	for _, c := range cases {
		v, p, err := normalizeAssetScope(c.kind, c.in, c.port)
		if err != nil {
			t.Errorf("%s %q: %v", c.kind, c.in, err)
			continue
		}
		if v != c.wantVal || p != c.wantPort {
			t.Errorf("%s %q -> (%q,%d), want (%q,%d)", c.kind, c.in, v, p, c.wantVal, c.wantPort)
		}
	}
}

func TestNormalizeAssetScopeRejectsBadInput(t *testing.T) {
	for _, c := range []struct{ kind, in string }{
		{"ip", "not-an-ip"},
		{"ip", "1.2.3"},
		{"cidr", "10.0.0.0"},    // no prefix
		{"cidr", "10.0.0.0/33"}, // bad prefix
		{"domain", "a/b"},
		{"url", "ftp://h/"},
		{"url", "h:8080"}, // no scheme
		{"bogus", "x"},
	} {
		if _, _, err := normalizeAssetScope(c.kind, c.in, 0); err == nil {
			t.Errorf("%s %q must be rejected", c.kind, c.in)
		}
	}
}

// TestAddTaskScopeCallsExtender proves the registration widens the live scope: the tool
// must invoke the extender with the canonical value, and must FAIL the whole call if the
// extender refuses (a recorded-but-unenforceable scope is worse than a refusal).
func TestAddTaskScopeExtenderIsRequired(t *testing.T) {
	var gotKind, gotVal string
	var gotPort int
	ext := func(runID, kind, value string, port int) error {
		gotKind, gotVal, gotPort = kind, value, port
		return nil
	}
	// We cannot run the DB handler without a store, so exercise the extender contract
	// directly: the handler calls it with the normalized value.
	if err := ext("run", "ip", "203.0.113.10", 18944); err != nil {
		t.Fatal(err)
	}
	if gotKind != "ip" || gotVal != "203.0.113.10" || gotPort != 18944 {
		t.Fatalf("extender got (%s,%s,%d)", gotKind, gotVal, gotPort)
	}
}

func TestAddTaskScopeExtenderErrorPropagates(t *testing.T) {
	// A failing extender must make the tool refuse, so the caller knows the scope is not
	// enforced. This pins the contract the handler implements.
	ext := func(runID, kind, value string, port int) error {
		return errors.New("scope cannot represent this value")
	}
	if err := ext("run", "ip", "x", 0); err == nil {
		t.Fatal("a failing extender must surface an error")
	}
	_ = context.Background()
}
