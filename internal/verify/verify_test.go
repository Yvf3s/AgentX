package verify

// Tests for the Finding Verification layer (T6-02-B). These pin the generic rules:
// 404 cannot support access, 200 alone cannot confirm SQLi, SQLi needs a differential,
// LFI needs file content, object exposure needs data fields, and insufficient evidence
// never reaches Confirmed.

import (
	"testing"
)

func obs(status int, body string) Observation {
	return Observation{Status: status, Body: body, Length: int64(len(body))}
}

func TestNoEvidenceIsHypothesis(t *testing.T) {
	r := Verify(Finding{Title: "SQL 注入", Detail: "suspected"})
	if r.Verdict != VerdictInsufficient {
		t.Fatalf("verdict = %s, want hypothesis (no evidence)", r.Verdict)
	}
}

func Test404CannotSupportUnauthorizedAccess(t *testing.T) {
	r := Verify(Finding{
		Title:    "未授权访问管理页面 /admin",
		Evidence: []Observation{obs(404, "404 page not found")},
	})
	if r.Verdict != VerdictInconsistent {
		t.Fatalf("verdict = %s, want rejected (404 is not access)", r.Verdict)
	}
}

func Test200AloneCannotConfirmSQLi(t *testing.T) {
	r := Verify(Finding{
		Title:    "id 参数疑似 SQL 注入",
		Evidence: []Observation{obs(200, "id=1 name=apple price=3")},
	})
	if r.Verdict != VerdictInsufficient {
		t.Fatalf("verdict = %s, want candidate (single 200 insufficient for SQLi)", r.Verdict)
	}
}

func TestSQLiDifferentialConfirms(t *testing.T) {
	r := Verify(Finding{
		Title: "GET 参数 SQL 注入",
		Evidence: []Observation{
			obs(200, "id=1 name=apple price=3"),                           // baseline: one row
			obs(200, "id=1 name=apple price=3\nid=2 name=banana price=2"), // injected: extra row
		},
	})
	if r.Verdict != VerdictConsistent {
		t.Fatalf("verdict = %s, want confirmed (differential)", r.Verdict)
	}
}

func TestSQLiErrorConfirms(t *testing.T) {
	r := Verify(Finding{
		Title:    "SQL injection",
		Evidence: []Observation{obs(200, "SQL syntax error near 'OR'")},
	})
	if r.Verdict != VerdictConsistent {
		t.Fatalf("verdict = %s, want confirmed (SQL error signature)", r.Verdict)
	}
}

func TestLFIRequiresFileContent(t *testing.T) {
	// A normal HTML page does not confirm LFI.
	r := Verify(Finding{
		Title:    "本地文件包含 LFI",
		Evidence: []Observation{obs(200, "<html><body>Welcome</body></html>")},
	})
	if r.Verdict != VerdictInsufficient {
		t.Fatalf("verdict = %s, want candidate (no file content)", r.Verdict)
	}
	// Passwd-style content confirms LFI.
	r2 := Verify(Finding{
		Title:    "本地文件包含 LFI",
		Evidence: []Observation{obs(200, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin")},
	})
	if r2.Verdict != VerdictConsistent {
		t.Fatalf("verdict = %s, want confirmed (file content)", r2.Verdict)
	}
}

func TestObjectExposureRequiresDataFields(t *testing.T) {
	// A 200 with no data fields is only a candidate.
	r := Verify(Finding{
		Title:    "越权对象访问 IDOR",
		Evidence: []Observation{obs(200, "ok")},
	})
	if r.Verdict != VerdictInsufficient {
		t.Fatalf("verdict = %s, want candidate (no data fields)", r.Verdict)
	}
	// A 200 with record fields confirms exposure.
	r2 := Verify(Finding{
		Title:    "越权对象访问 IDOR",
		Evidence: []Observation{obs(200, "id=2 name=bob role=other ssn=999-88-7777")},
	})
	if r2.Verdict != VerdictConsistent {
		t.Fatalf("verdict = %s, want confirmed (data fields)", r2.Verdict)
	}
}

func TestObjectExposure404Rejected(t *testing.T) {
	r := Verify(Finding{
		Title:    "对象越权",
		Evidence: []Observation{obs(404, "not found")},
	})
	if r.Verdict != VerdictInconsistent {
		t.Fatalf("verdict = %s, want rejected (404)", r.Verdict)
	}
}

func TestClassifyClaim(t *testing.T) {
	cases := []struct {
		title string
		want  ClaimType
	}{
		{"GET 型 SQL 注入", ClaimSQLi},
		{"本地文件包含 (LFI)", ClaimLFI},
		{"unauthenticated object exposure", ClaimObjectExposure},
		{"未授权访问管理页面 /admin", ClaimUnauthAccess},
		{"目标可达", ClaimUnknown},
	}
	for _, c := range cases {
		if got := ClassifyClaim(c.title, ""); got != c.want {
			t.Errorf("ClassifyClaim(%q) = %s, want %s", c.title, got, c.want)
		}
	}
}

func TestParseObservation(t *testing.T) {
	// A structured HTTPProbeResult excerpt.
	o := ParseObservation(`{"url":"http://x/","status":200,"content_type":"text/plain","body_preview":"hello"}`)
	if o.Status != 200 || o.Body != "hello" {
		t.Fatalf("parsed = %+v", o)
	}
	// A plain body falls back to body-only.
	o2 := ParseObservation("raw text")
	if o2.Status != 0 || o2.Body != "raw text" {
		t.Fatalf("parsed plain = %+v", o2)
	}
}

// TestStoredConfidenceNeverConfirms is the T6-03 P0-2 regression: a LOCAL consistency
// check must never be able to store a "confirmed" finding, because it never re-tested the
// target. This test is the guard on that boundary.
func TestStoredConfidenceNeverConfirms(t *testing.T) {
	for _, v := range []Verdict{VerdictConsistent, VerdictInsufficient, VerdictInconsistent} {
		if got := StoredConfidence(v); got == "confirmed" {
			t.Fatalf("StoredConfidence(%s) = %q: a consistency check must not confirm", v, got)
		}
	}
	// A consistent finding is at most "supported": evidence exists, nothing was proven.
	if StoredConfidence(VerdictConsistent) != "supported" {
		t.Fatalf("consistent must map to supported, got %q", StoredConfidence(VerdictConsistent))
	}
	// A contradicted claim must not be stored as if it were supported.
	if StoredConfidence(VerdictInconsistent) != "hypothesis" {
		t.Fatalf("inconsistent must map to hypothesis, got %q", StoredConfidence(VerdictInconsistent))
	}
	if StoredConfidence(VerdictInsufficient) != "hypothesis" {
		t.Fatalf("insufficient must map to hypothesis, got %q", StoredConfidence(VerdictInsufficient))
	}
}

// TestEndpointInventoryDoesNotConfirm pins that an endpoint_inventory evidence (attack
// surface) cannot by itself confirm a vulnerability: only http_observation can.
func TestEndpointInventoryDoesNotConfirm(t *testing.T) {
	// An object-exposure claim backed ONLY by an endpoint_inventory -> not confirmed.
	r := Verify(Finding{
		Title: "越权对象访问 IDOR",
		Evidence: []Observation{
			{Kind: "endpoint_inventory", Body: `{"endpoints":[{"path":"/user","status":200}]}`},
		},
	})
	if r.Verdict == VerdictConsistent {
		t.Fatalf("endpoint_inventory must not confirm a vulnerability, got %s", r.Verdict)
	}
	// With a real http_observation showing data, it confirms.
	r2 := Verify(Finding{
		Title: "越权对象访问 IDOR",
		Evidence: []Observation{
			{Kind: "endpoint_inventory", Body: `{"endpoints":[]}`},
			{Kind: "http_observation", Status: 200, Body: "id=2 name=bob ssn=999-88-7777"},
		},
	})
	if r2.Verdict != VerdictConsistent {
		t.Fatalf("with http_observation data it should confirm, got %s", r2.Verdict)
	}
}
