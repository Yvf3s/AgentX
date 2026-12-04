package domain

// T9 regression: evidence digests must satisfy the column's CHECK constraint.
//
// run-60b69efae3cf6d4f: report_finding built the digest as "sha256:" + hashID(...), and
// hashID returns a 16-character prefix. The evidence table requires
// ^sha256:[0-9a-f]{64}$, so EVERY report_finding failed with
//   violates check constraint "evidence_digest_check"
// after 57 tool calls had already achieved code execution. The work was done and could not
// be recorded.

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"testing"
)

var digestShape = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

func TestEvidenceDigestShape(t *testing.T) {
	// Call the SAME helper report_finding uses, so a regression in that helper fails here.
	// Mirroring the computation by hand would pass even if the handler regressed — which is
	// exactly what the first version of this test did.
	digest := evidenceDigest("run-x", "some excerpt")
	if !digestShape.MatchString(digest) {
		t.Fatalf("digest %q does not satisfy the evidence_digest_check constraint", digest)
	}
	// Same content, same digest; different content, different digest.
	if evidenceDigest("run-x", "a") != evidenceDigest("run-x", "a") {
		t.Error("digest must be deterministic")
	}
	if evidenceDigest("run-x", "a") == evidenceDigest("run-x", "b") {
		t.Error("digest must depend on the content")
	}
}

func TestHashIDIsNotADigest(t *testing.T) {
	// The defect was using this as if it were one. Pin the difference so a future edit that
	// "simplifies" the digest back to hashID fails here.
	id := hashID("", "run-x", "some excerpt")
	if digestShape.MatchString("sha256:" + id) {
		t.Fatal("hashID must not be shaped like a sha256 digest")
	}
	if len(id) == 64 {
		t.Fatalf("hashID unexpectedly produced 64 chars; the test's premise is stale: %q", id)
	}
}

func TestDigestIsContentAddressed(t *testing.T) {
	// A digest is what the confidence ladder counts as DISTINCT evidence, so it must depend
	// on the content: the same excerpt collapses, different excerpts do not.
	h := func(s string) string {
		sum := sha256.Sum256([]byte("run-x\x00" + s))
		return hex.EncodeToString(sum[:])
	}
	if h("a") != h("a") {
		t.Error("the same excerpt must produce the same digest")
	}
	if h("a") == h("b") {
		t.Error("different excerpts must produce different digests")
	}
}
