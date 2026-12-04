package domain

// T9: the platform finds the proof when the model does not cite one.
//
// Citing a node by sequence number is bookkeeping the model gets wrong — it passes a
// transcript position ("goal 1") or an id from an earlier round. run-a4ef7e072218e63f failed
// with "goal 1 not found in this run" while the flag was already captured.
//
// The reference design never asks for an id: the platform checks whether an observed fact or
// finding in THIS run actually contains the deliverable. The model can only point at a goal;
// the rows decide.

import "testing"

func TestDeliverablePatternMatchesRealFlags(t *testing.T) {
	for _, s := range []string{
		"flag{0123456789abcdef0123456789abcdef}",
		"CTF2{021cb75d-90df-43b7-97bc-1f62c77fd870}",
		"HTB{s0me_l0ng_s3cret_value}",
		"shellmates{EXAMPL3_F1ag_V4lu3}",
	} {
		if !deliverableRe.MatchString(s) {
			t.Errorf("%q must be recognised as a deliverable", s)
		}
	}
}

func TestPlaceholderIsNotAProof(t *testing.T) {
	// A leaked source listing shows flag{****}; citing it must not count as capturing.
	for _, s := range []string{
		"echo 'flag{****}'",
		"flag{...}",
		"CTF{x}",
	} {
		if !deliverableRe.MatchString(s) {
			continue // too short to match at all, which is also fine
		}
		if !isOnlyPlaceholder(s) {
			t.Errorf("%q must be treated as a placeholder, not a capture", s)
		}
	}
}

func TestMixedTextCountsAsReal(t *testing.T) {
	// A fact normally quotes the source AND the capture. The real value must win.
	text := "source shows if($what=='flag') echo 'flag{****}'; POST what=flag returned flag{0123456789abcdef0123456789abcdef}"
	if isOnlyPlaceholder(text) {
		t.Fatal("a fact containing a real capture must not be dismissed as a placeholder")
	}
}
