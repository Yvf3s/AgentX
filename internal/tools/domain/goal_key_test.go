package domain

// T9 regression: the same intention worded two ways must produce ONE goal, not two.
//
// run-03f360e2909a4fa8: set_goals was called three times with
//   "获取 http://203.0.113.20:11403 上的 flag"
//   "拿到 http://203.0.113.20:11403/ 的 flag"
// which produced two REQUIRED goals. The planner proved one, the other stayed PENDING, and
// the completion rule correctly refused to call the run complete — with the flag captured.

import (
	"testing"
)

func TestGoalKeyMergesSynonymVerbs(t *testing.T) {
	a := goalKeyFromText("获取 http://t:1 上的 flag")
	b := goalKeyFromText("拿到 http://t:1 的 flag")
	if a != b {
		t.Fatalf("the same intention produced two keys:\n  %q\n  %q", a, b)
	}
}

func TestGoalKeyMergesEnglishSynonyms(t *testing.T) {
	a := goalKeyFromText("get the flag from http://t:1")
	b := goalKeyFromText("obtain the flag from http://t:1")
	if a != b {
		t.Fatalf("english synonyms must fold:\n  %q\n  %q", a, b)
	}
}

func TestGoalKeyKeepsDifferentObjectivesApart(t *testing.T) {
	// Normalisation must not merge genuinely different goals.
	a := goalKeyFromText("拿到 http://t:1 的 flag")
	b := goalKeyFromText("修复 http://t:1 的 SQL 注入")
	if a == b {
		t.Fatalf("different objectives collapsed into one key: %q", a)
	}
}

func TestGoalKeyIsStable(t *testing.T) {
	text := "拿到 http://t:1 的 flag"
	if goalKeyFromText(text) != goalKeyFromText(text) {
		t.Fatal("the same text must always produce the same key")
	}
}

// TestGoalCoreMergesRestatedGoals pins the mechanism set_goals uses to merge a re-worded goal.
//
// Containment does NOT work here: the extra wording sits in the middle, so the short key is
// not a substring of the long one. What the two share is the deliverable — same target, same
// object — which is what goalCore compares after dropping ceremonial filler.
func TestGoalCoreMergesRestatedGoals(t *testing.T) {
	short := goalCore(goalKeyFromText("获取 http://t:1 上的 flag"))
	long := goalCore(goalKeyFromText("获取 http://t:1 上的真实 flag，并以可验证的 flag 字符串形式提交"))
	if short != long {
		t.Fatalf("a restated goal must share a core:\n  %q\n  %q", short, long)
	}
}

func TestGoalCoreKeepsDifferentObjectivesApart(t *testing.T) {
	a := goalCore(goalKeyFromText("拿到 http://t:1 的 flag"))
	b := goalCore(goalKeyFromText("修复 http://t:1 的 SQL 注入"))
	if a == b {
		t.Fatalf("different deliverables must keep different cores: %q", a)
	}
}

// TestGoalCoreMergesTheObservedRestatements pins the three wordings that actually appeared
// in run-97e4ae4dd09f0cfc and produced three separate required goals, one of which was
// proven — leaving the other two PENDING and the run PARTIAL with the flag captured.
func TestGoalCoreMergesTheObservedRestatements(t *testing.T) {
	wordings := []string{
		"拿到 http://203.0.113.20:11403 flag",
		"拿到 http://203.0.113.20:11403/ flag 并提交其内容",
		"拿到 http://203.0.113.20:11403 flag 内容并提交",
	}
	want := goalCore(goalKeyFromText(wordings[0]))
	for _, w := range wordings[1:] {
		if got := goalCore(goalKeyFromText(w)); got != want {
			t.Errorf("restatement did not merge:\n  %q -> %q\n  want %q", w, got, want)
		}
	}
}

func TestGoalCoreIgnoresFiller(t *testing.T) {
	withFiller := goalCore(goalKeyFromText("获取 http://t:1 上的真实 flag，并以可验证的字符串形式提交"))
	plain := goalCore(goalKeyFromText("获取 http://t:1 上的 flag"))
	if withFiller != plain {
		t.Fatalf("filler words must not change the core:\n  %q\n  %q", withFiller, plain)
	}
}

// TestCoresOverlapMergesPronounAndTargetForms pins the case that broke run-12c7aefe3beccc82.
//
// The MainAgent wrote "获取该目标上的 flag" BEFORE the target was parsed, so its core carried no
// host. The later "拿到 http://h/ 的 flag" carried one. Two required goals, one proven, PARTIAL.
func TestCoresOverlapMergesPronounAndTargetForms(t *testing.T) {
	withTarget := goalCore(goalKeyFromText("拿到 http://203.0.113.20:11403/ 的 flag"))
	pronoun := goalCore(goalKeyFromText("获取该目标上的 flag"))
	if !coresOverlap(withTarget, pronoun) {
		t.Fatalf("a pronoun-only goal must merge with the target-naming one:\n  %q\n  %q",
			withTarget, pronoun)
	}
}

func TestCoresOverlapKeepsDifferentDeliverables(t *testing.T) {
	flag := goalCore(goalKeyFromText("拿到 http://t:1 的 flag"))
	sqli := goalCore(goalKeyFromText("修复 http://t:1 的 SQL 注入"))
	if coresOverlap(flag, sqli) {
		t.Fatalf("different deliverables must not overlap:\n  %q\n  %q", flag, sqli)
	}
}

func TestCoresOverlapNeedsTwoSharedTokens(t *testing.T) {
	// A single shared token (the host, or the verb) is not enough to call two goals the same.
	if coresOverlap("flag", "flag|http:|1.2.3.4:80|拿到") {
		t.Fatal("one shared token must not be treated as equivalence")
	}
}
