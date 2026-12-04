package main

// Structured intent: the operator's natural language turned into an explicit contract.
//
// The operator writes a description and a target in the cockpit; the MainAgent turns
// those into the fields below. What the MainAgent may and may not do with them is the
// point of this file:
//
//   - it may NAME the goals, constraints, success criteria, targets and unknowns;
//   - it may NOT widen the TrustedScope. The targets it extracts are compared against
//     the operator's scope, and any target outside it is dropped with a recorded note.
//     The scope itself is rebuilt from configuration at assembly time and no value in
//     this struct can change it.
//
// So "natural language parsing produces constraints, never authority" is enforced by
// construction rather than by asking the model nicely.

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// intentSpec is the structured understanding of one run's task.
type intentSpec struct {
	// Goals are the outcomes the operator actually wants.
	Goals []string `json:"goals"`
	// Constraints are the limits the operator stated (or that follow from the scope).
	Constraints []string `json:"constraints"`
	// SuccessCriteria are checkable statements of done.
	SuccessCriteria []string `json:"success_criteria"`
	// Targets are the assets the work applies to, filtered to the operator's scope.
	Targets []string `json:"targets"`
	// Unknowns are the things the MainAgent could not resolve and must ask about.
	Unknowns []string `json:"unknowns"`
	// RejectedTargets records targets the agent proposed that are NOT in scope. They are
	// never used; they exist so the operator can see why nothing happened for them.
	RejectedTargets []string `json:"rejected_targets,omitempty"`
}

// maxIntentItems bounds each list so a model cannot flood the journal or the prompt.
const maxIntentItems = 12

// ParseIntentSpec extracts the structured intent from the MainAgent's reply.
//
// The reply may be bare JSON or fenced; anything else is a parse failure the caller
// reports as a model problem rather than guessing at meaning.
func ParseIntentSpec(text string) (intentSpec, error) {
	body := strings.TrimSpace(text)
	if i := strings.Index(body, "```"); i >= 0 {
		rest := body[i+3:]
		rest = strings.TrimPrefix(rest, "json")
		if end := strings.Index(rest, "```"); end >= 0 {
			body = strings.TrimSpace(rest[:end])
		}
	}
	if i := strings.Index(body, "{"); i > 0 {
		if j := strings.LastIndex(body, "}"); j > i {
			body = body[i : j+1]
		}
	}

	var spec intentSpec
	dec := json.NewDecoder(strings.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&spec); err != nil {
		return intentSpec{}, fmt.Errorf("intent: not a valid intent object: %w", err)
	}
	if dec.More() {
		return intentSpec{}, fmt.Errorf("intent: trailing data after the intent object")
	}
	return spec.normalise(), nil
}

// normalise trims, deduplicates and bounds every list.
func (s intentSpec) normalise() intentSpec {
	out := intentSpec{
		Goals:           dedupeGoals(boundList(s.Goals, maxIntentItems)),
		Constraints:     boundList(s.Constraints, maxIntentItems),
		SuccessCriteria: boundList(s.SuccessCriteria, maxIntentItems),
		Targets:         boundList(s.Targets, maxIntentItems),
		Unknowns:        boundList(s.Unknowns, maxIntentItems),
	}
	return out
}

// boundList trims entries, drops empties and duplicates, and caps the length.
func boundList(in []string, limit int) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if _, dup := seen[entry]; dup {
			continue
		}
		seen[entry] = struct{}{}
		out = append(out, bound(entry, 300))
		if len(out) >= limit {
			break
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// normalizeTarget turns whatever the model wrote into the host form the operator's scope
// uses.
//
// The model naturally writes "http://1.2.3.4:12063/" or "1.2.3.4:12063"; the scope holds
// bare hosts and CIDRs. Comparing them raw would reject every legitimate target, so the
// scheme, port, path and userinfo are stripped FIRST — which can only make the target
// MORE specific for the scope check, never less: a host that is not authorized stays
// unauthorized.
func normalizeTarget(raw string) string {
	t := strings.TrimSpace(raw)
	if t == "" {
		return ""
	}
	// Strip a scheme and anything after the authority.
	if i := strings.Index(t, "://"); i >= 0 {
		t = t[i+3:]
	}
	if i := strings.IndexAny(t, "/?#"); i >= 0 {
		t = t[:i]
	}
	// Drop userinfo, which is never part of an authorization.
	if i := strings.LastIndex(t, "@"); i >= 0 {
		t = t[i+1:]
	}
	// Drop a port, including the bracketed IPv6 form.
	if strings.HasPrefix(t, "[") {
		if end := strings.Index(t, "]"); end >= 0 {
			t = t[1:end]
		}
	} else if i := strings.LastIndex(t, ":"); i >= 0 && !strings.Contains(t[i:], "::") {
		t = t[:i]
	}
	// Trim trailing dots repeatedly: "example.com.." is the same host, and the scope
	// holds the bare form, so leaving one dot would reject a legitimate target.
	return strings.ToLower(strings.TrimRight(strings.TrimSpace(t), "."))
}

// filterTargets keeps only the targets the operator's scope already authorizes.
//
// This is the enforcement point for "parsing cannot widen the scope": a target the
// model names that is not in scope is moved to RejectedTargets and NEVER used.
// authorised reports whether a name is inside the operator's TrustedScope.
func (s intentSpec) filterTargets(authorised func(string) bool) intentSpec {
	if authorised == nil {
		return s
	}
	out := s
	out.Targets = nil
	out.RejectedTargets = nil
	for _, raw := range s.Targets {
		// Authorize the NORMALIZED host, keep the original wording for the operator.
		host := normalizeTarget(raw)
		if host != "" && authorised(host) {
			out.Targets = append(out.Targets, raw)
			continue
		}
		out.RejectedTargets = append(out.RejectedTargets, raw)
	}
	sort.Strings(out.RejectedTargets)
	return out
}

// complete reports whether the intent is specific enough to plan against: at least one
// goal, and no unresolved unknowns.
//
// An intent with unknowns is NOT planned: the MainAgent must ask the operator first,
// which is what "confirm before submitting to the planner" means in practice.
func (s intentSpec) complete() bool {
	return len(s.Goals) > 0 && len(s.Unknowns) == 0
}

// render makes the intent legible to the Planner.
func (s intentSpec) render() string {
	var sb strings.Builder
	sb.WriteString("# Confirmed intent (from the operator, via the main agent)\n")
	writeList(&sb, "Goals", s.Goals)
	writeList(&sb, "Constraints", s.Constraints)
	writeList(&sb, "Success criteria", s.SuccessCriteria)
	writeList(&sb, "Targets (authorized)", s.Targets)
	writeList(&sb, "Rejected targets (NOT authorized, do not act on them)", s.RejectedTargets)
	writeList(&sb, "Unresolved unknowns", s.Unknowns)
	return sb.String()
}

// renderForOperator renders the confirmed intent for the OPERATOR: the labels are Simplified
// Chinese (language policy) while the list VALUES are the operator's own words, kept
// verbatim. It is what the cockpit shows as "what the agent understood", so it must be
// readable by the person who asked. The prompt-facing render() stays English because it is
// model input, not operator output.
func (s intentSpec) renderForOperator() string {
	var sb strings.Builder
	sb.WriteString("# 已确认的意图（来自操作员，经 MainAgent 转达）\n")
	writeList(&sb, "目标", s.Goals)
	writeList(&sb, "约束", s.Constraints)
	writeList(&sb, "验收标准", s.SuccessCriteria)
	writeList(&sb, "目标资产（已授权）", s.Targets)
	writeList(&sb, "被拒绝的目标（未授权，不得对其发起请求）", s.RejectedTargets)
	writeList(&sb, "未解决的未知项", s.Unknowns)
	return sb.String()
}

// writeList renders one labelled list, omitting an empty one.
func writeList(sb *strings.Builder, label string, items []string) {
	if len(items) == 0 {
		return
	}
	fmt.Fprintf(sb, "- %s:\n", label)
	for _, item := range items {
		fmt.Fprintf(sb, "  - %s\n", item)
	}
}

// questions renders the unknowns as the follow-up the MainAgent must ask.
func (s intentSpec) questions() []string {
	if len(s.Unknowns) == 0 {
		return nil
	}
	return append([]string(nil), s.Unknowns...)
}

// firstGoalText is the one-line objective handed to the plan record: the first goal the
// operator's contract named, or a fallback so the intent row is never empty (work.intents
// has a non-empty CHECK on goal).
func (s intentSpec) firstGoalText() string {
	if len(s.Goals) > 0 {
		return bound(s.Goals[0], 500)
	}
	if len(s.SuccessCriteria) > 0 {
		return bound(s.SuccessCriteria[0], 500)
	}
	return "run the operator's task"
}

// dedupeGoals merges goals that describe the same deliverable.
//
// The parse prompt now asks for one goal per distinct deliverable and explicitly forbids
// restating, but a prompt is not a guarantee. This is the platform's own check: if two goals
// cannot be told apart by the evidence that would prove them, they are the same goal and only
// the first survives.
//
// It runs HERE, before any goal row exists, which is why it can use a loose comparison — the
// alternative is several REQUIRED goals for one intention, and the completion rule then
// correctly refuses to finish (run-12c7aefe3beccc82: 3 goals, 1 verified, PARTIAL with the
// flag captured).
func dedupeGoals(goals []string) []string {
	if len(goals) < 2 {
		return goals
	}
	keep := make([]string, 0, len(goals))
	seen := make([]map[string]bool, 0, len(goals))
	for _, g := range goals {
		words := goalWordSet(g)
		dup := false
		for _, w := range seen {
			if setsOverlapHeavily(words, w) {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		keep = append(keep, g)
		seen = append(seen, words)
	}
	if len(keep) == 0 {
		return goals[:1]
	}
	return keep
}

// goalWordSet reduces a goal to its meaningful tokens: ASCII words, digit runs, and CJK
// character pairs. Single CJK characters are dropped — they carry almost no signal and would
// make every Chinese goal look alike.
func goalWordSet(s string) map[string]bool {
	// Drop the words that REFER to the target instead of naming it, and the ceremony that
	// surrounds the deliverable. Without this "获取该目标上的 flag" shares almost no tokens
	// with "拿到 http://h:11403 的 flag" even though they ask for the same thing.
	s = goalNoise.Replace(s)
	out := map[string]bool{}
	var run []rune
	flushCJK := func() {
		for i := 0; i+1 < len(run); i++ {
			out[string(run[i:i+2])] = true
		}
		run = run[:0]
	}
	var ascii []rune
	flushASCII := func() {
		if len(ascii) >= 2 {
			out[string(ascii)] = true
		}
		ascii = ascii[:0]
	}
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 0x4e00 && r <= 0x9fff:
			flushASCII()
			run = append(run, r)
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			flushCJK()
			ascii = append(ascii, r)
		default:
			flushCJK()
			flushASCII()
		}
	}
	flushCJK()
	flushASCII()
	return out
}

// deliverableNouns are the words that name WHAT is being delivered. Two goals that share one
// of these are about the same object; two that do not are about different objects.
//
// The overlap-ratio test alone was wrong: "获取该目标上的 flag" reduces to three tokens while
// "拿到 http://h:11403 的 flag" reduces to seven, so they share 2/3 of the SMALLER set — under
// any ratio that also keeps "flag" and "用户表" apart. What actually decides it is the noun.
var deliverableNouns = []string{
	"flag", "shell", "password", "hash", "token", "key", "credential",
	"用户表", "数据库", "源码", "证书", "私钥", "配置",
}

// setsOverlapHeavily reports whether two token sets describe the same deliverable.
//
// The rule is: they must share a deliverable noun, AND share at least one more token (the
// verb or a target fragment). Sharing only the noun is not enough — "拿到 flag" and "删掉
// flag" are different goals.
func setsOverlapHeavily(a, b map[string]bool) bool {
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	sharedNoun := false
	for _, n := range deliverableNouns {
		if a[n] && b[n] {
			sharedNoun = true
			break
		}
	}
	if !sharedNoun {
		return false
	}
	shared := 0
	for w := range a {
		if b[w] {
			shared++
		}
	}
	return shared >= 2
}

// goalNoise is the vocabulary that carries no deliverable information: pronouns that refer to
// the target, and the ceremony a model adds when it restates.
var goalNoise = strings.NewReplacer(
	"该目标", "", "这个目标", "", "此目标", "", "上述目标", "",
	"授权目标", "", "目标任务", "", "目标站点", "", "目标主机", "",
	"的 flag", " flag", "的flag", " flag",
	"上的 flag", " flag", "上的flag", " flag", "到上", "",
	"并提交", "", "提交", "", "并", "", "获取", "拿到",
	"取得", "拿到", "获得", "拿到", "提取", "拿到", "找到", "拿到",
	"的 ", " ", " 的", "",
)
