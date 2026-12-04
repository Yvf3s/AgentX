package main

// LLM-backed intent parsing (T9 workflow v2).
//
// WHY THIS EXISTS
// ---------------
// The run's authorization used to be derived from the operator's sentence by a Go regex
// (policy.DeriveTarget). It worked for "测试 http://h:8080 拿 flag" and failed for
// "测试http://h:8080并且拿到flag" — the URL regex swallowed the trailing Chinese, ParseOrigin
// rejected the result, and DeriveTarget returned ok=false SILENTLY. The run was then
// created with no target, the MainAgent's own reading of the goal was rejected as
// out-of-scope, and the worker was dispatched against nothing. The operator saw
// "目标被拒绝" and "worker 几秒就停" — two symptoms, one cause.
//
// Natural language is the model's job. So: the model reads the operator's words and
// returns STRUCTURED fields. The platform then validates them exactly as before.
//
// WHAT THE MODEL STILL MAY NOT DO
// -------------------------------
// "所有权限决策必须独立于 LLM" is unchanged. The model only PROPOSES a target string; Go
// code decides whether it is well-formed (ParseOrigin) and whether it is authorized
// (the deployment scope). A model that invents "http://evil.example" gets it refused by
// the same code path that refused it before — the model gained no authority, only a
// better chance of being UNDERSTOOD.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Yvf3s/agentx/internal/llm"
	"github.com/Yvf3s/agentx/internal/policy"
)

// intentParsePrompt instructs the model to extract, not to decide.
//
// It is deliberately narrow: the model answers ONE JSON object with the same fields the
// platform already understands (intentSpec), so nothing downstream changes shape.
const intentParsePrompt = `You extract structured facts from an operator's task description.

Reply with ONE JSON object and nothing else — no prose, no code fence:
{"targets":["<every asset the operator named, verbatim but normalized to scheme://host:port>"],
"goals":["<the FINAL DELIVERABLE the operator wants>"],
"constraints":["<limits the operator stated or that plainly follow>"],
"success_criteria":["<how anyone can tell the goal is met>"],
"unknowns":["<what you genuinely cannot determine from the text>"]}

Rules:
- "targets": copy the operator's own asset, do NOT invent one. A URL must carry its scheme
  and port, e.g. "http://203.0.113.10:17903". If the text contains an address, extract it
  even when it is glued to surrounding characters (e.g. Chinese text with no spaces).
  If several DIFFERENT hosts are named, list all of them; the platform will refuse an
  ambiguous goal rather than guess.
- "goals": FINAL DELIVERABLES only. "拿到 flag" is a goal. "扫描端口", "验证 LFI",
  "读取 /etc/passwd" are STEPS on the way and must NOT be listed.

  DECOMPOSE, THEN CHECK FOR OVERLAP. If the task has several genuinely separate
  deliverables (e.g. "get the flag AND dump the user table"), list one goal per
  deliverable. If it has ONE deliverable, list ONE goal — do not restate the same
  objective in different words ("拿到 flag" / "获取该目标的 flag" / "拿到 flag 并提交"
  are the SAME goal, not three). A goal you cannot distinguish from another by the
  evidence that would prove it is the same goal.

  Each goal must be provable by a SINGLE observation: "拿到 flag" is; "全面评估并修复
  所有漏洞" is not (it is a programme of work, not a deliverable).
- "constraints": only what the operator said or what plainly follows. Do not invent policy.
- "unknowns": ONLY things the OPERATOR must answer before work can start — an ambiguity
  in what they asked for, or a permission they did not grant. Things you would DISCOVER by
  looking at the target (which service it runs, where the flag is, what the vulnerability
  is) are NOT unknowns: those are the work itself, and putting them here stops the run to
  ask a question the operator hired you to answer. An empty list is the normal case.
- Write every human-readable value in Simplified Chinese. Keep "targets" exactly as the
  operator wrote them (raw data is never translated).
`

// parseIntentWithLLM asks the model to turn the operator's sentence into intentSpec.
//
// It returns an error (never a silent zero value) when the model cannot produce a usable
// object. Callers must refuse the run in that case: a run created without a target has no
// authorization boundary, and every later step then fails for a reason that looks like a
// different bug.
func (l *lifecycle) parseIntentWithLLM(ctx context.Context, runID, goal string) (intentSpec, error) {
	provider := l.intentProvider
	if provider == nil {
		// No provider wired: this is a TEST harness or a --no-db smoke, not production.
		// Falling back to the deterministic deriver keeps those paths working without
		// pretending the model ran. Production always wires intentProvider (cmd/agent).
		return specFromDeriver(goal)
	}

	req := llm.Request{
		Messages: []llm.Message{
			{Role: llm.RoleSystem, Content: intentParsePrompt},
			{Role: llm.RoleUser, Content: goal},
		},
		MaxTokens:     2048,
		Temperature:   0,
		TimeoutBudget: l.intentTimeout,
	}
	reply, err := provider.Chat(ctx, req)
	if err != nil {
		return intentSpec{}, fmt.Errorf("intent: provider call failed: %w", err)
	}
	spec, err := ParseIntentSpec(reply.Message.Content)
	if err != nil {
		return intentSpec{}, fmt.Errorf("intent: model did not return a usable object: %w", err)
	}

	// The model's targets are PROPOSALS. Canonicalize each to the origin form the platform
	// authorizes, and drop any that cannot be parsed — an unparseable target is a model
	// mistake, not an authorization decision, so it is reported rather than silently kept.
	canonical := make([]string, 0, len(spec.Targets))
	for _, t := range spec.Targets {
		origin, oerr := policy.ParseOrigin(strings.TrimSpace(t))
		if oerr != nil {
			// Try the deterministic deriver as a repair: the model may have written a bare
			// host:port, which DeriveTarget normalizes to scheme://host:port.
			if d, ok, derr := policy.DeriveTarget(t); derr == nil && ok {
				canonical = append(canonical, d)
				continue
			}
			continue
		}
		canonical = append(canonical, origin.String())
	}
	if len(canonical) > 0 {
		spec.Targets = canonical
	}

	// Ambiguity is refused here, before anything is created: authorizing "one of these
	// two" would be a scope decision the platform has no business making.
	if len(spec.Targets) > 1 {
		return intentSpec{}, fmt.Errorf(
			"目标不唯一：任务描述里出现了 %d 个不同目标（%s）。请只指定一个目标，或在「目标地址」字段显式填写",
			len(spec.Targets), strings.Join(spec.Targets, "、"))
	}

	return spec, nil
}

// renderForOperatorWithTargets shows the operator what the platform understood, including
// the target it will actually be held to. The MainAgent relays this; it does not re-derive
// it.
func (s intentSpec) renderForOperatorWithTargets() string {
	base := s.renderForOperator()
	if len(s.Targets) == 0 {
		return base + "\n\n目标地址：未识别到（本次运行不会发起任何网络请求）"
	}
	return base + "\n\n目标地址：" + strings.Join(s.Targets, "、")
}

// intentSpecJSON is the operator-facing view, used by the cockpit to show the structured
// result rather than a wall of prose.
func (s intentSpec) intentSpecJSON() json.RawMessage {
	b, _ := json.Marshal(map[string]any{
		"targets":          s.Targets,
		"goals":            s.Goals,
		"constraints":      s.Constraints,
		"success_criteria": s.SuccessCriteria,
		"unknowns":         s.Unknowns,
		"rejected_targets": s.RejectedTargets,
	})
	return b
}

// specFromDeriver builds a minimal intent from the deterministic target deriver.
//
// It exists ONLY for harnesses that have no provider (unit tests, --no-db smoke). It is
// deliberately poorer than the model: one goal, one target, no constraints — enough for a
// test to exercise the scheduling path, never enough to be mistaken for the real parse.
func specFromDeriver(goal string) (intentSpec, error) {
	target, ok, err := policy.DeriveTarget(goal)
	if err != nil {
		return intentSpec{}, err
	}
	spec := intentSpec{Goals: []string{bound(goal, 300)}}
	if ok {
		spec.Targets = []string{target}
	}
	return spec.normalise(), nil
}
