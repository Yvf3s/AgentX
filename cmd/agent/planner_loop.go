package main

// Continuous planner: the scheduling loop that turns a one-shot plan into a managed task
// lifecycle.
//
// Before this file the Planner ran ONCE: it emitted a plan, the runtime executed the
// tasks, and nothing ever asked "is the goal met?" again. A worker that stopped early
// left the run with unfinished work and a clean-looking report.
//
// The loop below keeps the three-role architecture and reuses everything already built:
//
//	intent     — the confirmed goals/constraints/targets (intent.go)
//	task board — internal/work (Skill/Claim/Complete/Fail, automatic intent aggregation)
//	budgets    — internal/llm/runbudget (per-worker allowances, run ceiling)
//	reports    — workerReport (worker_report.go), persisted on the task row
//	control    — internal/control (pause/resume/cancel reach every worker through ctx)
//
// What is new is only the LOOP: after each round it asks the Planner to look at the
// finished reports and decide continue / add / finish. The decision is parsed, bounded
// and journalled like any other plan, so a model cannot loop the run forever.
//
// Cost: each check is one Planner turn, counted against the run's budget like every other
// call. maxPlannerRounds caps the number of checks so a plan that never converges stops
// with a reason instead of spending the whole budget on review.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/Yvf3s/agentx/internal/agent"
	"github.com/Yvf3s/agentx/internal/attack"
	"github.com/Yvf3s/agentx/internal/engine"
	"github.com/Yvf3s/agentx/internal/work"
)

// maxPlannerRounds bounds how many times the planner may re-assess one run.
//
// T9: the workflow iterates until the goals are met, so this is NO LONGER the stop
// condition — it is a runaway guard set far above any real convergence (a run that needs
// more than this is looping, not working). The real stops are:
//
//  1. every required goal VERIFIED (prove_goal reports task_complete), or
//  2. no progress: consecutive rounds that add neither a fact nor an intent.
//
// "达到目标则停" means the ROWS decide, not a round counter.
const maxPlannerRounds = 200

// noProgressLimit is how many consecutive rounds may add nothing before the loop stops.
// It is a convergence test, not a budget: a planner that keeps dispatching work is never
// cut off, and a planner that has genuinely run out of ideas stops quickly instead of
// burning calls.
const noProgressLimit = 3

// plannerDecision is what the Planner returns when asked to re-assess.
type plannerDecision struct {
	// Action is "add" or "done".
	//
	//   add  — new tasks are needed; Tasks carries them
	//   done — the goal is met (or cannot be met); stop
	//
	// There is deliberately no "continue": in this synchronous runtime the round's tasks
	// have ALREADY run by the time the planner is asked, so "continue" could only mean
	// "keep the same plan with nothing new to dispatch" — a planner turn that changes
	// nothing. Review measured it as one wasted model call per run; the vocabulary is
	// now the two actions that actually do something.
	Action string `json:"action"`
	// Assessment is the planner's one-paragraph read of progress.
	Assessment string `json:"assessment"`
	// Intents are the directions to dispatch, for action "add_intent".
	//
	// T9: this is a LIST, not a single intent. Dispatching one path at a time made every
	// run serial: the next direction could only start after the previous worker finished.
	// A real assessment has several independent hypotheses worth testing at once
	// ("exploit the eval sink" and "look for source/backup leaks" do not depend on each
	// other), and running them concurrently is the single biggest wall-clock win.
	Intents []plannedIntent `json:"intents,omitempty"`
	// Intent is the single-intent spelling, kept so an older prompt or a cached reply still
	// parses. It is folded into Intents by ParseDecision.
	Intent *plannedIntent `json:"intent,omitempty"`
	// Prove is the goal verification, for action "prove_goal".
	Prove *goalProof `json:"prove,omitempty"`
	// Reason explains a "done" decision, for the operator.
	Reason string `json:"reason,omitempty"`
	// Legacy Tasks is still parsed so an old plan is not a hard error; it is converted
	// into intents by the caller (see legacyTasksAsIntents).
	Tasks []plannedTask `json:"tasks,omitempty"`
}

// plannedIntent is one direction the Planner dispatches.
type plannedIntent struct {
	Summary  string  `json:"summary"`
	AssetIDs []int64 `json:"asset_ids,omitempty"`
	Priority int     `json:"priority,omitempty"`
	// Verifications are the concrete hypotheses this intent should test, e.g.
	// "数组型入参是否使 strlen/preg_match 失效", "空字节截断是否可行".
	//
	// They are handed to the Worker as a checklist. Without them the Worker starts from
	// zero and re-derives what the Planner already reasoned about — measured on
	// run-60b69efae3cf6d4f: 38 worker rounds and 12m34s, while the Planner's own reasoning
	// had already named the winning technique.
	Verifications []string `json:"verifications,omitempty"`
}

// goalProof is the Planner's claim that one goal is met, backed by a node id.
type goalProof struct {
	GoalID     int64  `json:"goal_id"`
	EvidenceID int64  `json:"evidence_id"`
	Reason     string `json:"reason,omitempty"`
}

// decision actions.
//
// T9 replaced the old "add|done" pair with the workflow's real verbs:
//
//	add_intent — dispatch one direction (summary + assets), the Planner's only way to
//	             create work. The Worker decides HOW; the Planner never names tools.
//	prove_goal — cite evidence for a goal; when every required goal is verified the run
//	             finishes. This is the ONLY success path.
//	done       — stop WITHOUT claiming success (out of ideas / blocked). Reported as
//	             PARTIAL, never COMPLETED.
const (
	actionAddIntent = "add_intent"
	actionProveGoal = "prove_goal"
	actionDone      = "done"
)

// retiredActionContinue is the action the planner may still emit although the runtime no
// longer dispatches it: older prompts, cached context and models that ignore the enum
// will produce it. It is recognised so it can be handled softly instead of as a parse
// error.
const retiredActionContinue = "continue"

// ParseDecision extracts and validates the planner's re-assessment.
func ParseDecision(text string) (plannerDecision, error) {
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

	var d plannerDecision
	dec := json.NewDecoder(strings.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		// A JSON ESCAPE mistake is not a bad decision.
		//
		// Models write regular expressions into prose fields ("禁用 \w、\d"), and JSON does
		// not allow those escapes: `invalid character 'w' in string escape code`. That killed
		// a run whose planner had already identified the entry point and enumerated every
		// filter rule (run-60b69efae3cf6d4f, 49 rounds, 72 tool calls).
		//
		// Repair the known-bad escapes and decode once more. Only the string CONTENT changes;
		// the decision's meaning is untouched.
		if repaired, changed := repairJSONEscapes(body); changed {
			var d2 plannerDecision
			dec2 := json.NewDecoder(strings.NewReader(repaired))
			dec2.DisallowUnknownFields()
			if err2 := dec2.Decode(&d2); err2 == nil {
				d = d2
				goto decoded
			}
		}
		return plannerDecision{}, fmt.Errorf("decision: not a valid decision object: %w", err)
	}
decoded:
	// Trailing data is a FORMATTING artefact, not a bad decision.
	//
	// Models sometimes emit the object twice, or append a second object with the same
	// content (run-53d914ecea8c6edf did exactly that: the raw reply contained the decision
	// twice). The first complete object is the decision; the rest is noise. Refusing here
	// ended a run whose planner had already produced a correct, fully-reasoned decision —
	// it had read the source, identified eval() and enumerated every filter rule.
	//
	// The decoded value is used as-is. The noise is not silently "merged"; it is dropped.
	if dec.More() {
		var extra json.RawMessage
		_ = dec.Decode(&extra) // best effort; the value above is what we act on
	}

	d.Action = strings.ToLower(strings.TrimSpace(d.Action))

	// A missing action is a FORMATTING lapse, not a plan verdict. Models routinely answer
	// with only "assessment" after a round of reconnaissance. Inferring the intent from what
	// they DID send is better than failing the run with `unknown action ""` — but only when
	// the inference is unambiguous, and never as success.
	if d.Action == "" {
		switch {
		case d.Prove != nil && d.Prove.GoalID != 0:
			d.Action = actionProveGoal
		case len(d.Intents) > 0 || (d.Intent != nil && strings.TrimSpace(d.Intent.Summary) != ""):
			d.Action = actionAddIntent
		case len(d.Tasks) > 0:
			d.Action = actionAddIntent
			if len(d.Intents) == 0 && d.Intent == nil {
				d.Intents = []plannedIntent{{Summary: d.Tasks[0].ObjectiveText()}}
			}
		default:
			// Nothing to act on. Recorded as a stop, not as a completed goal.
			return plannerDecision{
				Action:     actionDone,
				Assessment: strings.TrimSpace(d.Assessment),
				Reason:     "规划器未给出动作，调度已停止",
			}, nil
		}
	}

	switch d.Action {
	case actionAddIntent:
		// Accept either spelling; normalise to the list.
		if d.Intent != nil {
			d.Intents = append(d.Intents, *d.Intent)
			d.Intent = nil
		}
		if len(d.Intents) == 0 {
			return plannerDecision{}, fmt.Errorf("decision: action %q needs at least one intent with a summary", actionAddIntent)
		}
		kept := d.Intents[:0]
		for _, in := range d.Intents {
			if strings.TrimSpace(in.Summary) == "" {
				continue
			}
			kept = append(kept, in)
		}
		d.Intents = kept
		if len(d.Intents) == 0 {
			return plannerDecision{}, fmt.Errorf("decision: action %q needs at least one intent with a summary", actionAddIntent)
		}
		if len(d.Intents) > maxIntentsPerDecision {
			return plannerDecision{}, fmt.Errorf("decision: %d intents exceeds the bound of %d",
				len(d.Intents), maxIntentsPerDecision)
		}
	case actionProveGoal:
		if d.Prove == nil || d.Prove.GoalID == 0 {
			return plannerDecision{}, fmt.Errorf("decision: action %q needs prove.goal_id", actionProveGoal)
		}
	case actionDone:
	case "add":
		// A legacy action from an older prompt. Convert its tasks into intents so a cached
		// prompt keeps working instead of failing the whole round.
		if len(d.Tasks) == 0 {
			return plannerDecision{}, fmt.Errorf("decision: legacy action %q needs at least one task", d.Action)
		}
		d.Action = actionAddIntent
		if len(d.Intents) == 0 && d.Intent == nil {
			d.Intents = []plannedIntent{{Summary: d.Tasks[0].ObjectiveText()}}
		}
	case retiredActionContinue:
		// A KNOWN but retired action. Treating it as a parse failure made the run abandon
		// all remaining re-assessment — strictly worse than the turn the retired action
		// used to cost. It is handled as "the planner has nothing new to schedule": the
		// work already dispatched stays valid, and the loop ends this round.
		return plannerDecision{
			Action:     actionDone,
			Assessment: strings.TrimSpace(d.Assessment),
			Reason:     "规划器选择了已退役的动作（continue），调度已停止",
		}, nil
	default:
		return plannerDecision{}, fmt.Errorf("decision: unknown action %q (want add_intent|prove_goal|done)", d.Action)
	}
	if len(d.Tasks) > maxTasksPerPlan {
		return plannerDecision{}, fmt.Errorf("decision: %d tasks exceeds the bound of %d", len(d.Tasks), maxTasksPerPlan)
	}
	// New tasks go through the SAME validation as the first plan, so a re-plan cannot
	// smuggle in an invalid key or an empty objective.
	//
	// T6-03 Phase 3: this used to round-trip through JSON (ParsePlan(mustJSON(...))), which
	// silently DROPPED the legacy `goal` field: plannedTask keeps it in a private field that
	// MarshalJSON does not emit, so a legacy plan re-serialized to a task with no objective
	// and was rejected as "no objective". Validating the decoded tasks in place keeps the
	// migration working and removes a needless encode/decode pair.
	if len(d.Tasks) > 0 {
		if err := validateTasks(d.Tasks); err != nil {
			return plannerDecision{}, fmt.Errorf("decision: %w", err)
		}
	}
	return d, nil
}

// mustJSON renders a plan for re-validation; it cannot fail for these structs.
func mustJSON(p plan) string {
	b, _ := json.Marshal(p)
	return string(b)
}

// deniedTargets lists the distinct targets a tool call was refused for, with the tool.
//
// Only deterministic refusals (OUT_OF_SCOPE / DENY) are listed: a transient failure is
// not a reason to stop, but an authorization refusal will not change on retry.
func (l *lifecycle) deniedTargets(ctx context.Context, runID string) string {
	rows, err := l.store.Pool().Query(ctx, `
		select distinct payload->>'tool', payload->>'reason', payload->>'args_redacted'
		  from run_events
		 where run_id = $1 and kind = 'tool.call'
		   and payload->>'decision' in ('OUT_OF_SCOPE','DENY')
		 order by 1`, runID)
	if err != nil {
		return ""
	}
	defer rows.Close()
	var sb strings.Builder
	seen := map[string]bool{}
	for rows.Next() {
		var tool, reason, args string
		if err := rows.Scan(&tool, &reason, &args); err != nil {
			continue
		}
		key := tool + "|" + reason
		if seen[key] {
			continue
		}
		seen[key] = true
		fmt.Fprintf(&sb, "  - %s refused (%s)\n", tool, reason)
	}
	return sb.String()
}

// plannerStatus digests the run's real state for the planner's periodic check.
//
// It reads the BOARD, not the model's memory: finished, running, pending and failed
// tasks, each worker's consumption, and what evidence/findings exist. That is what makes
// the check grounded rather than a recap of the previous prompt.
func (l *lifecycle) plannerStatus(ctx context.Context, runID string, round int, reports []workerReport) string {
	var sb strings.Builder
	// `round` is the number of the check being requested: the first check is round 1.
	fmt.Fprintf(&sb, "# Run state (check %d of at most %d)\n", round, maxPlannerRounds-1)

	if l.pool != nil {
		rep := l.pool.Report()
		if rep.Unlimited {
			fmt.Fprintf(&sb, "- Run budget: unlimited (spent %.4f USD, %d model calls)\n", rep.SpentUSD, rep.Requests)
		} else {
			fmt.Fprintf(&sb, "- Run budget: %.4f spent of %.2f, %.4f left\n",
				rep.SpentUSD, rep.CeilingUSD, rep.RemainingUSD)
		}
	}

	// Attack surface (T6-02-C2d): the planner reads the Run-scoped DiscoverySnapshot
	// DIRECTLY, not via a journal event. This is what lets it decompose tasks that
	// reference the discovered endpoints instead of re-guessing paths.
	if block := l.attackSurfaceBlock(runID); block != "" {
		sb.WriteString(block)
	}

	if len(reports) > 0 {
		sb.WriteString("- Worker reports this round:\n")
		for _, r := range reports {
			fmt.Fprintf(&sb, "  - %s\n", r.summary())
			if r.StopReason != "" {
				fmt.Fprintf(&sb, "    stop: %s\n", bound(r.StopReason, 240))
			}
			if r.SuggestsFollowUp {
				sb.WriteString("    suggests follow-up work\n")
			}
		}
	}

	if l.store != nil {
		// Deterministic authorization refusals. A tool call the Guard refused for
		// OUT_OF_SCOPE will be refused identically every time: the target is outside
		// the run's origin. Telling the planner this explicitly is what stops it
		// resubmitting the same call (the observed failure: 4 rounds of http_probe,
		// all OUT_OF_SCOPE). It is NOT a retry framework — just the fact, so the
		// planner can stop and report instead of looping.
		if denied := l.deniedTargets(ctx, runID); denied != "" {
			sb.WriteString("- Refused by the authorization boundary (do NOT resubmit these; the target is outside this run's scope):\n")
			sb.WriteString(denied)
		}
		if counts := l.taskCounts(ctx, runID); counts != "" {
			sb.WriteString("- Task board: ")
			sb.WriteString(counts)
			sb.WriteString("\n")
		}
		if ev, fnd := l.artifacts(ctx, runID); len(ev) > 0 || len(fnd) > 0 {
			fmt.Fprintf(&sb, "- Evidence recorded: %d; findings recorded: %d\n", len(ev), len(fnd))
		} else {
			sb.WriteString("- Evidence recorded: 0; findings recorded: 0\n")
		}
	}

	// T7-04 §三: the exploration posture (graph_overview equivalent) is a RUNTIME
	// precondition for planning, not a prompt hint. The planner always sees the latest
	// assets / frontier / hints here, computed from the DB. When the posture is
	// unchanged since the last round, it is not repeated (dedupe by fingerprint).
	if block := l.graphOverviewBlock(ctx, runID); block != "" {
		sb.WriteString(block)
	}
	return sb.String()
}

// graphOverviewBlock renders the exploration posture (assets by kind, frontier,
// open hints) for the planner, deduped by a fingerprint so an unchanged posture is
// not repeated across planning rounds.
func (l *lifecycle) graphOverviewBlock(ctx context.Context, runID string) string {
	if l.store == nil || runID == "" {
		return ""
	}
	// Assets by kind (project scope).
	projectID := ""
	_ = l.store.Pool().QueryRow(ctx, `select coalesce(project_id,'') from runs where id=$1`, runID).Scan(&projectID)
	assetCounts := map[string]int{}
	assetTotal := 0
	if projectID != "" {
		rows, err := l.store.Pool().Query(ctx, `select kind, count(*) from asset_nodes where project_id=$1 group by kind`, projectID)
		if err == nil {
			for rows.Next() {
				var k string
				var n int
				if rows.Scan(&k, &n) == nil {
					assetCounts[k] = n
					assetTotal += n
				}
			}
			rows.Close()
		}
	}
	// Candidate buckets (T7-06-D / T7-07-B3): tested / verified / skipped / untested.
	testedStates := map[string]bool{"PROBED": true, "EVIDENCE_RECORDED": true, "EVIDENCE_CONSISTENT": true, "VERIFIED": true}
	skippedStates := map[string]bool{"SKIPPED": true, "BUDGET_EXHAUSTED": true, "OUT_OF_SCOPE": true, "FAILED": true}
	frontier, testedN, verifiedN, skippedN := 0, 0, 0, 0
	if rows, err := l.store.Pool().Query(ctx, `
		select distinct on (payload->>'target_id') payload->>'to'
		  from run_events where run_id=$1 and kind='candidate.state'
		 order by payload->>'target_id', seq desc`, runID); err == nil {
		for rows.Next() {
			var st string
			if rows.Scan(&st) != nil {
				continue
			}
			switch {
			case testedStates[st]:
				testedN++
				if st == "VERIFIED" {
					verifiedN++
				}
			case skippedStates[st]:
				skippedN++
			default:
				frontier++
			}
		}
		rows.Close()
	}
	// Open hints.
	hintCount := 0
	_ = l.store.Pool().QueryRow(ctx, `select count(*) from task_hints where run_id=$1 and status='OPEN'`, runID).Scan(&hintCount)

	// Fingerprint: if nothing changed since the last round, skip repeating.
	fp := fmt.Sprintf("a%d|f%d|h%d|t%d|v%d|%v", assetTotal, frontier, hintCount, testedN, verifiedN, assetCounts)
	l.overviewMu.Lock()
	if l.overviewFP == nil {
		l.overviewFP = map[string]string{}
	}
	prev := l.overviewFP[runID]
	l.overviewFP[runID] = fp
	l.overviewMu.Unlock()
	if prev == fp {
		return "- Exploration posture: unchanged since last check (assets/frontier/hints stable)\n"
	}

	var sb strings.Builder
	sb.WriteString("- Exploration posture (graph_overview):\n")
	fmt.Fprintf(&sb, "  - assets: %d total", assetTotal)
	if len(assetCounts) > 0 {
		parts := make([]string, 0, len(assetCounts))
		for k, v := range assetCounts {
			parts = append(parts, fmt.Sprintf("%s=%d", k, v))
		}
		sort.Strings(parts)
		fmt.Fprintf(&sb, " (%s)", strings.Join(parts, ", "))
	}
	sb.WriteString("\n")
	fmt.Fprintf(&sb, "  - frontier (untested candidates): %d\n", frontier)
	fmt.Fprintf(&sb, "  - tested candidates: %d (verified: %d), skipped: %d\n", testedN, verifiedN, skippedN)
	if denom := testedN + frontier; l.collabOptimized && denom > 0 {
		fmt.Fprintf(&sb, "  - surface coverage: %.0f%% (%d/%d), validation coverage: %.0f%% (%d/%d)\n",
			100*float64(testedN)/float64(denom), testedN, denom,
			100*float64(verifiedN)/float64(denom), verifiedN, denom)
	}
	fmt.Fprintf(&sb, "  - open strategic hints: %d\n", hintCount)
	// Existing tasks (T7-07-B1): let the planner see what it already scheduled so it does
	// not re-add a task with the same goal. T7-08 A/B: only in the optimized arm.
	if trows, err := l.store.Pool().Query(ctx, `
		select task_key, status, coalesce(payload->>'goal','')
		  from tasks where run_id=$1 order by task_key limit 30`, runID); err == nil {
		var lines []string
		for trows.Next() {
			var k, st, goal string
			if trows.Scan(&k, &st, &goal) == nil {
				g := goal
				if len(g) > 60 {
					g = g[:60]
				}
				lines = append(lines, fmt.Sprintf("    %s [%s] %s", k, st, g))
			}
		}
		trows.Close()
		if l.collabOptimized && len(lines) > 0 {
			sb.WriteString("  - existing tasks (do NOT re-add one with the same goal unless it FAILED and needs a different approach):\n")
			sb.WriteString(strings.Join(lines, "\n") + "\n")
		}
	}
	return sb.String()
}

// taskCounts summarises the board for one run.
func (l *lifecycle) taskCounts(ctx context.Context, runID string) string {
	var pending, running, succeeded, failed int
	err := l.store.Pool().QueryRow(ctx, `
		select count(*) filter (where status = 'PENDING'),
		       count(*) filter (where status = 'RUNNING'),
		       count(*) filter (where status = 'SUCCEEDED'),
		       count(*) filter (where status in ('FAILED','UNVERIFIED','BLOCKED'))
		  from tasks where run_id = $1`, runID).Scan(&pending, &running, &succeeded, &failed)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d pending, %d running, %d succeeded, %d failed", pending, running, succeeded, failed)
}

// assess asks the Planner what to do next, given the confirmed intent and the real state.
//
// It returns a bounded decision plus the raw text (for the journal). The Planner has no
// tools, so this cannot execute anything: it can only propose more tasks, which then go
// through the same validation, budget and Guard as the first plan.
func (l *lifecycle) assess(ctx context.Context, runID string, spec intentSpec, round int, reports []workerReport, res *runResult) (plannerDecision, error) {
	goal := spec.render() + "\n" + l.plannerStatus(ctx, runID, round, reports) +
		"\nDecide what to do next. Reply with ONE JSON object, no prose:\n" +
		`{"action":"add_intent|prove_goal|done","assessment":"<one paragraph: what is known, what is left>","intent":{"summary":"<the direction to pursue, one paragraph>","asset_ids":[<numeric asset ids>],"priority":<0-100>},"prove":{"goal_id":<number>,"evidence_id":<numeric node id>,"reason":"<why this evidence proves the goal>"},"reason":"<why done>"}` +
		"\nRules:\n" +
		"- \"prove_goal\" is the ONLY way a run succeeds. Use it when a goal's deliverable has been " +
		"actually obtained and you can cite the node id (a fact or finding) that proves it. The " +
		"platform re-checks the citation; a claim without a real node is refused.\n" +
		"- \"add_intent\" dispatches ONE direction: what to achieve and how, not a fixed tool list. " +
		"The Worker decides which tools to use. Do not re-propose a direction that is already " +
		"open, running or done.\n" +
		"- \"intent\" is an OBJECT with a \"summary\" field — NOT a bare string. Write " +
		"{\"intent\":{\"summary\":\"...\"}}, never {\"intent\":\"...\"}.\n" +
		"- \"done\" stops WITHOUT claiming success. Use it only when further work cannot help " +
		"(blocked, out of scope, target gone). The run is then reported PARTIAL, not completed.\n" +
		"- Progress is measured by new facts and new intents. Three consecutive rounds that add " +
		"neither will be stopped as not converged.\n" +
		"- The remaining run budget above is a hard limit: do not plan work it cannot pay for.\n" +
		// "assessment", "reason", "summary" are shown to the operator and follow the language
		// policy. Action names, tool ids and numeric ids keep their exact spelling (machine-read).
		"- Write \"assessment\", \"reason\" and \"intent.summary\" in Simplified Chinese.\n" +
		"  Keep \"action\" (add_intent|prove_goal|done) and all numeric ids exactly as specified.\n" +
		l.availableToolsBlock()

	// Each assess is its own turn: reset the dispatch counter so a Planner that re-plans
	// after a worker reported back starts from zero.
	pc := plannerCounter(runID)
	pc.Reset()
	out, err := l.runRoleWithBudgets(ctx, runID, agent.PartyPlanner, goal, "planner", "", -1, nil, pc)
	res.Rounds += out.Rounds
	res.ToolCalls += out.ToolCalls
	if err != nil {
		return plannerDecision{}, err
	}
	if out.Reason != agent.ReasonCompleted {
		return plannerDecision{}, fmt.Errorf("planner ended with %s", out.Reason)
	}
	d, derr := ParseDecision(out.FinalText)
	if derr != nil {
		// The raw text goes to the journal so an operator can see what the model said,
		// but the run keeps the decision it already made rather than guessing.
		l.appendEvent(ctx, runID, engine.KindPlannerDecision, map[string]any{
			"round": round, "error": derr.Error(), "raw": bound(out.FinalText, 800),
		})
		return plannerDecision{}, derr
	}
	l.appendEvent(ctx, runID, engine.KindPlannerDecision, map[string]any{
		"round": round, "action": d.Action, "assessment": bound(d.Assessment, 800),
		// T9: the decision carries an INTENT, not a task list. Reporting len(d.Tasks) here
		// always said 0 even when the intent was dispatched, which made a working planner
		// look like it was spinning.
		"new_tasks": len(d.Intents), "reason": bound(d.Reason, 400),
	})

	// The planner's step for the trace. The decision summary is the planner's own
	// assessment field (bounded), plus the countable facts of what it chose to do — it is
	// an open summary, not a reconstruction of private reasoning.
	next := make([]string, 0, len(d.Tasks))
	for _, t := range d.Tasks {
		next = append(next, "dispatch:"+t.Key)
	}
	l.appendStep(ctx, runID, stepAgent{
		Agent:      "planner",
		Phase:      "turn",
		Round:      round,
		Objective:  "第 " + countStr(round) + " 轮进度检查：" + firstOf(spec.Goals),
		Decision:   d.Assessment,
		NextAction: next,
		Summary:    d.Reason,
	})
	return d, nil
}

// appendEvent journals one structure-value event, tolerating a nil engine.
func (l *lifecycle) appendEvent(ctx context.Context, runID string, kind engine.EventKind, payload map[string]any) {
	if l.engine == nil {
		return
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	if _, err := l.engine.AppendEvent(ctx, runID, kind, b, engine.Counters{}); err != nil {
		l.warnf("run %s: journal %s: %v\n", runID, kind, err)
	}
}

// finishReport renders the final planner summary for the operator.
func finishReport(res runResult, rounds int) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "Planner assessment (%d round(s)):\n", rounds)
	for _, o := range res.Tasks {
		fmt.Fprintf(&sb, "- %s: %s", o.Key, o.Status)
		if o.StoppedBy != "" {
			fmt.Fprintf(&sb, " (%s)", o.StoppedBy)
		}
		sb.WriteString("\n")
	}
	return sb.String()
}

// addTasks persists a decision's new tasks on the same intent.
//
// They join the current intent rather than a new one: the run is still pursuing the same
// goal, and a new intent would fragment the aggregate status the cockpit shows.
func (l *lifecycle) addTasks(ctx context.Context, runID, intentID string, tasks []plannedTask, existing map[string]bool) ([]plannedTask, error) {
	added := make([]plannedTask, 0, len(tasks))
	for _, t := range tasks {
		if existing[t.Key] {
			// A re-plan may repeat a key; the board's unique (intent, key) makes the
			// insert a no-op, but silently dropping it would hide the intent.
			l.warnf("run %s: planner repeated task key %q; skipped\n", runID, t.Key)
			continue
		}
		// T9 NOTE: the old semantic (Jaccard) dedup that used to sit here is REMOVED.
		//
		// It was written for the fixed-task planner, where "finding-report" and
		// "finding-writeup" for one goal were genuine duplicates. In the workflow the
		// Planner dispatches a DIRECTION and routinely re-states the same area with a
		// different approach ("probe with http_probe", then "probe with Bash because
		// http_probe errored"). Those are different intents. Suppressing them made the run
		// spin: eight rounds produced new_tasks=0 while the planner kept deciding
		// add_intent. Exact-key dedup below is kept — it catches a true repeat.
		// T6-03 Phase 3: a re-planned task stores its objective, acceptance criteria and
		// suggested tools - never an execution list with literal arguments.
		payload, err := json.Marshal(map[string]any{
			"objective":           t.ObjectiveText(),
			"acceptance_criteria": t.AcceptanceCriteria,
			"priority":            t.Priority,
			"depends_on":          t.DependsOn,
			"suggested_tools":     t.SuggestedTools(),
		})
		if err != nil {
			return nil, fmt.Errorf("run: task payload: %w", err)
		}
		if _, _, err := l.tasks.CreateTask(ctx, work.Task{
			ID:          fmt.Sprintf("task-%s-%s", intentID, t.Key),
			IntentID:    intentID,
			RunID:       runID,
			Key:         t.Key,
			Kind:        "worker.execute",
			Payload:     payload,
			RetryPolicy: work.NoRetryOnExpiry,
		}); err != nil {
			return nil, fmt.Errorf("run: create task %s: %w", t.Key, err)
		}
		existing[t.Key] = true
		added = append(added, t)
	}
	return added, nil
}

// stopScheduling reports whether the run's context has ended, which is the ONE signal
// that stops the planner from making another decision or dispatching another round.
//
// It is a function rather than an inline ctx.Err() check for a specific reason: the
// checkpoint after the last round is the one that was missing, and a test must be able to
// assert it directly. Testing it through a whole lifecycle requires a database and a live
// race; testing the predicate lets the rule be pinned no matter where it is called from.
func stopScheduling(ctx context.Context) bool {
	return ctx.Err() != nil
}

// schedulingStopReason classifies why the scheduler's context ended.
//
// The distinction matters because it is persisted: a context deadline is a TIMEOUT (the
// run used its wall clock), while a cancelled context is an operator action (someone
// pressed Cancel). Reporting the first as the second tells the operator they did
// something they did not do, and hides a run that overran its budget of time.
//
// This mirrors internal/agent/ctxReason, which classifies the same condition one layer
// down; the scheduler needs the same answer because it can stop between rounds, before
// the loop ever sees the context.
func schedulingStopReason(ctx context.Context) agent.TerminationReason {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return agent.ReasonTimeout
	}
	return agent.ReasonCancelled
}

// attackSurfaceBlock renders the Run's DiscoverySnapshot + candidate targets for the
// planner's decision context (T6-02-C2d). It reads the snapshot registry directly, so the
// planner acts on the REAL inventory rather than a journal echo. Empty when no discovery
// has run yet.
// probedURLsBlock lists the distinct URLs this run has already probed via http_probe,
// so a worker can avoid re-issuing an identical request (T7-06-B). It is bounded and
// advisory: it never forbids a probe, it only surfaces what is already done.
func (l *lifecycle) probedURLsBlock(runID string) string {
	if l.store == nil || runID == "" || !l.collabOptimized {
		return ""
	}
	rows, err := l.store.Pool().Query(context.Background(), `
		select distinct payload->>'args_redacted'
		  from run_events
		 where run_id = $1 and kind = 'tool.call' and payload->>'tool' = 'http_probe'
		 order by 1 limit 100`, runID)
	if err != nil {
		return ""
	}
	defer rows.Close()
	urls := make([]string, 0, 20)
	for rows.Next() {
		var raw string
		if rows.Scan(&raw) != nil {
			continue
		}
		var a struct {
			URL string `json:"url"`
		}
		if json.Unmarshal([]byte(raw), &a) == nil && a.URL != "" {
			urls = append(urls, a.URL)
		}
	}
	var sb strings.Builder
	if len(urls) > 0 {
		sb.WriteString("\n\n本 run 已经探测过的 URL（避免重复发送完全相同的请求；如需不同参数/值/身份，仍可再测）：\n")
		for _, u := range urls {
			sb.WriteString("  - " + u + "\n")
		}
	}
	// T7-07-B4: the observations already persisted as evidence. A worker can reuse these
	// instead of re-probing the same URL+params, and a finding can cite them. Each entry
	// shows the URL and evidence id so the worker can evidence_read it.
	if erows, err := l.store.Pool().Query(context.Background(), `
		select id, coalesce(excerpt::json->>'url','')
		  from evidence where run_id = $1 order by created_at limit 40`, runID); err == nil {
		var evLines []string
		for erows.Next() {
			var id, u string
			if erows.Scan(&id, &u) == nil {
				if len(u) > 80 {
					u = u[:80]
				}
				evLines = append(evLines, "  - "+id+" "+u)
			}
		}
		erows.Close()
		if len(evLines) > 0 {
			sb.WriteString("\n本 run 已记录的 Evidence（可复用；用 evidence_read 读取其内容，不必重复探测相同 URL+参数）：\n")
			sb.WriteString(strings.Join(evLines, "\n") + "\n")
		}
	}
	return sb.String()
}

func (l *lifecycle) attackSurfaceBlock(runID string) string {
	if l.snapshots == nil {
		return ""
	}
	snaps := l.snapshots.ForRun(runID)
	if len(snaps) == 0 {
		return ""
	}
	var sb strings.Builder
	for _, s := range snaps {
		cands := l.candidates.List(runID)
		sb.WriteString(attack.FormatForPlanner(s, cands))
	}
	return sb.String()
}

// objectiveDuplicate reports whether a new task objective is semantically the same as any
// existing one (T7-08-A1). It compares normalized word sets with a conservative Jaccard
// threshold so genuinely different acceptance conditions are NOT merged.
func objectiveDuplicate(newObj string, existing []string) bool {
	nw := objectiveWords(newObj)
	if len(nw) == 0 {
		return false
	}
	for _, e := range existing {
		ew := objectiveWords(e)
		if len(ew) == 0 {
			continue
		}
		inter := 0
		for w := range nw {
			if ew[w] {
				inter++
			}
		}
		union := len(nw) + len(ew) - inter
		if union > 0 && float64(inter)/float64(union) >= 0.8 {
			return true
		}
	}
	return false
}

// objectiveWords normalizes an objective into a set of lowercase word tokens
// (ASCII alphanumerics and CJK runs, each >= 2 chars).
func objectiveWords(s string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && !(r >= 0x4e00 && r <= 0x9fff)
	}) {
		if len(w) >= 2 {
			out[w] = true
		}
	}
	return out
}

// UnmarshalJSON accepts the intent in EITHER shape a model produces.
//
// The documented shape is an object: {"summary":..., "asset_ids":[...]}. Models also emit a
// bare string when the direction is one sentence — {"intent":"probe the login form"} — and
// a strict decode then fails the whole run with
//
//	cannot unmarshal string into Go struct field plannerDecision.intent of type plannedIntent
//
// which is a FORMATTING mistake being reported as an invalid plan. Both spellings mean the
// same thing, so both are accepted; a shape that means neither is still an error.
func (p *plannedIntent) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	if strings.HasPrefix(trimmed, `"`) {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		p.Summary = s
		return nil
	}
	// Alias avoids infinite recursion into this method.
	type plain plannedIntent
	var v plain
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*p = plannedIntent(v)
	return nil
}

// boolToInt renders a flag as 0/1 for event payloads.
func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// repairJSONEscapes fixes the escape sequences models write into JSON strings but which JSON
// forbids: \w \d \s \b(as word-boundary intent) and friends. It doubles the backslash so the
// text survives as a literal, which is what the model meant.
//
// It is deliberately narrow: only a backslash followed by a character that is NOT a legal
// JSON escape is touched. A correct \n or \" is left alone, so a well-formed reply is never
// altered.
func repairJSONEscapes(body string) (string, bool) {
	legal := func(c byte) bool {
		switch c {
		case '"', '\\', '/', 'b', 'f', 'n', 'r', 't', 'u':
			return true
		}
		return false
	}
	var b strings.Builder
	b.Grow(len(body) + 16)
	changed := false
	for i := 0; i < len(body); i++ {
		if body[i] == '\\' && i+1 < len(body) && !legal(body[i+1]) {
			b.WriteString(`\\`)
			changed = true
			continue
		}
		b.WriteByte(body[i])
	}
	return b.String(), changed
}

// maxIntentsPerDecision bounds how many directions one planning turn may dispatch.
//
// Concurrency is bounded on purpose: each intent becomes a Worker, each Worker holds a
// budget reservation and a provider connection, and an unbounded fan-out would let one
// planning turn exhaust the run's allowance on a single round.
const maxIntentsPerDecision = 4
