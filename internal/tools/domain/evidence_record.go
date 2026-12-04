package domain

// Evidence persistence (T6-01 D3).
//
// The gap this closes: recon tools returned structured observations, but nothing
// could write an `evidence` row, so a real run produced findings with no citable
// evidence and `GET /api/v1/runs/{id}/evidence` was always empty.
//
// Design decisions, and why:
//
//  1. Evidence is written by a TOOL, through the same Gateway → Guard → Executor
//     path as every other effect. There is no side channel that bypasses policy.
//  2. The handler accepts a TOOL RESULT, not free-form text. The model passes the
//     `call_id` of the observation it is citing, and the server reads the recorded
//     tool result back from `run_events`. A model therefore cannot invent an
//     excerpt by typing one: it can only cite what a tool actually returned.
//     This is the difference between "evidence" and "a sentence the model wrote".
//  3. The digest is computed HERE from the cited content, so the row's integrity
//     value cannot be supplied (or forged) by the caller.
//  4. An ordinary HTTP response is recorded as an observation, never as a
//     vulnerability. `kind` is fixed by the tool mapping and `classification` is
//     always `observation`.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/tools"
)

// EvidenceRecordToolID is the write tool that persists an observation.
const EvidenceRecordToolID = "evidence_record"

// Evidence kinds this tool can record. The set is closed on purpose: a free-form
// kind would let "finding" or "vulnerability" leak into an observation record.
const (
	evidenceKindHTTPObservation = "http_observation"
	evidenceKindDNSObservation  = "dns_observation"
	evidenceKindTLSObservation  = "tls_observation"
	// evidenceKindEndpointInventory records an attack-surface discovery result
	// (endpoint_discover output). It proves WHAT endpoints exist, NOT that any is
	// vulnerable: it can never by itself support a Confirmed vulnerability finding.
	evidenceKindEndpointInventory = "endpoint_inventory"
)

// evidenceKinds maps a tool id to the observation kind its output represents.
var evidenceKinds = map[string]string{
	"http_probe":        evidenceKindHTTPObservation,
	"dns_lookup":        evidenceKindDNSObservation,
	"tls_inspect":       evidenceKindTLSObservation,
	"endpoint_discover": evidenceKindEndpointInventory,
	// Bash IS a citable observation under Route B.
	//
	// The four entries above are the structured recon tools, which existed when this map
	// was written and were the only way a worker could touch the target. Route B gives the
	// worker an unrestricted shell, so in practice EVERY observation comes from Bash — and
	// the refusal below then made it impossible to cite anything at all. Measured on
	// run-fccdb74e3d8f1dde: the worker captured the flag, tried to cite the curl that
	// captured it, and was told Bash "produces no citable observation". It had no way to
	// produce evidence, so the finding could not be reported and the task was judged FAILED
	// with the flag already in hand.
	//
	// The excerpt is still the Gateway's recorded output for that call id, so the citation
	// stays attributable: this widens WHICH tools can be cited, not what "cited" means.
	"Bash": evidenceKindHTTPObservation,
}

// maxEvidenceExcerpt bounds the excerpt stored and shown to a model. It matches the
// gateway's own result truncation so what is cited is what the worker saw.
const maxEvidenceExcerpt = 16 << 10

// idPattern is the identifier shape accepted from a model: a conservative charset
// so a value is safe in a log line, a URL path and a SQL parameter alike.
var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// evidenceRecordArgs are the validated arguments.
type evidenceRecordArgs struct {
	// Project is the project this evidence belongs to.
	//
	// It is REQUIRED because the Guard rule (ADR-0005 rule 6) is that a non-read tool
	// must declare a target, and evidence is written into a run's project. The Guard
	// evaluates it against the operator's scope (the same convention
	// finding_record uses), and the handler re-checks it against the run's actual
	// project, so declaring someone else's project cannot redirect the write.
	Project string `json:"project"`
	// CallID is the tool-call id whose recorded result is being cited.
	CallID string `json:"call_id"`
	// ID is the evidence id to create. Optional; generated when empty.
	ID string `json:"id"`
	// Note is an operator/model remark, stored in metadata (never in the excerpt).
	Note string `json:"note"`
}

// NewEvidenceRecord returns the write tool that turns a recorded tool result into
// an evidence row for the current run.
func NewEvidenceRecord(s *store.Store) (tools.ToolDescriptor, tools.ToolHandler) {
	desc := tools.ToolDescriptor{
		ID:      EvidenceRecordToolID,
		Version: "1.0.0",
		Description: "Persist the recorded result of one earlier tool call as evidence for " +
			"the current run. Cite the observation by its call_id; the platform reads the " +
			"stored tool output itself, so the excerpt cannot be invented. Records an " +
			"observation, never a verdict: an ordinary HTTP response is not a vulnerability. " +
			"Only network-observation tools produce citable output: " + citableTools() + ".",
		InputSchema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"call_id":{"type":"string","minLength":1,"maxLength":128,
				           "description":"the id of the EARLIER observation call you are citing (the id of the http_probe/dns_lookup/tls_inspect call), NOT the id of this evidence_record call itself. An observation you are about to make has no citable id yet: make the observation call first, then cite its id."},
				"project":{"type":"string","maxLength":128,
				           "description":"optional: the run's project id; the platform derives it"},
				"id":{"type":"string","minLength":1,"maxLength":128,
				      "pattern":"^[A-Za-z0-9][A-Za-z0-9._:-]*$"},
				"note":{"type":"string","maxLength":1024}
			},
			"required":["call_id"]
		}`),
		Risk:          tools.ToolRiskWrite,
		RequiredPerms: []string{"evidence.write"},
		Timeout:       5 * time.Second,
		Enabled:       true,
	}
	return desc, &evidenceRecordHandler{store: s}
}

type evidenceRecordHandler struct{ store *store.Store }

// Execute records one evidence row citing a recorded tool result of this run.
func (h *evidenceRecordHandler) Execute(ctx context.Context, raw tools.Arguments) (tools.ToolResult, error) {
	var in evidenceRecordArgs
	if err := json.Unmarshal(raw, &in); err != nil {
		return tools.ToolResult{}, fmt.Errorf("evidence_record: %w", err)
	}
	in.CallID = strings.TrimSpace(in.CallID)
	if !idPattern.MatchString(in.CallID) {
		return tools.ToolResult{}, fmt.Errorf("evidence_record: call_id is not a valid identifier")
	}
	if in.ID != "" && !idPattern.MatchString(in.ID) {
		return tools.ToolResult{}, fmt.Errorf("evidence_record: id is not a valid identifier")
	}

	runID := runIDFromCtx(ctx)
	if runID == "" {
		return tools.ToolResult{}, fmt.Errorf("evidence_record: no run in context")
	}

	// The cited call must be a tool call that this run actually made and that the
	// Gateway recorded. Reading it back from the journal is what makes the excerpt
	// attributable.
	toolID, output, err := h.recordedCall(ctx, runID, in.CallID)
	if err != nil {
		return tools.ToolResult{}, err
	}
	kind, known := evidenceKinds[toolID]
	if !known {
		// Name the tools that ARE citable. A model reasonably assumes any tool result
		// can be cited; on the third live run it tried asset_lookup, which is not a
		// network observation, and the bare refusal left it with no next step.
		return tools.ToolResult{}, fmt.Errorf(
			"evidence_record: call %q was %s, which produces no citable observation; only these tools record citable observations: %s",
			in.CallID, toolID, citableTools())
	}

	// Bound before hashing so the digest describes exactly the stored content.
	excerpt, truncated := boundExcerpt(output, maxEvidenceExcerpt)
	digest := digestOf(excerpt)

	// The project is DERIVED from the run, never taken from the argument. Evidence
	// belongs to the run that recorded it; a declared project is only checked for
	// agreement when supplied, so a caller cannot point the row at another project.
	projectID, err := runProject(ctx, h.store, runID)
	if err != nil {
		return tools.ToolResult{}, err
	}
	if in.Project != "" && in.Project != projectID {
		return tools.ToolResult{}, fmt.Errorf(
			"evidence_record: project %q is not the run's project", in.Project)
	}

	evidenceID := in.ID
	if evidenceID == "" {
		// Deterministic from run + digest: re-citing the same observation is
		// idempotent instead of creating a duplicate row.
		evidenceID = "ev-" + shortHash(runID+"\x00"+digest)
	}

	meta, err := json.Marshal(map[string]any{
		"tool":           toolID,
		"call_id":        in.CallID,
		"classification": "observation",
		"truncated":      truncated,
		"note":           in.Note,
		"recorded_by":    EvidenceRecordToolID,
	})
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("evidence_record: metadata: %w", err)
	}

	// T7-04-R2 fix: use a bare ON CONFLICT DO NOTHING so ANY unique violation (the
	// (run_id,digest) digest key OR the id primary key under concurrency) is a no-op
	// instead of a hard error. We then look up the existing row and report it. Before
	// this, a concurrent/duplicate record could hit evidence_pkey and fail the whole
	// worker.
	tag, err := h.store.Pool().Exec(ctx, `
		insert into evidence (id, run_id, project_id, source, kind, uri, digest, size_bytes, excerpt, metadata)
		values ($1, $2, nullif($3,''), $4, $5, '', $6, $7, $8, $9)
		on conflict do nothing`,
		evidenceID, runID, projectID, toolID+":"+in.CallID, kind, digest, len(excerpt), excerpt, meta)
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("evidence_record: %w", err)
	}

	// A duplicate means this exact observation is already recorded for the run (same
	// digest, or same id). Report the existing row instead of pretending a new one.
	if tag.RowsAffected() == 0 {
		var existing string
		if err := h.store.Pool().QueryRow(ctx,
			`select id from evidence where run_id = $1 and digest = $2`, runID, digest).Scan(&existing); err != nil {
			// Fall back to the id if the digest lookup somehow misses.
			if err2 := h.store.Pool().QueryRow(ctx, `select id from evidence where id = $1`, evidenceID).Scan(&existing); err2 != nil {
				return tools.ToolResult{}, fmt.Errorf("evidence_record: %w", err)
			}
		}
		body, _ := json.Marshal(map[string]any{
			"id": existing, "recorded": false, "duplicate": true,
			"kind": kind, "digest": digest,
		})
		return tools.ToolResult{Content: string(body), Data: body}, nil
	}

	body, _ := json.Marshal(map[string]any{
		"id": evidenceID, "recorded": true, "kind": kind, "digest": digest,
		"size_bytes": len(excerpt), "truncated": truncated,
	})
	return tools.ToolResult{Content: string(body), Data: body}, nil
}

// recordedCall reads back the recorded output of one tool call of this run.
//
// The evidence kind is taken from the `tool` field of the tool.result row, which the
// runtime writes from AuditEvent.ToolID. That value is the REGISTRY id the gateway
// resolved (the gateway refuses any id that is not registered), so a row claiming a
// recon tool can only exist if that recon tool was the one executed. The pairing is
// also checked here against the tool.call row, so a hand-written tool.result with no
// matching executed call is refused rather than trusted.
//
// It scans the run's tool.call journal rows for the call id. Only an executed call
// (decision ALLOW, no error category) with a recorded observation is citable: a
// refused call must not become evidence of anything.
func (h *evidenceRecordHandler) recordedCall(ctx context.Context, runID, callID string) (string, string, error) {
	rows, err := h.store.Pool().Query(ctx, `
		select payload from run_events
		 where run_id = $1 and kind = 'tool.call'
		 order by seq`, runID)
	if err != nil {
		return "", "", fmt.Errorf("evidence_record: %w", err)
	}
	defer rows.Close()

	var found bool
	var toolID, toolVersion string
	for rows.Next() {
		var payload []byte
		if err := rows.Scan(&payload); err != nil {
			return "", "", fmt.Errorf("evidence_record: %w", err)
		}
		var ev struct {
			CallID   string `json:"call_id"`
			Tool     string `json:"tool"`
			Version  string `json:"version"`
			Decision string `json:"decision"`
			Executed bool   `json:"executed"`
		}
		if json.Unmarshal(payload, &ev) != nil {
			continue
		}
		if ev.CallID != callID {
			continue
		}
		// Only an allowed, executed call is citable. The decision is the
		// authoritative field (the journal writes DENY / OUT_OF_SCOPE / ALLOW); a
		// separate error-category test would be redundant, since an errored call is
		// never recorded with decision ALLOW.
		if !ev.Executed || ev.Decision != string(tools.VerdictAllow) {
			return "", "", fmt.Errorf(
				"evidence_record: call %q was refused or failed; it has no observation to cite", callID)
		}
		toolID = ev.Tool
		toolVersion = ev.Version
		found = true
		break
	}
	if err := rows.Err(); err != nil {
		return "", "", fmt.Errorf("evidence_record: %w", err)
	}
	if !found {
		return "", "", fmt.Errorf(
			"evidence_record: no tool call %q in this run; citable observation ids: %s",
			callID, strings.Join(h.citableCallIDs(ctx, runID), ", "))
	}

	// The observation itself is the tool message the loop fed back to the model.
	var output, resultTool, resultVersion string
	err = h.store.Pool().QueryRow(ctx, `
		select payload->>'content', payload->>'tool', payload->>'version' from run_events
		 where run_id = $1 and kind = 'tool.result' and payload->>'call_id' = $2
		 order by seq limit 1`, runID, callID).Scan(&output, &resultTool, &resultVersion)
	if err != nil {
		return "", "", fmt.Errorf(
			"evidence_record: the output of call %q was not recorded for this run", callID)
	}
	// The observation must belong to the tool the audit row says ran: same id, same
	// version. The runtime writes both rows from one AuditEvent, so agreement is the
	// expected state and a mismatch means the rows did not come from a single gateway
	// call. Agreement is necessary, not sufficient — a principal that can write
	// run_events directly could write a consistent pair (see docs/API_CONTRACTS.md
	// "已知局限"); closing that needs event signing, not another field check.
	if resultTool != toolID || resultVersion != toolVersion {
		return "", "", fmt.Errorf(
			"evidence_record: call %q recorded output for %s@%s but was executed by %s@%s",
			callID, resultTool, resultVersion, toolID, toolVersion)
	}
	return toolID, output, nil
}

// citableTools renders the tool ids whose output evidence may cite.
func citableTools() string {
	ids := make([]string, 0, len(evidenceKinds))
	for id := range evidenceKinds {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return strings.Join(ids, ", ")
}

// citableCallIDs lists the call ids of this run that evidence may cite, newest first.
//
// It exists because the first live run failed here for a usability reason, not a
// security one: the model cited its OWN evidence_record call id instead of the
// http_probe id. No rule was bypassed — the handler refused an id that did not exist —
// but the refusal gave nothing to correct against, so the model could not self-repair.
// Naming the citable ids turns a dead end into an actionable error.
func (h *evidenceRecordHandler) citableCallIDs(ctx context.Context, runID string) []string {
	rows, err := h.store.Pool().Query(ctx, `
		select payload->>'call_id' from run_events
		 where run_id = $1 and kind = 'tool.result'
		 order by seq desc limit 8`, runID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil && id != "" {
			out = append(out, id)
		}
	}
	return out
}

// boundExcerpt truncates on a rune boundary so a multi-byte character is never cut.
func boundExcerpt(s string, limit int) (string, bool) {
	if len(s) <= limit {
		return s, false
	}
	cut := limit
	for cut > 0 && !utf8Start(s[cut]) {
		cut--
	}
	return s[:cut], true
}

// utf8Start reports whether b is the first byte of a rune.
func utf8Start(b byte) bool { return b&0xC0 != 0x80 }

// digestOf returns the sha256 digest in the format the schema requires.
func digestOf(content string) string {
	sum := sha256.Sum256([]byte(content))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// shortHash returns a stable 16 hex characters of a sha256.
func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:16]
}
