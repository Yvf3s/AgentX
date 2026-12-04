package domain

// Domain WRITE tools built with the writeTool constructor (T7-01-C).
//
// These are platform-managed, write-risk tools. Each runs inside one transaction
// (see writeTool), requires the evidence.write permission, and is subject to the
// same Guard/approval path as any write. They are idempotent where the design
// requires it (insert_assets upserts; report_finding refuses a duplicate id rather
// than silently no-op'ing into another run's row).
//
// Ids: record_fact, insert_assets, report_finding, add_task_hint.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strings"

	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/tools"
)

// Domain write tool ids.
const (
	RecordFactToolID    = "record_fact"
	InsertAssetsToolID  = "insert_assets"
	ReportFindingToolID = "report_finding"
	AddTaskHintToolID   = "add_task_hint"
)

func hashID(prefix string, parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return prefix + hex.EncodeToString(h[:])[:16]
}

// unmarshalBatch decodes a batched tool parameter that may arrive EITHER as a real
// JSON array (the current schema) OR as a JSON-encoded string (the pre-T8 schema, and
// any model that still stringifies it).
//
// Accepting both is deliberate. The T8 pilot showed a model answering a
// "type":"string" parameter with a real array, being refused by the schema, retrying,
// and burning two LLM rounds on the spelling instead of the task. The schema now asks
// for the array; this keeps the old spelling working rather than trading one refusal
// for another.
func unmarshalBatch(toolName, field string, raw json.RawMessage, dst any) error {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return fmt.Errorf("%s: %s is required", toolName, field)
	}
	if strings.HasPrefix(trimmed, `"`) {
		var encoded string
		if err := json.Unmarshal(raw, &encoded); err != nil {
			return fmt.Errorf("%s: %s must be a JSON array (or a JSON-encoded array string)", toolName, field)
		}
		if err := json.Unmarshal([]byte(encoded), dst); err != nil {
			return fmt.Errorf("%s: %s is not a valid JSON array: %w", toolName, field, err)
		}
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("%s: %s must be a JSON array: %w", toolName, field, err)
	}
	return nil
}

// splitLines turns a free-text block into a list of non-empty trimmed lines.
func splitLines(s string) []string {
	out := make([]string, 0, 4)
	for _, line := range strings.Split(s, "\n") {
		if v := strings.TrimSpace(line); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// splitCSV turns a "a,b,c" list into trimmed non-empty entries.
func splitCSV(s string) []string {
	out := make([]string, 0, 4)
	for _, part := range strings.Split(s, ",") {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// textList is a []string that decodes from EITHER a JSON array of strings OR a single
// string (comma- or newline-separated).
//
// Why both: the pre-T8 schema declared these fields as arrays, the T8 schema declares
// them as free text so the model does not have to nest JSON inside JSON. Old scripts,
// cached transcripts and existing tests use the array spelling; refusing it would trade
// one compatibility break for another.
type textList []string

// UnmarshalJSON implements the dual spelling.
func (t *textList) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*t = nil
		return nil
	}
	if strings.HasPrefix(trimmed, "[") {
		var list []string
		if err := json.Unmarshal(data, &list); err != nil {
			return fmt.Errorf("expected an array of strings or a single string: %w", err)
		}
		*t = list
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf("expected an array of strings or a single string: %w", err)
	}
	*t = splitLines(s)
	return nil
}

// NewRecordFact returns record_fact: record an actually-observed fact as an
// exploration node (kind=fact) in the run's graph.
func NewRecordFact(s *store.Store) (tools.ToolDescriptor, tools.ToolHandler) {
	return WriteTool(WriteSpec{
		ID: RecordFactToolID,
		Description: "Record a fact that was ACTUALLY observed — a probe result, a leaked file, a " +
			"bypass that worked. summary is one line; detail is the reasoning/context; evidence is the " +
			"raw request/response excerpt that proves it. intent_id links the fact to the intent that " +
			"produced it. Returns the fact's numeric id, which prove_goal accepts as evidence.",
		Schema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"intent_id":{"type":"integer","minimum":1},
				"asset_ids":{"type":"array","maxItems":50,"items":{"type":"integer","minimum":1}},
				"summary":{"type":"string","minLength":1,"maxLength":2000},
				"detail":{"type":"string","maxLength":8000},
				"evidence":{"type":"string","maxLength":8000},
				"confidence":{"type":"string","enum":["observed","inferred","unverified"]}
			},
			"required":["summary"]
		}`),
		Store: s,
		Handler: func(ctx context.Context, tx store.Tx, runID string, args json.RawMessage) (tools.ToolResult, error) {
			var in struct {
				IntentID   int64   `json:"intent_id"`
				AssetIDs   []int64 `json:"asset_ids"`
				Summary    string  `json:"summary"`
				Detail     string  `json:"detail"`
				Evidence   string  `json:"evidence"`
				Confidence string  `json:"confidence"`
			}
			if err := json.Unmarshal(args, &in); err != nil {
				return tools.ToolResult{}, fmt.Errorf("record_fact: %w", err)
			}
			if strings.TrimSpace(in.Summary) == "" {
				return tools.ToolResult{}, fmt.Errorf("record_fact: summary is required")
			}
			if in.Confidence == "" {
				in.Confidence = "observed"
			}
			projectID, err := runProjectTx(ctx, tx, runID)
			if err != nil {
				return tools.ToolResult{}, err
			}
			if projectID == "" {
				return tools.ToolResult{}, fmt.Errorf("record_fact: this run has no project; facts need a project-scoped run")
			}

			props, _ := json.Marshal(map[string]any{
				"summary":    in.Summary,
				"detail":     in.Detail,
				"evidence":   in.Evidence,
				"confidence": in.Confidence,
				"intent_id":  in.IntentID,
				"asset_ids":  in.AssetIDs,
			})
			// Deterministic id: recording the same summary twice is a no-op, which keeps a
			// retried turn from filling the graph with duplicates.
			id := hashID("fact-", runID, in.Summary)
			var seq int64
			if err := tx.QueryRow(ctx, `
				insert into exploration_nodes (id, run_id, project_id, kind, ref_id, label, properties)
				values ($1, $2, $3, 'fact', $4, $5, $6::jsonb)
				on conflict (id) do update set properties = excluded.properties
				returning seq`,
				id, runID, projectID, fmt.Sprint(in.IntentID), in.Summary, string(props)).Scan(&seq); err != nil {
				return tools.ToolResult{}, fmt.Errorf("record_fact: %w", err)
			}
			// Link the fact to the assets it was observed on. `observed_on` is the honest
			// relation for a fact: the probe result belongs to the thing that was probed.
			anchored, skipped, aerr := anchorNodeTx(ctx, tx, runID, projectID, id, in.AssetIDs, "observed_on")
			if aerr != nil {
				return tools.ToolResult{}, fmt.Errorf("record_fact: %w", aerr)
			}
			out := map[string]any{
				"fact_id": seq, "summary": in.Summary, "confidence": in.Confidence,
				"anchored": anchored,
			}
			if skipped > 0 {
				// Say it out loud: a fact with no anchor cannot count toward coverage, and a
				// silent skip would look like the link worked.
				out["anchors_skipped"] = skipped
				out["anchor_note"] = "some asset_ids were not found in this project; " +
					"insert them with insert_assets first, then re-record"
			}
			return jsonResult(out)
		},
	})
}

// NewInsertAssets returns insert_assets: upsert asset nodes (and optional edges)
// into the run project's asset graph. Idempotent on (project, key).
func NewInsertAssets(s *store.Store) (tools.ToolDescriptor, tools.ToolHandler) {
	return WriteTool(WriteSpec{
		ID: InsertAssetsToolID,
		Description: "Insert or update assets in the current run's project asset graph, in BATCH. Each " +
			"entry has type (domain|ip|service|endpoint|application) plus the fields that describe it " +
			"(url, ip, port, service_name, technologies, page_title, status_code, method, params). " +
			"Pass the array directly. Idempotent on (project, key); returns each asset's numeric id.",
		Schema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"assets":{"type":"array","maxItems":100,"items":{
					"type":"object","additionalProperties":false,
					"properties":{
						"type":{"type":"string","enum":["domain","ip","service","endpoint","application"]},
						"url":{"type":"string","maxLength":2048},
						"ip":{"type":"string","maxLength":64},
						"domain":{"type":"string","maxLength":512},
						"port":{"type":"integer","minimum":1,"maximum":65535},
						"service_name":{"type":"string","maxLength":128},
						"technologies":{"type":"string","maxLength":1000,"description":"comma-separated"},
						"page_title":{"type":"string","maxLength":512},
						"status_code":{"type":"integer","minimum":0,"maximum":599},
						"method":{"type":"string","maxLength":16},
						"params":{"type":"string","maxLength":2000,"description":"JSON array string"}
					},
					"required":["type"]
				}}
			},
			"required":["assets"]
		}`),
		Store: s,
		Handler: func(ctx context.Context, tx store.Tx, runID string, args json.RawMessage) (tools.ToolResult, error) {
			var in struct {
				Assets []struct {
					Type         string `json:"type"`
					URL          string `json:"url"`
					IP           string `json:"ip"`
					Domain       string `json:"domain"`
					Port         int    `json:"port"`
					ServiceName  string `json:"service_name"`
					Technologies string `json:"technologies"`
					PageTitle    string `json:"page_title"`
					StatusCode   int    `json:"status_code"`
					Method       string `json:"method"`
					Params       string `json:"params"`
				} `json:"assets"`
			}
			if err := json.Unmarshal(args, &in); err != nil {
				return tools.ToolResult{}, fmt.Errorf("insert_assets: %w", err)
			}
			if len(in.Assets) == 0 {
				return tools.ToolResult{}, fmt.Errorf("insert_assets: no assets provided")
			}
			projectID, err := runProjectTx(ctx, tx, runID)
			if err != nil {
				return tools.ToolResult{}, err
			}
			if projectID == "" {
				return tools.ToolResult{}, fmt.Errorf("insert_assets: run has no project to attach assets to")
			}

			results := make([]map[string]any, 0, len(in.Assets))
			for i, a := range in.Assets {
				key, props, kerr := assetKeyAndProps(a.Type, a.URL, a.IP, a.Domain, a.Port,
					a.ServiceName, a.Technologies, a.PageTitle, a.StatusCode, a.Method, a.Params)
				if kerr != nil {
					return tools.ToolResult{}, fmt.Errorf("insert_assets: asset[%d]: %w", i, kerr)
				}
				id := hashID("asset-", projectID, key)
				if _, err := tx.Exec(ctx, `
					insert into asset_nodes (id, project_id, kind, key, properties)
					values ($1, $2, $3, $4, $5::jsonb)
					on conflict (project_id, key) do update
					   set kind = excluded.kind,
					       properties = asset_nodes.properties || excluded.properties,
					       observed_at = now(),
					       updated_at = now()`,
					id, projectID, a.Type, key, props); err != nil {
					return tools.ToolResult{}, fmt.Errorf("insert_assets: asset[%d]: %w", i, err)
				}
				var seq int64
				if err := tx.QueryRow(ctx, `select seq from asset_nodes where project_id = $1 and key = $2`,
					projectID, key).Scan(&seq); err != nil {
					return tools.ToolResult{}, fmt.Errorf("insert_assets: read back asset[%d]: %w", i, err)
				}
				results = append(results, map[string]any{"index": i, "id": seq, "type": a.Type, "key": key})
			}
			return jsonResult(map[string]any{"count": len(results), "results": results})
		},
	})
}

// assetKeyAndProps turns one batch entry into the graph's stable key + properties JSON.
//
// The key is what makes the upsert idempotent, so it must identify the asset the way an
// operator thinks of it: an endpoint is its URL, an IP is the address, a service is
// host:port. A bare "type" is not enough — two different IPs must not collapse into one
// row.
func assetKeyAndProps(typ, rawURL, ip, domain string, port int, serviceName, technologies,
	pageTitle string, statusCode int, method, params string) (string, string, error) {

	props := map[string]any{}
	put := func(k, v string) {
		if strings.TrimSpace(v) != "" {
			props[k] = v
		}
	}
	put("service_name", serviceName)
	put("page_title", pageTitle)
	put("method", method)
	if technologies != "" {
		var list []string
		for _, t := range strings.Split(technologies, ",") {
			if v := strings.TrimSpace(t); v != "" {
				list = append(list, v)
			}
		}
		if len(list) > 0 {
			props["technologies"] = list
		}
	}
	if port > 0 {
		props["port"] = port
	}
	if statusCode > 0 {
		props["status_code"] = statusCode
	}
	if strings.TrimSpace(params) != "" {
		if !json.Valid([]byte(params)) {
			return "", "", fmt.Errorf("params is not valid JSON")
		}
		props["params"] = json.RawMessage(params)
	}

	var key string
	switch typ {
	case "ip":
		key = firstNonEmpty(ip, domain, rawURL)
	case "domain":
		key = firstNonEmpty(domain, ip, rawURL)
	case "service":
		host := firstNonEmpty(ip, domain)
		if host == "" && rawURL != "" {
			if u, err := parseOriginURL(rawURL); err == nil {
				host = u
			}
		}
		if port > 0 {
			key = net.JoinHostPort(strings.Trim(host, "[]"), fmt.Sprint(port))
		} else {
			key = host
		}
	case "endpoint":
		key = firstNonEmpty(rawURL, ip, domain)
	case "application":
		key = firstNonEmpty(rawURL, domain, ip)
	default:
		return "", "", fmt.Errorf("unknown type %q", typ)
	}
	if key == "" {
		return "", "", fmt.Errorf("type %q needs at least one of url/ip/domain to form a key", typ)
	}
	b, _ := json.Marshal(props)
	return key, string(b), nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// NewReportFinding returns report_finding: formally report a finding, writing the
// findings row AND its finding_evidence citations in one transaction.
//
// This differs from the older finding_record in intent (formal report vs candidate
// record) but shares the same invariants: the id must be unique, every cited
// evidence id must exist in THIS run, and finding+citations commit together. The
// two tools are NOT merged: report_finding is the T7-01 name; finding_record stays
// for existing callers. See the audit note in the T7-01 report.
func NewReportFinding(s *store.Store) (tools.ToolDescriptor, tools.ToolHandler) {
	return WriteTool(WriteSpec{
		ID: ReportFindingToolID,
		Description: "Report one confirmed vulnerability. vulnclass is the class (e.g. 'Local File " +
			"Inclusion (LFI)', 'SQL Injection'); name is a short title; summary explains the impact; " +
			"evidence is the raw PoC request/response that proves it. intent_id and asset_ids link the " +
			"finding to the work that produced it. Findings with the same endpoint+vulnclass are " +
			"DEDUPED. Confidence is decided by the SERVER from evidence — a model cannot self-promote " +
			"to confirmed. Returns the finding's numeric id.",
		Schema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"intent_id":{"type":"integer","minimum":1},
				"asset_ids":{"type":"array","maxItems":50,"items":{"type":"integer","minimum":1}},
				"vulnclass":{"type":"string","minLength":1,"maxLength":128},
				"severity":{"type":"string","enum":["info","low","medium","high","critical"]},
				"name":{"type":"string","minLength":1,"maxLength":512},
				"summary":{"type":"string","maxLength":8000},
				"evidence":{"type":"string","maxLength":8000},
				"endpoint":{"type":"string","maxLength":512},
				"root_cause":{"type":"string","maxLength":256},
				"confidence":{"type":"string","enum":["discovered","suspected","hypothesis","supported","confirmed"]}
			},
			"required":["vulnclass","name"]
		}`),
		Store: s,
		Handler: func(ctx context.Context, tx store.Tx, runID string, args json.RawMessage) (tools.ToolResult, error) {
			var in struct {
				IntentID   int64   `json:"intent_id"`
				AssetIDs   []int64 `json:"asset_ids"`
				VulnClass  string  `json:"vulnclass"`
				Severity   string  `json:"severity"`
				Name       string  `json:"name"`
				Summary    string  `json:"summary"`
				Evidence   string  `json:"evidence"`
				Endpoint   string  `json:"endpoint"`
				RootCause  string  `json:"root_cause"`
				Confidence string  `json:"confidence"`
			}
			if err := json.Unmarshal(args, &in); err != nil {
				return tools.ToolResult{}, fmt.Errorf("report_finding: %w", err)
			}
			if in.Severity == "" {
				in.Severity = "info"
			}
			projectID, err := runProjectTx(ctx, tx, runID)
			if err != nil {
				return tools.ToolResult{}, err
			}
			if projectID == "" {
				return tools.ToolResult{}, fmt.Errorf("report_finding: this run has no project; findings need a project-scoped run")
			}

			// The finding row needs a stable id. Derive it from the dedup key so a repeat
			// report of the same vulnerability lands on the same row.
			rowID := hashID("finding-", runID, in.VulnClass, in.Endpoint, in.RootCause)
			title := in.Name
			detail := in.Summary
			if in.Evidence != "" {
				detail = strings.TrimSpace(detail + "\n\n" + in.Evidence)
			}
			vulnType := in.VulnClass

			// The evidence the workflow cites is a graph NODE id (what record_fact /
			// report_finding returned), not an evidence-table id. Store the excerpt as a
			// real evidence row so the existing citation + confidence machinery still works,
			// and keep the node id in the source for traceability.
			evID := hashID("ev-", runID, in.VulnClass, in.Name)
			excerpt := in.Evidence
			if excerpt == "" {
				excerpt = in.Summary
			}
			// The digest column has a CHECK: ^sha256:[0-9a-f]{64}$. hashID returns a
			// 16-char prefix, which satisfied neither the length nor the intent — the
			// evidence row was rejected by the constraint, so report_finding failed AFTER
			// the work was done and the finding could not be recorded at all
			// (run-60b69efae3cf6d4f: 57 tool calls, RCE achieved, zero findings).
			//
			// A digest must be a real content hash, not an id prefix: it is what the
			// confidence ladder counts as DISTINCT evidence. Two citations of the same
			// observation must collapse; two different observations must not.
			digest := evidenceDigest(runID, excerpt)
			if _, err := tx.Exec(ctx, `
				insert into evidence (id, run_id, project_id, source, kind, uri, digest, size_bytes, excerpt)
				values ($1, $2, nullif($3,''), $4, 'http_observation', $5, $6, $7, $8)
				on conflict (id) do update set excerpt = excluded.excerpt`,
				evID, runID, projectID, "report_finding:"+in.VulnClass, in.Endpoint,
				digest, len(excerpt), excerpt); err != nil {
				return tools.ToolResult{}, fmt.Errorf("report_finding: store evidence: %w", err)
			}
			evIDs := []string{evID}

			// T7-05 dedup: if the full dedup key is present, reuse the existing finding
			// for (run, endpoint, vuln_type, root_cause) and merge evidence into it.
			dedup := in.Endpoint != "" && vulnType != "" && in.RootCause != ""
			findingID := rowID
			if dedup {
				var existing string
				qerr := tx.QueryRow(ctx, `
					select id from findings
					 where run_id=$1 and endpoint=$2 and vuln_type=$3 and root_cause=$4`,
					runID, in.Endpoint, vulnType, in.RootCause).Scan(&existing)
				if qerr == nil {
					findingID = existing // merge into the existing finding
				}
			}

			// Insert as 'supported' first (the findings_require_evidence trigger is BEFORE
			// INSERT and rejects a confirmed row before its citations exist). On dedup-hit,
			// update the existing row instead of inserting.
			if dedup && findingID != rowID {
				if _, err := tx.Exec(ctx, `
					update findings set title=$2, detail=case when $3='' then detail else $3 end,
					       severity=$4, updated_at=now() where id=$1`,
					findingID, title, detail, in.Severity); err != nil {
					return tools.ToolResult{}, fmt.Errorf("report_finding: merge update: %w", err)
				}
			} else {
				tag, err := tx.Exec(ctx, `
					insert into findings (id, run_id, project_id, title, detail, confidence, severity, basis, endpoint, vuln_type, root_cause)
					values ($1, $2, nullif($3, ''), $4, $5, 'supported', $6, $7, $8, $9, $10)
					on conflict (id) do nothing`,
					rowID, runID, projectID, title, detail, in.Severity,
					"evidence: "+strings.Join(evIDs, ", "), in.Endpoint, vulnType, in.RootCause)
				if err != nil {
					return tools.ToolResult{}, fmt.Errorf("report_finding: insert: %w", err)
				}
				if tag.RowsAffected() == 0 {
					// T7-07-A2: the id already exists. If it belongs to THIS run, treat the
					// repeat as a merge into that existing finding (the model re-reported the
					// same id) instead of failing the worker. Only an id owned by ANOTHER run
					// is a hard, unrecoverable collision.
					var ownerRun string
					if qerr := tx.QueryRow(ctx, `select run_id from findings where id=$1`, rowID).Scan(&ownerRun); qerr != nil {
						return tools.ToolResult{}, fmt.Errorf("report_finding: id %q lookup: %w", rowID, qerr)
					}
					if ownerRun != runID {
						return tools.ToolResult{}, fmt.Errorf("report_finding: id %q already exists in another run; choose a new id", rowID)
					}
					findingID = rowID // merge into the existing same-run finding
					if _, err := tx.Exec(ctx, `
						update findings set title=$2, detail=case when $3='' then detail else $3 end,
						       severity=$4, updated_at=now() where id=$1`,
						findingID, title, detail, in.Severity); err != nil {
						return tools.ToolResult{}, fmt.Errorf("report_finding: merge existing: %w", err)
					}
				}
			}

			// Merge citations (idempotent).
			for _, evID := range evIDs {
				if _, err := tx.Exec(ctx, `
					insert into finding_evidence (finding_id, evidence_id, run_id)
					values ($1, $2, $3) on conflict do nothing`, findingID, evID, runID); err != nil {
					return tools.ToolResult{}, fmt.Errorf("report_finding: cite %q: %w", evID, err)
				}
			}

			// SERVER-decided confidence: the model's requested value is an UPPER BOUND.
			// Count the finding's real citations and cap accordingly, so a model cannot
			// self-promote to 'confirmed' without enough real evidence.
			// T7-06-C: confidence is driven by DISTINCT evidence (distinct digest), not
			// by raw citation count. Two citations of the SAME observation (same digest)
			// are one piece of evidence and must not inflate confidence.
			var evCount int
			if err := tx.QueryRow(ctx, `
				select count(distinct e.digest)
				  from finding_evidence fe
				  join evidence e on e.id = fe.evidence_id and e.run_id = fe.run_id
				 where fe.finding_id = $1 and fe.run_id = $2`,
				findingID, runID).Scan(&evCount); err != nil {
				return tools.ToolResult{}, fmt.Errorf("report_finding: count distinct evidence: %w", err)
			}
			grade := capConfidence(in.Confidence, evCount)
			if _, err := tx.Exec(ctx, `update findings set confidence=$2, updated_at=now() where id=$1`,
				findingID, grade); err != nil {
				return tools.ToolResult{}, fmt.Errorf("report_finding: set confidence: %w", err)
			}
			var findingSeq int64
			if err := tx.QueryRow(ctx, `select seq from findings where id = $1`, findingID).Scan(&findingSeq); err != nil {
				return tools.ToolResult{}, fmt.Errorf("report_finding: read back seq: %w", err)
			}
			// Record the finding as a graph node so node_detail / prove_goal can address it.
			nodeID := hashID("node-finding-", runID, fmt.Sprint(findingSeq))
			nodeProps, _ := json.Marshal(map[string]any{
				"name": in.Name, "summary": in.Summary, "severity": in.Severity,
				"vulnclass": in.VulnClass, "intent_id": in.IntentID, "asset_ids": in.AssetIDs,
			})
			if _, err := tx.Exec(ctx, `
				insert into exploration_nodes (id, run_id, project_id, kind, ref_id, label, properties)
				values ($1, $2, $3, 'finding', $4, $5, $6::jsonb)
				on conflict (id) do update set properties = excluded.properties`,
				nodeID, runID, projectID, findingID, in.Name, string(nodeProps)); err != nil {
				return tools.ToolResult{}, fmt.Errorf("report_finding: node: %w", err)
			}
			var nodeSeq int64
			if err := tx.QueryRow(ctx, `select seq from exploration_nodes where id = $1`, nodeID).Scan(&nodeSeq); err != nil {
				return tools.ToolResult{}, fmt.Errorf("report_finding: node seq: %w", err)
			}

			// Link the finding to the assets it was found on. `observed_on` is the honest
			// relation: the vulnerability was observed on that endpoint, not derived from
			// it. Without this anchor the finding is a floating row and asset coverage
			// cannot see that this asset was tested.
			anchored, skipped, aerr := anchorNodeTx(ctx, tx, runID, projectID, nodeID, in.AssetIDs, "observed_on")
			if aerr != nil {
				return tools.ToolResult{}, fmt.Errorf("report_finding: %w", aerr)
			}
			out := map[string]any{
				"finding_id": findingSeq, "node_id": nodeSeq, "reported": true,
				"confidence": grade, "deduped": dedup && findingID != rowID,
				"anchored": anchored,
			}
			if skipped > 0 {
				out["anchors_skipped"] = skipped
				out["anchor_note"] = "some asset_ids were not found in this project; " +
					"insert them with insert_assets first, then re-report"
			}
			return jsonResult(out)
		},
	})
}

// capConfidence applies the SERVER-side confidence ladder from the count of DISTINCT
// evidence (distinct digest — T7-06-C: duplicate citations of one observation do not
// count twice). The model's requested grade is an upper bound; the server never lets a
// finding reach a grade its evidence does not support. Ladder:
//
//	0 evidence  -> discovered (should not happen; report_finding requires >=1)
//	1 evidence  -> suspected
//	2 evidence  -> supported
//	confirmed   -> requires >=2 evidence AND the model explicitly asked for it
func capConfidence(requested string, evCount int) string {
	// The ceiling the evidence count alone justifies.
	var ceiling string
	switch {
	case evCount >= 2:
		ceiling = "supported"
	case evCount == 1:
		ceiling = "suspected"
	default:
		ceiling = "discovered"
	}
	// 'confirmed' is only reachable when the model asked for it AND there are >=2
	// citations (a positive and, for SQLi-style bugs, a negative/contrast observation).
	if requested == "confirmed" && evCount >= 2 {
		return "confirmed"
	}
	// Otherwise take the lower of the requested grade and the evidence ceiling.
	rank := map[string]int{"discovered": 0, "suspected": 1, "hypothesis": 2, "supported": 3, "confirmed": 4}
	if requested == "" {
		return ceiling
	}
	if rank[requested] < rank[ceiling] {
		return requested
	}
	return ceiling
}

// NewAddTaskHint returns add_task_hint: add a strategic hint for later planning.
//
// T7-02: hints are now stored in their OWN task_hints table (not exploration_nodes),
// so they can be queried, updated and lifecycle-managed (OPEN/APPLIED/DISMISSED)
// independently. graph_overview reads OPEN hints from task_hints. Idempotent on
// (run, task_key, hint text).
func NewAddTaskHint(s *store.Store) (tools.ToolDescriptor, tools.ToolHandler) {
	return WriteTool(WriteSpec{
		ID:          AddTaskHintToolID,
		Description: "Add a strategic hint to guide later planning for the current run. Hints are first-class rows (task_hints) that surface in graph_overview. Optional task_key scopes the hint to one task. Idempotent on identical hint text.",
		Schema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"hint":{"type":"string","minLength":1,"maxLength":2000},
				"priority":{"type":"integer","minimum":0,"maximum":100},
				"task_key":{"type":"string","maxLength":128}
			},
			"required":["hint"]
		}`),
		Store: s,
		Handler: func(ctx context.Context, tx store.Tx, runID string, args json.RawMessage) (tools.ToolResult, error) {
			var in struct {
				Hint     string `json:"hint"`
				Priority int    `json:"priority"`
				TaskKey  string `json:"task_key"`
			}
			if err := json.Unmarshal(args, &in); err != nil {
				return tools.ToolResult{}, fmt.Errorf("add_task_hint: %w", err)
			}
			if runID == "" {
				return tools.ToolResult{}, fmt.Errorf("add_task_hint: no run in context")
			}
			id := hashID("hint-", runID, in.TaskKey, in.Hint)
			tag, err := tx.Exec(ctx, `
				insert into task_hints (id, run_id, task_key, hint, priority)
				values ($1, $2, $3, $4, $5)
				on conflict (id) do nothing`,
				id, runID, in.TaskKey, in.Hint, in.Priority)
			if err != nil {
				return tools.ToolResult{}, fmt.Errorf("add_task_hint: %w", err)
			}
			return jsonResult(map[string]any{"id": id, "recorded": tag.RowsAffected() > 0})
		},
	})
}

// runProjectTx resolves the run's project inside a transaction.
func runProjectTx(ctx context.Context, tx store.Tx, runID string) (string, error) {
	if runID == "" {
		return "", fmt.Errorf("domain: no run in context")
	}
	var projectID string
	if err := tx.QueryRow(ctx,
		`select coalesce(project_id, '') from runs where id = $1`, runID).Scan(&projectID); err != nil {
		return "", fmt.Errorf("domain: resolve run project: %w", err)
	}
	return projectID, nil
}

// anchorNodeTx links one exploration node to the assets it was observed on.
//
// record_fact and report_finding both accept asset_ids, but they only copied the list
// into properties. The anchors table therefore stayed empty, which broke three things at
// once: asset coverage had a zero denominator, "which endpoint does this finding belong
// to" could only be answered by parsing JSON, and the dual-graph claim in the README was
// really two tables of nodes with no link between them.
//
// The link belongs in anchors, because that is what the coverage query, the graph API
// (GET /runs/{id}/anchors) and the anchor-backed views read.
//
// Unknown ids are COUNTED, not fatal. A model can cite an asset seq from an earlier run
// that this project no longer has; failing the whole call would throw away a fact that
// was really observed. The skipped count goes back to the caller so the gap stays
// visible instead of silently producing a partial link.
func anchorNodeTx(ctx context.Context, tx store.Tx, runID, projectID, nodeID string,
	assetSeqs []int64, relation string) (anchored, skipped int, err error) {
	if len(assetSeqs) == 0 || nodeID == "" {
		return 0, 0, nil
	}
	seen := make(map[int64]bool, len(assetSeqs))
	for _, seq := range assetSeqs {
		if seq <= 0 || seen[seq] {
			skipped++
			continue
		}
		seen[seq] = true

		var assetID string
		if qerr := tx.QueryRow(ctx,
			`select id from asset_nodes where project_id = $1 and seq = $2`,
			projectID, seq).Scan(&assetID); qerr != nil {
			// No such asset in this project: report it, keep the rest.
			skipped++
			continue
		}

		// Idempotent: re-recording the same fact with the same asset is one anchor, and
		// the UNIQUE (exploration_node_id, asset_id, relation) constraint enforces it even
		// if the id derivation ever changes.
		if _, ierr := tx.Exec(ctx, `
			insert into anchors (id, run_id, project_id, exploration_node_id, asset_id, relation)
			values ($1, $2, $3, $4, $5, $6)
			on conflict do nothing`,
			hashID("anchor-", nodeID, assetID, relation), runID, projectID,
			nodeID, assetID, relation); ierr != nil {
			return anchored, skipped, fmt.Errorf("anchor node %s: %w", nodeID, ierr)
		}
		anchored++
	}
	return anchored, skipped, nil
}

// evidenceDigest is the content hash stored in evidence.digest.
//
// It exists as a named function because the column has a CHECK (^sha256:[0-9a-f]{64}$) and
// the confidence ladder counts DISTINCT digests: the value must be a real hash of the
// content, not an id prefix. Using hashID here produced 16 chars and every report_finding
// was rejected by the constraint (run-60b69efae3cf6d4f).
func evidenceDigest(runID, excerpt string) string {
	sum := sha256.Sum256([]byte(runID + "\x00" + excerpt))
	return "sha256:" + hex.EncodeToString(sum[:])
}
