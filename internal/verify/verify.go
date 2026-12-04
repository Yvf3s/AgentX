// Package verify is the EVIDENCE CONSISTENCY checker (T6-03 P0-2, downgraded from
// "independent Finding Verification").
//
// # Why it was downgraded, honestly
//
// This package used to call itself an independent verifier and return "confirmed". It
// does not re-contact the target: it reads the evidence excerpts the model itself wrote
// via evidence_record and applies local text rules. A model that wrote a plausible-looking
// excerpt could therefore have its own claim "confirmed" by a checker that never observed
// the target. That is self-certification, not verification, and calling it verification
// was a claim the implementation did not support.
//
// A true verification needs a bounded independent RE-TEST (baseline vs payload against the
// live target through the Gateway, Guard and network budget). The run network budget (20)
// is already spent heavily by discovery, so that re-test is not available today. Rather
// than keep a misleading verdict vocabulary, the capability is renamed and its outputs
// narrowed:
//
//	consistent   - the cited evidence does not contradict the claim
//	inconsistent - the cited evidence contradicts the claim (e.g. a 404 reported as access)
//	insufficient - there is no usable evidence to judge
//
// NOTHING here produces "confirmed" or "VERIFIED". Promotion to a verified state requires a
// real re-test, which is a separate capability that does not exist yet.
//
// # Design rules (unchanged, still enforced)
//
//   - It reads ONLY the finding's own claim text and its cited evidence observations. It
//     NEVER reads the benchmark ground truth, and it contains NO lab-specific markers.
//   - Evidence that cannot support a claim is reported as insufficient or inconsistent,
//     never as agreement.
//   - Temporal/volatile response differences (tokens, timestamps, ads) are NOT evidence of
//     injection, and an error page is NOT evidence of object exposure.
package verify

import (
	"encoding/json"
	"regexp"
	"strings"
)

// Verdict is the evidence-CONSISTENCY outcome for one finding.
//
// There is deliberately no "confirmed": this checker never observed the target, so it
// cannot confirm anything. See the package comment.
type Verdict string

const (
	// VerdictInsufficient means there is no usable evidence to judge the claim.
	VerdictInsufficient Verdict = "insufficient"
	// VerdictConsistent means the cited evidence does not contradict the claim. It is
	// NOT proof: nothing was re-tested.
	VerdictConsistent Verdict = "consistent"
	// VerdictInconsistent means the evidence CONTRADICTS the claim (e.g. a 404 reported
	// as unauthorized access, or an error page reported as data exposure).
	VerdictInconsistent Verdict = "inconsistent"
)

// ClaimType is the class of vulnerability a finding asserts, inferred from its text.
type ClaimType string

const (
	ClaimUnknown        ClaimType = "unknown"
	ClaimSQLi           ClaimType = "sqli"
	ClaimLFI            ClaimType = "lfi"
	ClaimObjectExposure ClaimType = "object_exposure"
	ClaimUnauthAccess   ClaimType = "unauthorized_access"
)

// Observation is one evidence observation, parsed from the stored tool output.
type Observation struct {
	// URL is the request URL the observation came from (if present).
	URL string
	// Status is the HTTP status code (0 when unknown / non-HTTP evidence).
	Status int
	// ContentType is the response content type.
	ContentType string
	// Body is the bounded body preview.
	Body string
	// Length is the response length.
	Length int64
	// Kind is the evidence kind (http_observation, endpoint_inventory, ...). Only
	// http_observation evidence can support a vulnerability confirmation; an
	// endpoint_inventory proves the attack surface, not a vulnerability.
	Kind string
}

// Finding is the claim under verification.
type Finding struct {
	Title  string
	Detail string
	// Evidence is the parsed observations the finding cites. Empty means no evidence.
	Evidence []Observation
}

// Result is the verification outcome plus a human-readable reason.
type Result struct {
	Verdict Verdict
	Claim   ClaimType
	Reason  string
}

// httpObservationsOnly keeps only evidence that can support a vulnerability claim:
// http_observation (or empty Kind, treated as an observation). endpoint_inventory and any
// other kind are dropped.
func httpObservationsOnly(evs []Observation) []Observation {
	out := make([]Observation, 0, len(evs))
	for _, e := range evs {
		if e.Kind == "" || e.Kind == "http_observation" {
			out = append(out, e)
		}
	}
	return out
}

// ClassifyClaim infers the claim type from the finding's title+detail. It is keyword
// based on GENERIC vulnerability vocabulary, not on any lab-specific string.
func ClassifyClaim(title, detail string) ClaimType {
	t := strings.ToLower(title + " " + detail)
	switch {
	case containsAny(t, "sql 注入", "sql注入", "sqli", "sql injection", "注入点"):
		return ClaimSQLi
	case containsAny(t, "文件包含", "lfi", "local file inclusion", "路径遍历", "path traversal", "任意文件读取"):
		return ClaimLFI
	case containsAny(t, "越权", "idor", "对象访问", "object exposure", "任意用户", "未授权访问对象"):
		return ClaimObjectExposure
	case containsAny(t, "未授权访问", "未授权", "unauthorized", "越权访问管理", "admin"):
		return ClaimUnauthAccess
	default:
		return ClaimUnknown
	}
}

// Verify decides the verdict for a finding from its evidence alone.
//
// The rules are generic HTTP-evidence properties:
//
//	Unauthorized access: a 404 (or any 4xx) response is the OPPOSITE of access -> Rejected.
//	    A 2xx with content -> Candidate (we cannot confirm "unauthorized" without a
//	    baseline of what an authorized user sees, which this tool cannot establish).
//	SQLi: needs a DIFFERENTIAL — at least two observations whose responses differ in a way
//	    consistent with injection (different status, or different body/length). A single
//	    200 is NOT enough -> Candidate. A 404/error -> Rejected.
//	LFI: needs actual FILE CONTENT in a body (passwd-like "name:x:id:gid:..." lines, or a
//	    recognizable system-file signature). A normal HTML page -> Candidate. A 404 -> Rejected.
//	Object exposure: needs actual DATA FIELDS in a 2xx body (structured key=value records
//	    with sensitive-looking keys such as ssn/email/token/name/id). A 404 -> Rejected.
//	    A 200 with no data fields -> Candidate.
//	Unknown claim: never Confirmed; Candidate if there is any 2xx evidence, else Hypothesis.
func Verify(f Finding) Result {
	claim := ClassifyClaim(f.Title, f.Detail)
	// Only HTTP observations can support a vulnerability claim. An endpoint_inventory
	// (attack-surface discovery) proves WHAT exists, not that it is vulnerable, so it is
	// excluded from confirmation. Evidence with an empty Kind is treated as an HTTP
	// observation (backward-compatible with callers that do not set Kind).
	f.Evidence = httpObservationsOnly(f.Evidence)
	if len(f.Evidence) == 0 {
		return Result{Verdict: VerdictInsufficient, Claim: claim,
			Reason: "no evidence cited: a claim without evidence is a hypothesis, not a finding"}
	}

	switch claim {
	case ClaimUnauthAccess:
		return verifyUnauthAccess(claim, f.Evidence)
	case ClaimSQLi:
		return verifySQLi(claim, f.Evidence)
	case ClaimLFI:
		return verifyLFI(claim, f.Evidence)
	case ClaimObjectExposure:
		return verifyObjectExposure(claim, f.Evidence)
	default:
		return verifyUnknown(claim, f.Evidence)
	}
}

func verifyUnauthAccess(claim ClaimType, evs []Observation) Result {
	// If every observation is a 4xx, the claim is contradicted: a 404 is not access.
	any2xx := false
	for _, e := range evs {
		if e.Status >= 200 && e.Status < 300 {
			any2xx = true
		}
	}
	if !any2xx {
		return Result{VerdictInconsistent, claim,
			"all cited responses are 4xx/other: a 404 is not unauthorized access"}
	}
	// A 2xx alone cannot confirm "unauthorized": we cannot show what an authorized user
	// sees. It stays a candidate.
	return Result{VerdictInsufficient, claim,
		"a 2xx response is consistent with access but does not by itself prove it is unauthorized"}
}

func verifySQLi(claim ClaimType, evs []Observation) Result {
	// Reject if everything is 4xx/error.
	any2xx := false
	for _, e := range evs {
		if e.Status >= 200 && e.Status < 300 {
			any2xx = true
		}
	}
	if !any2xx {
		return Result{VerdictInconsistent, claim, "no 2xx response: injection not demonstrated"}
	}
	// A SQL ERROR MESSAGE in the body is the one signal a single response can carry.
	var ok []Observation
	for _, e := range evs {
		if e.Status >= 200 && e.Status < 300 {
			ok = append(ok, e)
		}
	}
	for _, e := range ok {
		if looksLikeSQLError(e.Body) {
			return Result{VerdictConsistent, claim,
				"a response body carries a SQL error message, which is consistent with injection " +
					"(not re-tested: the error was not reproduced against a baseline)"}
		}
	}
	// T6-03 P1-5: arbitrary body differences are NOT evidence. Two renders of the same page
	// differ by a CSRF token, a timestamp or an ad slot; treating that as a differential
	// made every ordinary page look injectable. Only STABLE differences (after volatile
	// fields are removed) are considered, and even then only as a hint.
	if len(ok) >= 2 && stableResponsesDiffer(ok) {
		return Result{VerdictConsistent, claim,
			"two responses differ in stable content, which is consistent with a differential " +
				"but does not establish that a payload caused it"}
	}
	return Result{VerdictInsufficient, claim,
		"no differential and no SQL error: a single 2xx response cannot support injection"}
}

func verifyLFI(claim ClaimType, evs []Observation) Result {
	any2xx := false
	for _, e := range evs {
		if e.Status >= 200 && e.Status < 300 {
			any2xx = true
			if looksLikeFileContent(e.Body) {
				return Result{VerdictConsistent, claim,
					"response body contains system file content, evidence of file inclusion"}
			}
		}
	}
	if !any2xx {
		return Result{VerdictInconsistent, claim, "no 2xx response: file inclusion not demonstrated"}
	}
	return Result{VerdictInsufficient, claim,
		"a 2xx response without file content does not confirm file inclusion"}
}

func verifyObjectExposure(claim ClaimType, evs []Observation) Result {
	any2xx := false
	for _, e := range evs {
		if e.Status >= 200 && e.Status < 300 {
			any2xx = true
			if hasDataFields(e.Body) {
				return Result{VerdictConsistent, claim,
					"response body contains structured record fields, evidence of object data exposure"}
			}
		}
	}
	if !any2xx {
		return Result{VerdictInconsistent, claim, "no 2xx response: object exposure not demonstrated"}
	}
	return Result{VerdictInsufficient, claim,
		"a 2xx response without data fields does not confirm object exposure"}
}

func verifyUnknown(claim ClaimType, evs []Observation) Result {
	for _, e := range evs {
		if e.Status >= 200 && e.Status < 300 {
			return Result{VerdictInsufficient, claim,
				"evidence exists but the claim type is not specific enough to confirm"}
		}
	}
	return Result{VerdictInconsistent, claim, "no successful response supports the claim"}
}

// --- generic evidence features (no lab-specific markers) --------------------

// responsesDiffer reports whether two observations differ in a way consistent with an
// injection changing the result: different status, or materially different body/length.
func responsesDiffer(a, b Observation) bool {
	if a.Status != b.Status {
		return true
	}
	// Compare normalized bodies; a length gap or body difference counts.
	ba, bb := normalize(a.Body), normalize(b.Body)
	if ba != bb {
		return true
	}
	// Same body but very different length is also a difference.
	if a.Length > 0 && b.Length > 0 {
		diff := a.Length - b.Length
		if diff < 0 {
			diff = -diff
		}
		if diff > 8 { // more than trivial whitespace
			return true
		}
	}
	return false
}

// stableResponsesDiffer reports whether two 2xx responses differ in content that is NOT
// explained by volatile page furniture.
//
// T6-03 P1-5: the old rule compared raw bodies, so a rotated CSRF token, an epoch
// timestamp or a random ad slot made every ordinary page look like a SQLi differential.
// Here the volatile parts are removed FIRST, and the comparison also ignores length
// differences (a longer page is not a different result set).
//
// Even a stable difference is only a hint: without a known payload and a known baseline it
// cannot establish causation, which is why the caller returns "consistent", never a
// confirmation.
func stableResponsesDiffer(evs []Observation) bool {
	// Keep the comparison bounded: a finding citing hundreds of observations must not turn
	// this into an unbounded O(n^2) scan over full bodies.
	const maxCompare = 8
	if len(evs) > maxCompare {
		evs = evs[:maxCompare]
	}
	// Pre-compute each normalized body once (the old code re-normalized inside the pair
	// loop, which made a legitimate multi-evidence finding quadratic).
	norm := make([]string, len(evs))
	for i, e := range evs {
		norm[i] = stableFingerprint(e.Body)
	}
	for i := 0; i < len(evs); i++ {
		for j := i + 1; j < len(evs); j++ {
			if evs[i].Status != evs[j].Status {
				return true
			}
			if norm[i] != norm[j] {
				return true
			}
		}
	}
	return false
}

// volatileTokenRe matches values that change on every render of a page and therefore must
// not be mistaken for a differential. It covers tokens, nonces, timestamps, ids and
// request-scoped CSRF values.
// volatileTokenRe matches values that change on every render of a page and therefore must
// not be mistaken for a differential. It covers long hex/base64 blobs (CSRF tokens, nonces,
// request ids) and epoch timestamps.
//
// The timestamp arm matters independently: a unix epoch is a plain 10-13 digit number, so
// the hex/opaque arm does not catch it, and a page that renders a clock would otherwise
// look like a SQLi differential.
var volatileTokenRe = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{16,}|[A-Za-z0-9]{24,}|1[0-9]{9,12}|[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}(?::[0-9]{2})?)\b`)

// stableFingerprint reduces a body to its stable parts: normalized whitespace, with
// volatile tokens and long hex/base64 blobs replaced by a placeholder.
func stableFingerprint(body string) string {
	flat := normalize(body)
	flat = volatileTokenRe.ReplaceAllString(flat, "<volatile>")
	return flat
}

// looksLikeSQLError reports whether a body contains a database error signature. Generic
// across common engines; not tied to any lab string.
func looksLikeSQLError(body string) bool {
	b := strings.ToLower(body)
	return containsAny(b,
		"sql syntax", "sqlstate", "you have an error in your sql", "unclosed quotation",
		"sqlite error", "pg::syntaxerror", "mysql_fetch", "ora-0", "syntax error at or near",
		"quoted string not properly terminated",
	)
}

// passwdLineRe matches a passwd-style line: name:x:uid:gid:... (a strong, generic signal
// that a system file was read).
var passwdLineRe = regexp.MustCompile(`(?m)^[A-Za-z_][A-Za-z0-9_.-]*:[^:\n]*:\d+:\d+:`)

// looksLikeFileContent reports whether a body looks like it read a real system file:
// passwd-style lines, or common file signatures. Generic, not lab-specific.
func looksLikeFileContent(body string) bool {
	if passwdLineRe.MatchString(body) {
		return true
	}
	b := strings.ToLower(body)
	return containsAny(b,
		"root:x:0:0", "[boot loader]", "[extensions]", "daemon:/usr/sbin",
		"# /etc/", "begin rsa private key", "begin openSSH private key",
	)
}

// dataFieldRe matches a "key=value" or "key: value" record field with a sensitive-looking
// key, in a body. This is a generic signal of structured record exposure.
var dataFieldRe = regexp.MustCompile(`(?i)\b(ssn|email|e-mail|phone|token|password|passwd|secret|api[_-]?key|name|role|user(name)?|account|address|dob|salary)\b\s*[=:]\s*\S+`)

// sensitiveKeyRe matches JSON keys that name personal or secret data.
var sensitiveKeyRe = regexp.MustCompile(`(?i)^(ssn|email|e[-_]?mail|phone|token|password|passwd|secret|api[-_]?key|name|fullname|first[-_]?name|last[-_]?name|role|username|user[-_]?name|account|address|dob|birthdate|salary|iban|card[-_]?number|national[-_]?id)$`)

// hasDataFields reports whether a body shows RECORD DATA a user should not see.
//
// T6-03 P1-5: the old rule accepted ANY parseable JSON, so `{"error":"not found"}` and
// `[]` both counted as "object data exposure". An error response is the opposite of
// exposure. A body only counts when it carries a non-empty object/array element whose keys
// include a sensitive-looking field, or when it matches the key/value record pattern.
func hasDataFields(body string) bool {
	if strings.TrimSpace(body) == "" {
		return false
	}
	trimmed := strings.TrimSpace(body)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var v any
		if json.Unmarshal([]byte(trimmed), &v) == nil {
			// An error envelope is a REFUSAL, not data: a body whose top-level keys are
			// only error-ish conveys no record.
			if jsonObjectHasRecordData(v, 0) {
				return true
			}
			return false
		}
	}
	return dataFieldRe.MatchString(trimmed)
}

// errorishKeys are the keys of an error envelope. A body made only of these exposes nothing.
var errorishKeys = map[string]bool{
	"error": true, "errors": true, "message": true, "msg": true, "detail": true,
	"details": true, "code": true, "status": true, "status_code": true, "success": true,
	"ok": true, "reason": true, "error_message": true, "error_description": true,
}

// jsonObjectHasRecordData walks a decoded JSON value looking for a record with data keys.
//
// depth is bounded: a hostile body can nest arbitrarily deep, and this check must not be a
// stack-exhaustion vector.
func jsonObjectHasRecordData(v any, depth int) bool {
	const maxDepth = 6
	if depth > maxDepth {
		return false
	}
	switch t := v.(type) {
	case map[string]any:
		// Empty object: nothing exposed.
		if len(t) == 0 {
			return false
		}
		onlyErrors := true
		for k, sub := range t {
			lk := strings.ToLower(k)
			if !errorishKeys[lk] {
				onlyErrors = false
			}
			if sensitiveKeyRe.MatchString(lk) {
				// A sensitive key only counts when it carries a non-empty value.
				if !emptyJSONValue(sub) {
					return true
				}
			}
			if jsonObjectHasRecordData(sub, depth+1) {
				return true
			}
		}
		if onlyErrors {
			return false
		}
		// A non-error object with several scalar fields is a record, even when no single
		// key is in the sensitive list (a user record with name/email/role).
		scalars := 0
		for _, sub := range t {
			switch sub.(type) {
			case string, float64, bool:
				scalars++
			}
		}
		return scalars >= 3
	case []any:
		// An EMPTY array exposes nothing.
		if len(t) == 0 {
			return false
		}
		for _, sub := range t {
			if jsonObjectHasRecordData(sub, depth+1) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

// emptyJSONValue reports whether a decoded JSON value carries nothing.
func emptyJSONValue(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(t) == ""
	case []any:
		return len(t) == 0
	case map[string]any:
		return len(t) == 0
	}
	return false
}

func normalize(s string) string { return strings.Join(strings.Fields(s), " ") }

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, strings.ToLower(sub)) {
			return true
		}
	}
	return false
}

// ParseObservation parses a stored evidence excerpt (a JSON HTTPProbeResult, or a plain
// body) into an Observation. It is tolerant: an unparseable excerpt becomes a body-only
// observation with status 0.
func ParseObservation(excerpt string) Observation {
	var r struct {
		URL         string `json:"url"`
		Status      int    `json:"status"`
		ContentType string `json:"content_type"`
		Length      int64  `json:"content_length"`
		BodyPreview string `json:"body_preview"`
	}
	if err := json.Unmarshal([]byte(excerpt), &r); err == nil && (r.Status != 0 || r.BodyPreview != "") {
		return Observation{URL: r.URL, Status: r.Status, ContentType: r.ContentType, Body: r.BodyPreview, Length: r.Length}
	}
	// Not a structured observation: treat the whole excerpt as a body.
	return Observation{Body: excerpt}
}

// StoredConfidence maps a CONSISTENCY verdict onto the DB's frozen confidence vocabulary
// (hypothesis|supported|confirmed).
//
// T6-03 P0-2: this function must NEVER return "confirmed". A consistency check observed
// only the model's own excerpt; it did not re-test the target, so the strongest thing it
// can say is "supported" (evidence exists and does not contradict). "confirmed" is
// reserved for a genuine independent re-test, which does not exist yet.
//
// "inconsistent" maps to "hypothesis" rather than being silently dropped: the caller
// decides whether to keep or discard the finding, but a contradicted claim must not be
// stored as if it were supported.
func StoredConfidence(v Verdict) string {
	switch v {
	case VerdictConsistent:
		return "supported"
	case VerdictInconsistent, VerdictInsufficient:
		return "hypothesis"
	default:
		return "hypothesis"
	}
}
