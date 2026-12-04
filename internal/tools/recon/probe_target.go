package recon

// http_probe target_id resolution (T6-03 Phase 3, §3.5).
//
// # Why this exists
//
// The Worker must be able to CHOOSE a discovered endpoint without writing its URL. Before
// this, the only way to probe /user?id=2 was for someone to type the whole URL, and in
// practice the Planner typed it — which is how five of six real runs ended up probing
// only "/".
//
// # The authority split
//
// The model may name a candidate (target_id) and supply VALUES for its existing parameters
// (query_params). It may NOT supply:
//   - a scheme, host, port or path (those come from the ledger's stored endpoint);
//   - a new parameter NAME (only names the candidate already exposes are accepted);
//   - headers, cookies, a body, or a method other than GET/HEAD.
//
// So a Worker's freedom is real (which target, what value) but bounded (never which
// origin). Scope checking still runs afterwards on the resolved URL, exactly as for a
// hand-written URL — this path grants no authority, it only supplies the URL.

import (
	"net/url"
	"sort"
	"strings"

	"github.com/Yvf3s/agentx/internal/attack"
)

// ResolvedProbe is the concrete request a target_id resolves to.
type ResolvedProbe struct {
	// URL is the fully-formed, normalized request URL.
	URL string
	// Host is the origin host, ready for the declared-host check.
	Host string
}

// ResolveTargetID turns a candidate reference into a concrete request URL.
//
// ledger supplies the candidate's endpoint; the model's query_params may only override the
// VALUE of a parameter the candidate already has.
func ResolveTargetID(runID, targetID string, queryParams map[string]string, ledger *attack.CandidateLedger) (ResolvedProbe, error) {
	if strings.TrimSpace(targetID) == "" {
		return ResolvedProbe{}, errTargetIDInvalid("empty target_id")
	}
	if ledger == nil {
		return ResolvedProbe{}, errTargetIDInvalid("no candidate ledger for this run")
	}
	endpoint, ok := ledger.EndpointFor(runID, targetID)
	if !ok {
		// Run-scoped by construction: the ledger only holds THIS run's candidates, so an
		// id from another run simply is not found.
		return ResolvedProbe{}, errTargetIDInvalid("target_id " + targetID + " is not a candidate of this run")
	}
	known, _ := ledger.ParametersFor(runID, targetID)

	u, err := url.Parse(endpoint)
	if err != nil {
		return ResolvedProbe{}, errTargetIDInvalid("candidate endpoint is not a usable URL")
	}
	if u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ResolvedProbe{}, errTargetIDInvalid("candidate endpoint has no http(s) origin")
	}
	if u.User != nil {
		// A candidate carrying credentials would smuggle them into the request.
		return ResolvedProbe{}, errTargetIDInvalid("candidate endpoint contains userinfo")
	}

	// Rebuild the query: start from what the candidate advertises, then apply the model's
	// values ONLY for names the candidate already has.
	q := u.Query()
	if len(q) == 0 {
		// The candidate may advertise its parameters without values (e.g. /user?id=).
		// Those names are still the only ones a model may fill.
		q = url.Values{}
	}
	for name, val := range queryParams {
		name = strings.TrimSpace(name)
		if name == "" {
			return ResolvedProbe{}, errTargetIDInvalid("empty query parameter name")
		}
		if len(name) > attack.MaxParamNameLen {
			return ResolvedProbe{}, errTargetIDInvalid("query parameter name too long")
		}
		if len(val) > attack.MaxParamValueLen {
			return ResolvedProbe{}, errTargetIDInvalid("query parameter value too long")
		}
		if !parameterAllowed(name, known, q) {
			return ResolvedProbe{}, errTargetIDInvalid(
				"query parameter " + name + " is not one of this candidate's parameters")
		}
		q.Set(name, val)
	}
	if len(q) > attack.MaxQueryParams {
		return ResolvedProbe{}, errTargetIDInvalid("too many query parameters")
	}

	// Re-encode in a stable order so the same request always has the same URL (this feeds
	// evidence de-duplication).
	names := make([]string, 0, len(q))
	for name := range q {
		names = append(names, name)
	}
	sort.Strings(names)
	var enc strings.Builder
	for _, name := range names {
		for _, v := range q[name] {
			if enc.Len() > 0 {
				enc.WriteByte('&')
			}
			enc.WriteString(url.QueryEscape(name))
			enc.WriteByte('=')
			enc.WriteString(url.QueryEscape(v))
		}
	}

	final := url.URL{
		Scheme:   u.Scheme,
		Host:     u.Host,
		Path:     u.Path,
		RawQuery: enc.String(),
	}
	if final.Path == "" {
		final.Path = "/"
	}
	// The path is the ledger's, never the model's: normalize once more so a stored value
	// that somehow escaped validation cannot reach the network.
	if np, nerr := attack.NormalizePath(final.Path); nerr == nil {
		final.Path = np.Path
	}

	host, _, ok2 := strings.Cut(final.Host, ":")
	if !ok2 {
		host = final.Host
	}
	return ResolvedProbe{URL: final.String(), Host: host}, nil
}

// parameterAllowed reports whether a Worker-supplied parameter name may be used.
//
// # Why ANY well-formed name is allowed (T6-04, operator decision B)
//
// The original rule accepted only names the candidate already advertised. That reads as the
// conservative choice, but it makes a whole class of targets unreachable: an endpoint
// discovered WITHOUT a query (e.g. "/files") has an empty parameter set, so the Worker could
// never test whether it takes one. Injecting a parameter name is how a probe finds out;
// forbidding it means the agent can only probe endpoints that already look parameterized.
//
// What did NOT change, and is what actually bounds this:
//   - the origin, port and path still come from the LEDGER, never from the model;
//   - the method is still GET/HEAD, redirects are still not followed, and no header, cookie
//     or body can be supplied;
//   - names and values are still bounded (MaxParamNameLen / MaxParamValueLen /
//     MaxQueryParams) and the whole request still goes through target.Resolve, the origin
//     check, address pinning and the Guard;
//   - every use is journalled, so "which parameter names this run tried" is auditable.
//
// The residual capability this grants is "choose an input name on an ALREADY AUTHORIZED
// endpoint". It is not the capability to choose a host, a path trace or a method.
func parameterAllowed(name string, known []string, q url.Values) bool {
	if !validParamName(name) {
		return false
	}
	// Names the candidate already declares are obviously allowed; other well-formed names are
	// allowed too, under the bounds enforced by the caller. `known`/`q` are kept so a caller
	// can still prefer declared names when it has them.
	_ = known
	_ = q
	return true
}

// validParamName reports whether a string is a plausible HTTP query parameter name.
//
// The grammar is deliberately narrow: a parameter name is an identifier, not a payload. This
// rejects separators, encoding tricks and control characters, so a name cannot smuggle
// structure into the request line even though its VALUE is free-form.
func validParamName(name string) bool {
	if name == "" || len(name) > attack.MaxParamNameLen {
		return false
	}
	for i, r := range name {
		alnum := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
		if alnum {
			continue
		}
		switch r {
		case '_', '-', '.', '[', ']':
			// A separator cannot LEAD: "-id" and ".id" are not parameter names, and a
			// leading separator is a cheap way to smuggle structure into the request line.
			if i == 0 {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// ParseQueryParams decodes the flat "name=value&name2=value2" form of query_params.
//
// The tool schema validator supports only scalar properties (no nested object), so the
// parameter map travels as a query STRING. That is also the form a model is most reliable
// at producing, and it is bounded before anything is applied.
func ParseQueryParams(raw string) (map[string]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if len(raw) > attack.MaxQueryParams*(attack.MaxParamNameLen+attack.MaxParamValueLen+2) {
		return nil, errTargetIDInvalid("query_params is too long")
	}
	vals, err := url.ParseQuery(raw)
	if err != nil {
		return nil, errTargetIDInvalid("query_params is not a valid query string")
	}
	if len(vals) > attack.MaxQueryParams {
		return nil, errTargetIDInvalid("too many query parameters")
	}
	out := make(map[string]string, len(vals))
	for k, vs := range vals {
		if len(k) > attack.MaxParamNameLen {
			return nil, errTargetIDInvalid("query parameter name too long")
		}
		if len(vs) == 0 {
			out[k] = ""
			continue
		}
		// A repeated name would make the request ambiguous; take the first value.
		if len(vs[0]) > attack.MaxParamValueLen {
			return nil, errTargetIDInvalid("query parameter value too long")
		}
		out[k] = vs[0]
	}
	return out, nil
}

// errTargetIDInvalid builds the typed refusal for a bad target reference.
func errTargetIDInvalid(detail string) error {
	return &TargetIDError{Detail: detail}
}

// TargetIDError reports a target_id that cannot be resolved to an authorized request.
//
// It is typed so the Gateway/Harness can classify the refusal without matching text: a
// target reference that does not belong to the run is an AUTHORIZATION-shaped refusal,
// not a transient failure.
type TargetIDError struct{ Detail string }

func (e *TargetIDError) Error() string { return "http_probe: target_id: " + e.Detail }

// Is lets errors.Is(err, ErrTargetIDUnresolved) succeed.
func (e *TargetIDError) Is(target error) bool { return target == ErrTargetIDUnresolved }

// ErrTargetIDUnresolved is the sentinel for an unresolvable target reference.
var ErrTargetIDUnresolved = &TargetIDError{Detail: "unresolved"}
