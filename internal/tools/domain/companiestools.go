package domain

// Asset-scope tool (T9 workflow v2): add_task_scope.
//
// The workflow's first step registers the asset the operator named. This is the ONE
// authorization question — "which assets may this run touch" — and the answer is
// enforced, not merely recorded:
//
//   - the row is written to task_asset_scopes (audit + the source of truth);
//   - the value is ALSO added to the run's live TrustedScope, so the Guard refuses any
//     network tool whose target is not covered. Recording without enforcing would make
//     the first workflow step theatre.
//
// The old company-authorization tools (list_companies, add_company_scope) are removed by
// the owner's decision: companies are not part of the asset-scope question. The
// companies TABLE stays (a project-level concept other screens read); only the
// task-level authorization rows and the two tools are gone.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"

	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/tools"
)

// AddTaskScopeToolID registers one authorized asset for the run.
const AddTaskScopeToolID = "add_task_scope"

// ScopeExtender is the seam the tool uses to widen the run's live authorization after a
// successful registration. It is implemented by the runtime (which owns the Guard's
// scope) and injected so this package does not import policy.
//
// It returns an error when the value cannot be represented in a scope (e.g. a malformed
// CIDR); the tool then refuses the registration rather than recording a scope the Guard
// cannot enforce.
type ScopeExtender func(runID, kind, value string, port int) error

// NewAddTaskScope returns add_task_scope: register an authorized asset for the run.
func NewAddTaskScope(s *store.Store, extend ScopeExtender) (tools.ToolDescriptor, tools.ToolHandler) {
	return WriteTool(WriteSpec{
		ID: AddTaskScopeToolID,
		Description: "Register an asset as IN SCOPE for this run. Every network action must stay inside " +
			"the registered scope; anything else is refused by the platform, not just discouraged. " +
			"kind is ip (a single address), cidr (a network), domain (a hostname, exact match) or url " +
			"(a full origin). Call this BEFORE probing. Idempotent on (kind, value, port).",
		Schema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"kind":{"type":"string","enum":["ip","cidr","domain","url"]},
				"value":{"type":"string","minLength":1,"maxLength":512},
				"port":{"type":"integer","minimum":1,"maximum":65535},
				"reason":{"type":"string","maxLength":500}
			},
			"required":["kind","value"]
		}`),
		Store: s,
		Handler: func(ctx context.Context, tx store.Tx, runID string, args json.RawMessage) (tools.ToolResult, error) {
			var in struct {
				Kind   string `json:"kind"`
				Value  string `json:"value"`
				Port   int    `json:"port"`
				Reason string `json:"reason"`
			}
			if err := json.Unmarshal(args, &in); err != nil {
				return tools.ToolResult{}, fmt.Errorf("add_task_scope: %w", err)
			}

			value, port, err := normalizeAssetScope(in.Kind, in.Value, in.Port)
			if err != nil {
				return tools.ToolResult{}, fmt.Errorf("add_task_scope: %w", err)
			}

			projectID, err := runProjectTx(ctx, tx, runID)
			if err != nil {
				return tools.ToolResult{}, err
			}
			if projectID == "" {
				return tools.ToolResult{}, fmt.Errorf("add_task_scope: this run has no project; scope must be registered under a project")
			}

			id := hashID("ascope-", runID, in.Kind, value, fmt.Sprint(port))
			var portArg any
			if port > 0 {
				portArg = port
			}
			// CONFLICT ON THE ID, NOT on (run_id, kind, value, port).
			//
			// That unique constraint does not fire when port IS NULL: PostgreSQL treats
			// NULLs as distinct, so (run, 'url', 'http://x', NULL) inserted twice is "no
			// conflict". The id, however, is a deterministic hash of exactly those fields,
			// so the second insert died on the PRIMARY KEY instead:
			//   duplicate key value violates unique constraint "task_asset_scopes_pkey"
			// A worker that widened its scope twice — which is normal, it re-registers a
			// host it re-derived — then failed a REQUIRED tool and the task was judged
			// FAILED even though the flag had already been captured
			// (run-cb5557e885073ea8).
			//
			// The id is the real identity here, so it is the conflict target. Re-registering
			// the same scope is a no-op that refreshes the reason.
			if _, err := tx.Exec(ctx, `
				insert into task_asset_scopes (id, run_id, project_id, kind, value, port, reason)
				values ($1, $2, $3, $4, $5, $6, $7)
				on conflict (id) do update set reason = excluded.reason`,
				id, runID, projectID, in.Kind, value, portArg, in.Reason); err != nil {
				return tools.ToolResult{}, fmt.Errorf("add_task_scope: %w", err)
			}

			// Widen the LIVE scope so the Guard enforces it from this call onward. If the
			// extender is absent (a test harness), the row is still recorded; the Guard
			// check is what the runtime wires.
			if extend != nil {
				if err := extend(runID, in.Kind, value, port); err != nil {
					return tools.ToolResult{}, fmt.Errorf("add_task_scope: registered but scope could not be enforced: %w", err)
				}
			}

			return jsonResult(map[string]any{
				"kind": in.Kind, "value": value, "port": port, "in_scope": true,
			})
		},
	})
}

// normalizeAssetScope validates and canonicalizes one asset-scope entry.
//
// The canonical form is what the Guard compares against, so it must be exactly what a
// tool target reduces to: a bare IP, a masked CIDR, a lower-case hostname, or a URL
// origin with an explicit port.
func normalizeAssetScope(kind, raw string, port int) (value string, outPort int, err error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", 0, fmt.Errorf("value is empty")
	}
	switch kind {
	case "ip":
		addr, perr := parseIP(v)
		if perr != nil {
			return "", 0, fmt.Errorf("%q is not a valid IP: %w", v, perr)
		}
		return addr, port, nil
	case "cidr":
		_, ipnet, perr := net.ParseCIDR(v)
		if perr != nil {
			return "", 0, fmt.Errorf("%q is not a valid CIDR: %w", v, perr)
		}
		return ipnet.String(), 0, nil
	case "domain":
		h := strings.ToLower(strings.TrimSuffix(v, "."))
		if strings.ContainsAny(h, "/\\ \t") {
			return "", 0, fmt.Errorf("%q is not a bare hostname", v)
		}
		return h, port, nil
	case "url":
		// Reduce to scheme://host:port so it matches an origin target exactly.
		u, perr := parseOriginURL(v)
		if perr != nil {
			return "", 0, perr
		}
		return u, 0, nil
	default:
		return "", 0, fmt.Errorf("unknown kind %q (want ip|cidr|domain|url)", kind)
	}
}

// parseIP canonicalizes an IP literal (IPv4/IPv6, unmapped).
func parseIP(raw string) (string, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}
	return addr.Unmap().String(), nil
}

// parseOriginURL reduces a URL to its origin (scheme://host:port) with the port made
// explicit, so the value compares equal to what the Guard derives from a tool target.
func parseOriginURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("%q is not a valid URL: %w", raw, err)
	}
	switch u.Scheme {
	case "http", "https":
	case "":
		return "", fmt.Errorf("%q needs an explicit http:// or https:// scheme", raw)
	default:
		return "", fmt.Errorf("%q: scheme %q is not http or https", raw, u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", fmt.Errorf("%q has no host", raw)
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	return u.Scheme + "://" + net.JoinHostPort(host, port), nil
}
