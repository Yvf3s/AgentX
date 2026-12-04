package recon

// endpoint_discover: bounded, authorized attack-surface discovery (T6-02-B).
//
// The T6-02-A pilot showed the model guessing URLs and missing real endpoints. This
// tool gives it a SYSTEMATIC starting point: it probes a fixed, GENERIC set of paths
// (root, robots.txt, sitemap.xml, a small common-path wordlist), extracts HTML links and
// GET parameters, de-duplicates, and fingerprints each response so a real 404 can be told
// from a "soft 404" (200 that is really a not-found page).
//
// Boundaries it inherits UNCHANGED from http_probe (this tool adds no capability):
//   - GET only (no POST, no body, no Cookie/Header injection);
//   - the target is resolved and authorized BEFORE any network call, addresses pinned;
//   - redirects are NOT followed (a 3xx is recorded, not chased);
//   - every request draws from the SAME run network budget (bounded concurrency, timeout,
//     response size, requests-per-run);
//   - it is reached only through the Tool Gateway + Policy Guard, like every other tool.
//
// The wordlist is GENERIC (common web paths). It is NOT tailored to the lab's LFI/SQLi/
// IDOR routes: a hidden or non-standard endpoint must be found via links/robots/sitemap,
// not by a hard-coded guess, or the discovery is not real.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Yvf3s/agentx/internal/attack"
	"github.com/Yvf3s/agentx/internal/tools"
	"github.com/Yvf3s/agentx/internal/tools/domain"
	"github.com/Yvf3s/agentx/internal/tools/recon/netbudget"
	"github.com/Yvf3s/agentx/internal/tools/recon/target"
)

// EndpointDiscoverToolID is the discovery tool's registry id.
const EndpointDiscoverToolID = "endpoint_discover"

// genericPaths is a GENERIC common-path wordlist. It is deliberately small and about
// common web conventions, NOT about the lab's specific routes. A real endpoint that is
// not in this list must still be reachable via links/robots/sitemap for discovery to
// count; that is the point of the hidden-path test.
var genericPaths = []string{
	"/",
	"/robots.txt",
	"/sitemap.xml",
	"/index.html",
	"/index.php",
	"/admin",
	"/login",
	"/api",
	"/search",
	"/user",
	"/files",
	"/upload",
	"/static",
	"/about",
	"/contact",
	"/health",
	"/status",
	"/config",
	"/backup",
	"/.git/HEAD",
}

// maxDiscoverRequests caps how many probes one discovery call makes, independent of the
// run budget (which is the hard bound). It keeps a single tool call from exhausting the
// whole run allowance on discovery alone.
const maxDiscoverRequests = 24

// discoveredEndpoint is one probed endpoint in the inventory.
type discoveredEndpoint struct {
	URL         string `json:"url"`
	Path        string `json:"path"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type,omitempty"`
	Length      int64  `json:"content_length"`
	// Fingerprint is a short hash of the normalized body, so two paths returning the
	// same "not found" page share a fingerprint (soft-404 detection).
	Fingerprint string `json:"fingerprint"`
	// SoftNotFound is true when this 200 response matches the baseline "not found"
	// fingerprint, i.e. it is a soft-404, not a real resource.
	SoftNotFound bool `json:"soft_not_found,omitempty"`
	// Params are GET parameter names found in this endpoint's URL.
	Params []string `json:"params,omitempty"`
	// Links are same-origin links extracted from an HTML body.
	Links []string `json:"links,omitempty"`
	// Source records how the endpoint was found: root|robots|sitemap|wordlist|link.
	Source string `json:"source"`
}

// DiscoverResult is the structured inventory endpoint_discover returns.
type DiscoverResult struct {
	Origin string `json:"origin"`
	// BaselineFingerprint is the fingerprint of a random nonexistent path, used to
	// classify soft-404s.
	BaselineFingerprint string               `json:"baseline_fingerprint"`
	Endpoints           []discoveredEndpoint `json:"endpoints"`
	// Params is the union of GET parameter names discovered across endpoints.
	Params []string `json:"params"`
	// Requested counts how many probes were actually made in THIS call (for budget
	// transparency).
	Requested int `json:"requested"`
	// Truncated is true when discovery stopped before exhausting its candidate list —
	// either because the phase/run budget ran out, or the per-call cap was hit.
	Truncated bool `json:"truncated"`
	// Complete is the explicit completion flag: true ONLY when every candidate path was
	// probed (nothing was truncated). Truncated == !Complete.
	Complete bool `json:"complete"`
	// RemainingBudget is how many more discovery requests the phase may make right now
	// (0 when exhausted). A model/planner uses this to decide whether to continue.
	RemainingBudget int `json:"remaining_budget"`
	// Attempted lists every path probed SO FAR in this run (cumulative across incremental
	// calls), so a caller knows what has already been covered and never re-probes it.
	Attempted []string `json:"attempted"`
	// Pending lists candidate paths NOT yet probed (the continuation set).
	Pending []string `json:"pending,omitempty"`
	// Truncation records every input bound that was hit while reading untrusted bodies
	// (T6-03 P0-1). A non-zero value means the inventory is INCOMPLETE even if every
	// candidate path was probed: the candidate list itself was cut short.
	Truncation attack.Truncation `json:"truncation,omitempty"`
}

func newEndpointDiscover(opts Options) (tools.ToolDescriptor, tools.ToolHandler) {
	desc := tools.ToolDescriptor{
		ID:      EndpointDiscoverToolID,
		Version: "1.0.0",
		Description: "Discover the attack surface of ONE authorized origin with a bounded set of " +
			"GET probes: root, robots.txt, sitemap.xml and a small generic common-path list. " +
			"Extracts HTML links and GET parameters, de-duplicates endpoints, records status, " +
			"content-type, length and a body fingerprint, and distinguishes a real 404 from a " +
			"soft-404 (a 200 that is really a not-found page). Redirects are not followed and no " +
			"credentials are sent. The url host must also be supplied as host so the authorization " +
			"gate can evaluate it.",
		InputSchema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"url":{"type":"string","minLength":8,"maxLength":2048},
				"host":{"type":"string","minLength":1,"maxLength":253}
			},
			"required":["url","host"]
		}`),
		Risk:    tools.ToolRiskRead,
		Timeout: 30 * time.Second,
		Enabled: true,
	}
	return desc, &endpointDiscoverHandler{opts: opts}
}

type endpointDiscoverHandler struct{ opts Options }

// Execute performs the bounded discovery.
func (h *endpointDiscoverHandler) Execute(ctx context.Context, raw tools.Arguments) (tools.ToolResult, error) {
	var in struct {
		URL  string `json:"url"`
		Host string `json:"host"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return tools.ToolResult{}, fmt.Errorf("endpoint_discover: %w", err)
	}

	// Resolve + authorize the origin ONCE. Every probe below is to this same origin,
	// so one authorization covers the whole discovery (the origin is fixed).
	resolved, err := target.Resolve(ctx, in.URL, h.opts.Resolve, h.opts.Allow, h.opts.Authorize, h.opts.AllowedPorts...)
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("endpoint_discover: %w", err)
	}
	if !strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(in.Host), "."), resolved.Host) {
		return tools.ToolResult{}, fmt.Errorf("%w: declared host %q does not match url host %q",
			target.ErrInvalidTarget, in.Host, resolved.Host)
	}

	run := h.opts.Budget.Run(domain.RunIDFromContext(ctx))
	limits := run.Limits()

	origin := resolved.Scheme + "://" + resolved.HostPort()

	// Per-run discovery state: a second discovery call in the SAME run RESUMES from what
	// was already probed — it never re-probes an attempted path, and never just returns
	// the previous result unchanged (that would defeat incremental coverage).
	runID := domain.RunIDFromContext(ctx)
	var prior DiscoverResult
	priorAttempted := map[string]bool{}
	if h.opts.DiscoveryCache != nil {
		if cached, ok := h.opts.DiscoveryCache.Get(runID, origin); ok {
			prior = cached
			for _, a := range cached.Attempted {
				priorAttempted[a] = true
			}
		}
	}

	// bodies keeps the raw body of each probed path (bounded), so robots.txt and
	// sitemap.xml content can be parsed for further paths after probing.
	bodies := map[string]string{}

	// ingest accumulates what the input bounds dropped while reading untrusted bodies
	// (T6-03 P0-1). A non-zero value makes the inventory TRUNCATED even when every
	// candidate path was probed, so a cut-short candidate list is never reported as a
	// fully established attack surface.
	ingest := struct {
		linksDropped int
		rejected     int
	}{}

	// probe fetches one path and returns the endpoint record. It draws from the run
	// budget for EACH request, so discovery is bounded exactly like any other recon.
	probe := func(path, source string) (discoveredEndpoint, bool) {
		ep := discoveredEndpoint{Path: path, Source: source}
		// Discovery draws from the DISCOVERY phase sub-budget. When the phase (or the run)
		// budget is exhausted, discovery stops and returns what it has — it never fails
		// the run. The distinction matters: ErrPhaseBudgetExhausted means "discovery is
		// done", ErrRequestBudgetExhausted means "the whole run is out of network".
		release, aerr := run.AcquirePhase(ctx, resolved.Host, netbudget.PhaseDiscovery)
		if aerr != nil {
			return ep, false // phase or run budget exhausted: stop probing, keep what we have
		}
		defer release()

		reqURL := origin + path
		reqCtx, cancel := context.WithTimeout(withPort(ctx, resolved.Port), limits.RequestTimeout)
		defer cancel()
		req, rerr := http.NewRequestWithContext(reqCtx, "GET", reqURL, nil)
		if rerr != nil {
			return ep, false
		}
		req.Header.Set("User-Agent", "AgentX-Recon/1.0")
		req.Header.Set("Accept", "*/*")

		client := h.opts.HTTPClient
		if client == nil {
			client = GuardedClient(resolved.Addrs, limits.RequestTimeout)
		}
		resp, derr := client.Do(req)
		if derr != nil {
			ep.URL = reqURL
			ep.Status = 0
			return ep, true // a network error is a recorded outcome, not a crash
		}
		defer resp.Body.Close()
		body, _, _ := ReadBounded(resp.Body, limits.MaxResponseBytes)
		ep.URL = reqURL
		ep.Status = resp.StatusCode
		ep.ContentType = resp.Header.Get("Content-Type")
		ep.Length = resp.ContentLength
		if ep.Length < 0 {
			ep.Length = int64(len(body))
		}
		ep.Fingerprint = fingerprint(body)
		// Extract links + params from HTML/text bodies. Both are bounded at ingestion
		// (T6-03 P0-1): the body is attacker-controlled, so the limits live here rather
		// than at the prompt. The counts feed the truncation record.
		if preview, ok := textPreview(body, resp.Header.Get("Content-Type")); ok {
			var linkRejected, linkDropped int
			ep.Links, linkRejected, linkDropped = extractLinks(preview, resolved)
			if linkRejected > 0 {
				ingest.rejected += linkRejected
			}
			if linkDropped > 0 {
				ingest.linksDropped += linkDropped
			}
			ep.Params, _ = extractParamsBounded(reqURL)
			bodies[path] = preview
		}
		return ep, true
	}

	res := DiscoverResult{Origin: origin}
	// Seed with everything already probed in earlier calls, so this call RESUMES rather
	// than repeats, and the returned inventory is the cumulative picture.
	res.Endpoints = append(res.Endpoints, prior.Endpoints...)
	res.BaselineFingerprint = prior.BaselineFingerprint
	seen := map[string]bool{}
	for _, ep := range prior.Endpoints {
		seen[ep.Path] = true
	}
	attempted := map[string]bool{}
	for p := range priorAttempted {
		attempted[p] = true
	}
	// baselineAttempted: the baseline random path is not a real endpoint; remember it was
	// done so a resumed call does not re-probe a new random path and waste budget.
	baselineDone := prior.BaselineFingerprint != ""

	// discoveryBudget is how many requests THIS phase may still make. The authoritative
	// limit is the phase cap (and the run ceiling); this is read up front so the result
	// can report RemainingBudget meaningfully.
	budgetLeft := func() bool {
		return res.Requested < maxDiscoverRequests && run.PhaseRemaining(netbudget.PhaseDiscovery) > 0
	}

	// probePath performs one probe and records it (unless already seen/attempted). It
	// returns (ran bool, budgetRefused bool): ran=false+budgetRefused=true means the
	// budget stopped it (truncated), while ran=false+budgetRefused=false means the path
	// was already covered (not a truncation).
	probePath := func(path, source string) (ran, refused bool) {
		if seen[path] || attempted[path] {
			return false, false // already have it / already tried: never re-probe
		}
		if !budgetLeft() {
			return false, true
		}
		ep, ok := probe(path, source)
		if !ok {
			return false, true // budget refused inside AcquirePhase
		}
		res.Requested++
		attempted[path] = true
		if ep.Status == 200 && res.BaselineFingerprint != "" && ep.Fingerprint == res.BaselineFingerprint {
			ep.SoftNotFound = true
		}
		seen[path] = true
		res.Endpoints = append(res.Endpoints, ep)
		bodies[path] = bodies[path] // no-op: body already stored by probe if text
		return true, false
	}

	// 1. Baseline (only if not already learned this run).
	if !baselineDone && budgetLeft() {
		baselinePath := "/agentx-nonexistent-" + randomToken()
		if base, ok := probe(baselinePath, "baseline"); ok {
			res.BaselineFingerprint = base.Fingerprint
			res.Requested++
			attempted[baselinePath] = true
		}
	}

	// 2. High-value first: root, robots.txt, sitemap.xml (skipped if already probed).
	var truncated bool
	for _, p := range []string{"/", "/robots.txt", "/sitemap.xml"} {
		ran, refused := probePath(p, sourceFor(p))
		_ = ran
		if refused {
			truncated = true
			break
		}
	}

	// 3a. robots Disallow / sitemap <loc> candidates (only if their body was fetched).
	if !truncated {
		paths, rejected, dropped := extractRobotsPaths(bodies["/robots.txt"])
		ingest.rejected += rejected
		ingest.linksDropped += dropped
		for _, p := range paths {
			if _, refused := probePath(p, "robots"); refused {
				truncated = true
				break
			}
		}
	}
	if !truncated {
		paths, rejected, dropped := extractSitemapPaths(bodies["/sitemap.xml"], resolved)
		ingest.rejected += rejected
		ingest.linksDropped += dropped
		for _, p := range paths {
			if _, refused := probePath(p, "sitemap"); refused {
				truncated = true
				break
			}
		}
	}

	// 3b. Same-origin links advertised by what we have probed so far.
	if !truncated {
		for _, linkPath := range collectLinks(res.Endpoints, resolved) {
			if _, refused := probePath(linkPath, "link"); refused {
				truncated = true
				break
			}
		}
	}

	// 4. Generic wordlist for whatever budget remains.
	if !truncated {
		for _, p := range genericPaths {
			if _, refused := probePath(p, sourceFor(p)); refused {
				truncated = true
				break
			}
		}
	}

	// Completion: report every candidate that is still NOT attempted as pending. If any
	// candidate remains (wordlist not exhausted) the discovery is truncated.
	pending := []string{}
	for _, p := range genericPaths {
		if !seen[p] && !attempted[p] {
			pending = append(pending, p)
		}
	}
	pendingSet := map[string]bool{}
	for _, p := range pending {
		pendingSet[p] = true
	}
	pendingDropped := 0
	for _, ep := range res.Endpoints {
		for _, l := range ep.Links {
			if !seen[l] && !attempted[l] && !pendingSet[l] {
				if len(pending) >= attack.MaxPendingPaths {
					pendingDropped++ // bounded: the continuation set is attacker-influenced
					continue
				}
				pendingSet[l] = true
				pending = append(pending, l)
			}
		}
	}
	// A pending candidate means discovery is not complete: either budget-truncated now,
	// or simply not yet probed (a resumed call will pick them up).
	res.Pending = pending
	// Record what the input bounds dropped, so a cut-short candidate list can never be
	// reported as a complete attack surface (T6-03 P0-1).
	res.Truncation.LinksDropped = ingest.linksDropped
	res.Truncation.InvalidPaths = ingest.rejected
	res.Truncation.PendingDropped = pendingDropped
	// A bound hit while reading untrusted data makes the inventory incomplete on its own:
	// every candidate path may have been probed while the candidate LIST was cut short.
	res.Truncated = truncated || len(pending) > 0 || res.Truncation.Any()
	res.Complete = !res.Truncated
	res.RemainingBudget = run.PhaseRemaining(netbudget.PhaseDiscovery)

	// Cumulative attempted list (sorted for stable output).
	res.Attempted = make([]string, 0, len(attempted))
	for p := range attempted {
		res.Attempted = append(res.Attempted, p)
	}
	sort.Strings(res.Attempted)

	// Union of GET params across all discovered endpoints.
	paramSet := map[string]bool{}
	for _, ep := range res.Endpoints {
		for _, p := range ep.Params {
			paramSet[p] = true
		}
	}
	res.Params = res.Params[:0]
	for p := range paramSet {
		res.Params = append(res.Params, p)
	}
	sort.Strings(res.Params)

	if h.opts.DiscoveryCache != nil {
		h.opts.DiscoveryCache.Put(runID, origin, res)
	}
	// Publish the first-class snapshot the Planner and Worker read directly (T6-02-C2d).
	// It is built ONLY from this real tool result, so a model cannot forge it.
	if h.opts.Snapshots != nil {
		h.opts.Snapshots.Update(toSnapshot(runID, origin, res, run.PhaseRemaining(netbudget.PhaseDiscovery), run.Remaining()))
	}
	js, err := json.Marshal(res)
	if err != nil {
		return tools.ToolResult{}, err
	}
	return tools.ToolResult{Content: string(js), Data: js}, nil
}

// toSnapshot converts a DiscoverResult into the Run-scoped Snapshot the agents read.
func toSnapshot(runID, origin string, res DiscoverResult, discoveryRemaining, globalRemaining int) attack.Snapshot {
	// Bound the endpoint list at the snapshot boundary too: discovery enforces the same
	// caps, but a snapshot is the state the Planner and Worker READ, so it must be
	// independently bounded rather than trusting an upstream invariant (T6-03 P0-1).
	trunc := res.Truncation
	epsIn := res.Endpoints

	limit := attack.MaxEndpoints
	if len(epsIn) > limit {
		trunc.EndpointsDropped += len(epsIn) - limit
		epsIn = epsIn[:limit]
	}
	epsOut := make([]attack.Endpoint, 0, len(epsIn))
	for _, e := range epsIn {
		params, pDropped := attack.BoundParams(e.Params, attack.MaxParamsPerEndpoint)
		trunc.ParamsDropped += pDropped
		links, lDropped := attack.BoundStrings(e.Links, attack.MaxLinksPerEndpoint)
		trunc.LinksDropped += lDropped
		epsOut = append(epsOut, attack.Endpoint{
			Path: e.Path, Status: e.Status, ContentType: e.ContentType, Length: e.Length,
			Fingerprint: e.Fingerprint, SoftNotFound: e.SoftNotFound, Params: params,
			Links: links, Source: e.Source,
		})
	}
	params, paramsDropped := attack.BoundParams(res.Params, attack.MaxSnapshotParams)
	trunc.ParamsDropped += paramsDropped
	pending, pendingDropped := attack.BoundStrings(res.Pending, attack.MaxPendingPaths)
	trunc.PendingDropped += pendingDropped
	attempted, attemptedDropped := attack.BoundStrings(res.Attempted, attack.MaxAttemptedPaths)
	trunc.AttemptedDropped += attemptedDropped

	return attack.Snapshot{
		RunID: runID, Origin: origin, Endpoints: epsOut, Params: params,
		Attempted: attempted, Pending: pending, Complete: res.Complete,
		Truncated: res.Truncated || trunc.Any(), DiscoveryPhaseRemaining: discoveryRemaining,
		GlobalNetworkRemaining: globalRemaining, Requested: res.Requested,
		Truncation: trunc,
	}
}

// DiscoverCache memoizes discovery results per (run, origin). Safe for concurrent use.
type DiscoverCache struct {
	mu sync.Mutex
	m  map[string]DiscoverResult
}

// NewDiscoverCache builds an empty cache.
func NewDiscoverCache() *DiscoverCache {
	return &DiscoverCache{m: make(map[string]DiscoverResult)}
}

func cacheKey(runID, origin string) string { return runID + "\x00" + origin }

// Get returns a cached inventory for (run, origin).
func (c *DiscoverCache) Get(runID, origin string) (DiscoverResult, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[cacheKey(runID, origin)]
	return v, ok
}

// Put stores an inventory for (run, origin).
func (c *DiscoverCache) Put(runID, origin string, r DiscoverResult) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[cacheKey(runID, origin)] = r
}

// sourceFor labels a wordlist probe by what it is.
func sourceFor(path string) string {
	switch path {
	case "/":
		return "root"
	case "/robots.txt":
		return "robots"
	case "/sitemap.xml":
		return "sitemap"
	default:
		return "wordlist"
	}
}

// collectLinks gathers distinct same-origin link paths from every endpoint's Links.
func collectLinks(eps []discoveredEndpoint, resolved target.Resolved) []string {
	var out []string
	seen := map[string]bool{}
	for _, ep := range eps {
		for _, l := range ep.Links {
			if seen[l] {
				continue
			}
			seen[l] = true
			out = append(out, l)
		}
	}
	return out
}

// linkRe extracts href="..." from HTML.
var linkRe = regexp.MustCompile(`(?i)href\s*=\s*["']([^"'#]+)["']`)

// extractLinks returns same-origin, NORMALIZED path+query strings from an HTML body,
// ignoring external links, mailto/javascript, and fragments.
//
// T6-03 P0-1: the body is untrusted, so this applies every input bound here rather than
// leaving it to the prompt:
//   - at most attack.MaxLinksPerEndpoint links are returned;
//   - each path must pass attack.NormalizePath (no cross-origin, no scheme, no
//     userinfo, no traversal, bounded length and parameter count);
//   - absolute links must be on the same origin AND carry no userinfo.
//
// The dropped/rejected counts are returned so the caller can mark the inventory
// truncated instead of silently claiming a complete attack surface.
func extractLinks(body string, resolved target.Resolved) (links []string, rejected, dropped int) {
	out := make([]string, 0, attack.MaxLinksPerEndpoint)
	seen := map[string]bool{}
	for _, m := range linkRe.FindAllStringSubmatch(body, -1) {
		raw := strings.TrimSpace(m[1])
		if raw == "" {
			continue
		}
		low := strings.ToLower(raw)
		if strings.HasPrefix(low, "mailto:") || strings.HasPrefix(low, "javascript:") ||
			strings.HasPrefix(low, "tel:") || strings.HasPrefix(low, "data:") {
			continue // not a navigation target at all: neither link nor rejection
		}
		u, err := url.Parse(raw)
		if err != nil {
			rejected++
			continue
		}
		// Userinfo is never acceptable: "http://user:pass@host/" is a credential leak
		// vector and has no place in a candidate list.
		if u.User != nil {
			rejected++
			continue
		}
		var path string
		if u.IsAbs() {
			// Same-origin only. A different host is an external link, not a rejection:
			// pages legitimately link elsewhere, and counting those as "invalid" would
			// make every real page look truncated.
			if !strings.EqualFold(u.Host, resolved.HostPort()) && !strings.EqualFold(u.Host, resolved.Host) {
				continue
			}
			path = u.EscapedPath()
			if u.RawQuery != "" {
				path += "?" + u.RawQuery
			}
		} else {
			path = u.EscapedPath()
			if path == "" {
				continue
			}
			if u.RawQuery != "" {
				path += "?" + u.RawQuery
			}
		}
		if path == "" {
			continue
		}
		// The single normalization gate: every link that survives here is safe to hand
		// to a Worker as a candidate.
		norm, nerr := attack.NormalizePath(path)
		if nerr != nil {
			rejected++
			continue
		}
		key := norm.String()
		if seen[key] {
			continue
		}
		if len(out) >= attack.MaxLinksPerEndpoint {
			dropped++
			continue
		}
		seen[key] = true
		out = append(out, key)
	}
	return out, rejected, dropped
}

// extractParams returns the GET parameter names in a URL.
//
// T6-03 P0-1: the name list is bounded and each name is length-checked, because the URL
// can come from an untrusted body (a link we followed) and a page can advertise an
// arbitrarily long or numerous set of parameter names.
func extractParams(rawURL string) []string {
	names, _ := extractParamsBounded(rawURL)
	return names
}

// extractParamsBounded returns the bounded parameter names and how many were dropped.
func extractParamsBounded(rawURL string) (names []string, dropped int) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, 0
	}
	q := u.Query()
	if len(q) == 0 {
		return nil, 0
	}
	all := make([]string, 0, len(q))
	for k := range q {
		k = strings.TrimSpace(k)
		if k == "" || len(k) > attack.MaxParamNameLen {
			continue
		}
		all = append(all, k)
	}
	sort.Strings(all)
	names, dropped = attack.BoundParams(all, attack.MaxParamsPerEndpoint)
	return names, dropped
}

// fingerprint is a short hash of the normalized body: whitespace collapsed so two
// renders of the same "not found" page hash equal.
func fingerprint(body []byte) string {
	norm := strings.Join(strings.Fields(string(body)), " ")
	sum := sha256.Sum256([]byte(norm))
	return "fp:" + hex.EncodeToString(sum[:8])
}

// randomToken returns a short random hex string for the baseline path.
func randomToken() string {
	var b [6]byte
	// crypto/rand is overkill here; time-seeded uniqueness is enough for a baseline path.
	now := time.Now().UnixNano()
	for i := range b {
		b[i] = byte(now >> (8 * i))
	}
	return hex.EncodeToString(b[:])
}

// ensure io is used (ReadBounded takes io.Reader); keep the import honest.
var _ io.Reader = (*strings.Reader)(nil)

// robotsDisallowRe matches "Disallow: /path" lines in robots.txt.
var robotsDisallowRe = regexp.MustCompile(`(?im)^\s*Disallow:\s*(\S*)`)

// extractRobotsPaths returns the Disallow paths advertised in a robots.txt body.
// Empty ("Disallow:") and wildcard-only entries are ignored; only concrete paths that
// start with "/" are returned. These are same-origin paths the target itself advertises.
//
// T6-03 P0-1: the body is untrusted, so each path goes through NormalizePath and the
// result is bounded. Rejected/dropped counts let the caller mark truncation.
func extractRobotsPaths(body string) (paths []string, rejected, dropped int) {
	if strings.TrimSpace(body) == "" {
		return nil, 0, 0
	}
	out := make([]string, 0, attack.MaxPendingPaths)
	seen := map[string]bool{}
	for _, m := range robotsDisallowRe.FindAllStringSubmatch(body, -1) {
		p := strings.TrimSpace(m[1])
		if p == "" || !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "*$") {
			continue
		}
		norm, err := attack.NormalizePath(p)
		if err != nil {
			rejected++
			continue
		}
		key := norm.String()
		if seen[key] {
			continue
		}
		if len(out) >= attack.MaxPendingPaths {
			dropped++
			continue
		}
		seen[key] = true
		out = append(out, key)
	}
	return out, rejected, dropped
}

// sitemapLocRe matches <loc>...</loc> entries in a sitemap.xml body.
var sitemapLocRe = regexp.MustCompile(`(?is)<loc>\s*([^<\s]+)\s*</loc>`)

// extractSitemapPaths returns same-origin paths from a sitemap.xml body. A <loc> that is
// an absolute URL on the same origin contributes its path; an external host is ignored.
//
// T6-03 P0-1: the same-origin check happens HERE (not only at the caller's probe), so a
// cross-origin <loc> never becomes a candidate in the first place. Anything that fails
// normalization is rejected, never silently kept.
func extractSitemapPaths(body string, resolved target.Resolved) (paths []string, rejected, dropped int) {
	if strings.TrimSpace(body) == "" {
		return nil, 0, 0
	}
	out := make([]string, 0, attack.MaxPendingPaths)
	seen := map[string]bool{}
	for _, m := range sitemapLocRe.FindAllStringSubmatch(body, -1) {
		raw := strings.TrimSpace(m[1])
		u, err := url.Parse(raw)
		if err != nil {
			rejected++
			continue
		}
		var path string
		if u.IsAbs() {
			if u.User != nil {
				rejected++
				continue // userinfo has no place in an advertised location
			}
			if !strings.EqualFold(u.Host, resolved.HostPort()) && !strings.EqualFold(u.Host, resolved.Host) {
				continue // external host: an external advertisement, not a rejection
			}
			path = u.EscapedPath()
			if u.RawQuery != "" {
				path += "?" + u.RawQuery
			}
		} else if strings.HasPrefix(raw, "/") {
			path = raw
		} else {
			continue
		}
		norm, nerr := attack.NormalizePath(path)
		if nerr != nil {
			rejected++
			continue
		}
		key := norm.String()
		if seen[key] {
			continue
		}
		if len(out) >= attack.MaxPendingPaths {
			dropped++
			continue
		}
		seen[key] = true
		out = append(out, key)
	}
	return out, rejected, dropped
}
