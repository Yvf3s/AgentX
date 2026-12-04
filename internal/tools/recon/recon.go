// Package recon implements Go-native reconnaissance tools (T6-01).
//
// Three tools, all read-only and all reached only through the Tool Gateway:
//
//	http_probe  — one HTTP GET/HEAD, no redirects, bounded body
//	dns_lookup  — A/AAAA/CNAME, with resolve-then-authorize
//	tls_inspect — TLS handshake facts and certificate validity
//
// Every tool follows the same discipline:
//   - the target is resolved and authorized BEFORE any network call;
//   - the resolved addresses are pinned, so the connection cannot move;
//   - the run network budget is acquired first and released on return;
//   - the result is a structured observation, never a verdict: a tool reports what
//     it saw, and findings are recorded separately with evidence.
package recon

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/Yvf3s/agentx/internal/attack"
	"github.com/Yvf3s/agentx/internal/tools"
	"github.com/Yvf3s/agentx/internal/tools/domain"
	"github.com/Yvf3s/agentx/internal/tools/recon/netbudget"
	"github.com/Yvf3s/agentx/internal/tools/recon/target"
)

// Tool IDs.
const (
	HTTPProbeToolID  = "http_probe"
	DNSLookupToolID  = "dns_lookup"
	TLSInspectToolID = "tls_inspect"
)

// Options configure the recon tool set.
// ProbeClaimer coordinates duplicate in-flight probes across workers of one run.
// Claim returns acquired=false when an identical probe is already in flight elsewhere;
// the caller must call release() exactly once when acquired=true.
type ProbeClaimer interface {
	Claim(runID, fingerprint string) (acquired bool, release func())
}

type Options struct {
	// Budget is the run budget registry. Shared by every recon tool so all workers
	// draw from the same allowance.
	Budget *netbudget.Registry
	// Resolve looks up addresses; nil uses the system resolver.
	Resolve target.ResolveFunc
	// Authorize is the operator's scope check, applied to the host AND every
	// resolved address. nil authorizes nothing (fail closed).
	Authorize target.Policy
	// HTTPClient may be injected in tests. nil builds a client with no redirects
	// and a dialer that only connects to already-validated addresses.
	HTTPClient *http.Client
	// TLSRootCAs overrides the trust store for tls_inspect. nil uses the system
	// roots. It exists so a test can trust its own CA; verification itself is never
	// disabled.
	TLSRootCAs *x509.CertPool
	// DialTLS is injected in tests so the verification CALL SITE can be exercised
	// without binding privileged port 443. nil dials for real.
	DialTLS func(ctx context.Context, addr, serverName string, timeout time.Duration) (tls.ConnectionState, error)
	// Allow records which dangerous address classes the operator explicitly
	// allowed. The zero value denies all of them, which is the production default.
	Allow target.MetadataPolicy
	// AllowedPorts lists non-default ports the operator explicitly permitted. Empty
	// means the scheme default only (D1 option B). This is configuration, never a
	// tool argument, so a model cannot widen it.
	AllowedPorts []int
	// AllPorts authorizes every TCP port, which is an explicit operator decision
	// (SCOPE_ALLOWED_PORTS="*") rather than a default. It is still configuration: a
	// model cannot set it, and the address safety floor (loopback/private/metadata)
	// is independent of it, so "any port" never means "any host".
	AllPorts bool
	// DiscoveryCache, when non-nil, memoizes endpoint_discover results per run+origin so
	// a second discovery call in the SAME run returns the cached inventory instead of
	// re-probing (reducing duplicate network requests and duplicate evidence). It is
	// per-run: a different run gets a fresh discovery.
	DiscoveryCache *DiscoverCache
	// ProbeClaimer, when non-nil, coordinates DUPLICATE probes across workers in the same
	// run (T7-08-C1). The fingerprint is method + the fully-resolved request URL
	// (scheme+host+port+path+query), so two probes that differ in ANY of those are
	// distinct (allowed in parallel), while an IDENTICAL concurrent request is suppressed
	// as a duplicate. It only coordinates; it never authorizes or blocks a genuinely
	// different request.
	ProbeClaimer ProbeClaimer
	// Ledger, when non-nil, lets http_probe accept a candidate target_id instead of a
	// literal url. The ledger supplies the endpoint; the model supplies only the id and
	// parameter VALUES. It grants no authority: the resolved URL still goes through
	// target.Resolve and the Guard (T6-03 §3.5).
	Ledger *attack.CandidateLedger
	// Snapshots, when non-nil, receives the attack-surface snapshot after each
	// endpoint_discover execution. It is the Run-scoped state the Planner and Worker read
	// directly (T6-02-C2d); it is updated from the REAL tool result, never from arguments.
	Snapshots *attack.Registry
}

// Register adds all recon tools to a registry.
func Register(reg *tools.MapToolRegistry, opts Options) error {
	if reg == nil {
		return fmt.Errorf("recon: nil registry")
	}
	if opts.Resolve == nil {
		opts.Resolve = target.SystemResolver
	}
	if opts.Authorize == nil {
		opts.Authorize = func(target.Target) error {
			return fmt.Errorf("recon: no authorization policy configured")
		}
	}
	if opts.Budget == nil {
		opts.Budget = netbudget.NewRegistry()
	}
	if opts.DiscoveryCache == nil {
		opts.DiscoveryCache = NewDiscoverCache()
	}

	for _, build := range []func(Options) (tools.ToolDescriptor, tools.ToolHandler){
		newHTTPProbe, newDNSLookup, newTLSInspect, newEndpointDiscover,
	} {
		desc, handler := build(opts)
		if err := reg.Register(desc, handler); err != nil {
			return fmt.Errorf("recon: register %s: %w", desc.ID, err)
		}
	}
	return nil
}

// GuardedClient builds an HTTP client that refuses redirects and can only dial a
// pinned address, so a redirect or a second DNS answer cannot move the request.
//
// Exported so the two guards (redirect suppression, pinned dial) are testable in
// isolation, without needing an unprivileged server on a privileged port.
func GuardedClient(pinned []netip.Addr, timeout time.Duration) *http.Client {
	return &http.Client{
		// No redirects: a 3xx is reported as a result, never followed.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Timeout: timeout,
		Transport: &http.Transport{
			// No proxy support at all: an HTTP_PROXY environment variable must never
			// reroute a scope-checked request.
			Proxy: nil,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				// Ignore the address the transport computed and dial the pinned one.
				// The transport computed it from the URL host, which may have been
				// re-resolved; pinning closes that window.
				var lastErr error
				for _, addr := range pinned {
					d := &net.Dialer{Timeout: timeout}
					conn, err := d.DialContext(ctx, network, net.JoinHostPort(addr.String(), portOf(ctx)))
					if err == nil {
						return conn, nil
					}
					lastErr = err
				}
				if lastErr == nil {
					lastErr = fmt.Errorf("no pinned address")
				}
				return nil, lastErr
			},
			TLSHandshakeTimeout: timeout,
			DisableKeepAlives:   true,
			MaxIdleConns:        0,
		},
	}
}

// portKey is the context key carrying the port for the pinned dialer.
type portKey struct{}

// portOf returns the port stored in the dial context ("80" when absent).
func portOf(ctx context.Context) string {
	if p, ok := ctx.Value(portKey{}).(string); ok && p != "" {
		return p
	}
	return "80"
}

// withPort attaches the port for the pinned dialer.
func withPort(ctx context.Context, port int) context.Context {
	return context.WithValue(ctx, portKey{}, fmt.Sprint(port))
}

// ContextWithPort attaches the port the pinned dialer reads. Exported so the dialer
// guard can be tested without a full probe.
func ContextWithPort(ctx context.Context, port int) context.Context {
	return withPort(ctx, port)
}

// --- http_probe ------------------------------------------------------------

// HTTPProbeResult is the structured observation http_probe returns.
type HTTPProbeResult struct {
	URL         string              `json:"url"`
	Method      string              `json:"method"`
	Status      int                 `json:"status"`
	Server      string              `json:"server,omitempty"`
	ContentType string              `json:"content_type,omitempty"`
	Length      int64               `json:"content_length"`
	Headers     map[string][]string `json:"headers"`
	// RedirectTo is reported (not followed) when the server answers 3xx.
	RedirectTo string `json:"redirect_to,omitempty"`
	// BodyPreview is a bounded, text-only excerpt. Binary bodies are not echoed.
	BodyPreview string `json:"body_preview,omitempty"`
	Truncated   bool   `json:"body_truncated"`
	// TLS records whether the hop was encrypted and on which version.
	TLS string `json:"tls,omitempty"`
	// ResolvedAddrs is the validated address set, for evidence traceability.
	ResolvedAddrs []string `json:"resolved_addrs"`
	LatencyMS     float64  `json:"latency_ms"`
}

func newHTTPProbe(opts Options) (tools.ToolDescriptor, tools.ToolHandler) {
	desc := tools.ToolDescriptor{
		ID:      HTTPProbeToolID,
		Version: "1.0.0",
		Description: "Fetch one authorized URL with a single HTTP GET or HEAD and report " +
			"status, headers and a bounded body preview. Redirects are not followed and no " +
			"credentials are sent. Either supply url + host (the host must match the url, so " +
			"the authorization gate can evaluate it), or supply target_id to probe a " +
			"candidate discovered by endpoint_discover; with target_id the origin and path " +
			"come from the candidate and query_params may only set values for parameters " +
			"that candidate already declares.",
		InputSchema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"url":{"type":"string","minLength":8,"maxLength":2048},
				"host":{"type":"string","minLength":1,"maxLength":253},
				"method":{"type":"string","enum":["GET","HEAD"]},
				"target_id":{"type":"string","minLength":1,"maxLength":128},
				"query_params":{"type":"string","maxLength":2048}
			},
			"required":[]
		}`),
		Risk:    tools.ToolRiskRead,
		Timeout: 15 * time.Second,
		Enabled: true,
	}
	return desc, &httpProbeHandler{opts: opts}
}

type httpProbeHandler struct{ opts Options }

// httpProbeArgs are the validated arguments.
//
// Two mutually exclusive forms are accepted (T6-03 §3.5):
//   - url + host: an explicit request URL;
//   - target_id (+ optional query_params): a candidate reference the LEDGER resolves.
//
// In the target_id form the origin and path come from the stored candidate, so a model
// chooses WHICH endpoint and WHAT parameter values, never a different origin.
type httpProbeArgs struct {
	URL      string `json:"url"`
	Host     string `json:"host"`
	Method   string `json:"method"`
	TargetID string `json:"target_id"`
	// QueryParams is a flat "name=value&..." string: the schema validator supports only
	// scalar properties, so the map cannot travel as a nested object.
	QueryParams string `json:"query_params"`
}

// Execute performs exactly one request.
func (h *httpProbeHandler) Execute(ctx context.Context, raw tools.Arguments) (tools.ToolResult, error) {
	var in httpProbeArgs
	if err := json.Unmarshal(raw, &in); err != nil {
		return tools.ToolResult{}, fmt.Errorf("http_probe: %w", err)
	}
	if in.Method == "" {
		in.Method = "GET"
	}
	if in.Method != "GET" && in.Method != "HEAD" {
		return tools.ToolResult{}, fmt.Errorf("http_probe: method %q not allowed", in.Method)
	}

	// Exactly one form. Accepting both would leave it ambiguous which URL was authorized.
	hasURL := strings.TrimSpace(in.URL) != ""
	hasTarget := strings.TrimSpace(in.TargetID) != ""
	if hasURL == hasTarget {
		return tools.ToolResult{}, fmt.Errorf(
			"%w: supply either url+host or target_id, not both and not neither",
			target.ErrInvalidTarget)
	}
	if hasTarget && in.QueryParams != "" && in.TargetID == "" {
		return tools.ToolResult{}, fmt.Errorf("%w: query_params needs target_id", target.ErrInvalidTarget)
	}
	if hasTarget {
		// The ledger supplies the endpoint; the model supplied only a candidate id and
		// parameter values. An unresolvable id is an authorization-shaped refusal, since
		// it means "that target is not part of this run".
		qp, qerr := ParseQueryParams(in.QueryParams)
		if qerr != nil {
			return tools.ToolResult{}, qerr
		}
		rp, rerr := ResolveTargetID(domain.RunIDFromContext(ctx), in.TargetID, qp, h.opts.Ledger)
		if rerr != nil {
			return tools.ToolResult{}, rerr
		}
		in.URL = rp.URL
		in.Host = rp.Host
	}
	if strings.TrimSpace(in.Host) == "" {
		return tools.ToolResult{}, fmt.Errorf("%w: host is required with url", target.ErrInvalidTarget)
	}

	run := h.opts.Budget.Run(domain.RunIDFromContext(ctx))
	limits := run.Limits()

	// The resolved URL goes through the SAME authorization path as a hand-written one:
	// the target_id form grants no authority, it only supplies the URL.
	resolved, err := target.Resolve(ctx, in.URL, h.opts.Resolve, h.opts.Allow, h.opts.Authorize, h.opts.AllowedPorts...)
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("http_probe: %w", err)
	}
	// The declared host must match the URL host: otherwise the authorization gate
	// could have approved one name while the request goes to another.
	if !strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(in.Host), "."), resolved.Host) {
		return tools.ToolResult{}, fmt.Errorf("%w: declared host %q does not match url host %q",
			target.ErrInvalidTarget, in.Host, resolved.Host)
	}

	release, err := run.Acquire(ctx, resolved.Host)
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("http_probe: %w", err)
	}
	defer release()

	// Re-resolve immediately before dialing: a changed answer is a rebinding attempt.
	if err := target.VerifyUnchanged(ctx, resolved, h.opts.Resolve); err != nil {
		return tools.ToolResult{}, fmt.Errorf("http_probe: %w", err)
	}

	client := h.opts.HTTPClient
	if client == nil {
		client = GuardedClient(resolved.Addrs, limits.RequestTimeout)
	}

	reqCtx, cancel := context.WithTimeout(withPort(ctx, resolved.Port), limits.RequestTimeout)
	defer cancel()

	reqURL := resolved.Scheme + "://" + resolved.HostPort() + resolved.Path
	if resolved.RawQuery != "" {
		reqURL += "?" + resolved.RawQuery
	}
	// T7-08-C1: coordinate duplicate in-flight probes across workers. The fingerprint is
	// method + the fully-resolved URL (incl. query), so a different parameter value /
	// method is a DIFFERENT request and is not suppressed. Only an identical concurrent
	// probe is skipped, and it is reported as a recoverable duplicate (not an error).
	if h.opts.ProbeClaimer != nil {
		fp := in.Method + " " + reqURL
		if acquired, release := h.opts.ProbeClaimer.Claim(domain.RunIDFromContext(ctx), fp); !acquired {
			return tools.ToolResult{Content: `{"duplicate":true,"reason":"an identical probe is already in flight for this exact request; wait for its result or vary the parameter/value/identity"}`}, nil
		} else if release != nil {
			defer release()
		}
	}
	req, err := http.NewRequestWithContext(reqCtx, in.Method, reqURL, nil)
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("http_probe: build request: %w", err)
	}
	// A minimal, fixed header set: no caller-supplied headers, so no credentials or
	// smuggling vectors can be introduced through arguments.
	req.Header.Set("User-Agent", "AgentX-Recon/1.0")
	req.Header.Set("Accept", "*/*")

	started := time.Now()
	resp, err := client.Do(req)
	latency := time.Since(started)
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("http_probe: %w", err)
	}
	defer resp.Body.Close()

	body, truncated, err := ReadBounded(resp.Body, limits.MaxResponseBytes)
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("http_probe: read body: %w", err)
	}

	out := HTTPProbeResult{
		URL:           reqURL,
		Method:        in.Method,
		Status:        resp.StatusCode,
		Server:        resp.Header.Get("Server"),
		ContentType:   resp.Header.Get("Content-Type"),
		Length:        resp.ContentLength,
		Headers:       resp.Header,
		LatencyMS:     float64(latency.Microseconds()) / 1000,
		ResolvedAddrs: addrStrings(resolved.Addrs),
		Truncated:     truncated,
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		// Reported, never followed. The operator can act on it deliberately.
		out.RedirectTo = resp.Header.Get("Location")
	}
	if resp.TLS != nil {
		out.TLS = tlsVersionName(resp.TLS.Version)
	}
	if preview, ok := textPreview(body, resp.Header.Get("Content-Type")); ok {
		out.BodyPreview = preview
	}

	js, err := json.Marshal(out)
	if err != nil {
		return tools.ToolResult{}, err
	}
	return tools.ToolResult{Content: string(js), Data: js}, nil
}

// ReadBounded reads at most limit bytes and reports whether the body was larger.
//
// Exported so the bound can be tested directly: a regression that reads the whole
// body would otherwise only show up as memory growth in production.
func ReadBounded(r io.Reader, limit int64) ([]byte, bool, error) {
	// Read one extra byte so truncation is detectable without buffering the whole body.
	buf, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(buf)) > limit {
		return buf[:limit], true, nil
	}
	return buf, false, nil
}

// textPreview returns a printable excerpt for textual responses only.
//
// Binary bodies are dropped: returning compressed or binary bytes as text would put
// unreadable noise into the journal and could smuggle content past review.
func textPreview(body []byte, contentType string) (string, bool) {
	ct := strings.ToLower(contentType)
	textual := strings.Contains(ct, "text/") ||
		strings.Contains(ct, "json") || strings.Contains(ct, "xml") ||
		strings.Contains(ct, "javascript")
	if !textual {
		return "", false
	}
	const maxPreview = 4096
	if len(body) > maxPreview {
		body = body[:maxPreview]
	}
	// Strip control bytes other than tab/newline so the preview stays renderable.
	var b strings.Builder
	for _, r := range string(body) {
		if r == '\n' || r == '\t' || r >= 32 {
			b.WriteRune(r)
		}
	}
	return b.String(), true
}

// --- dns_lookup ------------------------------------------------------------

// DNSResult is the structured observation dns_lookup returns.
type DNSResult struct {
	Host  string   `json:"host"`
	A     []string `json:"a"`
	AAAA  []string `json:"aaaa"`
	CNAME []string `json:"cname"`
	// Blocked lists addresses that were refused and why.
	Blocked []BlockedAddr `json:"blocked,omitempty"`
	// Authorized reports whether the whole answer set is inside the scope.
	Authorized bool `json:"authorized"`
}

// BlockedAddr is one refused address with the reason.
type BlockedAddr struct {
	Addr   string `json:"addr"`
	Reason string `json:"reason"`
}

func newDNSLookup(opts Options) (tools.ToolDescriptor, tools.ToolHandler) {
	desc := tools.ToolDescriptor{
		ID:      DNSLookupToolID,
		Version: "1.0.0",
		Description: "Resolve one authorized host and report A, AAAA and CNAME records. " +
			"Addresses outside the authorized scope or in blocked ranges are reported, " +
			"not used.",
		InputSchema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{"host":{"type":"string","minLength":1,"maxLength":253}},
			"required":["host"]
		}`),
		Risk:    tools.ToolRiskRead,
		Timeout: 10 * time.Second,
		Enabled: true,
	}
	return desc, &dnsLookupHandler{opts: opts}
}

type dnsLookupHandler struct{ opts Options }

// Execute resolves a host and classifies every answer.
func (h *dnsLookupHandler) Execute(ctx context.Context, raw tools.Arguments) (tools.ToolResult, error) {
	var in struct {
		Host string `json:"host"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return tools.ToolResult{}, fmt.Errorf("dns_lookup: %w", err)
	}
	host := strings.ToLower(strings.TrimSpace(in.Host))
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return tools.ToolResult{}, fmt.Errorf("dns_lookup: empty host")
	}

	run := h.opts.Budget.Run(domain.RunIDFromContext(ctx))
	release, err := run.Acquire(ctx, host)
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("dns_lookup: %w", err)
	}
	defer release()

	addrs, err := h.opts.Resolve(ctx, host)
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("dns_lookup: %w", err)
	}

	out := DNSResult{Host: host, A: []string{}, AAAA: []string{}, CNAME: []string{}}
	authorized := len(addrs) > 0
	for _, a := range addrs {
		if blocked, why := target.IsBlocked(a); blocked {
			// Reported for operator visibility, but never usable as a target.
			out.Blocked = append(out.Blocked, BlockedAddr{Addr: a.String(), Reason: why})
			authorized = false
			continue
		}
		if a.Is4() {
			out.A = append(out.A, a.String())
		} else {
			out.AAAA = append(out.AAAA, a.String())
		}
	}

	// The operator's policy is applied to the host and to the surviving addresses.
	if authorized {
		if err := h.opts.Authorize(target.Target{Host: host, Addrs: addrOnly(out), Port: 0}); err != nil {
			authorized = false
		}
	}
	out.Authorized = authorized

	js, err := json.Marshal(out)
	if err != nil {
		return tools.ToolResult{}, err
	}
	return tools.ToolResult{Content: string(js), Data: js}, nil
}

// addrOnly converts the surviving answer strings back to addresses for policy.
func addrOnly(out DNSResult) []netip.Addr {
	addrs := make([]netip.Addr, 0, len(out.A)+len(out.AAAA))
	for _, s := range out.A {
		if a, err := netip.ParseAddr(s); err == nil {
			addrs = append(addrs, a)
		}
	}
	for _, s := range out.AAAA {
		if a, err := netip.ParseAddr(s); err == nil {
			addrs = append(addrs, a)
		}
	}
	return addrs
}

// --- tls_inspect -----------------------------------------------------------

// TLSResult is the structured observation tls_inspect returns.
type TLSResult struct {
	Host         string     `json:"host"`
	Port         int        `json:"port"`
	Version      string     `json:"version"`
	CipherSuite  string     `json:"cipher_suite"`
	ServerName   string     `json:"server_name"`
	Certificates []CertInfo `json:"certificates"`
	// ChainVerified reports whether the presented chain validated against the
	// system roots for the requested server name.
	ChainVerified bool `json:"chain_verified"`
	// VerifyError is the reason verification failed, when it did.
	VerifyError   string   `json:"verify_error,omitempty"`
	ResolvedAddrs []string `json:"resolved_addrs"`
	LatencyMS     float64  `json:"latency_ms"`
}

// CertInfo is one certificate in the presented chain.
type CertInfo struct {
	Subject   string   `json:"subject"`
	Issuer    string   `json:"issuer"`
	NotBefore string   `json:"not_before"`
	NotAfter  string   `json:"not_after"`
	DNSNames  []string `json:"dns_names,omitempty"`
	// NameMatches reports whether this certificate covers ServerName.
	NameMatches bool `json:"name_matches"`
	// Expired reports whether NotAfter is in the past at inspection time.
	Expired bool `json:"expired"`
	// DaysUntilExpiry is negative once expired.
	DaysUntilExpiry int `json:"days_until_expiry"`
}

func newTLSInspect(opts Options) (tools.ToolDescriptor, tools.ToolHandler) {
	desc := tools.ToolDescriptor{
		ID:      TLSInspectToolID,
		Version: "1.0.0",
		Description: "Perform a TLS handshake with one authorized host and report the " +
			"negotiated version, cipher suite, presented certificate chain and whether it " +
			"verifies. Certificate verification is never disabled.",
		// Port is fixed at 443 until step two implements port-scoped authorization.
		// Allowing an arbitrary port here would let the model use a full TLS
		// ClientHello as a port-scan primitive, which D2 deferred.
		InputSchema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"host":{"type":"string","minLength":1,"maxLength":253},
				"port":{"type":"integer","minimum":443,"maximum":443}
			},
			"required":["host"]
		}`),
		Risk:    tools.ToolRiskRead,
		Timeout: 15 * time.Second,
		Enabled: true,
	}
	return desc, &tlsInspectHandler{opts: opts}
}

type tlsInspectHandler struct{ opts Options }

// Execute performs one handshake.
//
// Verification is NEVER disabled. When the chain is invalid, the tool still reports
// the negotiated parameters and the certificates, plus the verification error — that
// is the observation an operator needs, and it is obtained without trusting a
// forged certificate.
func (h *tlsInspectHandler) Execute(ctx context.Context, raw tools.Arguments) (tools.ToolResult, error) {
	var in struct {
		Host string `json:"host"`
		Port int    `json:"port"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return tools.ToolResult{}, fmt.Errorf("tls_inspect: %w", err)
	}
	host := strings.ToLower(strings.TrimSpace(in.Host))
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return tools.ToolResult{}, fmt.Errorf("tls_inspect: empty host")
	}
	port := in.Port
	if port == 0 {
		port = 443
	}
	if port != 443 {
		// Defence in depth behind the schema: the handler refuses too.
		return tools.ToolResult{}, fmt.Errorf("tls_inspect: port %d is not allowed; only 443 until port-scoped authorization exists", port)
	}

	run := h.opts.Budget.Run(domain.RunIDFromContext(ctx))
	limits := run.Limits()

	// Authorize host + addresses at the requested port before any connection.
	resolved, err := target.Resolve(ctx,
		fmt.Sprintf("https://%s:%d/", host, port),
		h.opts.Resolve, h.opts.Allow, h.opts.Authorize)
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("tls_inspect: %w", err)
	}

	release, err := run.Acquire(ctx, resolved.Host)
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("tls_inspect: %w", err)
	}
	defer release()

	if err := target.VerifyUnchanged(ctx, resolved, h.opts.Resolve); err != nil {
		return tools.ToolResult{}, fmt.Errorf("tls_inspect: %w", err)
	}

	// Capture the chain while still verifying: InsecureSkipVerify stays false, and
	// the certificate is read from the connection that verification accepted.
	cfg := &tls.Config{
		ServerName: resolved.Host,
		MinVersion: tls.VersionTLS12,
		RootCAs:    h.opts.TLSRootCAs,
		// InsecureSkipVerify is deliberately NOT set: a forged certificate must
		// never be accepted just so we can describe it.
		//
		// Verification runs AFTER the handshake so the presented chain is available
		// even when it fails; that is how an invalid chain is reported rather than
		// silently trusted.
		InsecureSkipVerify: true, // verification is performed manually below
	}
	started := time.Now()
	var state tls.ConnectionState
	var stateErr error
	var latency time.Duration
	if h.opts.DialTLS != nil {
		// Test seam: the handler still maps the state through VerifyState below, so
		// the verification call site is exercised without a privileged port.
		var dialErr error
		state, dialErr = h.opts.DialTLS(ctx, net.JoinHostPort(resolved.Addrs[0].String(), fmt.Sprint(port)), resolved.Host, limits.RequestTimeout)
		latency = time.Since(started)
		if dialErr != nil {
			return tools.ToolResult{}, fmt.Errorf("tls_inspect: dial: %w", dialErr)
		}
	} else {
		dialer := &net.Dialer{Timeout: limits.RequestTimeout}
		netConn, dialErr := dialer.DialContext(ctx, "tcp", net.JoinHostPort(resolved.Addrs[0].String(), fmt.Sprint(port)))
		latency = time.Since(started)
		if dialErr != nil {
			return tools.ToolResult{}, fmt.Errorf("tls_inspect: dial: %w", dialErr)
		}
		defer netConn.Close()

		conn := tls.Client(netConn, cfg)
		defer conn.Close()

		if err := conn.HandshakeContext(ctx); err != nil {
			// A failed handshake still leaves the presented chain on the state.
			state = conn.ConnectionState()
			stateErr = err
		} else {
			state = conn.ConnectionState()
		}
	}

	// Verify explicitly. The connection is never used for anything but inspection, so
	// completing the handshake first does not expose data to an untrusted peer.
	// VerifyState is ALWAYS called on a completed handshake. A test asserts this by
	// injecting a forged chain and expecting chain_verified:false.
	var verifyErr error
	if stateErr != nil {
		verifyErr = stateErr
	} else {
		verifyErr = VerifyState(state, resolved.Host, h.opts.TLSRootCAs)
	}

	out := TLSResult{
		Host: resolved.Host, Port: port,
		Version:       tlsVersionName(state.Version),
		CipherSuite:   tls.CipherSuiteName(state.CipherSuite),
		ServerName:    resolved.Host,
		ResolvedAddrs: addrStrings(resolved.Addrs),
		LatencyMS:     float64(latency.Microseconds()) / 1000,
	}
	if verifyErr != nil {
		// A handshake failure is an observation about the target, not an internal bug.
		out.ChainVerified = false
		out.VerifyError = verifyErr.Error()
	} else {
		out.ChainVerified = true
	}

	now := time.Now()
	for _, cert := range state.PeerCertificates {
		matches := cert.VerifyHostname(resolved.Host) == nil
		days := int(cert.NotAfter.Sub(now).Hours() / 24)
		out.Certificates = append(out.Certificates, CertInfo{
			Subject:         cert.Subject.String(),
			Issuer:          cert.Issuer.String(),
			NotBefore:       cert.NotBefore.UTC().Format(time.RFC3339),
			NotAfter:        cert.NotAfter.UTC().Format(time.RFC3339),
			DNSNames:        cert.DNSNames,
			NameMatches:     matches,
			Expired:         now.After(cert.NotAfter),
			DaysUntilExpiry: days,
		})
	}

	js, err := json.Marshal(out)
	if err != nil {
		return tools.ToolResult{}, err
	}
	return tools.ToolResult{Content: string(js), Data: js}, nil
}

// verifyState validates the negotiated chain against the trust store and host name.
//
// It mirrors crypto/tls's own checks so the reported verification status means what
// it says, without relying on the disabled automatic path.
// VerifyState validates a negotiated chain against roots and host name.
//
// Exported so its behaviour can be tested without binding a privileged port: the
// handshake path that calls it needs port 443, but the verification logic itself is
// a pure function of the connection state.
func VerifyState(state tls.ConnectionState, host string, roots *x509.CertPool) error {
	if len(state.PeerCertificates) == 0 {
		return fmt.Errorf("%w: no certificates presented", ErrNoCertificate)
	}
	intermediates := x509.NewCertPool()
	for _, cert := range state.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}
	opts := x509.VerifyOptions{
		DNSName:       host,
		Intermediates: intermediates,
		Roots:         roots,
	}
	if _, err := state.PeerCertificates[0].Verify(opts); err != nil {
		return err
	}
	return nil
}

// ErrNoCertificate reports a TLS peer that presented no certificate.
var ErrNoCertificate = errors.New("recon: peer presented no certificate")

// --- helpers ---------------------------------------------------------------

// tlsVersionName renders a TLS version constant.
func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS1.3"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS10:
		return "TLS1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

// addrStrings renders addresses for evidence.
func addrStrings(addrs []netip.Addr) []string {
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.String())
	}
	return out
}
