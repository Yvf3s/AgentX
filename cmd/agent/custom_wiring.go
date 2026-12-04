package main

// Custom-tool wiring (T7-01-G): a scope-safe HTTP fetcher for kind=http custom
// tools, and the loader that reads custom_tools rows and registers the approved
// ones into the tool registry.
//
// The HTTP fetcher reuses the SAME SSRF-safe resolution and guarded client the recon
// tools use (target.Resolve + recon.GuardedClient), so a custom HTTP tool cannot
// reach a blocked range, cloud metadata, or a re-resolved (rebinding) address.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/Yvf3s/agentx/internal/config"
	scopepkg "github.com/Yvf3s/agentx/internal/policy/scope"
	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/tools"
	"github.com/Yvf3s/agentx/internal/tools/custom"
	"github.com/Yvf3s/agentx/internal/tools/recon"
	reconTarget "github.com/Yvf3s/agentx/internal/tools/recon/target"
)

// scopeHTTPFetcher performs one scope-checked HTTP request for a custom tool.
type scopeHTTPFetcher struct {
	resolve   reconTarget.ResolveFunc
	allow     reconTarget.MetadataPolicy
	authorize reconTarget.Policy
	ports     []int
	allPorts  bool
}

// FetchCustom implements custom.HTTPFetcher.
func (f *scopeHTTPFetcher) FetchCustom(ctx context.Context, method, rawURL, headers, query, body string, timeout time.Duration) (string, error) {
	if method == "" {
		method = "GET"
	}
	resolved, err := reconTarget.Resolve(ctx, rawURL, f.resolve, f.allow, f.authorize, f.ports...)
	if err != nil {
		return "", fmt.Errorf("custom http: %w", err)
	}
	reqURL := resolved.Scheme + "://" + resolved.HostPort() + resolved.Path
	q := resolved.RawQuery
	if query != "" {
		if q != "" {
			q += "&"
		}
		q += query
	}
	if q != "" {
		reqURL += "?" + q
	}
	var bodyReader io.Reader
	if body != "" {
		bodyReader = stringReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, reqURL, bodyReader)
	if err != nil {
		return "", fmt.Errorf("custom http: build request: %w", err)
	}
	if headers != "" && headers != "null" {
		var hdrs map[string]string
		if err := json.Unmarshal([]byte(headers), &hdrs); err == nil {
			for k, v := range hdrs {
				req.Header.Set(k, v)
			}
		}
	}
	client := recon.GuardedClient(resolved.Addrs, timeout)
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("custom http: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	return fmt.Sprintf("status=%d\n%s", resp.StatusCode, string(data)), nil
}

// stringReader avoids importing strings just for one reader.
type sreader struct {
	s string
	i int
}

func (r *sreader) Read(p []byte) (int, error) {
	if r.i >= len(r.s) {
		return 0, io.EOF
	}
	n := copy(p, r.s[r.i:])
	r.i += n
	return n, nil
}

func stringReader(s string) io.Reader { return &sreader{s: s} }

// loadAndRegisterCustomTools reads custom_tools rows and registers the buildable
// ones. Unapproved MCP tools are skipped by custom.Build (never injected).
func loadAndRegisterCustomTools(ctx context.Context, reg *tools.MapToolRegistry, s *store.Store, fetcher *scopeHTTPFetcher, stderr io.Writer) {
	if s == nil {
		return
	}
	if stderr == nil {
		stderr = io.Discard
	}
	rows, err := s.Pool().Query(ctx, `select name, kind, config::text, approved from custom_tools order by name`)
	if err != nil {
		fmt.Fprintf(stderr, "custom tools: load: %v\n", err)
		return
	}
	defer rows.Close()
	opts := custom.Options{HTTP: fetcher}
	for rows.Next() {
		var name, kind, config string
		var approved bool
		if err := rows.Scan(&name, &kind, &config, &approved); err != nil {
			continue
		}
		desc, handler, ok := custom.Build(custom.Def{
			Name: name, Kind: custom.Kind(kind), Config: json.RawMessage(config), Approved: approved,
		}, opts)
		if !ok {
			continue // unapproved MCP / unknown kind / missing backend: never injected
		}
		if err := reg.Register(desc, handler); err != nil {
			fmt.Fprintf(stderr, "custom tools: register %s: %v\n", name, err)
		}
	}
}

// reconPortsForScope returns the authorized ports for a scope: the origin's port
// when a run-scoped origin is present, else the deployment port allowance.
func reconPortsForScope(sc scopepkg.Scope, cfg config.Config) []int {
	if origins := sc.Origins(); len(origins) > 0 {
		ports := make([]int, 0, len(origins))
		for _, o := range origins {
			ports = append(ports, o.Port)
		}
		return ports
	}
	ports, _ := cfgReconPorts(cfg)
	return ports
}
