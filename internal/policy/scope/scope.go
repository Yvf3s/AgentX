// Package policy implements authorization for tool execution.
//
// Separation of concerns:
//   - Scope is a value object holding the operator-approved targets. It is
//     constructed once from configuration and is immutable afterwards.
//   - Guard maps (tool, risk, declared permissions, targets) to a Decision.
//   - Interceptor is the seam the Gateway calls; it composes Scope + Guard.
//
// The model never influences any of this. Model output can only request a tool
// call; the decision is made here, in Go, from server-held state.
package policy

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
)

// Scope is the immutable authorization boundary for one process.
//
// A zero Scope authorizes nothing: the default is deny.
type Scope struct {
	targets []string
	byHost  map[string]struct{}
	nets    []netip.Prefix
	// ports are explicit "host:port" entries (ADR-0009 D1). They authorize exactly one
	// port pair and are deliberately separate from byHost: a bare host authorizes the
	// scheme defaults only, a host:port entry authorizes only its port.
	ports []HostPort
	// origins are exact (scheme, host, port) triples. A Run created from an operator
	// Target authorizes exactly one origin; path and query are NOT part of the boundary
	// (they are entry information, not the app's authorization edge).
	origins []Origin
}

// Origin is one authorized web origin: scheme + host + port. It is the V1.0 Run scope.
//
// Path and query are deliberately absent: an operator authorizing
// http://h:8080/ authorizes the whole app on that origin, not one path.
type Origin struct {
	Scheme string
	Host   string
	Port   int
}

// HostPort is one explicit "host:port" scope entry (ADR-0009 D1).
type HostPort struct {
	Host string
	Port int
}

// splitHostPortEntry parses a "host:port" scope entry.
//
// It reports ok only when the entry has a port component, so a bare host (including a
// bare IPv6 literal, which has no port) keeps the bare-host semantics. A malformed port
// ("example.com:", "h:99999") is NOT treated as a host spelling: it is reported as ok
// with port 0 so NewScope rejects it instead of silently authorizing a hostname that
// happens to contain a colon.
func splitHostPortEntry(entry string) (host string, port int, ok bool) {
	e := strings.TrimSpace(entry)
	if e == "" {
		return "", 0, false
	}
	if strings.Contains(e, "/") {
		// CIDR or URL-ish; NewScope handles it elsewhere.
		return "", 0, false
	}
	rawHost, rawPort, err := net.SplitHostPort(e)
	if err != nil {
		// An unbracketed "a:b" with a non-numeric tail is not an IPv6 literal either, so
		// treat it as a host:port attempt and let validation reject it.
		if strings.Count(e, ":") == 1 {
			rawHost, rawPort, _ = strings.Cut(e, ":")
		} else {
			return "", 0, false
		}
	}
	n, perr := strconv.Atoi(strings.TrimSpace(rawPort))
	if perr != nil || n < 1 || n > 65535 {
		return "", 0, true // ok=true so NewScope records a problem
	}
	h := normalizeHost(strings.Trim(rawHost, "[]"))
	return h, n, true
}

// String renders the origin for display and comparison.
func (o Origin) String() string {
	return fmt.Sprintf("%s://%s:%d", o.Scheme, o.Host, o.Port)
}

// NewScope builds a Scope from raw target strings.
//
// Entries are normalized: lower-case, trimmed, no trailing dot, IP literals are
// canonicalized to themselves, CIDR entries become prefixes. Invalid entries
// are rejected rather than ignored, so an operator typo cannot silently reduce
// or widen the authorized set.
func NewScope(raw []string) (Scope, error) {
	s := Scope{byHost: make(map[string]struct{})}
	seen := make(map[string]struct{})

	var problems []string
	for _, entry := range raw {
		e := strings.TrimSpace(entry)
		if e == "" {
			continue
		}

		if strings.Contains(e, "/") {
			prefix, err := netip.ParsePrefix(e)
			if err != nil {
				problems = append(problems, fmt.Sprintf("%q is not a valid CIDR prefix", e))
				continue
			}
			key := "cidr:" + prefix.Masked().String()
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			s.nets = append(s.nets, prefix.Masked())
			continue
		}

		// ADR-0009 D1: a "host:port" entry authorizes exactly that port pair, NOT the
		// bare host. Accepting it as a bare host would silently authorize the whole host
		// (every scheme-default port), and — as happened in T8 — would also make an
		// operator's explicit "ip:port" narrowing fail ContainsOrigin entirely, so every
		// run against a correctly-narrowed target died with "invalid target scope".
		if host, port, ok := splitHostPortEntry(e); ok {
			if port < 1 || port > 65535 || host == "" {
				problems = append(problems, fmt.Sprintf("%q: host:port entry needs a valid host and a port in [1,65535]", e))
				continue
			}
			key := fmt.Sprintf("hp:%s:%d", host, port)
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			s.ports = append(s.ports, HostPort{Host: host, Port: port})
			continue
		}

		host := normalizeHost(e)
		if host == "" {
			problems = append(problems, fmt.Sprintf("%q normalizes to an empty host", e))
			continue
		}
		if strings.ContainsAny(host, "*?[]") {
			// Wildcards would make the boundary un-reviewable.
			problems = append(problems, fmt.Sprintf("%q: wildcard targets are not supported", e))
			continue
		}
		if strings.ContainsAny(host, "/\\ \t") {
			problems = append(problems, fmt.Sprintf("%q: invalid character in target", e))
			continue
		}
		if _, dup := seen[host]; dup {
			continue
		}
		seen[host] = struct{}{}
		s.byHost[host] = struct{}{}
	}

	if len(problems) > 0 {
		sort.Strings(problems)
		return Scope{}, fmt.Errorf("policy: invalid scope entries: %s", strings.Join(problems, "; "))
	}
	sort.Slice(s.nets, func(i, j int) bool { return s.nets[i].String() < s.nets[j].String() })

	return s, nil
}

// ParseOrigin derives an Origin from the operator's target URL.
//
// This is the ONE place a run's authorization is derived from user input. Rules:
//   - scheme must be http or https (nothing else is a web origin);
//   - a port typed in the URL is authorized as typed (that is the whole point: the
//     operator naming :18542 authorizes :18542, no env var needed);
//   - an omitted port uses the scheme default (80 / 443);
//   - userinfo (user:pass@) is refused — it is a credential channel;
//   - the host is normalized (lower-case, IP canonicalized, trailing dot dropped).
//
// Path and query are intentionally ignored: they are entry information, not the
// boundary. The returned Origin is what the run authorizes, exactly.
func ParseOrigin(raw string) (Origin, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Origin{}, fmt.Errorf("policy: target is empty")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return Origin{}, fmt.Errorf("policy: target is not a valid URL: %v", err)
	}
	switch u.Scheme {
	case "http", "https":
	case "":
		return Origin{}, fmt.Errorf("policy: target needs an explicit http:// or https:// scheme")
	default:
		return Origin{}, fmt.Errorf("policy: target scheme %q is not http or https", u.Scheme)
	}
	if u.User != nil {
		return Origin{}, fmt.Errorf("policy: credentials in the target URL are not allowed")
	}
	host := normalizeHost(u.Hostname())
	if host == "" {
		return Origin{}, fmt.Errorf("policy: target has no host")
	}
	port := 80
	if u.Scheme == "https" {
		port = 443
	}
	if p := u.Port(); p != "" {
		n, convErr := net.LookupPort("tcp", p)
		if convErr != nil {
			return Origin{}, fmt.Errorf("policy: target has an invalid port %q", p)
		}
		port = n
	}
	if port < 1 || port > 65535 {
		return Origin{}, fmt.Errorf("policy: target port out of range")
	}
	return Origin{Scheme: u.Scheme, Host: host, Port: port}, nil
}

// NewOriginScope builds a Scope that authorizes exactly one origin.
//
// This is the V1.0 Run scope: the operator names one target URL, the server derives its
// origin, and every agent in the run inherits it. The host is normalized the same way as
// NewScope so an IP literal is canonical and a trailing dot cannot create a second entry.
func NewOriginScope(o Origin) (Scope, error) {
	host := normalizeHost(o.Host)
	if host == "" {
		return Scope{}, fmt.Errorf("policy: origin has an empty host")
	}
	switch o.Scheme {
	case "http", "https":
	default:
		return Scope{}, fmt.Errorf("policy: origin scheme %q is not http or https", o.Scheme)
	}
	if o.Port < 1 || o.Port > 65535 {
		return Scope{}, fmt.Errorf("policy: origin port %d out of range", o.Port)
	}
	norm := Origin{Scheme: o.Scheme, Host: host, Port: o.Port}
	return Scope{
		targets: []string{norm.String()},
		byHost:  map[string]struct{}{host: {}},
		origins: []Origin{norm},
	}, nil
}

// Origins returns the authorized origins (empty for a host/CIDR-only scope).
func (s Scope) Origins() []Origin { return append([]Origin(nil), s.origins...) }

// ContainsOrigin reports whether scheme+host+port is authorized.
//
// When the scope has origins (a Run scope), matching is EXACT on all three: a different
// scheme, host or port is refused, and there is no CIDR or wildcard widening. When the
// scope has no origins (legacy host/CIDR config), this falls back to host containment,
// which preserves the pre-existing behaviour for deployment-level scopes.
//
// Deployment scopes may also contain explicit "host:port" entries (ADR-0009 D1); those
// are consulted before the bare-host fallback so that an operator who narrows to one
// port is honored rather than refused.
func (s Scope) ContainsOrigin(scheme, host string, port int) bool {
	if len(s.origins) == 0 {
		// Legacy scope: authorize by host only (scheme/port handled by the recon layer).
		return s.Contains(host)
	}
	h := normalizeHost(host)
	for _, o := range s.origins {
		if o.Scheme == scheme && o.Host == h && o.Port == port {
			return true
		}
	}
	return false
}

// DeploymentAllowsOrigin reports whether the DEPLOYMENT-level scope admits an origin.
//
// This is the tightening bound applied to a Run's own origin. It differs from
// ContainsOrigin when the scope was built by NewScope (bare hosts, CIDRs and explicit
// "host:port"): there, a bare host means "the scheme-default ports", a CIDR means "its
// members on the scheme-default ports", and an explicit "host:port" means exactly that
// pair. Without this, an operator writing "203.0.113.10:13723" produced a scope that
// refused that very target (the T8 pilot failure).
func (s Scope) DeploymentAllowsOrigin(scheme, host string, port int) bool {
	if s.Empty() {
		// Empty deployment scope tightens nothing; Run scope is the only boundary.
		return true
	}
	if len(s.origins) > 0 {
		return s.ContainsOrigin(scheme, host, port)
	}
	return s.ContainsHostPort(host, port)
}

// ContainsHostPort reports whether an explicit host+port pair is authorized.
//
// Semantics (ADR-0009 D1):
//   - an explicit "host:port" entry authorizes exactly that pair;
//   - a bare host entry authorizes the scheme-default ports only (80 and 443);
//   - a CIDR entry authorizes its members on the scheme-default ports only;
//   - anything else is refused.
//
// It never widens a host to every port: authorizing "a host" must not become a port
// scanner.
func (s Scope) ContainsHostPort(host string, port int) bool {
	h := normalizeHost(host)
	if h == "" {
		return false
	}
	for _, hp := range s.ports {
		if hp.Host == h && hp.Port == port {
			return true
		}
	}
	if _, ok := s.byHost[h]; ok && (port == 80 || port == 443) {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil && (port == 80 || port == 443) {
		for _, p := range s.nets {
			if p.Contains(addr) {
				return true
			}
		}
	}
	return false
}

// Empty reports whether the scope authorizes nothing.
func (s Scope) Empty() bool {
	return len(s.byHost) == 0 && len(s.nets) == 0 && len(s.ports) == 0
}

// Targets returns the normalized entries, sorted, for display.
func (s Scope) Targets() []string {
	out := make([]string, 0, len(s.byHost)+len(s.nets)+len(s.ports))
	for h := range s.byHost {
		out = append(out, h)
	}
	for _, hp := range s.ports {
		out = append(out, net.JoinHostPort(hp.Host, strconv.Itoa(hp.Port)))
	}
	for _, n := range s.nets {
		out = append(out, n.String())
	}
	sort.Strings(out)
	return out
}

// Contains reports whether target is inside the authorized set.
//
// Matching semantics:
//   - A host is authorized by an exact normalized host match.
//   - An IP literal is authorized by an exact host match or by any prefix that
//     contains it.
//   - A bare IP entry authorizes only that address, never a whole subnet. An
//     operator who wants a subnet must say so with CIDR notation.
//
// No substring or suffix matching is performed: "evil.example.com" must not be
// authorized by "example.com".
func (s Scope) Contains(target string) bool {
	t := strings.TrimSpace(target)
	if t == "" {
		return false
	}

	host := normalizeHost(t)
	if host == "" {
		return false
	}
	if _, ok := s.byHost[host]; ok {
		return true
	}

	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if addr.IsLoopback() {
			// Loopback is spelled several ways (127.0.0.1, ::1, localhost).
			// Authorizing one spelling authorizes the address form only.
			if _, ok := s.byHost[addr.String()]; ok {
				return true
			}
		}
		for _, p := range s.nets {
			if p.Contains(addr) {
				return true
			}
		}
		return false
	}

	return false
}

// NormalizeTarget is the exported form of target normalization so callers can
// log exactly what will be evaluated.
func NormalizeTarget(t string) string { return normalizeHost(t) }

func normalizeHost(t string) string {
	h := strings.ToLower(strings.TrimSpace(t))
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return ""
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Unmap().String()
	}
	return h
}

// WithAsset returns a COPY of the scope that additionally authorizes one asset.
//
// It is how add_task_scope widens the live boundary at runtime: the run's scope is a
// value, and the Guard swaps in the widened copy via SetScope. The receiver is never
// mutated, so a concurrent reader holding the old value keeps a consistent view.
//
// kind is the asset-scope kind ('ip', 'cidr', 'domain', 'url'); value is already
// canonicalized by the caller. port narrows ip/domain entries when > 0.
func (s Scope) WithAsset(kind, value string, port int) (Scope, error) {
	out := Scope{
		targets: append([]string(nil), s.targets...),
		byHost:  make(map[string]struct{}, len(s.byHost)+1),
		nets:    append([]netip.Prefix(nil), s.nets...),
		ports:   append([]HostPort(nil), s.ports...),
		origins: append([]Origin(nil), s.origins...),
	}
	for h := range s.byHost {
		out.byHost[h] = struct{}{}
	}

	switch kind {
	case "ip":
		addr, err := netip.ParseAddr(value)
		if err != nil {
			return Scope{}, fmt.Errorf("policy: %q is not an IP: %w", value, err)
		}
		host := addr.Unmap().String()
		if port > 0 {
			out.ports = append(out.ports, HostPort{Host: host, Port: port})
		} else {
			out.byHost[host] = struct{}{}
		}
	case "cidr":
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			return Scope{}, fmt.Errorf("policy: %q is not a CIDR: %w", value, err)
		}
		out.nets = append(out.nets, prefix.Masked())
	case "domain":
		host := normalizeHost(value)
		if host == "" {
			return Scope{}, fmt.Errorf("policy: %q normalizes to an empty host", value)
		}
		if port > 0 {
			out.ports = append(out.ports, HostPort{Host: host, Port: port})
		} else {
			out.byHost[host] = struct{}{}
		}
	case "url":
		o, err := ParseOrigin(value)
		if err != nil {
			return Scope{}, err
		}
		out.origins = append(out.origins, o)
	default:
		return Scope{}, fmt.Errorf("policy: unknown asset kind %q", kind)
	}
	return out, nil
}
