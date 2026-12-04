// Package target resolves and validates network destinations for recon tools.
//
// Two separate questions, answered separately:
//
//  1. AUTHORIZATION — is this target inside the operator's TrustedScope?
//     Answered by policy.Scope, never by this package.
//  2. SAFETY — even when authorized, should this address be contacted?
//     Loopback, private, link-local, multicast and cloud metadata ranges are
//     refused by default. An operator who wants them must authorize them explicitly
//     in scope AND the address must be in the allowed set.
//
// The split matters: authorization is a policy decision the operator owns, and
// safety is a hard floor this package enforces regardless of what the operator typed.
package target

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strings"
)

// Errors returned by this package.
var (
	// ErrInvalidTarget reports a malformed or unsupported target.
	ErrInvalidTarget = errors.New("target: invalid target")
	// ErrNotAuthorized reports that the operator's policy (or the address safety floor)
	// refused this target. It is typed so a caller can tell an authorization refusal from
	// a transport failure or a database outage.
	ErrNotAuthorized = errors.New("target: not authorized")
	// ErrBlockedAddress reports an address in a forbidden range.
	ErrBlockedAddress = errors.New("target: blocked address")
	// ErrSchemeNotAllowed reports a non-HTTP(S) scheme.
	ErrSchemeNotAllowed = errors.New("target: scheme not allowed")
	// ErrResolveFailed reports a DNS failure.
	ErrResolveFailed = errors.New("target: resolve failed")
	// ErrRebinding reports that DNS answers changed between checks.
	ErrRebinding = errors.New("target: dns rebinding detected")
	// ErrPortNotAllowed reports a port outside the scheme default.
	ErrPortNotAllowed = errors.New("target: port not allowed")
)

// Cloud metadata endpoints. These are the classic SSRF escalation targets: reaching
// them from a scanner can leak instance credentials.
var metadataAddrs = []netip.Addr{
	netip.MustParseAddr("169.254.169.254"), // AWS/GCP/Azure/Oracle IMDS
	netip.MustParseAddr("169.254.170.2"),   // AWS ECS task metadata
	netip.MustParseAddr("fd00:ec2::254"),   // AWS IMDS over IPv6
	netip.MustParseAddr("100.100.100.200"), // Alibaba Cloud
}

// IsBlocked reports whether an address must not be contacted, and why.
//
// Authorized targets that happen to be private are still blocked here; an operator
// who legitimately needs to scan their own internal range must add it to scope AND
// the check below must be satisfied by an explicit allowance (see Allow).
func IsBlocked(addr netip.Addr) (bool, string) {
	addr = addr.Unmap()

	for _, m := range metadataAddrs {
		if addr == m {
			return true, "cloud metadata endpoint"
		}
	}
	switch {
	case addr.IsLoopback():
		return true, "loopback"
	case addr.IsPrivate():
		return true, "private range"
	case addr.IsMulticast():
		// Checked BEFORE link-local: 224.0.0.0/24 is both, and "multicast" is the
		// more useful reason.
		return true, "multicast"
	case addr.IsLinkLocalUnicast(), addr.IsLinkLocalMulticast():
		return true, "link-local"
	case addr.IsUnspecified():
		return true, "unspecified address"
	case addr == netip.MustParseAddr("255.255.255.255"):
		return true, "broadcast"
	}
	// 0.0.0.0/8 and 240.0.0.0/4 are "this network" and reserved respectively.
	if netip.MustParsePrefix("0.0.0.0/8").Contains(addr) {
		return true, "this-network range"
	}
	if netip.MustParsePrefix("240.0.0.0/4").Contains(addr) {
		return true, "reserved range"
	}
	return false, ""
}

// Resolved is a validated target: the host the operator named plus the concrete IPs
// it resolved to.
//
// Tools MUST connect to the IPs in Addrs, never re-resolve the host name at connect
// time. Re-resolving would reopen the DNS rebinding window that Pin closed.
type Resolved struct {
	// Scheme is "http" or "https".
	Scheme string
	// Host is the normalized hostname or IP literal.
	Host string
	// Port is the effective port.
	Port int
	// Addrs are the validated addresses, in resolver order.
	Addrs []netip.Addr
	// Path is the request path (http/https only).
	Path string
	// RawQuery is the query string, without the leading '?'.
	RawQuery string
}

// HostPort renders host:port for error messages and evidence.
func (r Resolved) HostPort() string {
	return net.JoinHostPort(r.Host, fmt.Sprint(r.Port))
}

// containsPort reports membership.
func containsPort(ports []int, want int) bool {
	for _, p := range ports {
		if p == want {
			return true
		}
	}
	return false
}

// AnyPort is the sentinel an operator passes in an allowed-port list to authorize
// every TCP port.
//
// A sentinel instead of a signature change keeps the call shape (…, allowedPorts
// ...int) unchanged for every existing caller, including tests. It carries the same
// meaning as AllPorts on recon.Options and is only ever produced from operator
// configuration, never from tool arguments.
const AnyPort = 0

// DefaultPort returns the conventional port for a scheme.
func DefaultPort(scheme string) int {
	if scheme == "https" {
		return 443
	}
	return 80
}

// ParseURL validates an absolute http(s) URL and returns its parts WITHOUT resolving.
//
// Redirects are never followed by the caller, so a redirect cannot move the request
// to another host: the caller re-validates any Location it chooses to act on.
func ParseURL(raw string) (scheme, host, path, query string, port int, err error) {
	return ParseURLWithPorts(raw, nil)
}

// ParseURLWithPorts is ParseURL with an explicit allowance for extra ports.
//
// The allowance is a CONFIGURATION input (an Options field), never a tool argument:
// a model cannot widen it. It exists so an operator's own service on a non-default
// port can be probed, and so the fetch logic stays testable on an unprivileged test
// server. An empty allowance means the scheme default only.
func ParseURLWithPorts(raw string, allowedPorts []int) (scheme, host, path, query string, port int, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", "", "", 0, fmt.Errorf("%w: empty url", ErrInvalidTarget)
	}
	u, parseErr := url.Parse(raw)
	if parseErr != nil {
		return "", "", "", "", 0, fmt.Errorf("%w: %v", ErrInvalidTarget, parseErr)
	}
	switch u.Scheme {
	case "http", "https":
	case "":
		return "", "", "", "", 0, fmt.Errorf("%w: url needs an explicit http:// or https:// scheme", ErrInvalidTarget)
	default:
		return "", "", "", "", 0, fmt.Errorf("%w: %q", ErrSchemeNotAllowed, u.Scheme)
	}
	if u.Host == "" {
		return "", "", "", "", 0, fmt.Errorf("%w: url has no host", ErrInvalidTarget)
	}
	// Userinfo in a URL is a credential channel; refuse it so no request carries one.
	if u.User != nil {
		return "", "", "", "", 0, fmt.Errorf("%w: credentials in URLs are not allowed", ErrInvalidTarget)
	}

	host = strings.ToLower(u.Hostname())
	if host == "" {
		return "", "", "", "", 0, fmt.Errorf("%w: url has no host", ErrInvalidTarget)
	}

	port = DefaultPort(u.Scheme)
	if p := u.Port(); p != "" {
		n, convErr := net.LookupPort("tcp", p)
		if convErr != nil {
			return "", "", "", "", 0, fmt.Errorf("%w: bad port %q", ErrInvalidTarget, p)
		}
		port = n
	}
	if port < 1 || port > 65535 {
		return "", "", "", "", 0, fmt.Errorf("%w: port out of range", ErrInvalidTarget)
	}
	// D1 option B: unless the operator explicitly allowed this port, only the
	// scheme's own port is accepted. Without this, one authorized host plus an
	// explicit :port becomes an arbitrary-port banner scanner.
	if port != DefaultPort(u.Scheme) && !(containsPort(allowedPorts, AnyPort) || containsPort(allowedPorts, port)) {
		return "", "", "", "", 0, fmt.Errorf("%w: port %d is not allowed for %s; only %d until port-scoped authorization exists",
			ErrPortNotAllowed, port, u.Scheme, DefaultPort(u.Scheme))
	}

	path = u.Path
	if path == "" {
		path = "/"
	}
	return u.Scheme, host, path, u.RawQuery, port, nil
}

// ResolveFunc looks up addresses for a host. Injected so tests use a fake resolver.
type ResolveFunc func(ctx context.Context, host string) ([]netip.Addr, error)

// SystemResolver is the production resolver.
func SystemResolver(ctx context.Context, host string) ([]netip.Addr, error) {
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrResolveFailed, err)
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.Unmap())
	}
	return out, nil
}

// Policy is the external authorization check a Resolved must satisfy.
//
// It is a function rather than an interface on purpose: the caller passes
// scope.Contains and this package stays free of policy imports, preserving the
// frozen dependency direction (policy → tools, never the reverse).
type Policy func(t Target) error

// Target is what gets authorized: the operator-named host AND the concrete addresses.
//
// Authorizing only the host would be insufficient: the operator approves a name, but
// the request goes to an IP, and a name can resolve to an address outside the
// approved set.
type Target struct {
	Host  string
	Addrs []netip.Addr
	Port  int
	// Scheme is "http" or "https". It is part of the origin a run authorizes, so the
	// authorization check can refuse a different scheme on the same host:port.
	Scheme string
}

// Resolve validates a URL end to end: scheme, host, port, DNS, blocked ranges, and
// the caller's authorization policy.
//
// The returned Resolved pins the addresses that were validated, so the connection
// cannot land on a different address than the one authorized.
func Resolve(ctx context.Context, rawURL string, resolve ResolveFunc, allow MetadataPolicy, authorize Policy, allowedPorts ...int) (Resolved, error) {
	scheme, host, path, query, port, err := ParseURLWithPorts(rawURL, allowedPorts)
	if err != nil {
		return Resolved{}, err
	}

	addrs, err := resolve(ctx, host)
	if err != nil {
		return Resolved{}, err
	}
	if len(addrs) == 0 {
		return Resolved{}, fmt.Errorf("%w: %q resolved to no addresses", ErrResolveFailed, host)
	}

	// Every address must pass BOTH the safety floor and the operator's policy. One
	// bad answer in the set rejects the whole target: a name that resolves to a mix
	// of public and private addresses is a rebinding signal, not a partial success.
	for _, a := range addrs {
		if blocked, why := IsBlocked(a); blocked {
			if !allow.permits(a, why) {
				return Resolved{}, fmt.Errorf("%w: %s resolves to %s (%s)", ErrBlockedAddress, host, a, why)
			}
		}
	}
	if err := authorize(Target{Host: host, Addrs: addrs, Port: port, Scheme: scheme}); err != nil {
		// Wrap the policy's refusal in a TYPED sentinel so callers can classify it
		// without matching message text (T6-03 P1-1). The original error is preserved
		// in the chain, so its detail is still available to a human and to logs.
		return Resolved{}, fmt.Errorf("%w: %w", ErrNotAuthorized, err)
	}

	return Resolved{
		Scheme: scheme, Host: host, Port: port, Addrs: addrs,
		Path: path, RawQuery: query,
	}, nil
}

// MetadataPolicy records which dangerous address classes the operator explicitly
// allowed. The zero value denies everything, and that is the production default.
//
// The flags exist so the refusal is an explicit, reviewable decision rather than an
// absence of a check. Cloud metadata is NEVER allowed: no flag covers it, because a
// scanner has no legitimate reason to read instance credentials.
type MetadataPolicy struct {
	// AllowLoopback permits loopback targets (127.0.0.0/8, ::1). Needed when probing
	// a service bound to the same host, including local test servers.
	AllowLoopback bool
	// AllowPrivate permits RFC1918/ULA ranges. Needed to scan an operator's own LAN.
	AllowPrivate bool
	// AllowLinkLocal permits 169.254.0.0/16 and fe80::/10.
	AllowLinkLocal bool
}

// permits reports whether the operator explicitly allowed this blocked class.
//
// Cloud metadata is unconditionally refused: it is checked first and has no flag.
func (m MetadataPolicy) permits(addr netip.Addr, why string) bool {
	if why == "cloud metadata endpoint" {
		return false
	}
	switch why {
	case "loopback":
		return m.AllowLoopback
	case "private range":
		return m.AllowPrivate
	case "link-local", "link-local multicast":
		return m.AllowLinkLocal
	default:
		return false
	}
}

// VerifyUnchanged re-resolves and compares the answer SET against the pinned set.
//
// The comparison is on a normalized SET, not on resolver order. net.LookupIP does
// not guarantee a stable order: a host with two A records can come back as
// {a, b} and then {b, a}, and an index comparison would call that "DNS rebinding"
// and refuse a legitimate target at random. Ordering is also not something an
// attacker needs to exploit, so comparing as a set loses nothing:
//
//   - a changed address (any member added, removed or replaced) still fails;
//   - a changed cardinality still fails;
//   - the caller dials Resolved.Addrs, the addresses that were AUTHORIZED, so the
//     connection never follows the second answer even when the set is unchanged.
//
// Addresses are normalized with Unmap so ::ffff:a.b.c.d and a.b.c.d compare equal
// (they are the same host and the dialer would treat them as such).
func VerifyUnchanged(ctx context.Context, r Resolved, resolve ResolveFunc) error {
	again, err := resolve(ctx, r.Host)
	if err != nil {
		return err
	}
	before, after := addrSet(r.Addrs), addrSet(again)
	if !before.equal(after) {
		return fmt.Errorf("%w: %s answered {%s}, now answers {%s}",
			ErrRebinding, r.Host, before.render(), after.render())
	}
	return nil
}

// AddressSet is a normalized address set. Exported so tests and callers can
// reason about membership instead of index order.
type AddressSet map[netip.Addr]struct{}

// addrSet normalizes an address slice into a set.
func addrSet(addrs []netip.Addr) AddressSet {
	out := make(AddressSet, len(addrs))
	for _, a := range addrs {
		out[a.Unmap()] = struct{}{}
	}
	return out
}

// equal reports set equality.
func (s AddressSet) equal(other AddressSet) bool {
	if len(s) != len(other) {
		return false
	}
	for a := range s {
		if _, ok := other[a]; !ok {
			return false
		}
	}
	return true
}

// sorted returns the members in a deterministic order.
func (s AddressSet) sorted() []netip.Addr {
	out := make([]netip.Addr, 0, len(s))
	for a := range s {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}

// render formats the set for an error message.
func (s AddressSet) render() string {
	parts := make([]string, 0, len(s))
	for _, a := range s.sorted() {
		parts = append(parts, a.String())
	}
	return strings.Join(parts, ", ")
}
