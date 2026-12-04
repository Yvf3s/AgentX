// Package config loads and validates runtime configuration.
//
// Design constraints (PROJECT_SPEC §3.6, AGENTS.md Security Constraints):
//   - Secrets come from the process environment only. They are never written to
//     logs, never included in an agent context, and never persisted.
//   - Every budget has a hard upper bound. An unbounded concurrency, timeout or
//     round budget is a configuration error, not a runtime surprise.
//   - Loading is fail-fast: a missing or malformed required value aborts startup.
//
// The package has no dependencies on other internal packages so it can be
// imported anywhere without creating an import cycle.
package config

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Env names the deployment environment.
type Env string

const (
	EnvDev  Env = "dev"
	EnvTest Env = "test"
	EnvProd Env = "prod"
)

// ProviderKind selects the LLM adapter implementation.
type ProviderKind string

const (
	// ProviderFake is the deterministic offline provider. It never performs I/O.
	ProviderFake ProviderKind = "fake"
	// ProviderOpenAICompat talks to an OpenAI-compatible chat-completions API.
	ProviderOpenAICompat ProviderKind = "openai-compat"
)

// Hard ceilings. These are deliberately not configurable: raising them requires
// a code change and therefore review.
const (
	// Route B ("thinking Kali"): these are pure THROTTLES, not brakes. They bound how
	// long/far a run may go, not what it may reach — the egress allow-list is the
	// boundary. Raised so a real assessment is not cut off mid-exploit. The values in
	// use are still whatever the operator configures; these are only the ceilings.
	maxRoundsCeiling     = 1000
	maxRunTimeoutCeiling = 4 * time.Hour
	maxPoolConnsCeiling  = 32
	// T8: raised from 100 after a real-target pilot. A run that must DISCOVER a surface
	// and then VERIFY several endpoints with parameter variants routinely needs more than
	// 100 model requests; at 100 the operator could not express "let it work". The number
	// is still a CEILING (a hard cap on what may be configured), not a target: the value
	// in use stays whatever LLM_MAX_REQUESTS_PER_RUN says, and it remains a soft warning
	// rather than a hard stop (T6-04 P0-3).
	maxLLMRequestsCeiling = 5000
)

// Limits holds the bounded execution budgets for a single run.
type Limits struct {
	MaxRounds      int
	MaxToolCalls   int
	RunTimeout     time.Duration
	LLMTimeout     time.Duration
	ToolTimeout    time.Duration
	MaxOutputToken int
	// MaxInputToken bounds one request's PROMPT: system prompt, tool descriptors, history
	// and tool results together. It is enforced BEFORE the provider call, so an oversized
	// prompt costs nothing. 0 derives it from MaxOutputToken (4x).
	MaxInputToken int
	// ReconMaxRequests caps the run's NETWORK requests (recon tools: endpoint_discover,
	// http_probe, dns_lookup, tls_inspect) across all phases. 0 means "use the netbudget
	// default tier" (20). A real autonomous worker that must DISCOVER then VERIFY with
	// several parameter variants needs more than the default; a scripted fake run does
	// not. It is a hard ceiling — the netbudget layer still enforces it before any dial.
	ReconMaxRequests int
}

// DB holds PostgreSQL connection settings.
type DB struct {
	URL            string
	MaxConns       int32
	ConnectTimeout time.Duration
}

// LLM holds adapter selection and credentials.
type LLM struct {
	Provider ProviderKind
	BaseURL  string
	Model    string
	// APIKey is a credential. It must never be logged or serialized.
	APIKey string

	// DisableThinking turns off provider-side reasoning for the first round, so the
	// baseline is a plain chat completion.
	DisableThinking bool
	// ToolChoice is forwarded to the provider ("auto", "none" or "required").
	ToolChoice string

	// MaxRequestsPerRun caps LLM calls for ONE run. All roles share this counter.
	MaxRequestsPerRun int
	// MaxCostUSDPerRun stops a run when its estimated cost reaches this value.
	MaxCostUSDPerRun float64
	// PricingInputPerMillion / PricingOutputPerMillion are USD per 1M tokens, taken
	// at the provider's PEAK rate so the estimate is an upper bound. They live here
	// so no business code hard-codes a price.
	PricingInputPerMillion  float64
	PricingOutputPerMillion float64
}

// Scope holds the operator-approved authorization targets. An empty list means
// "nothing is authorized", which is the safe default.
type Scope struct {
	// AllowedAddressClasses names the dangerous address ranges the operator has
	// explicitly allowed for reconnaissance: "loopback", "private", "linklocal".
	// Empty means none are allowed, which is the default-deny posture.
	//
	// Cloud metadata endpoints are never allowed by any value here.
	AllowedAddressClasses []string
	AllowedTargets        []string
	// AllowedPorts lists TCP ports the operator explicitly authorized beyond each
	// scheme's default (http 80 / https 443). Empty keeps the default-deny posture:
	// a host authorized as a bare name then reaches only 80 and 443.
	//
	// It is CONFIGURATION, never a tool argument, so a model cannot widen it to turn
	// one authorized host into a port scanner. The special value "*" authorizes every
	// port, which is an explicit operator decision rather than a default.
	AllowedPorts PortAllowance
}

// PortAllowance is the operator's explicit port authorization.
//
// Zero value = scheme defaults only. All = every port. Otherwise the listed ports.
type PortAllowance struct {
	// All authorizes every TCP port (the operator passed "*").
	All bool
	// Ports is the explicit set when All is false.
	Ports []int
}

// Allows reports whether port is authorized beyond the scheme default.
func (p PortAllowance) Allows(port int) bool {
	if p.All {
		return true
	}
	for _, candidate := range p.Ports {
		if candidate == port {
			return true
		}
	}
	return false
}

// Empty reports whether no port is authorized beyond the scheme defaults.
func (p PortAllowance) Empty() bool { return !p.All && len(p.Ports) == 0 }

// String renders the allowance safely for diagnostics.
func (p PortAllowance) String() string {
	if p.All {
		return "*"
	}
	if len(p.Ports) == 0 {
		return ""
	}
	parts := make([]string, 0, len(p.Ports))
	for _, port := range p.Ports {
		parts = append(parts, strconv.Itoa(port))
	}
	return strings.Join(parts, ",")
}

// Config is the fully validated configuration.
type Config struct {
	Env   Env
	DB    DB
	LLM   LLM
	Scope Scope
	Limit Limits
	// SkillsRoot is the directory skills are read from and written to.
	//
	// A skill is a SKILL.md document, so the filesystem is its home; the skills table
	// stores only platform state (enabled, content hash, timestamps). Empty means the
	// feature is OFF: the skill tools are not registered at all, so a run cannot read or
	// write a skill rather than silently getting an empty list.
	SkillsRoot string
	// AgentWorkspace is the root directory the SDK general-purpose file/shell tools
	// are confined to (T7-01). Empty disables those tools (no safe boundary). It is
	// the agent's own working area, not the whole filesystem.
	AgentWorkspace string
	// ShellUnrestricted turns the Bash tool into a full command runner (route B, the
	// "thinking Kali" deployment): full environment inherited, 4 MiB output, 600s timeout,
	// 64 KiB command strings. It also makes the SDK tools register even when AgentWorkspace
	// is empty (a scratch dir is used), because the shell is the point.
	//
	// This removes the tool-level guards. The boundary becomes the CONTAINER's network
	// isolation: without an egress allow-list the shell can reach anything the container
	// can, including the host's docker0 gateway and the public internet.
	ShellUnrestricted bool
	// CoverageEnabled gates the asset-coverage feature (T7-02). When false,
	// list_untested_assets is NOT registered (removed from the effective tool list),
	// not merely discouraged in the prompt.
	CoverageEnabled bool
	// CollabOptimized (T7-08 A/B) enables the T7-08 collaboration-efficiency signals:
	// existing-task visibility, coverage injection, probed-URL + evidence reuse hints, and
	// duplicate-probe coordination. When false (A/B baseline), none of those are injected
	// and probes are not coordinated — but the T7-07-A tool-tolerance fixes REMAIN active
	// in both arms, so the A/B isolates ONLY the collaboration optimisations.
	CollabOptimized bool
}

// Provider returns the configured provider kind, defaulting to fake.
func (c Config) Provider() ProviderKind { return c.LLM.Provider }

// IsProd reports whether the process runs with production safety rules.
func (c Config) IsProd() bool { return c.Env == EnvProd }

// Redacted returns a copy of the configuration safe to print. Credentials are
// replaced by a placeholder; the URL is stripped of its password.
func (c Config) Redacted() Config {
	out := c
	if out.LLM.APIKey != "" {
		out.LLM.APIKey = "<redacted>"
	}
	out.DB.URL = RedactDSNPassword(out.DB.URL)
	return out
}

// RedactDSNPassword removes the password component from a postgres DSN.
func RedactDSNPassword(dsn string) string {
	const marker = "://"
	i := strings.Index(dsn, marker)
	if i < 0 {
		return dsn
	}
	rest := dsn[i+len(marker):]
	at := strings.LastIndex(rest, "@")
	if at < 0 {
		return dsn
	}
	cred := rest[:at]
	colon := strings.Index(cred, ":")
	if colon < 0 {
		return dsn
	}
	return dsn[:i+len(marker)] + cred[:colon] + ":<redacted>" + rest[at:]
}

// Load builds a Config from the process environment.
func Load() (Config, error) {
	return LoadFrom(OSLookup{})
}

// Lookup abstracts environment access so tests can supply fixed data.
type Lookup interface {
	Lookup(key string) (string, bool)
}

// OSLookup reads from the real process environment.
type OSLookup struct{}

// Lookup implements Lookup.
func (OSLookup) Lookup(key string) (string, bool) { return os.LookupEnv(key) }

// LoadFrom builds a Config from the given lookup source.
func LoadFrom(l Lookup) (Config, error) {
	var errs []error

	cfg := Config{
		Env:               Env(get(l, "APP_ENV", string(EnvDev))),
		SkillsRoot:        get(l, "SKILLS_ROOT", "skills"),
		AgentWorkspace:    get(l, "AGENT_WORKSPACE", ""),
		ShellUnrestricted: get(l, "AGENT_SHELL_UNRESTRICTED", "false") == "true",
		CoverageEnabled:   get(l, "AGENT_COVERAGE_ENABLED", "true") == "true",
		CollabOptimized:   get(l, "AGENT_COLLAB_OPTIMIZED", "true") == "true",
		DB: DB{
			URL:            get(l, "DATABASE_URL", ""),
			MaxConns:       poolConnsOr(l, "DB_POOL_MAX_CONNS", 4, &errs),
			ConnectTimeout: durOr(l, "DB_CONNECT_TIMEOUT", 5*time.Second, &errs),
		},
		LLM: LLM{
			Provider:                ProviderKind(get(l, "LLM_PROVIDER", string(ProviderFake))),
			BaseURL:                 get(l, "LLM_BASE_URL", ""),
			Model:                   get(l, "LLM_MODEL", ""),
			APIKey:                  get(l, "LLM_API_KEY", ""),
			DisableThinking:         get(l, "LLM_DISABLE_THINKING", "true") == "true",
			ToolChoice:              get(l, "LLM_TOOL_CHOICE", "auto"),
			MaxRequestsPerRun:       atoiOr(l, "LLM_MAX_REQUESTS_PER_RUN", 10, &errs),
			MaxCostUSDPerRun:        atofOr(l, "LLM_MAX_COST_USD_PER_RUN", 1.00, &errs),
			PricingInputPerMillion:  atofOr(l, "LLM_PRICING_INPUT_PER_MILLION", 0.56, &errs),
			PricingOutputPerMillion: atofOr(l, "LLM_PRICING_OUTPUT_PER_MILLION", 1.68, &errs),
		},
		Scope: Scope{
			AllowedTargets:        splitList(get(l, "SCOPE_ALLOWED_TARGETS", "")),
			AllowedAddressClasses: splitList(get(l, "SCOPE_ALLOWED_ADDRESS_CLASSES", "")),
			AllowedPorts:          portAllowanceOr(l, "SCOPE_ALLOWED_PORTS", &errs),
		},
		Limit: Limits{
			MaxRounds:    atoiOr(l, "AGENT_MAX_ROUNDS", 8, &errs),
			MaxToolCalls: atoiOr(l, "AGENT_MAX_TOOL_CALLS", 16, &errs),
			RunTimeout:   durOr(l, "AGENT_TIMEOUT", 2*time.Minute, &errs),
			LLMTimeout:   durOr(l, "LLM_REQUEST_TIMEOUT", 30*time.Second, &errs),
			ToolTimeout:  durOr(l, "TOOL_TIMEOUT", 10*time.Second, &errs),
			// T9: raised from 2048. The Planner writes real shell pipelines ("for p in ...;
			// do curl ...; done") plus its reasoning, and 2048 tokens truncated the reply
			// mid-command — the provider returned finish_reason=length, the loop mapped that
			// to token_budget, and the run died after 16 successful reconnaissance commands
			// with $0.10 spent out of an $8 budget. The output cap was the binding limit, not
			// the money.
			MaxOutputToken: atoiOr(l, "LLM_MAX_OUTPUT_TOKENS", 8192, &errs),
			MaxInputToken:  atoiOr(l, "LLM_MAX_INPUT_TOKENS", 0, &errs),
			// 0 = keep the netbudget default tier (20). A positive value raises the run's
			// network-request ceiling for a real autonomous discovery+verification run.
			ReconMaxRequests: atoiOr(l, "RECON_MAX_REQUESTS_PER_RUN", 0, &errs),
		},
	}

	errs = append(errs, cfg.validate()...)
	if len(errs) > 0 {
		return Config{}, errors.Join(errs...)
	}
	return cfg, nil
}

func (c *Config) validate() []error {
	var errs []error
	add := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf(format, args...))
	}

	switch c.Env {
	case EnvDev, EnvTest, EnvProd:
	default:
		add("APP_ENV: unsupported value %q (want dev|test|prod)", c.Env)
	}

	if strings.TrimSpace(c.DB.URL) == "" {
		add("DATABASE_URL: required")
	} else if !strings.HasPrefix(c.DB.URL, "postgres://") && !strings.HasPrefix(c.DB.URL, "postgresql://") {
		add("DATABASE_URL: must start with postgres:// or postgresql://")
	}
	if c.DB.MaxConns < 1 || c.DB.MaxConns > maxPoolConnsCeiling {
		add("DB_POOL_MAX_CONNS: must be in [1,%d], got %d", maxPoolConnsCeiling, c.DB.MaxConns)
	}
	if c.DB.ConnectTimeout <= 0 {
		add("DB_CONNECT_TIMEOUT: must be > 0")
	}

	switch c.LLM.Provider {
	case ProviderFake:
	case ProviderOpenAICompat:
		if c.LLM.MaxRequestsPerRun < 1 || c.LLM.MaxRequestsPerRun > maxLLMRequestsCeiling {
			add("LLM_MAX_REQUESTS_PER_RUN: must be in [1,%d], got %d", maxLLMRequestsCeiling, c.LLM.MaxRequestsPerRun)
		}
		if c.LLM.MaxCostUSDPerRun <= 0 {
			add("LLM_MAX_COST_USD_PER_RUN: must be > 0")
		}
		if c.LLM.PricingInputPerMillion < 0 || c.LLM.PricingOutputPerMillion < 0 {
			add("LLM_PRICING_*: must be >= 0")
		}
		if c.LLM.ToolChoice != "auto" && c.LLM.ToolChoice != "none" && c.LLM.ToolChoice != "required" {
			add("LLM_TOOL_CHOICE: must be auto|none|required")
		}
		if strings.TrimSpace(c.LLM.BaseURL) == "" {
			add("LLM_BASE_URL: required when LLM_PROVIDER=openai-compat")
		}
		if strings.TrimSpace(c.LLM.Model) == "" {
			add("LLM_MODEL: required when LLM_PROVIDER=openai-compat")
		}
		if strings.TrimSpace(c.LLM.APIKey) == "" {
			add("LLM_API_KEY: required when LLM_PROVIDER=openai-compat")
		}
	default:
		add("LLM_PROVIDER: unsupported value %q (want fake|openai-compat)", c.LLM.Provider)
	}

	if c.Limit.MaxRounds < 1 || c.Limit.MaxRounds > maxRoundsCeiling {
		add("AGENT_MAX_ROUNDS: must be in [1,%d], got %d", maxRoundsCeiling, c.Limit.MaxRounds)
	}
	// T7-04-R2: the tool-call limit is removed platform-wide; AGENT_MAX_TOOL_CALLS is
	// no longer enforced (kept only for backward-compatible parsing). No ceiling check.
	if c.Limit.MaxToolCalls < 0 {
		add("AGENT_MAX_TOOL_CALLS: must be >= 0, got %d", c.Limit.MaxToolCalls)
	}
	if c.Limit.RunTimeout <= 0 || c.Limit.RunTimeout > maxRunTimeoutCeiling {
		add("AGENT_TIMEOUT: must be in (0,%s], got %s", maxRunTimeoutCeiling, c.Limit.RunTimeout)
	}
	if c.Limit.LLMTimeout <= 0 {
		add("LLM_REQUEST_TIMEOUT: must be > 0")
	}
	if c.Limit.ToolTimeout <= 0 {
		add("TOOL_TIMEOUT: must be > 0")
	}
	if c.Limit.LLMTimeout > c.Limit.RunTimeout {
		add("LLM_REQUEST_TIMEOUT (%s) must not exceed AGENT_TIMEOUT (%s)", c.Limit.LLMTimeout, c.Limit.RunTimeout)
	}
	if c.Limit.ToolTimeout > c.Limit.RunTimeout {
		add("TOOL_TIMEOUT (%s) must not exceed AGENT_TIMEOUT (%s)", c.Limit.ToolTimeout, c.Limit.RunTimeout)
	}
	if c.Limit.MaxOutputToken < 1 {
		add("LLM_MAX_OUTPUT_TOKENS: must be >= 1")
	}
	if c.Limit.MaxInputToken < 0 {
		add("LLM_MAX_INPUT_TOKENS: must be >= 0 (0 derives it from LLM_MAX_OUTPUT_TOKENS)")
	}

	for _, t := range c.Scope.AllowedTargets {
		if t == "" {
			add("SCOPE_ALLOWED_TARGETS: empty entry")
			continue
		}
		if strings.ContainsAny(t, " \t\r\n") {
			add("SCOPE_ALLOWED_TARGETS: entry %q contains whitespace", t)
		}
	}

	if c.Env == EnvProd {
		if c.LLM.Provider == ProviderFake {
			add("LLM_PROVIDER: fake provider is not allowed when APP_ENV=prod")
		}
	}

	return errs
}

// portAllowanceOr parses SCOPE_ALLOWED_PORTS.
//
// Accepted forms: "" (none), "*" (every port), or a comma-separated list of ports
// and "low-high" ranges. A malformed entry is reported rather than dropped: silently
// ignoring a typo would either widen the allowance or make the operator believe a port
// is open when it is not.
func portAllowanceOr(l Lookup, key string, errs *[]error) PortAllowance {
	raw := strings.TrimSpace(get(l, key, ""))
	if raw == "" {
		return PortAllowance{}
	}
	var out PortAllowance
	seen := make(map[int]struct{})

	for _, rawEntry := range strings.Split(raw, ",") {
		entry := strings.TrimSpace(rawEntry)
		if entry == "" {
			*errs = append(*errs, fmt.Errorf("%s: empty entry", key))
			continue
		}
		if entry == "*" {
			out.All = true
			continue
		}
		// A range keeps the operator's intent readable (e.g. 8000-8100).
		if idx := strings.Index(entry, "-"); idx > 0 {
			lo, okLo := parsePort(strings.TrimSpace(entry[:idx]))
			hi, okHi := parsePort(strings.TrimSpace(entry[idx+1:]))
			if !okLo || !okHi || lo > hi {
				*errs = append(*errs, fmt.Errorf("%s: %q is not a valid port range", key, entry))
				continue
			}
			for port := lo; port <= hi; port++ {
				if _, dup := seen[port]; !dup {
					seen[port] = struct{}{}
					out.Ports = append(out.Ports, port)
				}
			}
			continue
		}
		port, ok := parsePort(entry)
		if !ok {
			*errs = append(*errs, fmt.Errorf("%s: %q is not a valid port", key, entry))
			continue
		}
		if _, dup := seen[port]; !dup {
			seen[port] = struct{}{}
			out.Ports = append(out.Ports, port)
		}
	}
	sort.Ints(out.Ports)
	return out
}

// parsePort parses one TCP port in [1,65535].
func parsePort(s string) (int, bool) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, false
	}
	return n, true
}

// atofOr parses a float, falling back to def only when the value is EMPTY. A
// malformed value is reported through errs so a typo like "abc" cannot silently
// become the default ceiling.
func atofOr(l Lookup, key string, def float64, errs *[]error) float64 {
	v := get(l, key, "")
	if v == "" {
		return def
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s: must be a number, got %q", key, v))
		return def
	}
	return f
}

func get(l Lookup, key, def string) string {
	if v, ok := l.Lookup(key); ok {
		return strings.TrimSpace(v)
	}
	return def
}

func splitList(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		out = append(out, strings.TrimSpace(p))
	}
	return out
}

func atoiOr(l Lookup, key string, def int, errs *[]error) int {
	v, ok := l.Lookup(key)
	if !ok || strings.TrimSpace(v) == "" {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s: must be an integer, got %q", key, v))
		return def
	}
	return n
}

// poolConnsOr parses the pool size, rejecting values outside the hard ceiling
// BEFORE narrowing to int32 so a huge input cannot wrap into a "valid" value.
func poolConnsOr(l Lookup, key string, def int, errs *[]error) int32 {
	n := atoiOr(l, key, def, errs)
	if n < 1 || n > maxPoolConnsCeiling {
		*errs = append(*errs, fmt.Errorf("%s: must be in [1,%d], got %d", key, maxPoolConnsCeiling, n))
		return int32(def)
	}
	return int32(n)
}

func durOr(l Lookup, key string, def time.Duration, errs *[]error) time.Duration {
	v, ok := l.Lookup(key)
	if !ok || strings.TrimSpace(v) == "" {
		return def
	}
	d, err := time.ParseDuration(strings.TrimSpace(v))
	if err != nil {
		*errs = append(*errs, fmt.Errorf("%s: must be a Go duration (e.g. 30s), got %q", key, v))
		return def
	}
	if d <= 0 {
		*errs = append(*errs, fmt.Errorf("%s: must be > 0, got %s", key, d))
		return def
	}
	return d
}
