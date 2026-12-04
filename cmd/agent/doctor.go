package main

import (
	"context"
	"fmt"
	"io"
	"time"

	"github.com/Yvf3s/agentx/internal/config"
	"github.com/Yvf3s/agentx/internal/policy"
	scopepkg "github.com/Yvf3s/agentx/internal/policy/scope"
	"github.com/Yvf3s/agentx/internal/store"
)

// checkResult is one doctor line.
type checkResult struct {
	Name   string
	OK     bool
	Detail string
	Fatal  bool
}

func runDoctor(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flagSet("doctor")
	if !parseFlags(fs, args, stderr) {
		return exitUsage
	}

	results := make([]checkResult, 0, 8)

	// Configuration is the only check that can run without a database.
	cfg, cfgErr := config.Load()
	if cfgErr != nil {
		results = append(results, checkResult{
			Name: "configuration", OK: false, Fatal: true,
			Detail: "invalid configuration; run with corrected environment",
		})
		printChecks(stdout, results)
		fmt.Fprintf(stderr, "\nconfiguration error:\n%v\n", indent(cfgErr.Error()))
		return exitConfig
	}

	redacted := cfg.Redacted()
	results = append(results,
		checkResult{Name: "configuration", OK: true, Detail: fmt.Sprintf("APP_ENV=%s provider=%s", redacted.Env, redacted.LLM.Provider)},
		checkResult{Name: "database url", OK: true, Detail: redacted.DB.URL},
		checkResult{Name: "pool bounds", OK: true, Detail: fmt.Sprintf("max_conns=%d connect_timeout=%s", redacted.DB.MaxConns, redacted.DB.ConnectTimeout)},
		checkResult{Name: "run budgets", OK: true, Detail: fmt.Sprintf("rounds=%d tool_calls=%d run_timeout=%s llm_timeout=%s tool_timeout=%s",
			redacted.Limit.MaxRounds, redacted.Limit.MaxToolCalls, redacted.Limit.RunTimeout, redacted.Limit.LLMTimeout, redacted.Limit.ToolTimeout)},
	)

	// Secret hygiene: the API key must never be printable.
	if cfg.LLM.APIKey == "" {
		results = append(results, checkResult{Name: "llm credentials", OK: cfg.LLM.Provider == config.ProviderFake,
			Detail: "no API key configured (fine for the fake provider)"})
	} else {
		results = append(results, checkResult{Name: "llm credentials", OK: true, Detail: "API key present (redacted)"})
	}

	// Scope must be an explicit operator decision.
	sc, scErr := scopepkg.NewScope(cfg.Scope.AllowedTargets)
	if scErr != nil {
		results = append(results, checkResult{Name: "scope", OK: false, Fatal: true, Detail: scErr.Error()})
	} else if sc.Empty() {
		results = append(results, checkResult{Name: "scope", OK: true,
			Detail: "no targets authorized (default deny: only target-less read tools are usable)"})
	} else {
		results = append(results, checkResult{Name: "scope", OK: true, Detail: fmt.Sprintf("%d authorized target(s)", len(sc.Targets()))})
	}

	// Port authorization is part of the effective scope, so it must be visible: an
	// operator who believes only 80/443 are open, while "*" is set, is misinformed.
	ports := cfg.Scope.AllowedPorts
	switch {
	case ports.All:
		results = append(results, checkResult{Name: "ports", OK: true,
			Detail: "ALL TCP ports authorized (SCOPE_ALLOWED_PORTS=*)"})
	case !ports.Empty():
		results = append(results, checkResult{Name: "ports", OK: true,
			Detail: "extra ports authorized: " + ports.String()})
	default:
		results = append(results, checkResult{Name: "ports", OK: true,
			Detail: "scheme default ports only (80/443)"})
	}

	if _, err := policy.NewGuard(policy.GuardOptions{Scope: sc}); err != nil {
		results = append(results, checkResult{Name: "guard", OK: false, Fatal: true, Detail: err.Error()})
	} else {
		results = append(results, checkResult{Name: "guard", OK: true, Detail: "default-deny guard constructed"})
	}

	// Database connectivity.
	dbCtx, cancel := context.WithTimeout(ctx, cfg.DB.ConnectTimeout*2+time.Second)
	defer cancel()

	s, openErr := openStore(dbCtx, cfg)
	if openErr != nil {
		results = append(results, checkResult{Name: "database", OK: false, Detail: "cannot connect"})
		printChecks(stdout, results)
		fmt.Fprintf(stderr, "\ndatabase error: %v\n", openErr)
		return exitDatabase
	}
	defer s.Close()

	stats := s.Stats()
	results = append(results, checkResult{Name: "database", OK: true,
		Detail: fmt.Sprintf("connected; pool max=%d idle=%d total=%d", stats["max"], stats["idle"], stats["total"])})

	st, statusErr := store.MigrationStatusOf(dbCtx, cfg.DB)
	switch {
	case statusErr != nil:
		results = append(results, checkResult{Name: "migrations", OK: false, Detail: "cannot read migration state"})
	case st.Dirty:
		results = append(results, checkResult{Name: "migrations", OK: false, Fatal: true,
			Detail: fmt.Sprintf("dirty at version %d", st.Version)})
	case !st.Applied:
		results = append(results, checkResult{Name: "migrations", OK: false,
			Detail: "no migrations applied; run `agentx migrate up`"})
	default:
		results = append(results, checkResult{Name: "migrations", OK: true, Detail: fmt.Sprintf("version %d, clean", st.Version)})
	}

	printChecks(stdout, results)

	for _, r := range results {
		if !r.OK && r.Fatal {
			return exitFailure
		}
	}
	return exitOK
}

func printChecks(w io.Writer, results []checkResult) {
	fmt.Fprintln(w, "agentx doctor")
	fmt.Fprintln(w, "-------------")
	for _, r := range results {
		mark := "ok"
		if !r.OK {
			mark = "!!"
		}
		if r.Detail != "" {
			fmt.Fprintf(w, " [%s] %-16s %s\n", mark, r.Name, r.Detail)
			continue
		}
		fmt.Fprintf(w, " [%s] %-16s\n", mark, r.Name)
	}
}
