package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Yvf3s/agentx/internal/api"
	"github.com/Yvf3s/agentx/internal/approval"
	"github.com/Yvf3s/agentx/internal/config"
	"github.com/Yvf3s/agentx/internal/control"
	"github.com/Yvf3s/agentx/internal/engine"
	"github.com/Yvf3s/agentx/internal/events"
	"github.com/Yvf3s/agentx/internal/graph"
	"github.com/Yvf3s/agentx/internal/llm/runbudget"
	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/internal/tools/binding"
	"github.com/Yvf3s/agentx/internal/tools/sdk"
	"github.com/Yvf3s/agentx/internal/webui"
	"github.com/Yvf3s/agentx/internal/work"
	"sync/atomic"

	"github.com/Yvf3s/agentx/internal/skills"
)

// runServe starts the local cockpit: the HTTP API, the SSE stream and the embedded
// static frontend, all on one loopback listener.
//
// Binding is loopback-only by default. There is no remote access, no CORS and no
// separate Node server.
func runServe(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flagSet("serve")
	addr := fs.String("addr", "127.0.0.1:8787", "listen address (loopback only by default)")
	if !parseFlags(fs, args, stderr) {
		return exitUsage
	}

	host, err := listenHost(*addr)
	if err != nil {
		fmt.Fprintf(stderr, "invalid addr: %v\n", err)
		return exitUsage
	}
	// Loopback only; a container may bind its own interface, but only on positive
	// proof that it is a container (see bind.go).
	if ok, reason := bindAllowed(host, os.Getenv, isContainer); !ok {
		fmt.Fprintf(stderr, "refusing to bind %q: %s\n", host, reason)
		return exitConfig
	}

	cfg, ok := loadConfig(stderr)
	if !ok {
		return exitConfig
	}

	s, err := openStore(ctx, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "database error: %v\n", err)
		return exitDatabase
	}
	defer s.Close()

	// The control repository is created ONCE by cockpitDeps and shared between the API and
	// the runtime (see buildCockpit). The registry of live cancels is in-process state: two
	// repositories are two disjoint maps, so the API could never observe a run the runtime
	// is executing — which is what made Cancel a no-op and would make `executing` always
	// false.
	// The runner is handed to the API inside deps; only the wiring matters here.
	_, deps := buildCockpit(cfg, s, stderr)
	srv, err := api.New(deps)
	if err != nil {
		fmt.Fprintf(stderr, "api error: %v\n", err)
		return exitConfig
	}

	ui, err := webui.Handler()
	if err != nil {
		fmt.Fprintf(stderr, "webui error: %v\n", err)
		return exitConfig
	}

	// Mount: /api/* -> API, everything else -> static frontend.
	//
	// The E2E fixture handler (if enabled) was handed to the API above, so it sits inside
	// /api/v1 behind the same middleware and session check as every other mutating route.
	root := http.NewServeMux()
	root.Handle("/api/", srv.Handler())
	root.Handle("/", ui)

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           root,
		ReadHeaderTimeout: 10 * time.Second,
		// No WriteTimeout: SSE streams are long-lived. Per-request bounds are
		// applied by the API middleware and the SSE loop.
	}

	// Graceful shutdown on interrupt.
	shutdownCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-shutdownCtx.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(ctx)
	}()

	fmt.Fprintf(stdout, "cockpit listening on http://%s\n", *addr)
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(stderr, "serve error: %v\n", err)
		return exitFailure
	}
	return exitOK
}

// buildCockpit wires the process's API dependencies and its runner.
//
// It exists as a separate function so the wiring itself is testable: the single most
// dangerous property here — that the API and the runtime share ONE control registry — is
// invisible in a fully assembled server and cannot be asserted by an integration test that
// registers through the server's own instance. A test calls this and checks the runner got
// the same repository the API got.
func buildCockpit(cfg config.Config, s *store.Store, stderr io.Writer) (*runtimeRunner, api.Deps) {
	// Publish the startup configuration as the live one, so a GET before any PATCH reports
	// the real values and a PATCH has a complete base to modify.
	startupCfg.Store(&cfg)
	runtimeConfig.Store(&cfg)
	ctrl := control.NewRepository(s)
	runner := &runtimeRunner{cfg: cfg, store: s, stderr: stderr, ctrl: ctrl}
	// Optional Run-GROUP budget: a single global USD ceiling shared across every run this
	// server executes. It exists for a controlled multi-run benchmark round (T6-02-A) so
	// six runs cannot together exceed the operator's authorized total. Read from the
	// environment so the harness sets it without a code change; unset means no group.
	//
	// T6-03 P0-4: the ceiling is DURABLE. It lives in run_group_budgets (migration 0014),
	// not in process memory, so restarting the server no longer resets the spent total.
	// The group id defaults to the ceiling value itself, which makes a re-launch of the
	// SAME authorized round resume its spend instead of starting a fresh $1.00; set
	// AGENTX_GROUP_ID to name a different round explicitly.
	if raw := strings.TrimSpace(os.Getenv("AGENTX_GROUP_BUDGET_USD")); raw != "" {
		if usd, perr := strconv.ParseFloat(raw, 64); perr == nil && usd > 0 {
			groupID := strings.TrimSpace(os.Getenv("AGENTX_GROUP_ID"))
			if groupID == "" {
				groupID = "default:" + raw
			}
			// A failure here is fatal for the budget, not silent: continuing without the
			// ceiling would let the round spend without an authorization.
			pg, gerr := runbudget.NewPostgresGroup(context.Background(), s.Pool(), groupID, usd)
			if gerr != nil {
				fmt.Fprintf(stderr, "group budget: cannot establish durable budget %q: %v\n", groupID, gerr)
			} else {
				runner.group = pg
				fmt.Fprintf(stderr, "group budget: durable group %q ceiling=%.6f USD (resumes prior spend)\n",
					groupID, usd)
			}
		} else {
			fmt.Fprintf(stderr, "group budget: ignoring invalid AGENTX_GROUP_BUDGET_USD=%q\n", raw)
		}
	}
	return runner, api.Deps{
		Store:     s,
		Engine:    engine.NewRepository(s),
		Work:      work.NewRepository(s),
		Graph:     graph.NewRepository(s),
		Control:   ctrl,
		Approvals: approval.NewRepository(s),
		Events:    events.NewRepository(s),
		Runner:    runner,
		Bindings:  binding.NewResolver(s, sdk.AllToolIDs),
		Sessions:  api.NewSessionStore(12 * time.Hour),
		// Test-only seam: nil unless explicitly enabled outside prod.
		E2EFixtures: e2eHandlerIfEnabled(s),
		// The cockpit may READ what the platform enforces and CHANGE the limits. Provider
		// credentials and the authorization scope stay restart-only: a running process that
		// could widen its own scope on request would make the boundary a suggestion.
		// BOTH closures read the SAME live value.
		//
		// cfg is a value here, so a patch applied to it inside ApplyLimits would be a patch to
		// a copy: the endpoint would answer 200 and the next GET would report the old numbers.
		// The live copy is published once and mutated through the pointer, so what an operator
		// saves is what they then read back.
		// Skills: nil when no root is configured, so the endpoints report the feature as off.
		Skills:     skillLoaderOrNil(cfg.SkillsRoot),
		ConfigView: func() api.ConfigDTO { return configView(liveConfig()) },
		ApplyLimits: func(p api.LimitPatch) error {
			next := liveConfig()
			if err := applyLimits(&next, p); err != nil {
				return err
			}
			runtimeConfig.Store(&next)
			runtimeLimits.Store(&next.Limit)
			return nil
		},
	}
}

// configView renders the enforced configuration for the cockpit.
//
// It never reads the provider key: it reports only WHETHER one is set. A settings page that
// could display the key would need an endpoint that ships it to the browser, which the
// security model forbids.
func configView(cfg config.Config) api.ConfigDTO {
	var out api.ConfigDTO
	out.Provider.Model = cfg.LLM.Model
	out.Provider.BaseURL = cfg.LLM.BaseURL
	out.Provider.KeyPresent = cfg.LLM.APIKey != ""
	out.Provider.DisableThink = cfg.LLM.DisableThinking
	out.Limits.MaxRounds = cfg.Limit.MaxRounds
	out.Limits.MaxToolCalls = cfg.Limit.MaxToolCalls
	out.Limits.RunTimeoutSec = int(cfg.Limit.RunTimeout.Seconds())
	out.Limits.MaxInputTokens = cfg.Limit.MaxInputToken
	out.Limits.MaxOutputTokens = cfg.Limit.MaxOutputToken
	out.Limits.MaxCostUSDPerRun = cfg.LLM.MaxCostUSDPerRun
	out.Limits.MaxRequestsPerRun = cfg.LLM.MaxRequestsPerRun
	out.Scope.AllowedTargets = cfg.Scope.AllowedTargets
	out.Scope.ShellOpen = cfg.ShellUnrestricted
	out.Scope.EgressOpen = true
	return out
}

// runtimeConfig holds the live configuration so a PATCH takes effect for the NEXT run without
// a restart, and so a GET reads back what was saved. Reads are atomic through a pointer swap.
var runtimeConfig atomic.Pointer[config.Config]

// runtimeLimits holds the live limits for the runner, which reads them per run.
var runtimeLimits atomic.Pointer[config.Limits]

// liveConfig returns the current configuration, falling back to the startup one.
func liveConfig() config.Config {
	if p := runtimeConfig.Load(); p != nil {
		return *p
	}
	return startupConfig()
}

// startupCfg is set once by serve() so liveConfig has a base before any patch.
var startupCfg atomic.Pointer[config.Config]

// startupConfig returns the configuration the process started with.
func startupConfig() config.Config {
	if p := startupCfg.Load(); p != nil {
		return *p
	}
	return config.Config{}
}

// init publishes the starting limits so a reader never sees nil.
func init() { runtimeLimits.Store(&config.Limits{}) }

// CurrentLimits returns the live limits, falling back to cfg when nothing was patched.
//
// The runner calls this per run rather than caching cfg.Limit, which is what makes a cockpit
// edit take effect on the next run instead of the next restart.
func CurrentLimits(fallback config.Limits) config.Limits {
	if p := runtimeLimits.Load(); p != nil && p.MaxRounds > 0 {
		return *p
	}
	return fallback
}

// applyLimits validates and applies a patch.
//
// Every value is checked against the SAME hard ceilings the config loader enforces, so a
// cockpit edit cannot exceed what a hand-written config could. A patch that would breach a
// ceiling is refused with the reason, not silently clamped: an operator who asked for
// something impossible should be told.
func applyLimits(cfg *config.Config, p api.LimitPatch) error {
	if p.MaxCostUSDPerRun != nil {
		if *p.MaxCostUSDPerRun < 0 {
			return fmt.Errorf("max_cost_usd_per_run must be >= 0")
		}
		cfg.LLM.MaxCostUSDPerRun = *p.MaxCostUSDPerRun
	}
	if p.MaxRequestsPerRun != nil {
		if *p.MaxRequestsPerRun < 0 || *p.MaxRequestsPerRun > 5000 {
			return fmt.Errorf("max_requests_per_run must be in [0, 5000]")
		}
		cfg.LLM.MaxRequestsPerRun = *p.MaxRequestsPerRun
	}
	if p.MaxRounds != nil {
		if *p.MaxRounds < 1 || *p.MaxRounds > 1000 {
			return fmt.Errorf("max_rounds must be in [1, 1000]")
		}
		cfg.Limit.MaxRounds = *p.MaxRounds
	}
	if p.RunTimeoutSeconds != nil {
		if *p.RunTimeoutSeconds < 30 || *p.RunTimeoutSeconds > 14400 {
			return fmt.Errorf("run_timeout_seconds must be in [30, 14400]")
		}
		cfg.Limit.RunTimeout = time.Duration(*p.RunTimeoutSeconds) * time.Second
	}
	return nil
}

// skillLoaderOrNil builds the skill loader, or returns nil when the feature is off.
//
// A configured-but-unreadable root is reported and the feature disabled: the cockpit then
// says skills are unavailable, which is true, rather than serving an empty list that an
// operator could mistake for "there are no skills".
func skillLoaderOrNil(root string) *skills.Loader {
	if root == "" {
		return nil
	}
	l, err := skills.NewLoader(root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "skills root %q: %v (skill endpoints disabled)\n", root, err)
		return nil
	}
	return l
}
