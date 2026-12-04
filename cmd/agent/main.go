// Command agentx is the Phase 1 operator entry point.
//
// Subcommands:
//
//	agentx migrate up|down|down-all|status   apply/rollback embedded migrations
//	agentx doctor                            verify environment, config, database
//	agentx run --goal "..."                  execute one run to completion
//
// The binary depends only on cmd-level wiring: every behaviour worth testing
// lives in internal packages. There is no shell execution anywhere in this
// command set, and no configuration value is passed to exec.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/Yvf3s/agentx/internal/config"
)

// version is the Phase 1 delivery version. It is a constant, not a build flag:
// Phase 1 has no release pipeline (Phase 5 owns that).
const version = "0.1.0-phase1"

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	code := execute(ctx, os.Args[1:], os.Stdout, os.Stderr)
	os.Exit(code)
}

func execute(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return exitUsage
	}

	switch args[0] {
	case "migrate":
		return runMigrate(ctx, args[1:], stdout, stderr)
	case "doctor":
		return runDoctor(ctx, args[1:], stdout, stderr)
	case "healthcheck":
		return runHealthcheck(ctx, args[1:], stdout, stderr)
	case "run":
		return runAgent(ctx, args[1:], stdout, stderr)
	case "approval":
		return runApproval(ctx, args[1:], stdout, stderr)
	case "serve":
		return runServe(ctx, args[1:], stdout, stderr)
	case "version", "-v", "--version":
		fmt.Fprintf(stdout, "agentx %s\n", version)
		return exitOK
	case "help", "-h", "--help":
		usage(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n\n", args[0])
		usage(stderr)
		return exitUsage
	}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `agentx — Phase 1 CLI harness

usage:
  agentx migrate up                 apply all pending migrations
  agentx migrate down               roll back one migration
  agentx migrate down-all           roll back every migration (dev only)
  agentx migrate status             print current migration version
  agentx doctor                     check environment, config and database
  agentx run --goal "..."           execute one agent run
  agentx approval grant --run R --tool T --args JSON --by OPERATOR
                                    grant a one-shot approval (operator only)
  agentx approval revoke --id ID    revoke an approval
  agentx approval show --id ID      show an approval
  agentx serve [--addr 127.0.0.1:8787]
                                    start the local cockpit (API + SSE + WebUI)
  agentx healthcheck                probe the local cockpit over HTTP
  agentx version                    print version

configuration comes from the process environment; see .env.example.
`)
}

// exit codes are stable so scripts and tests can assert them.
const (
	exitOK          = 0
	exitFailure     = 1
	exitUsage       = 2
	exitConfig      = 3
	exitDatabase    = 4
	exitUnavailable = 5
)

// loadConfig reads and validates configuration, printing safe diagnostics.
func loadConfig(stderr io.Writer) (config.Config, bool) {
	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(stderr, "configuration error:\n%v\n", indent(err.Error()))
		fmt.Fprintf(stderr, "\nsee .env.example for the required variables\n")
		return config.Config{}, false
	}
	return cfg, true
}

func indent(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = "  " + l
	}
	return strings.Join(lines, "\n")
}

// flagSet builds a flag set whose errors do not abort the process.
func flagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func parseFlags(fs *flag.FlagSet, args []string, stderr io.Writer) bool {
	if err := fs.Parse(args); err != nil {
		fmt.Fprintf(stderr, "invalid arguments: %v\n", err)
		return false
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "unexpected positional argument(s): %v\n", fs.Args())
		return false
	}
	return true
}

// asErr unwraps a joined configuration error into a single line for tests.
func asErr(err error) error {
	if err == nil {
		return nil
	}
	var joined interface{ Unwrap() []error }
	if errors.As(err, &joined) {
		parts := joined.Unwrap()
		if len(parts) > 0 {
			return parts[0]
		}
	}
	return err
}
