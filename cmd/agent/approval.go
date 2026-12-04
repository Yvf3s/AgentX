package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"time"

	"github.com/Yvf3s/agentx/internal/approval"
	"github.com/Yvf3s/agentx/internal/config"
	"github.com/Yvf3s/agentx/internal/policy"
	"github.com/Yvf3s/agentx/internal/tools"
)

// runApproval implements the operator-only approval commands.
//
// This is the ONLY way an approval is created. There is no model- or tool-facing
// path to Create: the CLI is the operator's identity, and granted_by is required.
func runApproval(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: agentx approval grant|revoke|show ...")
		return exitUsage
	}

	cfg, ok := loadConfig(stderr)
	if !ok {
		return exitConfig
	}

	switch args[0] {
	case "grant":
		return approvalGrant(ctx, cfg, args[1:], stdout, stderr)
	case "revoke":
		return approvalRevoke(ctx, cfg, args[1:], stdout, stderr)
	case "show":
		return approvalShow(ctx, cfg, args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown approval action %q\n", args[0])
		return exitUsage
	}
}

func approvalGrant(ctx context.Context, cfg config.Config, args []string, stdout, stderr io.Writer) int {
	fs := flagSet("approval grant")
	runID := fs.String("run", "", "run id the approval is bound to (required)")
	toolID := fs.String("tool", "", "tool id the approval is bound to (required)")
	argsJSON := fs.String("args", "{}", "exact tool arguments as JSON (required to match the call)")
	grantedBy := fs.String("by", "", "operator identity (required)")
	ttl := fs.Duration("ttl", 15*time.Minute, "validity window")
	if !parseFlags(fs, args, stderr) {
		return exitUsage
	}
	if *runID == "" || *toolID == "" || *grantedBy == "" {
		fmt.Fprintln(stderr, "approval grant: --run, --tool and --by are required")
		return exitUsage
	}

	s, err := openStore(ctx, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "database error: %v\n", err)
		return exitDatabase
	}
	defer s.Close()

	id, idErr := newApprovalID()
	if idErr != nil {
		fmt.Fprintf(stderr, "cannot generate approval id: %v\n", idErr)
		return exitFailure
	}

	a, err := approval.NewRepository(s).Create(ctx, policy.Approval{
		ID:         id,
		RunID:      *runID,
		ToolID:     *toolID,
		ArgsDigest: tools.ArgsDigest([]byte(*argsJSON)),
		GrantedBy:  *grantedBy,
		ExpiresAt:  time.Now().Add(*ttl),
	})
	if err != nil {
		fmt.Fprintf(stderr, "cannot create approval: %v\n", err)
		return exitDatabase
	}
	fmt.Fprintf(stdout, "approval %s granted for run=%s tool=%s by=%s expires=%s\n",
		a.ID, a.RunID, a.ToolID, a.GrantedBy, a.ExpiresAt.Format(time.RFC3339))
	fmt.Fprintf(stdout, "args_digest=%s\n", a.ArgsDigest)
	return exitOK
}

func approvalRevoke(ctx context.Context, cfg config.Config, args []string, stdout, stderr io.Writer) int {
	fs := flagSet("approval revoke")
	id := fs.String("id", "", "approval id (required)")
	reason := fs.String("reason", "", "revocation reason")
	if !parseFlags(fs, args, stderr) {
		return exitUsage
	}
	if *id == "" {
		fmt.Fprintln(stderr, "approval revoke: --id is required")
		return exitUsage
	}

	s, err := openStore(ctx, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "database error: %v\n", err)
		return exitDatabase
	}
	defer s.Close()

	if err := approval.NewRepository(s).Revoke(ctx, *id, *reason); err != nil {
		fmt.Fprintf(stderr, "cannot revoke: %v\n", err)
		return exitDatabase
	}
	fmt.Fprintf(stdout, "approval %s revoked\n", *id)
	return exitOK
}

func approvalShow(ctx context.Context, cfg config.Config, args []string, stdout, stderr io.Writer) int {
	fs := flagSet("approval show")
	id := fs.String("id", "", "approval id (required)")
	if !parseFlags(fs, args, stderr) {
		return exitUsage
	}
	if *id == "" {
		fmt.Fprintln(stderr, "approval show: --id is required")
		return exitUsage
	}

	s, err := openStore(ctx, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "database error: %v\n", err)
		return exitDatabase
	}
	defer s.Close()

	a, err := approval.NewRepository(s).Get(ctx, *id)
	if err != nil {
		fmt.Fprintf(stderr, "cannot load approval: %v\n", err)
		return exitDatabase
	}
	fmt.Fprintf(stdout, "id=%s run=%s tool=%s by=%s expires=%s consumed=%t\n",
		a.ID, a.RunID, a.ToolID, a.GrantedBy, a.ExpiresAt.Format(time.RFC3339), !a.ConsumedAt.IsZero())
	fmt.Fprintf(stdout, "args_digest=%s\n", a.ArgsDigest)
	return exitOK
}

func newApprovalID() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "appr-" + hex.EncodeToString(buf), nil
}
