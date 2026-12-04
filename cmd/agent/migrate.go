package main

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/Yvf3s/agentx/internal/config"
	"github.com/Yvf3s/agentx/internal/store"
)

func runMigrate(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: agentx migrate up|down|down-all|status")
		return exitUsage
	}

	action := args[0]
	fs := flagSet("migrate")
	if !parseFlags(fs, args[1:], stderr) {
		return exitUsage
	}

	// Migrations use the migration-only configuration: they open a database and
	// nothing else. Loading the full runtime config here would make an LLM provider
	// problem abort a schema migration (see config.MigrationConfig).
	cfg, ok := loadMigrationConfig(stderr)
	if !ok {
		return exitConfig
	}

	switch action {
	case "up":
		before, err := store.MigrateUp(ctx, cfg.DB)
		if err != nil {
			return reportDBError(stderr, err)
		}
		after, err := store.MigrationStatusOf(ctx, cfg.DB)
		if err != nil {
			return reportDBError(stderr, err)
		}
		fmt.Fprintf(stdout, "migrate up: %s -> %s\n", before, after)
		return exitOK

	case "down":
		if cfg.IsProd() {
			fmt.Fprintln(stderr, "refusing to roll back migrations with APP_ENV=prod")
			return exitConfig
		}
		if err := store.MigrateDown(ctx, cfg.DB); err != nil {
			return reportDBError(stderr, err)
		}
		after, err := store.MigrationStatusOf(ctx, cfg.DB)
		if err != nil {
			return reportDBError(stderr, err)
		}
		fmt.Fprintf(stdout, "migrate down: now %s\n", after)
		return exitOK

	case "down-all":
		if cfg.IsProd() {
			fmt.Fprintln(stderr, "refusing to roll back migrations with APP_ENV=prod")
			return exitConfig
		}
		if err := store.MigrateDownAll(ctx, cfg.DB); err != nil {
			return reportDBError(stderr, err)
		}
		fmt.Fprintln(stdout, "migrate down-all: done")
		return exitOK

	case "status":
		st, err := store.MigrationStatusOf(ctx, cfg.DB)
		if err != nil {
			return reportDBError(stderr, err)
		}
		fmt.Fprintf(stdout, "migration status: %s\n", st)
		return exitOK

	default:
		fmt.Fprintf(stderr, "unknown migrate action %q\n", action)
		return exitUsage
	}
}

// loadMigrationConfig reads the migration-only configuration, printing safe
// diagnostics. It deliberately does not validate the LLM provider: a migration
// never calls a model, and a provider typo must not be reported as a database
// failure at container start.
func loadMigrationConfig(stderr io.Writer) (config.MigrationConfig, bool) {
	cfg, err := config.LoadMigration()
	if err != nil {
		fmt.Fprintf(stderr, "migration configuration error:\n%v\n", indent(err.Error()))
		fmt.Fprintf(stderr, "\nDATABASE_URL (and optionally APP_ENV, DB_POOL_MAX_CONNS/DB_CONNECT_TIMEOUT) are required for migrations\n")
		return config.MigrationConfig{}, false
	}
	return cfg, true
}

// reportDBError renders database failures without leaking the DSN.
func reportDBError(stderr io.Writer, err error) int {
	if errors.Is(err, store.ErrMigrationDirty) {
		fmt.Fprintf(stderr, "migration failed and left the schema dirty: %v\n", err)
		fmt.Fprintln(stderr, "inspect the database, fix the schema, then re-run after forcing the version")
		return exitDatabase
	}
	fmt.Fprintf(stderr, "database error: %v\n", err)
	return exitDatabase
}

// openStore opens the pool with the configured bounds.
func openStore(ctx context.Context, cfg config.Config) (*store.Store, error) {
	return store.Open(ctx, cfg.DB)
}
