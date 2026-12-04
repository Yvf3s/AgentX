//go:build integration

package integration

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/migrations"
)

// TestMigrateDownSingleStep covers the one-step rollback path used by
// `agentx migrate down`. It was untested before the delivery audit.
func TestMigrateDownSingleStep(t *testing.T) {
	dsn := testDSN(t)
	resetSchema(t, dsn)
	db := testDBConfig(dsn)
	ctx := context.Background()

	if _, err := store.MigrateUp(ctx, db); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}

	before, err := store.MigrationStatusOf(ctx, db)
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if !before.Applied || before.Version < 1 {
		t.Fatalf("unexpected status before down: %v", before)
	}

	if err := store.MigrateDown(ctx, db); err != nil {
		t.Fatalf("MigrateDown: %v", err)
	}

	after, err := store.MigrationStatusOf(ctx, db)
	if err != nil {
		t.Fatalf("status after down: %v", err)
	}
	if after.Applied && after.Version >= before.Version {
		t.Fatalf("version did not decrease: before=%v after=%v", before, after)
	}
	if !after.Applied {
		// Rolled back to nothing: the tables must be gone.
		assertTableMissing(t, dsn, "runs")
	}

	// Applying up again must succeed and be idempotent.
	if _, err := store.MigrateUp(ctx, db); err != nil {
		t.Fatalf("MigrateUp after single-step down: %v", err)
	}
	assertTableExists(t, dsn, "runs")
}

// TestMigrationDirtyStateIsRefused proves a dirty schema is never auto-repaired.
// The dirty flag is set the same way golang-migrate sets it: a migration that
// fails midway. Here the failure is simulated by inserting a conflicting table
// so the up migration's CREATE TABLE fails inside its transaction.
func TestMigrationDirtyStateIsRefused(t *testing.T) {
	dsn := testDSN(t)
	resetSchema(t, dsn)
	db := testDBConfig(dsn)
	ctx := context.Background()

	// Pre-create a conflicting object so 0001 fails on CREATE TABLE runs.
	execSQL(t, dsn, "create table runs (id text primary key)")

	_, err := store.MigrateUp(ctx, db)
	if err == nil {
		t.Fatal("expected the migration to fail")
	}
	// golang-migrate leaves the connection in an aborted transaction in this
	// scenario, so the sentinel may not be recoverable; what matters is that
	// the failure is reported and never treated as success.
	if !errors.Is(err, store.ErrMigrationDirty) && !strings.Contains(err.Error(), "apply migrations failed") {
		t.Fatalf("error = %v, want a migration failure report", err)
	}

	// A second attempt must refuse rather than retry blindly.
	st, statusErr := store.MigrationStatusOf(ctx, db)
	if statusErr != nil {
		t.Fatalf("status: %v", statusErr)
	}
	if !st.Dirty {
		t.Fatalf("schema should be dirty after a failed migration, got %v", st)
	}
	if _, err := store.MigrateUp(ctx, db); !errors.Is(err, store.ErrMigrationDirty) {
		t.Fatalf("second MigrateUp = %v, want ErrMigrationDirty", err)
	}
	if err := store.MigrateDownAll(ctx, db); !errors.Is(err, store.ErrMigrationDirty) {
		t.Fatalf("MigrateDownAll on dirty = %v, want ErrMigrationDirty", err)
	}

	// Leave the database usable for other tests. The lock is already held by this
	// test, so reset without re-acquiring it (a second session lock would block).
	resetSchemaUnlocked(t, dsn)
}

// TestNoDatabaseGuard checks the nil-store paths fail closed.
func TestNoDatabaseGuard(t *testing.T) {
	var s *store.Store
	if err := s.Ping(context.Background()); !errors.Is(err, store.ErrNoDatabase) {
		t.Errorf("nil store Ping = %v, want ErrNoDatabase", err)
	}
	if err := s.InTx(context.Background(), func(context.Context, store.Tx) error { return nil }); !errors.Is(err, store.ErrNoDatabase) {
		t.Errorf("nil store InTx = %v, want ErrNoDatabase", err)
	}
	s.Close() // must not panic

	if _, err := store.Open(context.Background(), testDBConfig("")); !errors.Is(err, store.ErrNoDatabase) {
		t.Errorf("Open with empty DSN = %v, want ErrNoDatabase", err)
	}
}
func execSQL(t *testing.T, dsn, stmt string) {
	t.Helper()
	db := openRaw(t, dsn)
	defer db.Close()
	if _, err := db.ExecContext(context.Background(), stmt); err != nil {
		t.Fatalf("exec %q: %v", stmt, err)
	}
}

// TestRollbackOnEmptySchemaIsRefused pins the review finding: with no recorded
// version, golang-migrate would run the last step against an almost-empty schema,
// print success, and leave the operator believing the rollback was clean.
func TestRollbackOnEmptySchemaIsRefused(t *testing.T) {
	dsn := testDSN(t)
	resetSchema(t, dsn)
	db := testDBConfig(dsn)
	ctx := context.Background()

	if err := store.MigrateDownAll(ctx, db); !errors.Is(err, store.ErrMigrationNotApplied) {
		t.Fatalf("MigrateDownAll on empty schema = %v, want ErrMigrationNotApplied", err)
	}
	if err := store.MigrateDown(ctx, db); !errors.Is(err, store.ErrMigrationNotApplied) {
		t.Fatalf("MigrateDown on empty schema = %v, want ErrMigrationNotApplied", err)
	}

	// Up still works after the refusal.
	if _, err := store.MigrateUp(ctx, db); err != nil {
		t.Fatalf("MigrateUp after refusal: %v", err)
	}
	// And a real down-all from a applied schema still succeeds.
	if err := store.MigrateDownAll(ctx, db); err != nil {
		t.Fatalf("MigrateDownAll after up: %v", err)
	}
}

// TestMigrateUpReportsAppliedVersion pins the review finding: after applying on a
// fresh database, the reported status must be the applied version, not "no
// migrations applied".
func TestMigrateUpReportsAppliedVersion(t *testing.T) {
	dsn := testDSN(t)
	resetSchema(t, dsn)
	db := testDBConfig(dsn)
	ctx := context.Background()

	before, err := store.MigrateUp(ctx, db)
	if err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}
	if before.Applied {
		t.Errorf("before = %v, want not applied on a fresh database", before)
	}

	after, err := store.MigrationStatusOf(ctx, db)
	if err != nil {
		t.Fatalf("MigrationStatusOf: %v", err)
	}
	if !after.Applied || after.Version < 1 {
		t.Fatalf("after = %v, want an applied version >= 1", after)
	}
	// The applied version must equal the number of embedded migrations.
	entries, err := migrations.List()
	if err != nil {
		t.Fatalf("migrations.List: %v", err)
	}
	if after.Version != int64(len(entries)) {
		t.Fatalf("applied version = %d, want %d", after.Version, len(entries))
	}
}
