//go:build integration

// Package integration holds tests that require a real PostgreSQL server.
//
// They are skipped unless TEST_POSTGRES_DSN is set: PROJECT_SPEC §9 forbids
// marking an unrun test as passed, so the skip message states the reason.
package integration

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/Yvf3s/agentx/internal/config"
	"github.com/Yvf3s/agentx/internal/store"
	"github.com/Yvf3s/agentx/migrations"
)

// testDSN returns the DSN for the isolated test database or skips the test.
func testDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("TEST_POSTGRES_DSN")
	if dsn == "" {
		t.Skip("SKIP: TEST_POSTGRES_DSN not set; set it to run PostgreSQL integration tests")
	}
	return dsn
}

func testDBConfig(dsn string) config.DB {
	return config.DB{URL: dsn, MaxConns: 4, ConnectTimeout: 5 * time.Second}
}

// resetSchema drops everything the tests create, so each test starts from a
// known empty schema. Only runs against TEST_POSTGRES_DSN.
//
// It takes the cross-process advisory lock and holds it until the test ends, so a
// parallel test package (cmd/agent also resets this database) cannot drop the
// schema while this test is migrating or asserting.
func resetSchema(t *testing.T, dsn string) {
	t.Helper()
	// Hold the lock until the test ends: a parallel package resets this same
	// database, and releasing after the reset alone would let it wipe the schema
	// while this test is still migrating or asserting.
	lockSchemaForTest(t, dsn)
	resetSchemaUnlocked(t, dsn)
}

// resetSchemaUnlocked performs the reset without taking the lock. Callers must
// already hold it.
func resetSchemaUnlocked(t *testing.T, dsn string) {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer db.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Guard rail: refuse to wipe a database that is not named *_test.
	var name string
	if err := db.QueryRowContext(ctx, "select current_database()").Scan(&name); err != nil {
		t.Fatalf("current_database: %v", err)
	}
	if len(name) < 5 || name[len(name)-5:] != "_test" {
		t.Fatalf("refusing to reset database %q: test databases must end in _test", name)
	}

	stmts := []string{
		"drop schema if exists public cascade",
		"create schema if not exists public",
	}
	for _, s := range stmts {
		if _, err := db.ExecContext(ctx, s); err != nil {
			t.Fatalf("%q: %v", s, err)
		}
	}
}

func migrationCount(t *testing.T) int {
	t.Helper()
	entries, err := migrations.List()
	if err != nil {
		t.Fatalf("migrations.List: %v", err)
	}
	return len(entries)
}

func TestMigrateUpIsIdempotent(t *testing.T) {
	dsn := testDSN(t)
	resetSchema(t, dsn)
	db := testDBConfig(dsn)

	before, err := store.MigrateUp(context.Background(), db)
	if err != nil {
		t.Fatalf("first MigrateUp: %v", err)
	}
	if before.Applied {
		t.Errorf("expected fresh database to report no applied version, got %v", before)
	}

	st, err := store.MigrationStatusOf(context.Background(), db)
	if err != nil {
		t.Fatalf("MigrationStatusOf: %v", err)
	}
	if !st.Applied || st.Dirty {
		t.Fatalf("status after up = %v, want applied and clean", st)
	}
	if st.Version != int64(migrationCount(t)) {
		t.Errorf("version = %d, want %d", st.Version, migrationCount(t))
	}

	// Re-applying must be a no-op.
	if _, err := store.MigrateUp(context.Background(), db); err != nil {
		t.Fatalf("second MigrateUp (idempotency): %v", err)
	}
	st2, err := store.MigrationStatusOf(context.Background(), db)
	if err != nil {
		t.Fatalf("MigrationStatusOf after re-apply: %v", err)
	}
	if st2 != st {
		t.Errorf("status changed after idempotent up: %v -> %v", st, st2)
	}
}

func TestMigrateDownAndUpAgain(t *testing.T) {
	dsn := testDSN(t)
	resetSchema(t, dsn)
	db := testDBConfig(dsn)

	if _, err := store.MigrateUp(context.Background(), db); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}
	if err := store.MigrateDownAll(context.Background(), db); err != nil {
		t.Fatalf("MigrateDownAll: %v", err)
	}

	st, err := store.MigrationStatusOf(context.Background(), db)
	if err != nil {
		t.Fatalf("MigrationStatusOf after down: %v", err)
	}
	if st.Applied {
		t.Errorf("status after down-all = %v, want no applied version", st)
	}

	// The down migration must really remove the tables.
	assertTableMissing(t, dsn, "runs")
	assertTableMissing(t, dsn, "run_events")

	if _, err := store.MigrateUp(context.Background(), db); err != nil {
		t.Fatalf("MigrateUp after down: %v", err)
	}
	assertTableExists(t, dsn, "runs")
}

func TestMigrationStatusOnEmptyDatabase(t *testing.T) {
	dsn := testDSN(t)
	resetSchema(t, dsn)

	st, err := store.MigrationStatusOf(context.Background(), testDBConfig(dsn))
	if err != nil {
		t.Fatalf("MigrationStatusOf: %v", err)
	}
	if st.Applied {
		t.Errorf("fresh database reports applied version %v", st)
	}
	if st.String() != "no migrations applied" {
		t.Errorf("String() = %q", st.String())
	}
}

func TestOpenReboundsAfterConnectionRefused(t *testing.T) {
	// A bad DSN must fail with a bounded error and must not leak the password.
	bad := "postgres://user:topsecret@127.0.0.1:1/none?sslmode=disable&connect_timeout=1"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	start := time.Now()
	_, err := store.Open(ctx, config.DB{URL: bad, MaxConns: 1, ConnectTimeout: 2 * time.Second})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected connection error")
	}
	if elapsed > 4*time.Second {
		t.Errorf("open took %s, expected to respect the connect timeout", elapsed)
	}
	if strings.Contains(err.Error(), "topsecret") {
		t.Errorf("error message leaks password: %v", err)
	}
}

func TestInTxRollsBack(t *testing.T) {
	dsn := testDSN(t)
	resetSchema(t, dsn)
	db := testDBConfig(dsn)
	if _, err := store.MigrateUp(context.Background(), db); err != nil {
		t.Fatalf("MigrateUp: %v", err)
	}

	s, err := store.Open(context.Background(), db)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	sentinel := errors.New("boom")
	err = s.InTx(context.Background(), func(ctx context.Context, tx store.Tx) error {
		if _, execErr := tx.Exec(ctx, "insert into runs (id, goal, status) values ('tx-rollback', 'g', 'CREATED')"); execErr != nil {
			return execErr
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("InTx error = %v, want sentinel", err)
	}

	var count int
	if err := s.Pool().QueryRow(context.Background(), "select count(*) from runs where id = 'tx-rollback'").Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 0 {
		t.Errorf("rollback failed: found %d row(s)", count)
	}

	// Commit path must persist.
	if err := s.InTx(context.Background(), func(ctx context.Context, tx store.Tx) error {
		_, execErr := tx.Exec(ctx, "insert into runs (id, goal, status) values ('tx-commit', 'g', 'CREATED')")
		return execErr
	}); err != nil {
		t.Fatalf("InTx commit: %v", err)
	}
	if err := s.Pool().QueryRow(context.Background(), "select count(*) from runs where id = 'tx-commit'").Scan(&count); err != nil {
		t.Fatalf("count: %v", err)
	}
	if count != 1 {
		t.Errorf("commit failed: found %d row(s)", count)
	}
}

func TestPoolIsBounded(t *testing.T) {
	dsn := testDSN(t)
	s, err := store.Open(context.Background(), config.DB{URL: dsn, MaxConns: 2, ConnectTimeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()

	stats := s.Stats()
	if stats["max"] != 2 {
		t.Errorf("pool max = %d, want 2 (pool must be bounded by config)", stats["max"])
	}
}

func assertTableExists(t *testing.T, dsn, table string) {
	t.Helper()
	if !tableExists(t, dsn, table) {
		t.Errorf("table %q should exist", table)
	}
}

func assertTableMissing(t *testing.T, dsn, table string) {
	t.Helper()
	if tableExists(t, dsn, table) {
		t.Errorf("table %q should have been dropped", table)
	}
}

func tableExists(t *testing.T, dsn, table string) bool {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer db.Close()
	var exists bool
	err = db.QueryRow("select exists (select 1 from information_schema.tables where table_schema='public' and table_name=$1)", table).Scan(&exists)
	if err != nil {
		t.Fatalf("tableExists: %v", err)
	}
	return exists
}

// openRaw opens a database/sql handle for direct DDL in tests.
func openRaw(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open raw: %v", err)
	}
	return db
}
