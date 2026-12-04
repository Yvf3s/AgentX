//go:build integration

package integration

import (
	"context"
	"database/sql"
	"sync"
	"testing"
	"time"
)

// schemaLockKey is a PostgreSQL advisory lock key shared by every test that
// drops and recreates the public schema.
//
// Why: several test packages (tests/integration and cmd/agent) run in parallel
// against the same *_test database. Each resets the schema before it starts, so
// without a lock one package's reset deletes the tables another package is
// using, producing spurious "relation does not exist" failures. The lock makes
// the reset-and-run section mutually exclusive across processes.
const schemaLockKey int64 = 1554246430 // shared with cmd/agent wiring tests

// schemaLockWait bounds how long this package waits for cmd/agent to release the schema
// lock. It must outlast the sibling suite (measured ~335s under contention), otherwise the
// loser of the race reports a timeout that reads like a defect in the test that happened to
// run first. Keep this value in sync with cmd/agent/schemalock_integration_test.go.
const schemaLockWait = 15 * time.Minute

// lockSchemaForTest acquires the schema lock and releases it at test cleanup, so
// the whole test (not only its setup) is protected from a parallel package that
// drops the schema. Returns the release function for callers that want to free it
// early.
func lockSchemaForTest(t *testing.T, dsn string) func() {
	t.Helper()

	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open lock connection: %v", err)
	}
	// schemaLockWait, not 30s. The sibling package (cmd/agent) holds this lock for its
	// ENTIRE suite — measured 335s under contention — so a 30s wait made whichever test ran
	// first fail with "acquire schema lock: context deadline exceeded" on a package that
	// passes in 51s on its own. That failure looked like a logic defect in the test
	// (TestRunDeletionDoesNotDestroySharedEvidence reported 30.00s, passing in 0.39s alone).
	ctx, cancel := context.WithTimeout(context.Background(), schemaLockWait)
	defer cancel()

	conn, err := db.Conn(ctx)
	if err != nil {
		_ = db.Close()
		t.Fatalf("lock connection: %v", err)
	}
	if _, err := conn.ExecContext(ctx, "select pg_advisory_lock($1)", schemaLockKey); err != nil {
		_ = conn.Close()
		_ = db.Close()
		t.Fatalf("acquire schema lock: %v", err)
	}

	var once sync.Once
	release := func() {
		once.Do(func() {
			relCtx, relCancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer relCancel()
			if _, err := conn.ExecContext(relCtx, "select pg_advisory_unlock($1)", schemaLockKey); err != nil {
				t.Logf("release schema lock: %v", err)
			}
			_ = conn.Close()
			_ = db.Close()
		})
	}
	t.Cleanup(release)
	return release
}
