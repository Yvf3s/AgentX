package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/golang-migrate/migrate/v4"
	migratepgx "github.com/golang-migrate/migrate/v4/database/pgx/v5"
	"github.com/golang-migrate/migrate/v4/source/iofs"
	_ "github.com/jackc/pgx/v5/stdlib" // database/sql driver used by golang-migrate

	"github.com/Yvf3s/agentx/internal/config"
	"github.com/Yvf3s/agentx/migrations"
)

// ErrMigrationNotApplied reports a rollback attempted with no recorded version.
var ErrMigrationNotApplied = errors.New("store: no applied migrations")

// ErrMigrationDirty reports a migration run that failed midway. golang-migrate
// marks the schema dirty in that state; automatic recovery is refused on
// purpose so a human decides how to reconcile partial DDL.
var ErrMigrationDirty = errors.New("store: migration state is dirty; manual intervention required (fix the schema, then force a version)")

// MigrationStatus is a read-only snapshot of the migration state.
type MigrationStatus struct {
	// Applied is false when no version has been recorded yet.
	Applied bool
	Version int64
	Dirty   bool
}

// String renders the status for CLI output.
func (s MigrationStatus) String() string {
	if !s.Applied {
		return "no migrations applied"
	}
	return fmt.Sprintf("version=%d dirty=%t", s.Version, s.Dirty)
}

// migrationTimeout bounds one migration run. DDL on a local dev database is
// sub-second; a minute leaves headroom without hiding a runaway statement.
const migrationTimeout = time.Minute

// withMigrator opens a golang-migrate instance against the embedded SQL set and
// calls fn. The instance, the database handle and the source are always closed.
func withMigrator(ctx context.Context, db config.DB, fn func(*migrate.Migrate) error) error {
	if db.URL == "" {
		return ErrNoDatabase
	}

	src, err := iofs.New(migrations.Source(), ".")
	if err != nil {
		return fmt.Errorf("store: load embedded migrations: %w", err)
	}

	sqlDB, err := sql.Open("pgx", db.URL)
	if err != nil {
		// Do not wrap the driver error blindly: it may echo the DSN.
		return fmt.Errorf("store: open migration connection: %v", redactErr(err, db.URL))
	}
	// golang-migrate manages its own concurrency; keep the pool tiny.
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)

	// Bound the acquisition of a migration connection; the individual
	// migration statements are bounded by golang-migrate's own driver
	// settings and the caller's context.
	acqCtx, cancel := context.WithTimeout(ctx, migrationTimeout)
	defer cancel()
	if pingErr := sqlDB.PingContext(acqCtx); pingErr != nil {
		_ = sqlDB.Close()
		return fmt.Errorf("store: migration connection: %v", redactErr(pingErr, db.URL))
	}

	driver, err := migratepgx.WithInstance(sqlDB, &migratepgx.Config{})
	if err != nil {
		_ = sqlDB.Close()
		return fmt.Errorf("store: init migration driver: %w", err)
	}

	m, err := migrate.NewWithInstance("iofs", src, "pgx5", driver)
	if err != nil {
		_ = src.Close()
		_ = sqlDB.Close()
		return fmt.Errorf("store: init migrator: %w", err)
	}

	defer func() {
		// Closing m closes both the source and the database driver.
		_, _ = m.Close()
	}()

	return fn(m)
}

// MigrateUp applies every pending migration. It is idempotent: re-running a
// fully applied set is a no-op and returns nil.
func MigrateUp(ctx context.Context, db config.DB) (before MigrationStatus, err error) {
	err = withMigrator(ctx, db, func(m *migrate.Migrate) error {
		// `before` is the state observed BEFORE applying, used only for the dirty
		// check and for the caller's "from" display. The applied version is read
		// again after m.Up() by the caller via MigrationStatusOf.
		if st, statErr := readStatus(m); statErr == nil {
			before = st
			if st.Dirty {
				return ErrMigrationDirty
			}
		}
		if upErr := m.Up(); upErr != nil && !errors.Is(upErr, migrate.ErrNoChange) {
			// The migrator connection may be left in an aborted transaction, so
			// a status re-read can itself fail. Fall back to describing the
			// failure: a failed migration is never silently retried either way.
			if st, statErr := readStatus(m); statErr == nil && st.Dirty {
				return fmt.Errorf("%w: %v", ErrMigrationDirty, upErr)
			}
			return fmt.Errorf("store: apply migrations failed (schema may be dirty; check `agentx migrate status`): %w", upErr)
		}
		return nil
	})
	return before, err
}

// MigrateDown reverses one migration step.
func MigrateDown(ctx context.Context, db config.DB) error {
	return withMigrator(ctx, db, func(m *migrate.Migrate) error {
		if st, statErr := readStatus(m); statErr == nil && !st.Applied {
			return fmt.Errorf("%w: no applied migrations; nothing to roll back", ErrMigrationNotApplied)
		}
		if st, statErr := readStatus(m); statErr == nil && st.Dirty {
			return ErrMigrationDirty
		}
		if downErr := m.Steps(-1); downErr != nil && !errors.Is(downErr, migrate.ErrNoChange) {
			return fmt.Errorf("store: roll back migration failed (schema may be dirty): %w", downErr)
		}
		return nil
	})
}

// MigrateDownAll reverses every applied migration (development only).
//
// It refuses to run when no version is recorded: golang-migrate would otherwise
// execute the final step against an already-empty schema, print success and
// leave the operator believing everything was reversed cleanly.
func MigrateDownAll(ctx context.Context, db config.DB) error {
	return withMigrator(ctx, db, func(m *migrate.Migrate) error {
		if st, statErr := readStatus(m); statErr == nil && !st.Applied {
			return fmt.Errorf("%w: no applied migrations; nothing to roll back", ErrMigrationNotApplied)
		}
		if st, statErr := readStatus(m); statErr == nil && st.Dirty {
			return ErrMigrationDirty
		}
		if downErr := m.Down(); downErr != nil && !errors.Is(downErr, migrate.ErrNoChange) {
			return fmt.Errorf("store: roll back all migrations failed (schema may be dirty): %w", downErr)
		}
		return nil
	})
}

// MigrationStatus reports the recorded version without modifying anything.
func MigrationStatusOf(ctx context.Context, db config.DB) (MigrationStatus, error) {
	var out MigrationStatus
	err := withMigrator(ctx, db, func(m *migrate.Migrate) error {
		st, statErr := readStatus(m)
		if statErr != nil {
			return statErr
		}
		out = st
		return nil
	})
	return out, err
}

func readStatus(m *migrate.Migrate) (MigrationStatus, error) {
	version, dirty, err := m.Version()
	switch {
	case errors.Is(err, migrate.ErrNilVersion):
		return MigrationStatus{Applied: false}, nil
	case err != nil:
		return MigrationStatus{}, fmt.Errorf("store: read migration version: %w", err)
	default:
		return MigrationStatus{Applied: true, Version: int64(version), Dirty: dirty}, nil
	}
}

// redactErr replaces any occurrence of the DSN's password inside a driver error
// so connection failures can be logged safely.
func redactErr(err error, dsn string) error {
	if err == nil {
		return nil
	}
	return errors.New(config.RedactDSNPassword(err.Error()))
}
