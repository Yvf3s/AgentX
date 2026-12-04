// Package store owns the PostgreSQL connection pool and migration application.
//
// Design constraints:
//   - The pool is bounded (config.DB.MaxConns); every query carries a context.
//   - Connection acquisition and statement execution always have deadlines.
//   - Migrations are applied inside golang-migrate's own locking; the binary is
//     the deployment unit, so the SQL set is embedded (see migrations package).
//
// This package must not import domain packages: it is the lowest layer.
package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Yvf3s/agentx/internal/config"
)

// ErrNoDatabase is returned when the caller tries to use a nil store.
var ErrNoDatabase = errors.New("store: no database configured")

// Store wraps a bounded pgxpool.Pool.
type Store struct {
	pool    *pgxpool.Pool
	timeout time.Duration
}

// Open builds a pool, verifies connectivity within the configured connect
// timeout, and returns the store. The caller owns Close.
func Open(ctx context.Context, cfg config.DB) (*Store, error) {
	if cfg.URL == "" {
		return nil, ErrNoDatabase
	}

	poolCfg, err := pgxpool.ParseConfig(cfg.URL)
	if err != nil {
		// Never echo the DSN: it may carry a password.
		return nil, fmt.Errorf("store: parse DATABASE_URL: %w", err)
	}

	poolCfg.MaxConns = cfg.MaxConns
	poolCfg.MinConns = min(1, cfg.MaxConns)
	poolCfg.MaxConnLifetime = 30 * time.Minute
	poolCfg.MaxConnIdleTime = 5 * time.Minute
	poolCfg.HealthCheckPeriod = 30 * time.Second
	poolCfg.ConnConfig.ConnectTimeout = cfg.ConnectTimeout

	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, fmt.Errorf("store: create pool: %w", err)
	}

	s := &Store{pool: pool, timeout: cfg.ConnectTimeout}

	pingCtx, cancel := context.WithTimeout(ctx, cfg.ConnectTimeout)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("store: ping: %w", err)
	}
	return s, nil
}

// Pool exposes the underlying pool for repositories in higher layers.
func (s *Store) Pool() *pgxpool.Pool {
	if s == nil {
		return nil
	}
	return s.pool
}

// Timeout is the per-operation default budget.
func (s *Store) Timeout() time.Duration { return s.timeout }

// Close releases all pooled connections. Safe on a nil store.
func (s *Store) Close() {
	if s == nil || s.pool == nil {
		return
	}
	s.pool.Close()
}

// Ping checks connectivity with a bounded context.
func (s *Store) Ping(ctx context.Context) error {
	if s == nil || s.pool == nil {
		return ErrNoDatabase
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	return s.pool.Ping(ctx)
}

// Stats reports pool counters for diagnostics.
func (s *Store) Stats() map[string]int32 {
	if s == nil || s.pool == nil {
		return nil
	}
	st := s.pool.Stat()
	return map[string]int32{
		"acquired":      st.AcquiredConns(),
		"idle":          st.IdleConns(),
		"total":         st.TotalConns(),
		"max":           st.MaxConns(),
		"acquire_count": int32(st.EmptyAcquireCount()),
	}
}

// Tx is the transaction surface exposed to repositories.
type Tx = pgx.Tx

// ErrTxClosed marks a commit/rollback attempted on a finished transaction.
// pgx exports no sentinel for this; the condition is benign during cleanup.
var ErrTxClosed = errors.New("tx is closed")

// InTx runs fn inside a transaction, rolling back on error or panic.
func (s *Store) InTx(ctx context.Context, fn func(ctx context.Context, tx Tx) error) error {
	if s == nil || s.pool == nil {
		return ErrNoDatabase
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: begin: %w", err)
	}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback(context.Background())
			panic(p)
		}
	}()

	if err := fn(ctx, tx); err != nil {
		if rbErr := tx.Rollback(context.Background()); rbErr != nil && !errors.Is(rbErr, ErrTxClosed) {
			return errors.Join(err, fmt.Errorf("store: rollback: %w", rbErr))
		}
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: commit: %w", err)
	}
	return nil
}
