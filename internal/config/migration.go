package config

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// MigrationConfig is the configuration a schema migration needs, and nothing else.
//
// Why this type exists: `agentx migrate up` runs in the container entrypoint BEFORE
// the server starts. It used to call Load(), which validates the whole runtime
// configuration including the LLM provider. That made a model misconfiguration
// abort a database migration: `APP_ENV=prod` with `LLM_PROVIDER=fake` produced
//
//	configuration error: LLM_PROVIDER: fake provider is not allowed when APP_ENV=prod
//	entrypoint: migration failed; refusing to start
//
// which reads as a database failure and crash-loops a deployment that only had a
// provider setting to review. Migrations do not call a model, so they must not be
// gated on model configuration.
//
// What is deliberately NOT weakened: this loader accepts the same APP_ENV values and
// enforces the same database rules as Load. It is narrower, never looser. The runtime
// path still calls Load() and still rejects a fake provider in prod
// (TestLoadFromValidationErrors/"prod with fake provider" remains the guard).
type MigrationConfig struct {
	// Env is validated because migrate down refuses to run under prod.
	Env Env
	// DB carries the connection and pool bounds.
	DB DB
}

// LoadMigration builds a MigrationConfig from the process environment.
func LoadMigration() (MigrationConfig, error) {
	return LoadMigrationFrom(OSLookup{})
}

// LoadMigrationFrom builds a MigrationConfig from the given lookup source.
func LoadMigrationFrom(l Lookup) (MigrationConfig, error) {
	var errs []error

	cfg := MigrationConfig{
		Env: Env(get(l, "APP_ENV", string(EnvDev))),
		DB: DB{
			URL:            get(l, "DATABASE_URL", ""),
			MaxConns:       poolConnsOr(l, "DB_POOL_MAX_CONNS", 4, &errs),
			ConnectTimeout: durOr(l, "DB_CONNECT_TIMEOUT", 5*time.Second, &errs),
		},
	}

	errs = append(errs, cfg.validate()...)
	if len(errs) > 0 {
		return MigrationConfig{}, errors.Join(errs...)
	}
	return cfg, nil
}

// validate applies the database and environment rules only.
func (c MigrationConfig) validate() []error {
	var errs []error
	add := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf(format, args...))
	}

	switch c.Env {
	case EnvDev, EnvTest, EnvProd:
	default:
		add("APP_ENV: unsupported value %q (want dev|test|prod)", c.Env)
	}

	if strings.TrimSpace(c.DB.URL) == "" {
		add("DATABASE_URL: required")
	} else if !strings.HasPrefix(c.DB.URL, "postgres://") && !strings.HasPrefix(c.DB.URL, "postgresql://") {
		add("DATABASE_URL: must start with postgres:// or postgresql://")
	}
	if c.DB.MaxConns < 1 || c.DB.MaxConns > maxPoolConnsCeiling {
		add("DB_POOL_MAX_CONNS: must be in [1,%d], got %d", maxPoolConnsCeiling, c.DB.MaxConns)
	}
	if c.DB.ConnectTimeout <= 0 {
		add("DB_CONNECT_TIMEOUT: must be > 0")
	}
	return errs
}

// IsProd reports whether the process runs with production safety rules. It keeps
// `migrate down`'s production refusal identical to the runtime path.
func (c MigrationConfig) IsProd() bool { return c.Env == EnvProd }

// Redacted returns a copy safe to print: the DSN password is removed.
func (c MigrationConfig) Redacted() MigrationConfig {
	out := c
	out.DB.URL = RedactDSNPassword(out.DB.URL)
	return out
}
