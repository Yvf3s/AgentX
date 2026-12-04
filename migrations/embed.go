// Package migrations embeds the versioned SQL migrations into the binary.
//
// The binary is the deployment unit: `agentx migrate` must work without the
// source tree being present. Migration state is owned by golang-migrate's
// schema_migrations table (version + dirty flag); we do not maintain a second
// bookkeeping table.
//
// File naming contract: <version>_<name>.<up|down>.sql, versions strictly
// increasing integers. See docs/adr/ADR-0004-migration-tool.md.
package migrations

import (
	"embed"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
)

//go:embed *.sql
var FS embed.FS

// Source returns the embedded migration tree.
func Source() fs.FS { return FS }

// Entry describes one migration version present in the embedded set.
type Entry struct {
	Version int64
	Name    string
	HasUp   bool
	HasDown bool
}

// List parses the embedded file names and returns them ordered by version.
// It fails on malformed or duplicated versions so a broken migration set can
// never be applied silently.
func List() ([]Entry, error) {
	raw, err := fs.Glob(FS, "*.sql")
	if err != nil {
		return nil, err
	}

	byVersion := make(map[int64]*Entry)
	for _, name := range raw {
		rest, ok := strings.CutSuffix(name, ".up.sql")
		direction := "up"
		if !ok {
			rest, ok = strings.CutSuffix(name, ".down.sql")
			direction = "down"
		}
		if !ok {
			return nil, fmt.Errorf("migrations: %q must end with .up.sql or .down.sql", name)
		}

		verStr, migName, found := strings.Cut(rest, "_")
		if !found || migName == "" {
			return nil, fmt.Errorf("migrations: %q must be <version>_<name>.<direction>.sql", name)
		}
		version, err := strconv.ParseInt(verStr, 10, 64)
		if err != nil || version <= 0 {
			return nil, fmt.Errorf("migrations: %q has invalid version %q", name, verStr)
		}

		e, ok := byVersion[version]
		if !ok {
			e = &Entry{Version: version, Name: migName}
			byVersion[version] = e
		} else if e.Name != migName {
			return nil, fmt.Errorf("migrations: version %d used by both %q and %q", version, e.Name, migName)
		}

		switch direction {
		case "up":
			if e.HasUp {
				return nil, fmt.Errorf("migrations: duplicate up file for version %d", version)
			}
			e.HasUp = true
		case "down":
			if e.HasDown {
				return nil, fmt.Errorf("migrations: duplicate down file for version %d", version)
			}
			e.HasDown = true
		}
	}

	out := make([]Entry, 0, len(byVersion))
	for _, e := range byVersion {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })

	for _, e := range out {
		if !e.HasUp {
			return nil, fmt.Errorf("migrations: version %d (%s) has no .up.sql", e.Version, e.Name)
		}
	}
	return out, nil
}
