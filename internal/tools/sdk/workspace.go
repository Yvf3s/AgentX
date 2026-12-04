// Package sdk implements AgentX's own fixed general-purpose tools: the file,
// search, shell and web tools every agent has by default.
//
// These are AgentX's own implementation. They are NOT imported from any external
// SDK and have no runtime dependency on one. The design is inspired by the
// general-purpose tool category of agent toolkits, but the contract, schema,
// executor, sandboxing and Gateway integration are all AgentX's.
//
// # Where these tools sit in the tool system
//
//   - They are FIXED general capability: every agent gets them without any Agent
//     Binding, they never enter the platform tool catalogue, and they create no
//     database tool rows.
//   - "Fixed ownership" is NOT "unlimited execution". Every call still goes
//     through the same Tool Gateway -> Guard -> Executor path as any managed tool.
//     The file tools are confined to a workspace root; Bash is bounded by timeout,
//     output size and the execution environment; the web tools obey the network
//     scope policy.
//
// # Workspace confinement
//
// Read/Write/Edit/MultiEdit/LS/Glob/Grep all resolve paths against a single
// workspace root and refuse anything that escapes it (absolute paths, "..",
// symlinks that resolve outside). The check is done by resolving the path and
// re-checking the relative path, the same pattern the fixture reader uses, so a
// model-supplied string can never widen the boundary.
package sdk

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Workspace is the confinement boundary shared by every file tool.
//
// It is created once per run/agent from a root directory. An empty or invalid
// root is a construction error: a file tool with no boundary must never exist.
type Workspace struct {
	root string // absolute, symlink-resolved
}

// NewWorkspace resolves root to an absolute, symlink-free directory and returns a
// workspace confined to it. The directory must already exist.
func NewWorkspace(root string) (*Workspace, error) {
	if strings.TrimSpace(root) == "" {
		return nil, fmt.Errorf("sdk: workspace root is required")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("sdk: workspace root: %w", err)
	}
	// Resolve symlinks on the root itself so the boundary is the real directory.
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, fmt.Errorf("sdk: workspace root %q: %w", abs, err)
	}
	info, err := os.Stat(real)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("sdk: workspace root %q is not a directory", real)
	}
	return &Workspace{root: real}, nil
}

// Root returns the absolute workspace root.
func (w *Workspace) Root() string { return w.root }

// Resolve turns a model-supplied relative path into an absolute path INSIDE the
// workspace, or returns an error. Absolute paths are rejected outright; a path
// that resolves (through ".." or a symlink) outside the root is rejected.
//
// It does not require the target to exist: callers that create files (Write) and
// callers that read them (Read) both use Resolve, then handle existence.
func (w *Workspace) Resolve(p string) (string, error) {
	if strings.TrimSpace(p) == "" {
		return "", fmt.Errorf("sdk: path is required")
	}
	if filepath.IsAbs(p) {
		return "", fmt.Errorf("sdk: absolute paths are not allowed: %q", p)
	}
	// Clean the joined path lexically first, then verify containment.
	joined := filepath.Join(w.root, p)
	rel, err := filepath.Rel(w.root, joined)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("sdk: path escapes workspace: %q", p)
	}
	// If the target (or its parent) exists, resolve symlinks and re-check, so a
	// symlink inside the workspace cannot point outside it.
	if resolved, rerr := filepath.EvalSymlinks(joined); rerr == nil {
		rel2, err2 := filepath.Rel(w.root, resolved)
		if err2 != nil || rel2 == ".." || strings.HasPrefix(rel2, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf("sdk: path escapes workspace via symlink: %q", p)
		}
		return resolved, nil
	}
	// Target does not exist yet (Write): verify the deepest existing ancestor is
	// still inside the workspace.
	if err := w.checkAncestor(joined); err != nil {
		return "", err
	}
	return joined, nil
}

// checkAncestor walks up to the nearest existing directory and confirms it is
// inside the workspace, so a not-yet-created file cannot be placed outside via a
// symlinked parent.
func (w *Workspace) checkAncestor(abs string) error {
	dir := filepath.Dir(abs)
	for {
		if resolved, err := filepath.EvalSymlinks(dir); err == nil {
			rel, rerr := filepath.Rel(w.root, resolved)
			if rerr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return fmt.Errorf("sdk: parent directory escapes workspace: %q", abs)
			}
			return nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			// Reached the filesystem root without finding an existing dir inside.
			return fmt.Errorf("sdk: cannot resolve a directory inside the workspace for %q", abs)
		}
		dir = parent
	}
}

// Rel renders an absolute path relative to the workspace for display.
func (w *Workspace) Rel(abs string) string {
	if rel, err := filepath.Rel(w.root, abs); err == nil {
		return rel
	}
	return abs
}
