package skills

// Write operations for the skill store (T9 CRUD).
//
// WHY THESE LIVE HERE, NOT IN THE TOOL LAYER
// ------------------------------------------
// Every path decision a skill needs — the name pattern, the containment check, the symlink
// refusal, the body cap — is already implemented in this package for reading. Writing has
// exactly the same hazards, and duplicating them in a tool would give two places to get the
// traversal check wrong. So the write path reuses the same guards.
//
// WHAT IS DELIBERATELY NOT HERE
// -----------------------------
// No "execute the skill". A SKILL.md is untrusted text for a model to READ; this package
// never runs anything it finds in one, and no write operation changes that.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Errors returned by the write operations.
var (
	// ErrSkillExists reports a create over an existing skill.
	ErrSkillExists = errors.New("skills: already exists")
	// ErrEmptyBody reports a create/update with no content.
	ErrEmptyBody = errors.New("skills: body is empty")
)

// trashDir is where Delete moves a skill instead of removing it.
//
// A skill is hand-written prose; losing one to a mis-click is expensive and unrecoverable.
// Moving it keeps the operation reversible while still taking it out of the index (the
// loader only scans direct children whose names match the pattern, and a dotted directory
// does not match).
const trashDir = ".trash"

// CreateInput is one skill to write.
type CreateInput struct {
	Name        string
	Description string
	// Content is the SKILL.md body. It is stored verbatim.
	Content string
	// Overwrite allows Create to replace an existing skill (used by Update).
	Overwrite bool
}

// Create writes a new skill directory with a SKILL.md.
//
// The name is validated with the SAME pattern the loader uses, and the resolved path is
// re-checked to stay inside the root, so a name cannot traverse out even if the pattern
// were later loosened.
func (l *Loader) Create(ctx context.Context, in CreateInput) (Meta, error) {
	if err := ctx.Err(); err != nil {
		return Meta{}, err
	}
	if !namePattern.MatchString(in.Name) {
		return Meta{}, fmt.Errorf("%w: %q", ErrInvalidName, in.Name)
	}
	body := strings.TrimSpace(in.Content)
	if body == "" {
		return Meta{}, ErrEmptyBody
	}
	if int64(len(body)) > l.maxBodyBytes {
		return Meta{}, fmt.Errorf("%w: %d bytes", ErrTooLarge, len(body))
	}

	dir, err := l.safeDir(in.Name)
	if err != nil {
		return Meta{}, err
	}
	if _, statErr := os.Lstat(dir); statErr == nil {
		if !in.Overwrite {
			return Meta{}, fmt.Errorf("%w: %q", ErrSkillExists, in.Name)
		}
	} else if !os.IsNotExist(statErr) {
		return Meta{}, fmt.Errorf("skills: stat %q: %w", in.Name, statErr)
	}

	if err := os.MkdirAll(dir, 0o755); err != nil {
		return Meta{}, fmt.Errorf("skills: create dir: %w", err)
	}
	// The heading is the skill's name; a body that already starts with one is left alone so
	// an operator's own document is not rewritten.
	content := body
	if !strings.HasPrefix(body, "# ") {
		content = "# " + in.Name + "\n\n" + body
	}
	if err := writeFileAtomic(filepath.Join(dir, "SKILL.md"), []byte(content)); err != nil {
		return Meta{}, err
	}

	meta, err := readMeta(dir, in.Name)
	if err != nil {
		return Meta{}, fmt.Errorf("skills: read back %q: %w", in.Name, err)
	}
	if in.Description != "" {
		meta.Description = in.Description
	}

	l.mu.Lock()
	if l.index == nil {
		l.index = make(map[string]Meta)
	}
	l.index[in.Name] = meta
	l.mu.Unlock()

	return meta, nil
}

// Update replaces a skill's body. It is Create with Overwrite, kept separate so the caller's
// intent is explicit and the error for a missing skill is distinguishable.
func (l *Loader) Update(ctx context.Context, in CreateInput) (Meta, error) {
	if _, err := l.Load(ctx, in.Name); err != nil {
		return Meta{}, err
	}
	in.Overwrite = true
	return l.Create(ctx, in)
}

// Delete moves a skill out of the index into .trash/<name>-<unix>.
//
// It is reversible on purpose: the directory is renamed, never removed. A skill whose name
// was mistyped by an operator is recoverable by moving it back.
func (l *Loader) Delete(ctx context.Context, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !namePattern.MatchString(name) {
		return fmt.Errorf("%w: %q", ErrInvalidName, name)
	}
	dir, err := l.safeDir(name)
	if err != nil {
		return err
	}
	if _, statErr := os.Lstat(dir); statErr != nil {
		return fmt.Errorf("%w: %q", ErrSkillNotFound, name)
	}

	trash := filepath.Join(l.root, trashDir)
	if err := os.MkdirAll(trash, 0o755); err != nil {
		return fmt.Errorf("skills: create trash: %w", err)
	}
	dest := filepath.Join(trash, fmt.Sprintf("%s-%d", name, time.Now().Unix()))
	if err := os.Rename(dir, dest); err != nil {
		return fmt.Errorf("skills: move to trash: %w", err)
	}

	l.mu.Lock()
	delete(l.index, name)
	l.mu.Unlock()
	return nil
}

// ContentHash returns the sha256 of a skill's SKILL.md, for drift detection.
//
// It is NOT a signature: it proves the file has not changed since the platform wrote it, and
// says nothing about who wrote it. An operator with filesystem access can produce any hash.
func (l *Loader) ContentHash(ctx context.Context, name string) (string, error) {
	body, err := l.Load(ctx, name)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(body.Content))
	return hex.EncodeToString(sum[:]), nil
}

// Root returns the loader's root, so a caller can report where skills live.
func (l *Loader) Root() string { return l.root }

// safeDir resolves a validated name to an absolute directory inside the root, refusing
// anything that would escape it.
//
// It is the write-side twin of the check in Load: same two steps (lexical containment, then
// a symlink check on the parent), so a write cannot land outside the root by a path the read
// path would have refused.
func (l *Loader) safeDir(name string) (string, error) {
	dir := filepath.Join(l.root, name)
	rel, err := filepath.Rel(l.root, dir)
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "", fmt.Errorf("%w: %q", ErrPathEscape, name)
	}
	// A pre-existing symlink at the target would redirect the write.
	if info, statErr := os.Lstat(dir); statErr == nil && info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: %q is a symlink", ErrPathEscape, name)
	}
	return dir, nil
}

// writeFileAtomic writes via a temp file in the same directory, then renames.
//
// A skill body is read by the loader while a write may be in flight; a partial file would be
// served as a truncated skill. Rename is atomic within a filesystem, so a reader sees either
// the old body or the new one.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".skill-*.tmp")
	if err != nil {
		return fmt.Errorf("skills: temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op after a successful rename

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("skills: write temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("skills: close temp: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("skills: rename into place: %w", err)
	}
	return nil
}
