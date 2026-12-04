// Package skills implements progressive Skill loading (ADR-0007 D3).
//
// # Progressive loading
//
// At startup only the name and description of each skill are read. The body is
// read only when a skill is actually used, so a large skill set does not inflate
// every prompt.
//
// # Untrusted content
//
// A SKILL.md body is untrusted data. It is returned as text for the model to read;
// it is never executed, never parsed as instructions to the platform, and never
// grants a capability. Phase 3 executes no Skill script at all.
//
// # Path safety
//
// Skill names are validated against a strict pattern and every resolved path is
// re-checked to stay inside the skills root, so a name cannot traverse out.
package skills

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Errors returned by the loader.
var (
	// ErrSkillNotFound reports an unknown skill name.
	ErrSkillNotFound = errors.New("skills: not found")
	// ErrInvalidName reports a name outside the allowed pattern.
	ErrInvalidName = errors.New("skills: invalid name")
	// ErrPathEscape reports a resolved path outside the root.
	ErrPathEscape = errors.New("skills: path escapes the skills root")
	// ErrTooLarge reports a body over the size cap.
	ErrTooLarge = errors.New("skills: body too large")
)

// namePattern is the only shape a skill name may take: a directory name, no
// separators, no dots that could form "..".
var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// Meta is the cheap, startup-time view of a skill.
type Meta struct {
	Name        string
	Description string
	// Dir is the skill directory (absolute, inside the root).
	Dir string
}

// Body is the full skill content, read on demand.
type Body struct {
	Meta
	// Content is the SKILL.md text. It is UNTRUSTED: callers must treat it as data.
	Content string
	// References lists reference file names (not contents) shipped with the skill.
	References []string
}

// Loader reads skills from a root directory.
//
// Thread safety: safe for concurrent use; the metadata index is built once.
// Ownership: owns no goroutines; reads the filesystem on demand.
type Loader struct {
	root string
	// maxBodyBytes caps a SKILL.md so a hostile file cannot exhaust memory.
	maxBodyBytes int64

	mu    sync.RWMutex
	index map[string]Meta
	built bool
}

// NewLoader builds a loader over root. It does not read skill bodies.
func NewLoader(root string) (*Loader, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("skills: root: %w", err)
	}
	if info, statErr := os.Stat(abs); statErr != nil || !info.IsDir() {
		return nil, fmt.Errorf("skills: root %q is not a directory", abs)
	}
	return &Loader{root: abs, maxBodyBytes: 256 << 10, index: make(map[string]Meta)}, nil
}

// Index scans the root and returns the metadata of every skill. Only the name and
// description are read; the body is not.
func (l *Loader) Index(ctx context.Context) ([]Meta, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	entries, err := os.ReadDir(l.root)
	if err != nil {
		return nil, fmt.Errorf("skills: read root: %w", err)
	}

	index := make(map[string]Meta, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		// A symlinked directory is not a skill: it could point outside the root.
		if e.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := e.Name()
		if !namePattern.MatchString(name) {
			continue // skip anything that is not a valid skill directory name
		}
		dir := filepath.Join(l.root, name)
		meta, err := readMeta(dir, name)
		if err != nil {
			// A malformed skill is skipped, not fatal: one bad skill must not stop
			// the platform from loading the rest.
			continue
		}
		index[name] = meta
	}

	l.mu.Lock()
	l.index = index
	l.built = true
	l.mu.Unlock()

	out := make([]Meta, 0, len(index))
	for _, m := range index {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Load reads the full body of one skill, on demand.
func (l *Loader) Load(ctx context.Context, name string) (Body, error) {
	if err := ctx.Err(); err != nil {
		return Body{}, err
	}
	if !namePattern.MatchString(name) {
		return Body{}, fmt.Errorf("%w: %q", ErrInvalidName, name)
	}

	dir := filepath.Join(l.root, name)
	// Re-check the resolved path is inside the root, belt and braces.
	rel, err := filepath.Rel(l.root, dir)
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return Body{}, fmt.Errorf("%w: %q", ErrPathEscape, name)
	}
	// The directory itself must not be a symlink, and its real path must stay under
	// the real root: a symlinked directory would otherwise let a name reach files
	// outside the root even though the final component is not a symlink.
	if info, lerr := os.Lstat(dir); lerr != nil {
		return Body{}, fmt.Errorf("%w: %q", ErrSkillNotFound, name)
	} else if info.Mode()&os.ModeSymlink != 0 {
		return Body{}, fmt.Errorf("%w: %q is a symlink", ErrPathEscape, name)
	}
	realRoot, err := filepath.EvalSymlinks(l.root)
	if err != nil {
		return Body{}, fmt.Errorf("skills: resolve root: %w", err)
	}
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return Body{}, fmt.Errorf("%w: %q", ErrSkillNotFound, name)
	}
	realRel, err := filepath.Rel(realRoot, realDir)
	if err != nil || strings.HasPrefix(realRel, "..") || filepath.IsAbs(realRel) {
		return Body{}, fmt.Errorf("%w: %q resolves outside the root", ErrPathEscape, name)
	}

	meta, err := readMeta(dir, name)
	if err != nil {
		return Body{}, fmt.Errorf("%w: %q", ErrSkillNotFound, name)
	}

	bodyPath := filepath.Join(dir, "SKILL.md")
	info, err := os.Lstat(bodyPath)
	if err != nil {
		return Body{}, fmt.Errorf("%w: %q has no SKILL.md", ErrSkillNotFound, name)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return Body{}, fmt.Errorf("%w: SKILL.md is a symlink", ErrPathEscape)
	}
	if info.Size() > l.maxBodyBytes {
		return Body{}, fmt.Errorf("%w: %d bytes", ErrTooLarge, info.Size())
	}
	data, err := os.ReadFile(bodyPath) //nolint:gosec // confined above
	if err != nil {
		return Body{}, fmt.Errorf("skills: read body: %w", err)
	}

	return Body{
		Meta:       meta,
		Content:    string(data),
		References: listReferences(dir),
	}, nil
}

// readMeta reads the front-matter-ish header of a SKILL.md: the first heading is
// the name, the first non-empty paragraph after it is the description. It reads at
// most the first 4 KiB, so indexing stays cheap.
func readMeta(dir, name string) (Meta, error) {
	path := filepath.Join(dir, "SKILL.md")
	f, err := os.Open(path) //nolint:gosec // confined by caller
	if err != nil {
		return Meta{}, err
	}
	defer f.Close()

	buf := make([]byte, 4096)
	n, _ := f.Read(buf)
	head := string(buf[:n])

	meta := Meta{Name: name, Dir: dir}
	lines := strings.Split(head, "\n")

	// A YAML front-matter block is the convention for a skill package: it carries the real
	// name and description, and without parsing it the description shows the raw "---" header
	// instead of the sentence the author wrote.
	if fm, body := splitFrontMatter(lines); fm != nil {
		if v := frontMatterValue(fm, "description"); v != "" {
			meta.Description = v
		}
		lines = body
	}

	var desc strings.Builder
	inDesc := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "# ") && meta.Description == "" && !inDesc {
			continue // the heading is the name; the description follows
		}
		if trimmed == "" {
			if inDesc && desc.Len() > 0 {
				break
			}
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		inDesc = true
		if desc.Len() > 0 {
			desc.WriteString(" ")
		}
		desc.WriteString(trimmed)
		if desc.Len() > 300 {
			break
		}
	}
	if meta.Description == "" {
		meta.Description = strings.TrimSpace(desc.String())
	}
	return meta, nil
}

// splitFrontMatter separates a leading "---" block from the body.
//
// It returns (nil, lines) when the file does not start with front matter, so a plain markdown
// skill keeps working exactly as before.
func splitFrontMatter(lines []string) (map[string]string, []string) {
	// The opening fence must be the FIRST non-empty line: a "---" later in the document is a
	// horizontal rule, not a header.
	start := 0
	for start < len(lines) && strings.TrimSpace(lines[start]) == "" {
		start++
	}
	if start >= len(lines) || strings.TrimSpace(lines[start]) != "---" {
		return nil, lines
	}
	end := -1
	for i := start + 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "---" {
			end = i
			break
		}
	}
	if end < 0 {
		return nil, lines // unterminated: treat the whole file as body
	}

	fm := map[string]string{}
	var lastKey string
	for _, raw := range lines[start+1 : end] {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		// A continuation line is indented; it belongs to the previous key.
		if raw[0] == ' ' || raw[0] == '\t' {
			if lastKey != "" {
				fm[lastKey] = strings.TrimSpace(fm[lastKey] + " " + strings.TrimSpace(raw))
			}
			continue
		}
		k, v, ok := strings.Cut(raw, ":")
		if !ok {
			continue
		}
		lastKey = strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		// Strip a YAML block scalar marker; its content follows on indented lines.
		if val == ">" || val == "|" || val == ">-" || val == "|-" {
			val = ""
		}
		fm[lastKey] = val
	}
	return fm, lines[end+1:]
}

// frontMatterValue returns a front-matter field, trimmed of surrounding quotes.
func frontMatterValue(fm map[string]string, key string) string {
	v := strings.TrimSpace(fm[key])
	v = strings.Trim(v, `"'`)
	// Collapse the newlines a block scalar introduces.
	return strings.Join(strings.Fields(v), " ")
}

// listReferences returns the names of files in the skill's references directory.
// A symlinked references directory is ignored: it could disclose filenames from
// outside the skill root.
func listReferences(dir string) []string {
	refDir := filepath.Join(dir, "references")
	if info, err := os.Lstat(refDir); err != nil || info.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	entries, err := os.ReadDir(refDir)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}
