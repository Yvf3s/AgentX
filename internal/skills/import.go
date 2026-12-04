package skills

// Import a skill PACKAGE (T9).
//
// WHY THIS EXISTS
// ---------------
// A real skill is rarely one file: the reference implementation ships a SKILL.md plus a
// references/ directory of 27 documents, sub-skills, workflow notes and scripts. Creating
// that through a one-file CRUD endpoint is impractical, and asking an operator to unpack it
// by hand invites the traversal bugs the loader already guards against.
//
// WHAT IT REFUSES
// ---------------
// The same hazards as the single-file path, applied per entry: a name that is not a valid
// skill directory, a path that would escape the root, a symlink, an entry over the size cap,
// and a total that would blow the budget. An archive is the easiest place to hide all five.

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Import limits. A skill package is documentation, so these are generous but bounded: an
// archive is attacker-controlled input the moment an operator forwards one.
const (
	// maxImportFileBytes caps one file inside the archive.
	maxImportFileBytes = 2 << 20 // 2 MiB
	// maxImportTotalBytes caps the unpacked total.
	maxImportTotalBytes = 64 << 20 // 64 MiB
	// maxImportEntries caps how many files one archive may contain.
	maxImportEntries = 2000
	// maxImportDepth caps nesting, so a deeply nested path cannot exhaust path limits.
	maxImportDepth = 8
)

// ErrImportTooLarge reports an archive over one of the caps.
var ErrImportTooLarge = errors.New("skills: import exceeds a size or count limit")

// ImportResult reports what an import wrote.
type ImportResult struct {
	Name  string
	Files int
	Bytes int64
	// Skipped lists entries that were ignored, with the reason. Visible on purpose: a package
	// whose scripts were dropped should not look like a clean import.
	Skipped []string
}

// ImportArchive unpacks a zip into a new skill directory.
//
// The archive is expected to contain ONE top-level directory (the usual shape of a zipped
// skill) or the skill's files at the root. In both cases the skill name comes from the caller,
// never from the archive: a name inside the archive is data, and trusting it would let an
// archive choose where it lands.
//
// Scripts are NOT written. A skill is documentation for a model to read; this platform never
// executes a skill, so shipping executable files would create an expectation it cannot honour
// and a file an operator might run by hand believing the platform vetted it. They are counted
// in Skipped so the import is honest about what it dropped.
func (l *Loader) ImportArchive(ctx context.Context, name string, r io.ReaderAt, size int64) (ImportResult, error) {
	if !namePattern.MatchString(name) {
		return ImportResult{}, fmt.Errorf("%w: %q", ErrInvalidName, name)
	}
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return ImportResult{}, fmt.Errorf("skills: read archive: %w", err)
	}
	if len(zr.File) > maxImportEntries {
		return ImportResult{}, fmt.Errorf("%w: %d entries", ErrImportTooLarge, len(zr.File))
	}

	dir, err := l.safeDir(name)
	if err != nil {
		return ImportResult{}, err
	}
	if _, statErr := os.Lstat(dir); statErr == nil {
		return ImportResult{}, fmt.Errorf("%w: %q", ErrSkillExists, name)
	}

	// Find the common top-level directory, if the archive has one. macOS archives also carry
	// __MACOSX/ and .DS_Store, which are dropped rather than becoming part of the skill.
	prefix := archivePrefix(zr.File)

	res := ImportResult{Name: name}
	var total int64
	for _, f := range zr.File {
		if err := ctx.Err(); err != nil {
			return ImportResult{}, err
		}
		rel := strings.TrimPrefix(f.Name, prefix)
		if rel == "" || strings.HasSuffix(rel, "/") {
			continue // directory entry
		}
		if reason := importSkipReason(rel); reason != "" {
			res.Skipped = append(res.Skipped, rel+": "+reason)
			continue
		}
		if f.UncompressedSize64 > maxImportFileBytes {
			return ImportResult{}, fmt.Errorf("%w: %s is %d bytes", ErrImportTooLarge, rel, f.UncompressedSize64)
		}
		total += int64(f.UncompressedSize64)
		if total > maxImportTotalBytes {
			return ImportResult{}, fmt.Errorf("%w: unpacked total exceeds %d bytes", ErrImportTooLarge, maxImportTotalBytes)
		}

		// REJECT ANY ".." SEGMENT BEFORE CLEANING.
		//
		// path.Clean("/pkg/../../../escape.md") is "/escape.md": the traversal is RESOLVED
		// into a harmless-looking absolute path, which then passes a containment check
		// because it lands inside the skill directory. The entry is silently relocated
		// rather than reported, so an operator never learns the archive tried to escape.
		//
		// Checking the raw segments is what catches it. The containment test below stays as
		// a second line of defence, not as the primary one.
		if hasDotDot(rel) {
			res.Skipped = append(res.Skipped, rel+": escapes the skill directory")
			continue
		}
		clean := path.Clean("/" + rel)
		if clean == "/" {
			continue
		}
		dest := filepath.Join(dir, filepath.FromSlash(strings.TrimPrefix(clean, "/")))
		if !within(dir, dest) {
			res.Skipped = append(res.Skipped, rel+": escapes the skill directory")
			continue
		}

		if err := writeZipEntry(f, dest); err != nil {
			return ImportResult{}, err
		}
		res.Files++
	}
	res.Bytes = total

	if res.Files == 0 {
		// Nothing landed: do not leave an empty directory behind that looks like a skill.
		_ = os.RemoveAll(dir)
		return ImportResult{}, fmt.Errorf("skills: archive contained no usable files")
	}

	// Rebuild the index entry so a listing right after the import sees the skill.
	if _, rerr := readMeta(dir, name); rerr == nil {
		if metas, ierr := l.Index(ctx); ierr == nil {
			_ = metas // Index refreshed l.index itself
		}
	}
	return res, nil
}

// archivePrefix returns the single top-level directory shared by every entry, or "".
//
// A zipped skill normally has one root ("mastermind-bug-bounty/SKILL.md", ...). Stripping it
// keeps the skill's own layout instead of nesting it one level down. If the archive has no
// single root, nothing is stripped.
func archivePrefix(files []*zip.File) string {
	root := ""
	for _, f := range files {
		name := strings.TrimPrefix(f.Name, "./")
		if name == "" || strings.HasPrefix(name, "__MACOSX/") {
			continue
		}
		slash := strings.IndexByte(name, '/')
		if slash < 0 {
			return "" // a file at the archive root: no common prefix
		}
		top := name[:slash+1]
		if root == "" {
			root = top
			continue
		}
		if root != top {
			return ""
		}
	}
	return root
}

// importSkipReason reports why an entry is dropped, or "" to keep it.
func importSkipReason(rel string) string {
	base := path.Base(rel)
	switch {
	case strings.HasPrefix(rel, "__MACOSX/"):
		return "macOS resource fork"
	case base == ".DS_Store":
		return "macOS metadata"
	case strings.HasPrefix(base, "._"):
		return "macOS metadata"
	case strings.HasPrefix(rel, ".git/"):
		return "git metadata"
	case strings.Count(rel, "/") > maxImportDepth:
		return "nested too deeply"
	}
	// Executables are dropped: this platform never runs a skill, and shipping a script would
	// imply it had been vetted. See the ImportArchive comment.
	switch strings.ToLower(path.Ext(base)) {
	case ".sh", ".bash", ".py", ".rb", ".pl", ".ps1", ".exe", ".bin", ".dll", ".so", ".dylib":
		return "executable (skills are documentation; nothing here is run)"
	}
	return ""
}

// writeZipEntry writes one archive entry, creating parent directories.
func writeZipEntry(f *zip.File, dest string) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return fmt.Errorf("skills: create %q: %w", filepath.Dir(dest), err)
	}
	rc, err := f.Open()
	if err != nil {
		return fmt.Errorf("skills: open %q: %w", f.Name, err)
	}
	defer rc.Close()
	// Read at most the cap plus one byte: a lying header cannot make this read unbounded.
	data, err := io.ReadAll(io.LimitReader(rc, maxImportFileBytes+1))
	if err != nil {
		return fmt.Errorf("skills: read %q: %w", f.Name, err)
	}
	if int64(len(data)) > maxImportFileBytes {
		return fmt.Errorf("%w: %s exceeds %d bytes", ErrImportTooLarge, f.Name, maxImportFileBytes)
	}
	return writeFileAtomic(dest, data)
}

// within reports whether p is inside root.
func within(root, p string) bool {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// hasDotDot reports whether any path segment is "..".
//
// It runs on the RAW archive name, before cleaning: Clean resolves "a/../../b" into "b",
// which hides the attempt. An archive entry has no legitimate reason to contain "..".
func hasDotDot(rel string) bool {
	for _, seg := range strings.Split(strings.ReplaceAll(rel, "\\", "/"), "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}
