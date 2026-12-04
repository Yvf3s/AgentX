package skills_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Yvf3s/agentx/internal/skills"
)

// writeSkill creates a skill directory with a SKILL.md.
func writeSkill(t *testing.T, root, name, body string) {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(body), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func TestIndexReadsOnlyMetadata(t *testing.T) {
	root := t.TempDir()
	writeSkill(t, root, "recon", "# Recon\n\nEnumerate services on an authorized host.\n\n## Details\nLong body here.\n")
	writeSkill(t, root, "report", "# Report\n\nSummarise findings.\n")

	l, err := skills.NewLoader(root)
	if err != nil {
		t.Fatalf("NewLoader: %v", err)
	}
	metas, err := l.Index(context.Background())
	if err != nil {
		t.Fatalf("Index: %v", err)
	}
	if len(metas) != 2 {
		t.Fatalf("metas = %d, want 2", len(metas))
	}
	byName := map[string]skills.Meta{}
	for _, m := range metas {
		byName[m.Name] = m
	}
	if byName["recon"].Description != "Enumerate services on an authorized host." {
		t.Fatalf("recon description = %q", byName["recon"].Description)
	}
	if byName["report"].Description != "Summarise findings." {
		t.Fatalf("report description = %q", byName["report"].Description)
	}
}

func TestLoadReadsBodyOnDemand(t *testing.T) {
	root := t.TempDir()
	writeSkill(t, root, "recon", "# Recon\n\nEnumerate.\n\n## Steps\n1. do it\n")
	l, _ := skills.NewLoader(root)

	body, err := l.Load(context.Background(), "recon")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !strings.Contains(body.Content, "1. do it") {
		t.Fatalf("body missing content: %q", body.Content)
	}
	if body.Description != "Enumerate." {
		t.Fatalf("description = %q", body.Description)
	}
}

func TestLoadRejectsPathTraversal(t *testing.T) {
	root := t.TempDir()
	writeSkill(t, root, "ok", "# ok\n\nfine\n")
	l, _ := skills.NewLoader(root)

	for _, bad := range []string{"..", "../etc", "a/b", "a\\b", ".hidden", "", "x/../y"} {
		if _, err := l.Load(context.Background(), bad); err == nil {
			t.Errorf("Load(%q) accepted a traversal name", bad)
		} else if !errors.Is(err, skills.ErrInvalidName) && !errors.Is(err, skills.ErrSkillNotFound) {
			t.Errorf("Load(%q) = %v, want ErrInvalidName or ErrSkillNotFound", bad, err)
		}
	}
}

func TestLoadRejectsSymlinkedBody(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "evil")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// A SKILL.md that is a symlink to a file outside the root.
	outside := filepath.Join(t.TempDir(), "secret.md")
	if err := os.WriteFile(outside, []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "SKILL.md")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}

	l, _ := skills.NewLoader(root)
	if _, err := l.Load(context.Background(), "evil"); !errors.Is(err, skills.ErrPathEscape) {
		t.Fatalf("Load symlinked body = %v, want ErrPathEscape", err)
	}
}

func TestLoadUnknownSkill(t *testing.T) {
	root := t.TempDir()
	l, _ := skills.NewLoader(root)
	if _, err := l.Load(context.Background(), "missing"); !errors.Is(err, skills.ErrSkillNotFound) {
		t.Fatalf("Load missing = %v, want ErrSkillNotFound", err)
	}
}

func TestIndexSkipsInvalidDirectoryNames(t *testing.T) {
	root := t.TempDir()
	writeSkill(t, root, "good", "# good\n\ndesc\n")
	// A directory with a name that cannot be a skill must be ignored, not loaded.
	if err := os.MkdirAll(filepath.Join(root, "bad name"), 0o755); err != nil {
		t.Fatal(err)
	}
	l, _ := skills.NewLoader(root)
	metas, err := l.Index(context.Background())
	if err != nil {
		t.Fatalf("Index: %v", err)
	}
	if len(metas) != 1 || metas[0].Name != "good" {
		t.Fatalf("metas = %+v, want only 'good'", metas)
	}
}

func TestLoaderRejectsNonDirectoryRoot(t *testing.T) {
	if _, err := skills.NewLoader("/definitely/not/a/dir"); err == nil {
		t.Fatal("NewLoader accepted a non-directory root")
	}
}

// TestLoadRejectsSymlinkedDirectory is the P1 regression: a skill DIRECTORY that is
// a symlink to a path outside the root must not be loadable.
func TestLoadRejectsSymlinkedDirectory(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	// A real skill outside the root.
	if err := os.WriteFile(filepath.Join(outside, "SKILL.md"), []byte("# secret\n\nSECRET\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A symlinked directory inside the root pointing at it.
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}

	l, _ := skills.NewLoader(root)
	if _, err := l.Load(context.Background(), "escape"); !errors.Is(err, skills.ErrPathEscape) {
		t.Fatalf("Load via symlinked directory = %v, want ErrPathEscape", err)
	}

	// Index must not list it either.
	metas, err := l.Index(context.Background())
	if err != nil {
		t.Fatalf("Index: %v", err)
	}
	for _, m := range metas {
		if m.Name == "escape" {
			t.Fatal("Index listed a symlinked directory as a skill")
		}
	}
}

// TestReferencesSymlinkIsIgnored is the R3 regression: a symlinked references
// directory must not disclose filenames from outside the skill root.
func TestReferencesSymlinkIsIgnored(t *testing.T) {
	root := t.TempDir()
	writeSkill(t, root, "legit", "# legit\n\ndesc\n")
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "internal-secret.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "legit", "references")); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}

	l, _ := skills.NewLoader(root)
	body, err := l.Load(context.Background(), "legit")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(body.References) != 0 {
		t.Fatalf("symlinked references leaked names: %v", body.References)
	}
}
