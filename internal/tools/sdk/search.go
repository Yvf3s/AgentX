package sdk

// Search tools: Glob and Grep. Both are read-risk and confined to the workspace.

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Yvf3s/agentx/internal/tools"
)

const (
	GlobToolID = "Glob"
	GrepToolID = "Grep"

	maxGlobResults  = 1000
	maxGrepMatches  = 500
	maxGrepFileSize = 4 << 20 // skip files larger than 4 MiB when grepping
	maxGrepLineLen  = 500
)

// NewGlob returns the Glob tool: find files whose path matches a glob pattern.
func NewGlob(ws *Workspace) (tools.ToolDescriptor, tools.ToolHandler) {
	desc := tools.ToolDescriptor{
		ID:      GlobToolID,
		Version: "1.0.0",
		Description: "Find files in the workspace whose path matches a glob pattern (e.g. " +
			"\"**/*.go\", \"internal/*/*.md\"). Matches are returned relative to the workspace root, " +
			"sorted. Confined to the workspace.",
		InputSchema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"pattern":{"type":"string","minLength":1,"maxLength":512}
			},
			"required":["pattern"]
		}`),
		Risk:    tools.ToolRiskRead,
		Timeout: 10 * time.Second,
		Enabled: true,
	}
	return desc, &globHandler{ws: ws}
}

type globHandler struct{ ws *Workspace }

func (h *globHandler) Execute(ctx context.Context, in tools.Arguments) (tools.ToolResult, error) {
	if err := ctx.Err(); err != nil {
		return tools.ToolResult{}, err
	}
	var a struct {
		Pattern string `json:"pattern"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return tools.ToolResult{}, fmt.Errorf("Glob: decode args: %w", err)
	}
	pat := filepath.ToSlash(a.Pattern)
	if filepath.IsAbs(a.Pattern) || strings.Contains(pat, "..") {
		return tools.ToolResult{}, fmt.Errorf("Glob: pattern must be relative and must not contain '..'")
	}
	// Compile the pattern into a matcher over slash-separated relative paths.
	re, err := globToRegexp(pat)
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("Glob: bad pattern: %w", err)
	}
	var matches []string
	root := h.ws.Root()
	walkErr := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil // skip unreadable entries
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return nil
		}
		if re.MatchString(filepath.ToSlash(rel)) {
			matches = append(matches, filepath.ToSlash(rel))
			if len(matches) >= maxGlobResults {
				return filepath.SkipAll
			}
		}
		return nil
	})
	if walkErr != nil && walkErr != filepath.SkipAll {
		return tools.ToolResult{}, fmt.Errorf("Glob: walk: %w", walkErr)
	}
	sort.Strings(matches)
	return tools.ToolResult{Content: strings.Join(matches, "\n")}, nil
}

// globToRegexp translates a glob (with ** support) into an anchored regexp over a
// slash-separated relative path.
func globToRegexp(pat string) (*regexp.Regexp, error) {
	var b strings.Builder
	b.WriteString("^")
	i := 0
	for i < len(pat) {
		c := pat[i]
		switch c {
		case '*':
			if i+1 < len(pat) && pat[i+1] == '*' {
				// "**" matches across path separators.
				if i+2 < len(pat) && pat[i+2] == '/' {
					b.WriteString("(?:.*/)?")
					i += 3
					continue
				}
				b.WriteString(".*")
				i += 2
				continue
			}
			b.WriteString("[^/]*")
			i++
		case '?':
			b.WriteString("[^/]")
			i++
		case '.', '+', '(', ')', '|', '^', '$', '{', '}', '[', ']', '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
			i++
		default:
			b.WriteByte(c)
			i++
		}
	}
	b.WriteString("$")
	return regexp.Compile(b.String())
}

// NewGrep returns the Grep tool: search file contents for a regular expression.
func NewGrep(ws *Workspace) (tools.ToolDescriptor, tools.ToolHandler) {
	desc := tools.ToolDescriptor{
		ID:      GrepToolID,
		Version: "1.0.0",
		Description: "Search the contents of workspace files for a regular expression (RE2). " +
			"Returns matching lines as \"path:line: text\". Optionally restrict to files matching a " +
			"glob. Confined to the workspace.",
		InputSchema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"pattern":{"type":"string","minLength":1,"maxLength":1024},
				"glob":{"type":"string","maxLength":512},
				"ignore_case":{"type":"boolean"}
			},
			"required":["pattern"]
		}`),
		Risk:    tools.ToolRiskRead,
		Timeout: 15 * time.Second,
		Enabled: true,
	}
	return desc, &grepHandler{ws: ws}
}

type grepHandler struct{ ws *Workspace }

func (h *grepHandler) Execute(ctx context.Context, in tools.Arguments) (tools.ToolResult, error) {
	if err := ctx.Err(); err != nil {
		return tools.ToolResult{}, err
	}
	var a struct {
		Pattern    string `json:"pattern"`
		Glob       string `json:"glob"`
		IgnoreCase bool   `json:"ignore_case"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return tools.ToolResult{}, fmt.Errorf("Grep: decode args: %w", err)
	}
	expr := a.Pattern
	if a.IgnoreCase {
		expr = "(?i)" + expr
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("Grep: bad pattern: %w", err)
	}
	var fileRe *regexp.Regexp
	if a.Glob != "" {
		gpat := filepath.ToSlash(a.Glob)
		if filepath.IsAbs(a.Glob) || strings.Contains(gpat, "..") {
			return tools.ToolResult{}, fmt.Errorf("Grep: glob must be relative and must not contain '..'")
		}
		fileRe, err = globToRegexp(gpat)
		if err != nil {
			return tools.ToolResult{}, fmt.Errorf("Grep: bad glob: %w", err)
		}
	}
	var out []string
	root := h.ws.Root()
	walkErr := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if fileRe != nil && !fileRe.MatchString(relSlash) {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil || info.Size() > maxGrepFileSize {
			return nil
		}
		f, oerr := os.Open(path)
		if oerr != nil {
			return nil
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
		lineNo := 0
		for sc.Scan() {
			lineNo++
			line := sc.Text()
			if re.MatchString(line) {
				if len(line) > maxGrepLineLen {
					line = line[:maxGrepLineLen]
				}
				out = append(out, fmt.Sprintf("%s:%d: %s", relSlash, lineNo, line))
				if len(out) >= maxGrepMatches {
					return filepath.SkipAll
				}
			}
		}
		return nil
	})
	if walkErr != nil && walkErr != filepath.SkipAll {
		return tools.ToolResult{}, fmt.Errorf("Grep: walk: %w", walkErr)
	}
	return tools.ToolResult{Content: strings.Join(out, "\n")}, nil
}
