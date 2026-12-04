package sdk

// File tools: Read, Write, Edit, MultiEdit, LS.
//
// All of them resolve every path through Workspace.Resolve, so none can touch a
// file outside the workspace root. Read and LS are read-risk; Write, Edit and
// MultiEdit are write-risk (they change files on disk) and therefore require the
// evidence.write permission and, when an approval store is configured, an
// approval — exactly like any other platform write. They are NOT exempt because
// they are "SDK" tools.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Yvf3s/agentx/internal/tools"
)

// Tool IDs. These are the stable identifiers presented to the model.
const (
	ReadToolID      = "Read"
	WriteToolID     = "Write"
	EditToolID      = "Edit"
	MultiEditToolID = "MultiEdit"
	LSToolID        = "LS"
)

const (
	maxReadBytes    = 256 << 10 // 256 KiB read into the model
	maxWriteBytes   = 1 << 20   // 1 MiB written per call
	maxEditFileSize = 2 << 20   // 2 MiB file editable in place
)

// NewRead returns the Read tool: read a UTF-8 text file inside the workspace.
func NewRead(ws *Workspace) (tools.ToolDescriptor, tools.ToolHandler) {
	desc := tools.ToolDescriptor{
		ID:      ReadToolID,
		Version: "1.0.0",
		Description: "Read a UTF-8 text file from the workspace. The path is relative to the " +
			"workspace root; absolute paths and paths that escape the workspace are refused. " +
			"Returns the file content (bounded).",
		InputSchema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"path":{"type":"string","minLength":1,"maxLength":1024},
				"offset":{"type":"integer","minimum":0,"maximum":100000000},
				"limit":{"type":"integer","minimum":1,"maximum":100000}
			},
			"required":["path"]
		}`),
		Risk:    tools.ToolRiskRead,
		Timeout: 5 * time.Second,
		Enabled: true,
	}
	return desc, &readHandler{ws: ws}
}

type readHandler struct{ ws *Workspace }

func (h *readHandler) Execute(ctx context.Context, in tools.Arguments) (tools.ToolResult, error) {
	if err := ctx.Err(); err != nil {
		return tools.ToolResult{}, err
	}
	var a struct {
		Path   string `json:"path"`
		Offset int    `json:"offset"`
		Limit  int    `json:"limit"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return tools.ToolResult{}, fmt.Errorf("Read: decode args: %w", err)
	}
	abs, err := h.ws.Resolve(a.Path)
	if err != nil {
		return tools.ToolResult{}, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("Read: %w", err)
	}
	if info.IsDir() {
		return tools.ToolResult{}, fmt.Errorf("Read: %q is a directory (use LS)", a.Path)
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("Read: %w", err)
	}
	truncated := false
	if len(data) > maxReadBytes {
		data = data[:maxReadBytes]
		truncated = true
	}
	content := string(data)
	// Apply line offset/limit if requested.
	if a.Offset > 0 || a.Limit > 0 {
		lines := strings.Split(content, "\n")
		start := a.Offset
		if start > len(lines) {
			start = len(lines)
		}
		end := len(lines)
		if a.Limit > 0 && start+a.Limit < end {
			end = start + a.Limit
		}
		content = strings.Join(lines[start:end], "\n")
	}
	return tools.ToolResult{Content: content, Truncated: truncated}, nil
}

// NewWrite returns the Write tool: create or overwrite a file inside the workspace.
func NewWrite(ws *Workspace) (tools.ToolDescriptor, tools.ToolHandler) {
	desc := tools.ToolDescriptor{
		ID:      WriteToolID,
		Version: "1.0.0",
		Description: "Create or overwrite a UTF-8 text file in the workspace. Parent directories " +
			"must already exist. The path is relative to the workspace root; anything outside is " +
			"refused. This changes files on disk and requires write authorization.",
		InputSchema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"path":{"type":"string","minLength":1,"maxLength":1024},
				"content":{"type":"string","maxLength":1048576}
			},
			"required":["path","content"]
		}`),
		Risk:          tools.ToolRiskWrite,
		RequiredPerms: []string{"evidence.write"},
		Timeout:       10 * time.Second,
		Enabled:       true,
	}
	return desc, &writeHandler{ws: ws}
}

type writeHandler struct{ ws *Workspace }

func (h *writeHandler) Execute(ctx context.Context, in tools.Arguments) (tools.ToolResult, error) {
	if err := ctx.Err(); err != nil {
		return tools.ToolResult{}, err
	}
	var a struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return tools.ToolResult{}, fmt.Errorf("Write: decode args: %w", err)
	}
	if len(a.Content) > maxWriteBytes {
		return tools.ToolResult{}, fmt.Errorf("Write: content exceeds %d bytes", maxWriteBytes)
	}
	abs, err := h.ws.Resolve(a.Path)
	if err != nil {
		return tools.ToolResult{}, err
	}
	if info, serr := os.Stat(filepath.Dir(abs)); serr != nil || !info.IsDir() {
		return tools.ToolResult{}, fmt.Errorf("Write: parent directory does not exist for %q", a.Path)
	}
	if err := os.WriteFile(abs, []byte(a.Content), 0o644); err != nil {
		return tools.ToolResult{}, fmt.Errorf("Write: %w", err)
	}
	return tools.ToolResult{Content: fmt.Sprintf("wrote %d bytes to %s", len(a.Content), a.Path)}, nil
}

// NewEdit returns the Edit tool: replace exactly one occurrence of old_string with
// new_string in an existing file.
func NewEdit(ws *Workspace) (tools.ToolDescriptor, tools.ToolHandler) {
	desc := tools.ToolDescriptor{
		ID:      EditToolID,
		Version: "1.0.0",
		Description: "Replace exactly one occurrence of old_string with new_string in a workspace " +
			"file. old_string must appear exactly once; otherwise the edit is refused (use MultiEdit " +
			"for several edits). This changes files on disk and requires write authorization.",
		InputSchema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"path":{"type":"string","minLength":1,"maxLength":1024},
				"old_string":{"type":"string","minLength":1,"maxLength":1048576},
				"new_string":{"type":"string","maxLength":1048576}
			},
			"required":["path","old_string","new_string"]
		}`),
		Risk:          tools.ToolRiskWrite,
		RequiredPerms: []string{"evidence.write"},
		Timeout:       10 * time.Second,
		Enabled:       true,
	}
	return desc, &editHandler{ws: ws}
}

type editHandler struct{ ws *Workspace }

func (h *editHandler) Execute(ctx context.Context, in tools.Arguments) (tools.ToolResult, error) {
	if err := ctx.Err(); err != nil {
		return tools.ToolResult{}, err
	}
	var a struct {
		Path      string `json:"path"`
		OldString string `json:"old_string"`
		NewString string `json:"new_string"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return tools.ToolResult{}, fmt.Errorf("Edit: decode args: %w", err)
	}
	abs, err := h.ws.Resolve(a.Path)
	if err != nil {
		return tools.ToolResult{}, err
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("Edit: %w", err)
	}
	if len(data) > maxEditFileSize {
		return tools.ToolResult{}, fmt.Errorf("Edit: file exceeds %d bytes", maxEditFileSize)
	}
	content := string(data)
	n := strings.Count(content, a.OldString)
	if n == 0 {
		return tools.ToolResult{}, fmt.Errorf("Edit: old_string not found in %q", a.Path)
	}
	if n > 1 {
		return tools.ToolResult{}, fmt.Errorf("Edit: old_string appears %d times in %q; must be unique", n, a.Path)
	}
	updated := strings.Replace(content, a.OldString, a.NewString, 1)
	if err := os.WriteFile(abs, []byte(updated), 0o644); err != nil {
		return tools.ToolResult{}, fmt.Errorf("Edit: %w", err)
	}
	return tools.ToolResult{Content: fmt.Sprintf("edited %s (1 replacement)", a.Path)}, nil
}

// NewMultiEdit returns the MultiEdit tool: apply several edits to one file in order.
func NewMultiEdit(ws *Workspace) (tools.ToolDescriptor, tools.ToolHandler) {
	desc := tools.ToolDescriptor{
		ID:      MultiEditToolID,
		Version: "1.0.0",
		Description: "Apply several edits to ONE workspace file in order. Each edit's old_string " +
			"must appear exactly once at the time it is applied. The edits are applied atomically: " +
			"if any edit fails, the file is left unchanged. Requires write authorization.",
		// The schema subset has no arrays, so edits travel as a JSON string the handler
		// parses: a list of {old_string,new_string} objects.
		InputSchema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"path":{"type":"string","minLength":1,"maxLength":1024},
				"edits":{"type":"string","minLength":2,"maxLength":1048576,
					"description":"JSON array of {\"old_string\":...,\"new_string\":...} objects"}
			},
			"required":["path","edits"]
		}`),
		Risk:          tools.ToolRiskWrite,
		RequiredPerms: []string{"evidence.write"},
		Timeout:       15 * time.Second,
		Enabled:       true,
	}
	return desc, &multiEditHandler{ws: ws}
}

type multiEditHandler struct{ ws *Workspace }

type oneEdit struct {
	OldString string `json:"old_string"`
	NewString string `json:"new_string"`
}

func (h *multiEditHandler) Execute(ctx context.Context, in tools.Arguments) (tools.ToolResult, error) {
	if err := ctx.Err(); err != nil {
		return tools.ToolResult{}, err
	}
	var a struct {
		Path  string `json:"path"`
		Edits string `json:"edits"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return tools.ToolResult{}, fmt.Errorf("MultiEdit: decode args: %w", err)
	}
	var edits []oneEdit
	if err := json.Unmarshal([]byte(a.Edits), &edits); err != nil {
		return tools.ToolResult{}, fmt.Errorf("MultiEdit: edits is not a valid JSON array: %w", err)
	}
	if len(edits) == 0 {
		return tools.ToolResult{}, fmt.Errorf("MultiEdit: no edits provided")
	}
	abs, err := h.ws.Resolve(a.Path)
	if err != nil {
		return tools.ToolResult{}, err
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("MultiEdit: %w", err)
	}
	if len(data) > maxEditFileSize {
		return tools.ToolResult{}, fmt.Errorf("MultiEdit: file exceeds %d bytes", maxEditFileSize)
	}
	content := string(data)
	for i, e := range edits {
		if e.OldString == "" {
			return tools.ToolResult{}, fmt.Errorf("MultiEdit: edit %d has empty old_string", i)
		}
		n := strings.Count(content, e.OldString)
		if n != 1 {
			return tools.ToolResult{}, fmt.Errorf("MultiEdit: edit %d old_string appears %d times (want 1); file unchanged", i, n)
		}
		content = strings.Replace(content, e.OldString, e.NewString, 1)
	}
	// Atomic: write only after every edit succeeded.
	if err := os.WriteFile(abs, []byte(content), 0o644); err != nil {
		return tools.ToolResult{}, fmt.Errorf("MultiEdit: %w", err)
	}
	return tools.ToolResult{Content: fmt.Sprintf("applied %d edits to %s", len(edits), a.Path)}, nil
}

// NewLS returns the LS tool: list a workspace directory.
func NewLS(ws *Workspace) (tools.ToolDescriptor, tools.ToolHandler) {
	desc := tools.ToolDescriptor{
		ID:      LSToolID,
		Version: "1.0.0",
		Description: "List the entries of a workspace directory (non-recursive). Path is relative " +
			"to the workspace root; use \".\" for the root. Directories are marked with a trailing '/'.",
		InputSchema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"path":{"type":"string","minLength":1,"maxLength":1024}
			},
			"required":["path"]
		}`),
		Risk:    tools.ToolRiskRead,
		Timeout: 5 * time.Second,
		Enabled: true,
	}
	return desc, &lsHandler{ws: ws}
}

type lsHandler struct{ ws *Workspace }

func (h *lsHandler) Execute(ctx context.Context, in tools.Arguments) (tools.ToolResult, error) {
	if err := ctx.Err(); err != nil {
		return tools.ToolResult{}, err
	}
	var a struct {
		Path string `json:"path"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return tools.ToolResult{}, fmt.Errorf("LS: decode args: %w", err)
	}
	p := a.Path
	if p == "." || p == "" {
		// The workspace root itself.
		entries, err := os.ReadDir(h.ws.Root())
		if err != nil {
			return tools.ToolResult{}, fmt.Errorf("LS: %w", err)
		}
		return lsResult(entries), nil
	}
	abs, err := h.ws.Resolve(p)
	if err != nil {
		return tools.ToolResult{}, err
	}
	entries, err := os.ReadDir(abs)
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("LS: %w", err)
	}
	return lsResult(entries), nil
}

func lsResult(entries []os.DirEntry) tools.ToolResult {
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() {
			n += "/"
		}
		names = append(names, n)
	}
	sort.Strings(names)
	return tools.ToolResult{Content: strings.Join(names, "\n")}
}
