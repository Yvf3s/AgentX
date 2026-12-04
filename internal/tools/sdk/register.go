package sdk

// Registration: install the fixed general-purpose tools into a registry.
//
// These tools are FIXED capability — every agent has them without any Agent
// Binding, they never enter the platform tool catalogue, and they create no
// database rows. They are still registered in the SAME tool registry the Gateway
// serves, so every call passes through schema validation, the Guard and the audit
// hook exactly like a managed tool. "Fixed ownership" is not "bypass the Gateway".

import (
	"fmt"

	"github.com/Yvf3s/agentx/internal/tools"
)

// AllToolIDs is the fixed set of general-purpose tool ids every agent owns.
//
// It is the single source of truth for "which tools are SDK tools", used by the
// binding layer to know these need no binding and cannot be removed by a managed
// tool-set edit (they are not managed tools).
var AllToolIDs = []string{
	ReadToolID, WriteToolID, EditToolID, MultiEditToolID, LSToolID,
	GlobToolID, GrepToolID, BashToolID, WebFetchToolID, WebSearchToolID,
}

// Options configures which general-purpose tools to install and how they are
// bounded. A nil Workspace disables the file and shell tools (there is no safe
// boundary without one). Web tools need their deps; a nil Fetch disables WebFetch.
type Options struct {
	// Workspace is the confinement boundary for file and shell tools.
	Workspace *Workspace
	// Web supplies the network backends for WebFetch and web_search.
	Web webToolDeps
	// EnableWebSearch installs web_search only when a backend is present.
	EnableWebSearch bool
	// UnrestrictedShell builds Bash as a full command runner (route B) instead of the
	// confined default. See BashOptions.Unrestricted for what that removes.
	UnrestrictedShell bool
}

// Register installs every general-purpose tool the options allow into reg and
// returns the ids actually registered. Tools whose boundary is unavailable are
// skipped (and reported), never installed unbounded.
func Register(reg *tools.MapToolRegistry, opts Options) ([]string, error) {
	if reg == nil {
		return nil, fmt.Errorf("sdk: registry required")
	}
	var installed []string
	add := func(d tools.ToolDescriptor, h tools.ToolHandler) error {
		if err := reg.Register(d, h); err != nil {
			return fmt.Errorf("sdk: register %s: %w", d.ID, err)
		}
		installed = append(installed, d.ID)
		return nil
	}

	if opts.Workspace != nil {
		ws := opts.Workspace
		for _, mk := range []func(*Workspace) (tools.ToolDescriptor, tools.ToolHandler){
			NewRead, NewWrite, NewEdit, NewMultiEdit, NewLS, NewGlob, NewGrep,
		} {
			d, h := mk(ws)
			if err := add(d, h); err != nil {
				return installed, err
			}
		}
		// Bash is built separately so the unrestricted (route B) mode can be selected.
		bashDesc, bashHandler := NewBashWithOptions(ws, BashOptions{Unrestricted: opts.UnrestrictedShell})
		if err := add(bashDesc, bashHandler); err != nil {
			return installed, err
		}
	}

	if opts.Web.Fetch != nil {
		d, h := NewWebFetch(opts.Web)
		if err := add(d, h); err != nil {
			return installed, err
		}
	}
	// web_search is registered whenever the web tools are enabled, even with no
	// backend: the handler then returns an explicit "no search backend configured"
	// error on call. This keeps the fixed 10-tool set whole (T7-04) and never silently
	// drops the tool — a call fails loudly rather than the tool vanishing.
	if opts.EnableWebSearch {
		d, h := NewWebSearch(opts.Web)
		if err := add(d, h); err != nil {
			return installed, err
		}
	}
	return installed, nil
}
