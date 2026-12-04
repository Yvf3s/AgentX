package tools

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
)

// reservedProperties are rejected at registration: `impact` is derived by the
// platform from the registration, and a model-visible property with that name
// would invite a model to declare its own blast radius.
var reservedProperties = []string{"impact", "risk", "permissions", "approved", "scope"}

// ToolRegistry maps tool ids to validated registrations.
//
// The interface is frozen (ADR-0005 §2). The only shipped implementation is
// MapToolRegistry, which is safe for concurrent use and is the canonical view
// over an immutable registry.
type ToolRegistry interface {
	// Lookup returns the registration for id and whether it exists. The second
	// result is independent of the Enabled flag.
	Lookup(id string) (ToolDescriptor, ToolHandler, bool)
	// Descriptors returns every registration, sorted by id.
	Descriptors() []ToolDescriptor
	// EnabledDescriptors returns enabled registrations only: only these are
	// shown to the model, because advertising a disabled tool invites calls
	// that will be refused.
	EnabledDescriptors() []ToolDescriptor
}

// MapToolRegistry is the canonical ToolRegistry implementation.
//
// Thread safety: all methods may be called concurrently. Assignment of a
// registration is done once at startup (immutable in practice); Freeze makes
// that explicit and prevents accidental late mutation.
//
// Resource ownership: a registry owns no connections, files or goroutines. It
// holds descriptors and handler references only, and has no Close.
type MapToolRegistry struct {
	mu      sync.RWMutex
	tools   map[string]registration
	frozen  bool
	ordered []string
}

type registration struct {
	desc    ToolDescriptor
	handler ToolHandler
	schema  *schema
}

// NewToolRegistry returns an empty registry.
func NewToolRegistry() *MapToolRegistry {
	return &MapToolRegistry{tools: make(map[string]registration)}
}

// Register adds a tool. It fails on duplicates, missing handlers and any schema
// it cannot enforce: a tool that cannot be described exactly cannot be executed
// safely.
func (r *MapToolRegistry) Register(d ToolDescriptor, h ToolHandler) error {
	if err := validateDescriptor(d, h); err != nil {
		return err
	}
	parsed, err := parseSchema(d.InputSchema)
	if err != nil {
		return fmt.Errorf("%s: %w", d.ID, err)
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.frozen {
		return fmt.Errorf("%w: registry is frozen", ErrDuplicateTool)
	}
	if _, exists := r.tools[d.ID]; exists {
		return fmt.Errorf("%w: %s", ErrDuplicateTool, d.ID)
	}
	r.tools[d.ID] = registration{desc: d, handler: h, schema: parsed}
	r.ordered = nil // invalidate the sorted cache
	return nil
}

// Freeze makes the registration set immutable. It is called by NewGateway so a
// running gateway can never gain a tool mid-run.
func (r *MapToolRegistry) Freeze() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.frozen = true
}

// SetEnabled toggles a registration without removing it.
func (r *MapToolRegistry) SetEnabled(id string, enabled bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.frozen && enabled {
		// Enabling after freeze would add a capability at runtime; disabling is
		// always allowed because it only removes capability.
		return fmt.Errorf("%w: cannot enable %s after freeze", ErrToolDisabled, id)
	}
	entry, ok := r.tools[id]
	if !ok {
		return fmt.Errorf("%w: %s", ErrToolNotFound, id)
	}
	entry.desc.Enabled = enabled
	r.tools[id] = entry
	r.ordered = nil
	return nil
}

// Has reports whether id is registered, regardless of enabled state.
func (r *MapToolRegistry) Has(id string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.tools[id]
	return ok
}

// Lookup implements ToolRegistry.
func (r *MapToolRegistry) Lookup(id string) (ToolDescriptor, ToolHandler, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	entry, ok := r.tools[id]
	if !ok {
		return ToolDescriptor{}, nil, false
	}
	return entry.desc, entry.handler, true
}

// Descriptors implements ToolRegistry.
func (r *MapToolRegistry) Descriptors() []ToolDescriptor {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]ToolDescriptor, 0, len(r.tools))
	for _, entry := range r.tools {
		out = append(out, entry.desc)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// EnabledDescriptors implements ToolRegistry.
func (r *MapToolRegistry) EnabledDescriptors() []ToolDescriptor {
	all := r.Descriptors()
	out := make([]ToolDescriptor, 0, len(all))
	for _, d := range all {
		if d.Enabled {
			out = append(out, d)
		}
	}
	return out
}

// ToolNames returns set membership for the enabled registrations, used by
// llm.Reply.Validate. The returned closure is safe for concurrent use.
func (r *MapToolRegistry) ToolNames() func(string) bool {
	names := make(map[string]struct{})
	for _, d := range r.EnabledDescriptors() {
		names[d.ID] = struct{}{}
	}
	return func(id string) bool {
		_, ok := names[id]
		return ok
	}
}

// schemaFor returns the parsed schema of a registration (internal use).
func (r *MapToolRegistry) schemaFor(id string) (*schema, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	entry, ok := r.tools[id]
	if !ok {
		return nil, false
	}
	return entry.schema, true
}

// validateDescriptor enforces the registration invariants.
func validateDescriptor(d ToolDescriptor, h ToolHandler) error {
	if strings.TrimSpace(d.ID) == "" {
		return fmt.Errorf("%w: empty id", ErrSchemaInvalid)
	}
	if strings.TrimSpace(d.Version) == "" {
		return fmt.Errorf("%w: %s has empty version", ErrSchemaInvalid, d.ID)
	}
	if !d.Risk.Valid() {
		return fmt.Errorf("%w: %s has invalid risk %q", ErrSchemaInvalid, d.ID, d.Risk)
	}
	if h == nil {
		return fmt.Errorf("%w: %s", ErrHandlerMissing, d.ID)
	}
	if d.Timeout < 0 {
		return fmt.Errorf("%w: %s has negative timeout", ErrSchemaInvalid, d.ID)
	}
	if slices.Contains(d.RequiredPerms, "") || len(slices.Compact(slices.Clone(d.RequiredPerms))) != len(d.RequiredPerms) {
		return fmt.Errorf("%w: %s declares an empty or duplicated permission", ErrSchemaInvalid, d.ID)
	}
	for _, name := range reservedProperties {
		if schemaDeclaresProperty(d.InputSchema, name) {
			return fmt.Errorf("%w: %s may not declare the reserved property %q",
				ErrSchemaInvalid, d.ID, name)
		}
	}
	return nil
}

// schemaDeclaresProperty reports whether the raw schema declares a property.
func schemaDeclaresProperty(raw []byte, name string) bool {
	if len(raw) == 0 {
		return false
	}
	var doc struct {
		Properties map[string]any `json:"properties"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false // parseSchema produces the authoritative error
	}
	_, exists := doc.Properties[name]
	return exists
}

// compile-time assertion that the concrete registry satisfies the contract.
var _ ToolRegistry = (*MapToolRegistry)(nil)
