package sdk

// Bash: run a shell command. This is the one general tool that executes arbitrary
// commands, so its boundary is the most carefully drawn:
//
//   - cwd is pinned to the workspace root; the command cannot chdir elsewhere via
//     the tool (it can still cd inside the shell, but the workspace is the only
//     directory the platform guarantees exists for it).
//   - a hard timeout kills the process group.
//   - stdout+stderr are bounded; excess is truncated.
//   - the environment is a minimal allow-list: secrets in the parent process
//     (API keys, DATABASE_URL) are NOT inherited.
//   - it is write-risk: it can change files, so it needs evidence.write and, when
//     an approval store is configured, an approval.
//
// Bash is inherently a shell. The platform does not pretend otherwise; it bounds
// what the shell can reach (cwd, env, time, output) and requires authorization,
// rather than trying to parse the command string.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Yvf3s/agentx/internal/tools"
)

const (
	BashToolID = "Bash"

	maxBashOutput  = 128 << 10 // 128 KiB combined output
	defaultBashTO  = 30 * time.Second
	maxBashTimeout = 120 * time.Second
)

// Unrestricted-shell limits. These apply ONLY when BashOptions.Unrestricted is set — the
// "thinking Kali" deployment (route B). They are constants, not config, so turning them on
// is a code change that shows up in review rather than an env var flipped in production.
const (
	unrestrictedBashOutput  = 4 << 20 // 4 MiB combined output
	unrestrictedBashTimeout = 600 * time.Second
	unrestrictedBashMaxCmd  = 64 << 10 // 64 KiB command string
)

// BashOptions shapes one Bash tool instance.
type BashOptions struct {
	// Unrestricted turns the shell into a full, unconfined command runner:
	//   - the environment is INHERITED (os.Environ), so tools that read HOME/PATH/proxies
	//     and even credentials work as they would in a normal shell;
	//   - timeouts and output bounds are raised to the unrestricted limits;
	//   - the command string may carry a full pipeline.
	//
	// This deliberately removes the "minimal environment" and "bounded output" guards. It
	// is the route-B decision: the container's network isolation is the boundary, not this
	// tool. Turning it on without that isolation makes the shell able to reach anything the
	// container can reach, including the host's docker0 gateway and the public internet.
	Unrestricted bool
	// Env, when non-nil and Unrestricted is false, replaces the minimal allow-list. It is
	// for tests that need a specific PATH; production leaves it nil.
	Env []string
}

// NewBash returns the Bash tool confined to the workspace.
func NewBash(ws *Workspace) (tools.ToolDescriptor, tools.ToolHandler) {
	return NewBashWithOptions(ws, BashOptions{})
}

// NewBashWithOptions returns a Bash tool with explicit options. NewBash is the confined
// default; this is how the unrestricted (route B) shell is built.
func NewBashWithOptions(ws *Workspace, opts BashOptions) (tools.ToolDescriptor, tools.ToolHandler) {
	maxTimeout := maxBashTimeout
	maxOutput := maxBashOutput
	maxCmd := 8192
	desc := "Run a shell command with /bin/sh -c, with the working directory pinned to the " +
		"workspace root. Output (stdout+stderr) is bounded and the command is killed on timeout. " +
		"The environment is minimal (no credentials inherited). This executes commands and " +
		"requires write authorization."
	if opts.Unrestricted {
		maxTimeout = unrestrictedBashTimeout
		maxOutput = unrestrictedBashOutput
		maxCmd = unrestrictedBashMaxCmd
		desc = "Run any shell command with /bin/sh -c. Full environment inherited; large output; " +
			"long timeout. This is a general command runner: use it to drive curl, nmap, sqlmap, " +
			"nuclei, ffuf and other tools. The container's network isolation is the boundary."
	}
	schema := fmt.Sprintf(`{
		"type":"object","additionalProperties":false,
		"properties":{
			"command":{"type":"string","minLength":1,"maxLength":%d},
			"timeout_seconds":{"type":"integer","minimum":1,"maximum":%d},
			"cwd":{"type":"string","maxLength":512,"description":"optional subdirectory of the workspace to run in, e.g. tasks/<run>/i224"}
		},
		"required":["command"]
	}`, maxCmd, int(maxTimeout/time.Second))
	d := tools.ToolDescriptor{
		ID:            BashToolID,
		Version:       "1.0.0",
		Description:   desc,
		InputSchema:   json.RawMessage(schema),
		Risk:          tools.ToolRiskWrite,
		RequiredPerms: []string{"evidence.write"},
		Timeout:       maxTimeout + 5*time.Second,
		Enabled:       true,
	}
	return d, &bashHandler{ws: ws, opts: opts, maxTimeout: maxTimeout, maxOutput: maxOutput}
}

type bashHandler struct {
	ws         *Workspace
	opts       BashOptions
	maxTimeout time.Duration
	maxOutput  int
}

func (h *bashHandler) Execute(ctx context.Context, in tools.Arguments) (tools.ToolResult, error) {
	if err := ctx.Err(); err != nil {
		return tools.ToolResult{}, err
	}
	var a struct {
		Command        string `json:"command"`
		TimeoutSeconds int    `json:"timeout_seconds"`
		Cwd            string `json:"cwd"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return tools.ToolResult{}, fmt.Errorf("Bash: decode args: %w", err)
	}
	to := defaultBashTO
	if h.maxTimeout > 0 {
		to = defaultBashTO
	}
	if a.TimeoutSeconds > 0 {
		to = time.Duration(a.TimeoutSeconds) * time.Second
	}
	if h.maxTimeout > 0 && to > h.maxTimeout {
		to = h.maxTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, to)
	defer cancel()

	dir, derr := h.resolveCwd(a.Cwd)
	if derr != nil {
		return tools.ToolResult{}, derr
	}
	cmd := exec.CommandContext(runCtx, "/bin/sh", "-c", a.Command)
	cmd.Dir = dir
	switch {
	case h.opts.Unrestricted:
		// Route B: inherit the full environment. The shell is meant to behave like a normal
		// operator shell so tools (curl, nmap, sqlmap, nuclei, ffuf) work as they would
		// outside the agent. The boundary is the container's network isolation, not this
		// environment list — see BashOptions.Unrestricted.
		cmd.Env = os.Environ()
	case h.opts.Env != nil:
		cmd.Env = h.opts.Env
	default:
		// Minimal environment: PATH and HOME only. Credentials in the parent process
		// (LLM_API_KEY, DATABASE_URL, ...) must never reach a model-driven shell.
		cmd.Env = []string{
			"PATH=/usr/local/bin:/usr/bin:/bin",
			"HOME=" + h.ws.Root(),
			"LANG=C.UTF-8",
		}
	}
	out, err := cmd.CombinedOutput()
	truncated := false
	limit := maxBashOutput
	if h.maxOutput > 0 {
		limit = h.maxOutput
	}
	if len(out) > limit {
		out = out[:limit]
		truncated = true
	}
	content := string(out)
	if runCtx.Err() == context.DeadlineExceeded {
		return tools.ToolResult{Content: content + "\n[command timed out]", Truncated: truncated},
			fmt.Errorf("Bash: command timed out after %s", to)
	}
	if err != nil {
		// A non-zero exit is a result the model should see, not a platform error.
		return tools.ToolResult{Content: fmt.Sprintf("%s\n[exit status: %v]", content, err), Truncated: truncated}, nil
	}
	return tools.ToolResult{Content: content, Truncated: truncated}, nil
}

// WebDeps is the exported view of the network backends WebFetch/web_search use.
// Callers (the runtime assembly and tests) build one with NewWebDeps.
type WebDeps = webToolDeps

// NewWebDeps builds the network backends for the web tools. A nil fetch disables
// WebFetch; a nil search disables web_search.
func NewWebDeps(fetch func(ctx context.Context, rawURL string) (string, error), search func(ctx context.Context, query string) (string, error)) WebDeps {
	return webToolDeps{Fetch: fetch, Search: search}
}

// NewWebDepsWithRequest builds the web backends with a REQUEST-SHAPED fetch, which is what
// makes POST (and other methods) reachable from WebFetch.
//
// The plain NewWebDeps keeps its GET-only signature so every existing caller and test keeps
// compiling unchanged; this constructor is the additive path. The request fetch must apply
// the SAME network scope policy as the GET fetch (blocked ranges, cloud metadata, IP
// pinning) — it is the fetcher's job, not this tool's.
func NewWebDepsWithRequest(request func(ctx context.Context, req WebRequest) (string, error), search func(ctx context.Context, query string) (string, error)) WebDeps {
	return webToolDeps{Request: request, Search: search}
}

// WebDepsForTest is an alias of NewWebDeps kept for readable test call sites.
func WebDepsForTest(fetch func(ctx context.Context, rawURL string) (string, error), search func(ctx context.Context, query string) (string, error)) WebDeps {
	return NewWebDeps(fetch, search)
}

// WebRequest is one outgoing HTTP request WebFetch may perform.
//
// Why this exists: WebFetch used to hard-code GET, and the recon http_probe tool allows
// only GET/HEAD. A target whose only entry point is a POST form (a login, a search box, a
// JSON API) was therefore unreachable by EVERY model-visible tool — not because the model
// failed to think of POST, but because no tool could express it. On the T8 pilot that
// looked exactly like a model failure: the worker kept issuing GETs until the target
// refused the connection.
//
// Method is restricted by the TOOL (see allowedWebMethods); the body/headers are bounded
// here and the fetcher still owns authorization.
type WebRequest struct {
	Method  string
	URL     string
	Headers string
	Body    string
}

// webToolDeps are the network dependencies WebFetch/web_search need. They are
// injected so the tools reuse the SAME SSRF-safe resolution and guarded client the
// recon tools use, rather than opening an unguarded path.
type webToolDeps struct {
	// Fetch performs one authorized GET and returns the body preview. It must apply
	// the network scope policy (blocked ranges, metadata, IP pinning).
	Fetch func(ctx context.Context, rawURL string) (string, error)
	// Request performs one authorized request of any allowed method. When set it takes
	// precedence over Fetch; when nil, WebFetch stays GET-only.
	Request func(ctx context.Context, req WebRequest) (string, error)
	// Search performs a web search and returns a bounded text result. Nil disables
	// the web_search tool (a deployment with no search backend).
	Search func(ctx context.Context, query string) (string, error)
}

const WebFetchToolID = "WebFetch"
const WebSearchToolID = "web_search"

// allowedWebMethods is the closed set WebFetch may send.
//
// It is deliberately a NARROW, audited set, not "anything http.NewRequest accepts":
//
//   - GET / HEAD are the original read-only pair.
//   - POST is added because a target whose only entry point is a form or a JSON API was
//     unreachable by every model-visible tool, which read as a model failure. POST is how
//     a login form, a search box and most JSON APIs are actually driven.
//   - PUT / PATCH / DELETE are NOT allowed. They are the mutating verbs; a "read-only"
//     tool that can DELETE is a mislabelled write tool, and the risk classification below
//     would be a lie. If a target genuinely needs them, that is a deliberate decision with
//     its own review, not a silent widening.
var allowedWebMethods = map[string]bool{"GET": true, "HEAD": true, "POST": true}

// maxWebBodyBytes bounds a request body. A tool that can send a 10 MB body is a
// data-exfiltration channel; 64 KiB is enough for a form or a JSON document.
const maxWebBodyBytes = 64 << 10

// maxWebHeaderBytes bounds the header block the model may supply.
const maxWebHeaderBytes = 4 << 10

// NewWebFetch returns the WebFetch tool. It delegates the actual fetch to deps.Request
// (any allowed method) or deps.Fetch (GET only), which must enforce the network scope
// policy; this tool only shapes and validates arguments.
func NewWebFetch(deps webToolDeps) (tools.ToolDescriptor, tools.ToolHandler) {
	// The schema advertises method/body/headers ONLY when a request backend is wired.
	// With a GET-only backend the old single-argument shape stays exactly as it was, so an
	// existing deployment cannot be told about a capability it does not have.
	if deps.Request == nil {
		desc := tools.ToolDescriptor{
			ID:      WebFetchToolID,
			Version: "1.0.0",
			Description: "Fetch one URL with a GET and return a bounded text preview. Redirects are not " +
				"followed and no credentials are sent. The URL must be inside the run's authorized network " +
				"scope; blocked address ranges and cloud metadata are refused.",
			InputSchema: json.RawMessage(`{
				"type":"object","additionalProperties":false,
				"properties":{
					"url":{"type":"string","minLength":8,"maxLength":2048}
				},
				"required":["url"]
			}`),
			Risk:    tools.ToolRiskRead,
			Timeout: 20 * time.Second,
			Enabled: true,
		}
		return desc, &webFetchHandler{deps: deps}
	}

	desc := tools.ToolDescriptor{
		ID:      WebFetchToolID,
		Version: "1.0.0",
		Description: "Fetch one URL and return a bounded text preview. method is GET (default), HEAD or POST; " +
			"for POST put the form or JSON body in body (e.g. \"username=admin&password=x\" with " +
			"content_type application/x-www-form-urlencoded). Redirects are not followed and no credentials " +
			"are sent automatically. The URL must be inside the run's authorized network scope; blocked " +
			"address ranges and cloud metadata are refused. PUT/PATCH/DELETE are refused by the tool.",
		InputSchema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"url":{"type":"string","minLength":8,"maxLength":2048},
				"method":{"type":"string","enum":["GET","HEAD","POST"]},
				"body":{"type":"string","maxLength":65536},
				"content_type":{"type":"string","maxLength":128},
				"headers":{"type":"string","maxLength":4096,"description":"optional JSON object of extra headers"}
			},
			"required":["url"]
		}`),
		Risk:    tools.ToolRiskRead,
		Timeout: 20 * time.Second,
		Enabled: true,
	}
	return desc, &webFetchHandler{deps: deps}
}

type webFetchHandler struct{ deps webToolDeps }

func (h *webFetchHandler) Execute(ctx context.Context, in tools.Arguments) (tools.ToolResult, error) {
	if err := ctx.Err(); err != nil {
		return tools.ToolResult{}, err
	}
	var a struct {
		URL         string `json:"url"`
		Method      string `json:"method"`
		Body        string `json:"body"`
		ContentType string `json:"content_type"`
		Headers     string `json:"headers"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return tools.ToolResult{}, fmt.Errorf("WebFetch: decode args: %w", err)
	}

	// No request backend: behave exactly as before (GET, one argument).
	if h.deps.Request == nil {
		if h.deps.Fetch == nil {
			return tools.ToolResult{}, fmt.Errorf("WebFetch: no fetch backend configured")
		}
		if a.Method != "" && a.Method != "GET" {
			return tools.ToolResult{}, fmt.Errorf("WebFetch: method %q is not available in this deployment (GET only)", a.Method)
		}
		if a.Body != "" {
			return tools.ToolResult{}, fmt.Errorf("WebFetch: a request body requires a POST-capable backend")
		}
		body, err := h.deps.Fetch(ctx, a.URL)
		if err != nil {
			return tools.ToolResult{}, fmt.Errorf("WebFetch: %w", err)
		}
		return tools.ToolResult{Content: body}, nil
	}

	method := a.Method
	if method == "" {
		method = "GET"
	}
	method = strings.ToUpper(method)
	if !allowedWebMethods[method] {
		// Refused by the TOOL, not only by the schema: a caller that bypasses schema
		// validation (or a future schema edit) must still not reach a mutating verb.
		return tools.ToolResult{}, fmt.Errorf(
			"WebFetch: method %q is refused; allowed methods are GET, HEAD and POST", method)
	}
	if len(a.Body) > maxWebBodyBytes {
		return tools.ToolResult{}, fmt.Errorf("WebFetch: body is %d bytes, above the %d byte limit",
			len(a.Body), maxWebBodyBytes)
	}
	if len(a.Headers) > maxWebHeaderBytes {
		return tools.ToolResult{}, fmt.Errorf("WebFetch: headers are %d bytes, above the %d byte limit",
			len(a.Headers), maxWebHeaderBytes)
	}
	if method != "POST" && a.Body != "" {
		return tools.ToolResult{}, fmt.Errorf("WebFetch: method %s cannot carry a body", method)
	}

	headers := a.Headers
	if a.ContentType != "" && method == "POST" {
		// Merge the content type into the header object rather than sending a second,
		// conflicting header set: one JSON object is the single source of headers.
		merged := map[string]string{}
		if headers != "" && headers != "null" {
			_ = json.Unmarshal([]byte(headers), &merged)
		}
		merged["Content-Type"] = a.ContentType
		b, _ := json.Marshal(merged)
		headers = string(b)
	}

	body, err := h.deps.Request(ctx, WebRequest{
		Method: method, URL: a.URL, Headers: headers, Body: a.Body,
	})
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("WebFetch: %w", err)
	}
	return tools.ToolResult{Content: body}, nil
}

// NewWebSearch returns the web_search tool. It is only registered when a search
// backend is configured.
func NewWebSearch(deps webToolDeps) (tools.ToolDescriptor, tools.ToolHandler) {
	desc := tools.ToolDescriptor{
		ID:      WebSearchToolID,
		Version: "1.0.0",
		Description: "Search the web for a query and return a bounded list of results. Subject to the " +
			"deployment's network policy.",
		InputSchema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"query":{"type":"string","minLength":1,"maxLength":512}
			},
			"required":["query"]
		}`),
		Risk:    tools.ToolRiskRead,
		Timeout: 20 * time.Second,
		Enabled: true,
	}
	return desc, &webSearchHandler{deps: deps}
}

type webSearchHandler struct{ deps webToolDeps }

func (h *webSearchHandler) Execute(ctx context.Context, in tools.Arguments) (tools.ToolResult, error) {
	if err := ctx.Err(); err != nil {
		return tools.ToolResult{}, err
	}
	var a struct {
		Query string `json:"query"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return tools.ToolResult{}, fmt.Errorf("web_search: decode args: %w", err)
	}
	if h.deps.Search == nil {
		return tools.ToolResult{}, fmt.Errorf("web_search: no search backend configured")
	}
	res, err := h.deps.Search(ctx, a.Query)
	if err != nil {
		return tools.ToolResult{}, fmt.Errorf("web_search: %w", err)
	}
	return tools.ToolResult{Content: res}, nil
}

// ensure os/strings stay referenced if build tags change; harmless.
var _ = os.Getenv
var _ = strings.TrimSpace

// resolveCwd turns the optional cwd argument into an absolute directory INSIDE the
// workspace, creating it when absent.
//
// The workflow gives each intent its own working directory (tasks/<run>/i<intent>) so an
// intent's downloads and notes do not collide with another's. That is convenience, not a
// new boundary: the path is confined to the workspace exactly as the file tools are, and
// an escape attempt is refused rather than silently clamped.
func (h *bashHandler) resolveCwd(rel string) (string, error) {
	root := h.ws.Root()
	if strings.TrimSpace(rel) == "" {
		return root, nil
	}
	clean := filepath.Clean("/" + rel) // force it under root
	target := filepath.Join(root, clean)
	// Re-check containment after cleaning: "a/../../b" must not escape.
	if target != root && !strings.HasPrefix(target, root+string(filepath.Separator)) {
		return "", fmt.Errorf("Bash: cwd %q escapes the workspace", rel)
	}
	if err := os.MkdirAll(target, 0o755); err != nil {
		return "", fmt.Errorf("Bash: create cwd %q: %w", rel, err)
	}
	return target, nil
}
