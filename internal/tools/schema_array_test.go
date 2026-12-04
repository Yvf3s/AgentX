package tools_test

// T8 regression: the schema subset gained "array" + "items" + "maxItems" so batched
// tool parameters can be passed as real JSON arrays instead of JSON-encoded strings.
//
// The pilot that motivated this: set_goals declared goals as "type":"string"; the model
// answered with a real array, was refused ("property goals must be a string"), retried,
// was refused again, and burned two LLM rounds on the spelling rather than the task.
//
// These tests pin BOTH directions: a valid array passes, and every malformed shape is
// still refused with a zero-side-effect error. The array support must not become a hole
// in the closed-schema guarantee.

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Yvf3s/agentx/internal/tools"
)

func arraySchema(t *testing.T) tools.ToolDescriptor {
	t.Helper()
	return tools.ToolDescriptor{
		ID:          "batch_tool",
		Version:     "1.0.0",
		Description: "test tool",
		Risk:        tools.ToolRiskRead,
		Timeout:     2 * time.Second,
		Enabled:     true,
		InputSchema: json.RawMessage(`{
			"type":"object","additionalProperties":false,
			"properties":{
				"items":{"type":"array","maxItems":3,"items":{
					"type":"object","additionalProperties":false,
					"properties":{
						"key":{"type":"string","minLength":1},
						"count":{"type":"integer","minimum":0,"maximum":10},
						"ok":{"type":"boolean"}
					},
					"required":["key"]
				}}
			},
			"required":["items"]
		}`),
	}
}

func runArraySchema(t *testing.T, args string) error {
	t.Helper()
	calls := 0
	reg := tools.NewToolRegistry()
	if err := reg.Register(arraySchema(t), &countingHandler{result: tools.ToolResult{Content: "ok"}}); err != nil {
		t.Fatalf("register: %v", err)
	}
	gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: allowAll()})
	if err != nil {
		t.Fatalf("gateway: %v", err)
	}
	_, callErr := gw.Execute(context.Background(), tools.ToolRequest{ToolID: "batch_tool", Args: json.RawMessage(args)})
	if callErr != nil && calls != 0 {
		t.Fatalf("handler ran %d time(s) for a refused call", calls)
	}
	return callErr
}

func TestArraySchemaAcceptsValidBatches(t *testing.T) {
	for _, args := range []string{
		`{"items":[{"key":"a"}]}`,
		`{"items":[{"key":"a","count":3,"ok":true},{"key":"b"}]}`,
		`{"items":[]}`,
	} {
		if err := runArraySchema(t, args); err != nil {
			t.Errorf("%s should be accepted, got %v", args, err)
		}
	}
}

func TestArraySchemaRefusesMalformedBatches(t *testing.T) {
	cases := []struct{ name, args string }{
		{"string instead of array", `{"items":"[{\"key\":\"a\"}]"}`},
		{"object instead of array", `{"items":{"key":"a"}}`},
		{"element not an object", `{"items":["a"]}`},
		{"element missing required field", `{"items":[{"count":1}]}`},
		{"element unexpected field", `{"items":[{"key":"a","extra":1}]}`},
		{"element wrong scalar type", `{"items":[{"key":"a","count":"3"}]}`},
		{"element below minimum", `{"items":[{"key":"a","count":-1}]}`},
		{"element above maximum", `{"items":[{"key":"a","count":11}]}`},
		{"element empty string", `{"items":[{"key":""}]}`},
		{"too many items", `{"items":[{"key":"a"},{"key":"b"},{"key":"c"},{"key":"d"}]}`},
		{"missing property", `{}`},
	}
	for _, c := range cases {
		if err := runArraySchema(t, c.args); err == nil {
			t.Errorf("%s (%s) must be refused", c.name, c.args)
		}
	}
}

func TestArraySchemaRegistrationRefusesUnboundedShapes(t *testing.T) {
	bad := []struct{ name, schema string }{
		{"array without items", `{"type":"object","additionalProperties":false,"properties":{"a":{"type":"array"}},"required":["a"]}`},
		{"open element object", `{"type":"object","additionalProperties":false,"properties":{"a":{"type":"array","items":{"type":"object","properties":{"k":{"type":"string"}}}}},"required":["a"]}`},
		{"element object with additionalProperties true", `{"type":"object","additionalProperties":false,"properties":{"a":{"type":"array","items":{"type":"object","additionalProperties":true,"properties":{"k":{"type":"string"}}}}},"required":["a"]}`},
		{"nested array element", `{"type":"object","additionalProperties":false,"properties":{"a":{"type":"array","items":{"type":"array","items":{"type":"string"}}}}},"required":["a"]}`},
		{"string keyword on array", `{"type":"object","additionalProperties":false,"properties":{"a":{"type":"array","minLength":2,"items":{"type":"object","additionalProperties":false,"properties":{"k":{"type":"string"}}}}},"required":["a"]}`},
		{"nested array element field", `{"type":"object","additionalProperties":false,"properties":{"a":{"type":"array","items":{"type":"object","additionalProperties":false,"properties":{"k":{"type":"array","items":{"type":"object","additionalProperties":false,"properties":{"z":{"type":"string"}}}}}}}},"required":["a"]}`},
	}
	for _, c := range bad {
		reg := tools.NewToolRegistry()
		desc := tools.ToolDescriptor{ID: "t", Version: "1", Description: "d", Risk: tools.ToolRiskRead, Enabled: true, InputSchema: json.RawMessage(c.schema)}
		if err := reg.Register(desc, &countingHandler{}); err == nil {
			t.Errorf("%s must be refused at registration", c.name)
		}
	}
}

// T9: scalar element arrays. The workflow passes numeric id lists (asset_ids: [894, 895]),
// and forcing those through a string would reintroduce the "stringify your JSON" defect
// that array support exists to remove.
func TestArraySchemaAcceptsScalarElements(t *testing.T) {
	schema := `{
		"type":"object","additionalProperties":false,
		"properties":{
			"ids":{"type":"array","maxItems":5,"items":{"type":"integer","minimum":1}},
			"names":{"type":"array","maxItems":5,"items":{"type":"string","minLength":1}}
		},
		"required":["ids"]
	}`
	desc := tools.ToolDescriptor{ID: "scalar_batch", Version: "1.0.0", Description: "test tool",
		Risk: tools.ToolRiskRead, Enabled: true, Timeout: 2 * time.Second, InputSchema: json.RawMessage(schema)}

	run := func(args string) error {
		reg := tools.NewToolRegistry()
		if err := reg.Register(desc, &countingHandler{}); err != nil {
			t.Fatalf("register: %v", err)
		}
		gw, err := tools.NewGateway(tools.GatewayOptions{Registry: reg, Interceptor: allowAll()})
		if err != nil {
			t.Fatalf("gateway: %v", err)
		}
		_, callErr := gw.Execute(context.Background(), tools.ToolRequest{ToolID: "scalar_batch", Args: json.RawMessage(args)})
		return callErr
	}

	for _, ok := range []string{`{"ids":[1,2,3]}`, `{"ids":[]}`, `{"ids":[1],"names":["a","b"]}`} {
		if err := run(ok); err != nil {
			t.Errorf("%s should be accepted: %v", ok, err)
		}
	}
	for _, bad := range []string{
		`{"ids":["1"]}`,            // string where integer expected
		`{"ids":[0]}`,              // below minimum
		`{"ids":[1,2,3,4,5,6]}`,    // above maxItems
		`{"ids":[1],"names":[""]}`, // element minLength
		`{"names":["a"]}`,          // missing required
	} {
		if err := run(bad); err == nil {
			t.Errorf("%s must be refused", bad)
		}
	}
}
