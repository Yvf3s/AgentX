package domain

// T8 regression: set_goals / set_constraints take structured arrays.
//
// The pilot bug: the schema declared the batch as "type":"string" and the model passed a
// real array, so the Gateway refused it ("property goals must be a string") and the model
// burned two LLM rounds finding the spelling. These tests pin both spellings — the array
// (new schema) and the JSON-encoded string (old scripts, cached transcripts) — decoding to
// the same batch, and pin that a malformed batch still fails loudly.

import (
	"encoding/json"
	"testing"

	"github.com/Yvf3s/agentx/internal/tools"
)

func decodeGoals(t *testing.T, batch string) []string {
	t.Helper()
	var in struct {
		Goals json.RawMessage `json:"goals"`
	}
	if err := json.Unmarshal([]byte(batch), &in); err != nil {
		t.Fatalf("decode wrapper: %v", err)
	}
	var goals []struct {
		GoalKey            string   `json:"goal_key"`
		AcceptanceCriteria textList `json:"acceptance_criteria"`
		DependsOn          textList `json:"depends_on"`
	}
	if err := unmarshalBatch("set_goals", "goals", in.Goals, &goals); err != nil {
		t.Fatalf("unmarshalBatch: %v", err)
	}
	out := make([]string, 0, len(goals))
	for _, g := range goals {
		out = append(out, g.GoalKey)
	}
	return out
}

func TestSetGoalsAcceptsArrayAndStringSpellings(t *testing.T) {
	asArray := `{"goals":[{"goal_key":"g1","description":"d"},{"goal_key":"g2","description":"d"}]}`
	encoded := `[{"goal_key":"g1","description":"d"},{"goal_key":"g2","description":"d"}]`
	b, _ := json.Marshal(encoded)
	asString := `{"goals":` + string(b) + `}`

	for name, batch := range map[string]string{"array": asArray, "encoded string": asString} {
		got := decodeGoals(t, batch)
		if len(got) != 2 || got[0] != "g1" || got[1] != "g2" {
			t.Errorf("%s spelling decoded to %v, want [g1 g2]", name, got)
		}
	}
}

func TestSetGoalsRejectsMalformedBatch(t *testing.T) {
	for name, batch := range map[string]string{
		"null":           `{"goals":null}`,
		"empty":          `{"goals":""}`,
		"not an array":   `{"goals":123}`,
		"bad inner json": `{"goals":"not json at all"}`,
	} {
		var in struct {
			Goals json.RawMessage `json:"goals"`
		}
		if err := json.Unmarshal([]byte(batch), &in); err != nil {
			continue // rejected even earlier; also acceptable
		}
		var dst []struct {
			GoalKey string `json:"goal_key"`
		}
		if err := unmarshalBatch("set_goals", "goals", in.Goals, &dst); err == nil {
			t.Errorf("%s (%s) must be refused", name, batch)
		}
	}
}

func TestTextListAcceptsArrayNewlineAndCSV(t *testing.T) {
	cases := map[string][]string{
		`["a","b"]`: {"a", "b"},
		`"a\nb"`:    {"a", "b"},
		`"solo"`:    {"solo"},
		`null`:      nil,
		`""`:        nil,
	}
	for in, want := range cases {
		var got textList
		if err := json.Unmarshal([]byte(in), &got); err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if len(got) != len(want) {
			t.Errorf("%s -> %v, want %v", in, got, want)
			continue
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("%s -> %v, want %v", in, got, want)
				break
			}
		}
	}
}

func TestSplitCSVAndLines(t *testing.T) {
	if got := splitCSV(" a , b ,, c "); len(got) != 3 {
		t.Errorf("splitCSV = %v", got)
	}
	if got := splitLines("x\n\n  y  \n"); len(got) != 2 {
		t.Errorf("splitLines = %v", got)
	}
}

func TestBatchToolSchemasRegister(t *testing.T) {
	// The descriptors must survive registration-time schema validation: an unsupported
	// keyword here is a registration error, which would make the tool invisible at run
	// time (and look exactly like a model failure in the trace).
	for _, c := range []struct {
		name string
		desc func() (tools.ToolDescriptor, tools.ToolHandler)
	}{
		{"set_goals", func() (tools.ToolDescriptor, tools.ToolHandler) { return NewSetGoals(nil) }},
		{"set_constraints", func() (tools.ToolDescriptor, tools.ToolHandler) { return NewSetConstraints(nil) }},
	} {
		d, h := c.desc()
		reg := tools.NewToolRegistry()
		if err := reg.Register(d, h); err != nil {
			t.Errorf("%s schema does not register: %v", c.name, err)
		}
	}
}
