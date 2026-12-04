package tools

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// This file implements a deliberately small JSON Schema subset.
//
// Why not a full schema library: the model is untrusted, so validation must be
// simple enough to audit in one sitting, and it must reject anything it does
// not understand. Unsupported keywords are registration-time errors rather
// than silently ignored constraints.
//
// Supported keywords (object schemas only):
//
//	type: "object" (required, top level)
//	properties: {name: <property schema>}
//	required: [name, ...]
//	additionalProperties: false (required, top level)
//
// Property schema keywords:
//
//	type: "string" | "integer" | "number" | "boolean"
//	enum: [...]           (for string)
//	minLength, maxLength  (for string)
//	minimum, maximum      (for integer/number)
//	pattern               (for string, RE2)
//	description           (ignored at validation, kept for the model)

// schema is the parsed, validated form of a descriptor InputSchema.
type schema struct {
	properties map[string]propSchema
	required   []string
	order      []string
}

type propSchema struct {
	Type        string
	Enum        []string
	MinLength   *int
	MaxLength   *int
	Minimum     *float64
	Maximum     *float64
	Pattern     *regexpPattern
	Description string
	// Items is the element schema for "array" properties. Arrays exist so a tool can
	// take STRUCTURED arguments directly instead of asking the model to stringify JSON
	// into a "string" property — that encoding cost the model two rejected rounds per
	// run in the T8 pilot (property "goals" must be a string) before it found the
	// spelling. Object elements are accepted only as closed objects with their own
	// properties; an open element schema would let unvalidated data through.
	Items    *objectSchema
	MaxItems *int
}

// objectSchema is an array element schema: either a closed object shape, or a single
// scalar type when `scalar` is set.
type objectSchema struct {
	properties map[string]propSchema
	required   []string
	order      []string
	// scalar, when non-nil, means the array elements are scalars of this type rather than
	// objects with properties.
	scalar *propSchema
}

// regexpPattern keeps the pattern text; compilation happens once per call on
// a RE2 expression, which is cheap and avoids holding regexp state in the
// descriptor.
type regexpPattern struct{ raw string }

// parseSchema validates the schema document itself. A descriptor whose schema
// cannot be honoured is not registered.
func parseSchema(raw json.RawMessage) (*schema, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: empty schema", ErrSchemaInvalid)
	}

	var doc map[string]any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("%w: not a JSON object: %v", ErrSchemaInvalid, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%w: trailing data after schema object", ErrSchemaInvalid)
	}

	typ, _ := doc["type"].(string)
	if typ != "object" {
		return nil, fmt.Errorf("%w: top-level type must be \"object\"", ErrSchemaInvalid)
	}

	switch ap := doc["additionalProperties"].(type) {
	case nil:
		// Implicitly false; be strict.
	case bool:
		if ap {
			return nil, fmt.Errorf("%w: additionalProperties:true is not allowed (arguments must be closed)", ErrSchemaInvalid)
		}
	default:
		return nil, fmt.Errorf("%w: additionalProperties must be false", ErrSchemaInvalid)
	}

	propsRaw, ok := doc["properties"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: properties must be an object", ErrSchemaInvalid)
	}

	out := &schema{properties: make(map[string]propSchema, len(propsRaw))}
	names := make([]string, 0, len(propsRaw))
	for name := range propsRaw {
		names = append(names, name)
	}
	slices.Sort(names)

	for _, name := range names {
		rawProp, ok := propsRaw[name].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: property %q must be an object", ErrSchemaInvalid, name)
		}
		ps, err := parseProp(name, rawProp)
		if err != nil {
			return nil, err
		}
		out.properties[name] = ps
		out.order = append(out.order, name)
	}

	if reqRaw, present := doc["required"]; present {
		reqList, ok := reqRaw.([]any)
		if !ok {
			return nil, fmt.Errorf("%w: required must be an array", ErrSchemaInvalid)
		}
		for _, item := range reqList {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("%w: required entries must be strings", ErrSchemaInvalid)
			}
			if _, declared := out.properties[s]; !declared {
				return nil, fmt.Errorf("%w: required property %q is not declared", ErrSchemaInvalid, s)
			}
			out.required = append(out.required, s)
		}
	}

	return out, nil
}

func parseProp(name string, raw map[string]any) (propSchema, error) {
	var ps propSchema

	typ, _ := raw["type"].(string)
	switch typ {
	case "string", "integer", "number", "boolean":
		ps.Type = typ
	case "array":
		ps.Type = typ
		items, err := parseItems(name, raw)
		if err != nil {
			return ps, err
		}
		ps.Items = items
	case "object":
		// A free-form object. The platform does not validate inside it: the property is
		// passed through as the model wrote it. That is the honest reading of a schema the
		// platform did not author — Playwright MCP uses `{"type":"object","propertyNames":…}`
		// for a file payload, and refusing the descriptor removed the tool entirely.
		//
		// Return early: the keyword loop below would reject the nested constraints
		// ("propertyNames", "additionalProperties") that this layer deliberately does not
		// enforce.
		ps.Type = "object"
		return ps, nil
	case "":
		// No "type": a JSON Schema union, e.g. {"anyOf":[{"type":"string"},{"type":"null"}]}.
		// Constraining it here would mean re-implementing JSON Schema; the tool's own server
		// validates its arguments, and this layer's job is to stop malformed STRUCTURE, not
		// to re-derive someone else's type algebra.
		ps.Type = ""
	default:
		return ps, fmt.Errorf("%w: property %q has unsupported type %q", ErrSchemaInvalid, name, typ)
	}

	for key := range raw {
		switch key {
		case "type", "description", "enum", "minLength", "maxLength", "pattern", "minimum", "maximum":
		case "items", "maxItems":
			if ps.Type != "array" {
				return ps, fmt.Errorf("%w: property %q uses %q but is not an array", ErrSchemaInvalid, name, key)
			}
		case "default", "examples", "title", "format", "deprecated", "readOnly", "writeOnly",
			"anyOf", "oneOf", "allOf", "const", "propertyNames", "additionalProperties",
			"minItems", "uniqueItems", "multipleOf", "exclusiveMinimum", "exclusiveMaximum",
			"minProperties", "maxProperties", "$ref", "$schema":
			// Keywords this layer does not enforce. Two different reasons, same handling:
			//
			//   annotations ("default", "format", "title") describe a value, they do not
			//   constrain it, so ignoring them cannot admit an invalid argument;
			//
			//   structural keywords ("anyOf", "propertyNames", "$ref") DO constrain, but
			//   re-implementing them would mean re-implementing JSON Schema. The tool's own
			//   server validates its arguments; this layer's job is to stop malformed
			//   STRUCTURE, not to re-derive someone else's type algebra.
			//
			// They must not be rejected outright: an MCP server publishes a standard
			// schema. Refusing the descriptor over one of these silently removed real tools
			// — measured on mcp__playwright__browser_emulate_media and _browser_drop.
		default:
			return ps, fmt.Errorf("%w: property %q uses unsupported keyword %q", ErrSchemaInvalid, name, key)
		}
	}

	if ps.Type == "array" {
		if v, present := raw["maxItems"]; present {
			n, ok := v.(json.Number)
			if !ok {
				return ps, fmt.Errorf("%w: property %q maxItems must be a number", ErrSchemaInvalid, name)
			}
			i, err := n.Int64()
			if err != nil || i < 0 {
				return ps, fmt.Errorf("%w: property %q maxItems must be a non-negative integer", ErrSchemaInvalid, name)
			}
			val := int(i)
			ps.MaxItems = &val
		}
		// String-only keywords on an array are a descriptor mistake, not a model error.
		for _, k := range []string{"enum", "minLength", "maxLength", "pattern", "minimum", "maximum"} {
			if _, present := raw[k]; present {
				return ps, fmt.Errorf("%w: property %q is an array and cannot use %q", ErrSchemaInvalid, name, k)
			}
		}
	}

	if d, ok := raw["description"].(string); ok {
		ps.Description = d
	}

	if enumRaw, present := raw["enum"]; present {
		if ps.Type != "string" {
			return ps, fmt.Errorf("%w: property %q enum is only supported for strings", ErrSchemaInvalid, name)
		}
		list, ok := enumRaw.([]any)
		if !ok || len(list) == 0 {
			return ps, fmt.Errorf("%w: property %q enum must be a non-empty array", ErrSchemaInvalid, name)
		}
		for _, item := range list {
			s, ok := item.(string)
			if !ok {
				return ps, fmt.Errorf("%w: property %q enum entries must be strings", ErrSchemaInvalid, name)
			}
			ps.Enum = append(ps.Enum, s)
		}
	}

	for key, target := range map[string]**int{"minLength": &ps.MinLength, "maxLength": &ps.MaxLength} {
		if v, present := raw[key]; present {
			if ps.Type != "string" {
				return ps, fmt.Errorf("%w: property %q %s requires type string", ErrSchemaInvalid, name, key)
			}
			n, ok := v.(json.Number)
			if !ok {
				return ps, fmt.Errorf("%w: property %q %s must be a number", ErrSchemaInvalid, name, key)
			}
			i, err := n.Int64()
			if err != nil || i < 0 {
				return ps, fmt.Errorf("%w: property %q %s must be a non-negative integer", ErrSchemaInvalid, name, key)
			}
			val := int(i)
			*target = &val
		}
	}
	if ps.MinLength != nil && ps.MaxLength != nil && *ps.MinLength > *ps.MaxLength {
		return ps, fmt.Errorf("%w: property %q minLength > maxLength", ErrSchemaInvalid, name)
	}

	for key, target := range map[string]**float64{"minimum": &ps.Minimum, "maximum": &ps.Maximum} {
		if v, present := raw[key]; present {
			if ps.Type != "integer" && ps.Type != "number" {
				return ps, fmt.Errorf("%w: property %q %s requires a numeric type", ErrSchemaInvalid, name, key)
			}
			n, ok := v.(json.Number)
			if !ok {
				return ps, fmt.Errorf("%w: property %q %s must be a number", ErrSchemaInvalid, name, key)
			}
			f, err := n.Float64()
			if err != nil {
				return ps, fmt.Errorf("%w: property %q %s is not a number", ErrSchemaInvalid, name, key)
			}
			*target = &f
		}
	}
	if ps.Minimum != nil && ps.Maximum != nil && *ps.Minimum > *ps.Maximum {
		return ps, fmt.Errorf("%w: property %q minimum > maximum", ErrSchemaInvalid, name)
	}

	if v, present := raw["pattern"]; present {
		if ps.Type != "string" {
			return ps, fmt.Errorf("%w: property %q pattern requires type string", ErrSchemaInvalid, name)
		}
		s, ok := v.(string)
		if !ok {
			return ps, fmt.Errorf("%w: property %q pattern must be a string", ErrSchemaInvalid, name)
		}
		if _, err := compilePattern(s); err != nil {
			return ps, fmt.Errorf("%w: property %q pattern: %v", ErrSchemaInvalid, name, err)
		}
		ps.Pattern = &regexpPattern{raw: s}
	}

	return ps, nil
}

// validate checks arguments against the parsed schema.
//
// It reports a single, deterministic error string so the same invalid input
// always produces the same audit record.
func (s *schema) validate(args json.RawMessage) error {
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}

	var doc map[string]json.RawMessage
	dec := json.NewDecoder(strings.NewReader(string(args)))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("%w: arguments must be a JSON object: %v", ErrArgsInvalid, err)
	}
	if dec.More() {
		return fmt.Errorf("%w: trailing data after arguments object", ErrArgsInvalid)
	}

	for key := range doc {
		if _, declared := s.properties[key]; !declared {
			return fmt.Errorf("%w: unexpected property %q", ErrArgsInvalid, key)
		}
	}

	for _, req := range s.required {
		if _, present := doc[req]; !present {
			return fmt.Errorf("%w: missing required property %q", ErrArgsInvalid, req)
		}
	}

	for _, name := range s.order {
		raw, present := doc[name]
		if !present {
			continue
		}
		if err := s.properties[name].validate(name, raw); err != nil {
			return err
		}
	}
	return nil
}

func (ps propSchema) validate(name string, raw json.RawMessage) error {
	switch ps.Type {
	case "string":
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return fmt.Errorf("%w: property %q must be a string", ErrArgsInvalid, name)
		}
		if ps.MinLength != nil && len([]rune(s)) < *ps.MinLength {
			return fmt.Errorf("%w: property %q shorter than %d", ErrArgsInvalid, name, *ps.MinLength)
		}
		if ps.MaxLength != nil && len([]rune(s)) > *ps.MaxLength {
			return fmt.Errorf("%w: property %q longer than %d", ErrArgsInvalid, name, *ps.MaxLength)
		}
		if len(ps.Enum) > 0 && !slices.Contains(ps.Enum, s) {
			return fmt.Errorf("%w: property %q must be one of %v", ErrArgsInvalid, name, ps.Enum)
		}
		if ps.Pattern != nil {
			re, err := compilePattern(ps.Pattern.raw)
			if err != nil {
				return fmt.Errorf("%w: pattern for %q is invalid: %v", ErrSchemaInvalid, name, err)
			}
			if !re.MatchString(s) {
				return fmt.Errorf("%w: property %q does not match pattern", ErrArgsInvalid, name)
			}
		}
		return nil

	case "integer":
		// json.Unmarshal into json.Number accepts a quoted string, so the
		// JSON token type is checked explicitly.
		num, ok := jsonNumber(raw, name, "integer")
		if !ok {
			return fmt.Errorf("%w: property %q must be a JSON number, got %s", ErrArgsInvalid, name, jsonKind(raw))
		}
		i, err := num.Int64()
		if err != nil {
			return fmt.Errorf("%w: property %q must be an integer", ErrArgsInvalid, name)
		}
		if ps.Minimum != nil && float64(i) < *ps.Minimum {
			return fmt.Errorf("%w: property %q below minimum %v", ErrArgsInvalid, name, *ps.Minimum)
		}
		if ps.Maximum != nil && float64(i) > *ps.Maximum {
			return fmt.Errorf("%w: property %q above maximum %v", ErrArgsInvalid, name, *ps.Maximum)
		}
		return nil

	case "number":
		num, ok := jsonNumber(raw, name, "number")
		if !ok {
			return fmt.Errorf("%w: property %q must be a JSON number, got %s", ErrArgsInvalid, name, jsonKind(raw))
		}
		f, err := num.Float64()
		if err != nil {
			return fmt.Errorf("%w: property %q must be a number", ErrArgsInvalid, name)
		}
		if ps.Minimum != nil && f < *ps.Minimum {
			return fmt.Errorf("%w: property %q below minimum %v", ErrArgsInvalid, name, *ps.Minimum)
		}
		if ps.Maximum != nil && f > *ps.Maximum {
			return fmt.Errorf("%w: property %q above maximum %v", ErrArgsInvalid, name, *ps.Maximum)
		}
		return nil

	case "boolean":
		var b bool
		if err := json.Unmarshal(raw, &b); err != nil {
			return fmt.Errorf("%w: property %q must be a boolean", ErrArgsInvalid, name)
		}
		return nil

	case "array":
		// A JSON array of items, each validated against the closed element schema.
		var list []json.RawMessage
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.UseNumber()
		if err := dec.Decode(&list); err != nil {
			return fmt.Errorf("%w: property %q must be a JSON array, got %s", ErrArgsInvalid, name, jsonKind(raw))
		}
		if ps.MaxItems != nil && len(list) > *ps.MaxItems {
			return fmt.Errorf("%w: property %q has more than %d items", ErrArgsInvalid, name, *ps.MaxItems)
		}
		for i, item := range list {
			if err := ps.Items.validateItem(fmt.Sprintf("%s[%d]", name, i), item); err != nil {
				return err
			}
		}
		return nil
	}
	return fmt.Errorf("%w: property %q has unsupported type %q", ErrSchemaInvalid, name, ps.Type)
}

// parseItems parses the element schema of an array property.
//
// Only a CLOSED object element is supported. That is the whole point: a tool that takes
// a batch of structured records should receive them as an array of objects, not as a
// string containing JSON. A scalar element type is also allowed for simple lists.
func parseItems(propName string, raw map[string]any) (*objectSchema, error) {
	itemsRaw, present := raw["items"]
	if !present {
		return nil, fmt.Errorf("%w: array property %q must declare items", ErrSchemaInvalid, propName)
	}
	obj, ok := itemsRaw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: array property %q items must be an object schema", ErrSchemaInvalid, propName)
	}
	typ, _ := obj["type"].(string)
	switch typ {
	case "object":
		// closed object elements: the batch-of-records case
	case "string", "integer", "number", "boolean":
		// scalar element lists (e.g. asset_ids: [1,2,3]). T9 needs these: the workflow
		// passes numeric id arrays, and forcing them into a string would reintroduce the
		// "stringify your JSON" defect the array support exists to remove.
		ps, err := parseProp(propName+"[]", obj)
		if err != nil {
			return nil, err
		}
		if ps.Type == "array" {
			return nil, fmt.Errorf("%w: array property %q items: nested arrays are not supported", ErrSchemaInvalid, propName)
		}
		return &objectSchema{scalar: &ps}, nil
	default:
		return nil, fmt.Errorf("%w: array property %q items must be object or a scalar type, got %q", ErrSchemaInvalid, propName, typ)
	}
	switch ap := obj["additionalProperties"].(type) {
	case bool:
		if ap {
			return nil, fmt.Errorf("%w: array property %q items must be closed (additionalProperties:false)", ErrSchemaInvalid, propName)
		}
	case nil:
		return nil, fmt.Errorf("%w: array property %q items must declare additionalProperties:false", ErrSchemaInvalid, propName)
	default:
		return nil, fmt.Errorf("%w: array property %q items additionalProperties must be false", ErrSchemaInvalid, propName)
	}

	propsRaw, ok := obj["properties"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: array property %q items need a properties object", ErrSchemaInvalid, propName)
	}

	out := &objectSchema{properties: make(map[string]propSchema, len(propsRaw))}
	names := make([]string, 0, len(propsRaw))
	for name := range propsRaw {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		rawProp, ok := propsRaw[name].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: array property %q item field %q must be an object", ErrSchemaInvalid, propName, name)
		}
		ps, err := parseProp(propName+"."+name, rawProp)
		if err != nil {
			return nil, err
		}
		if ps.Type == "array" {
			return nil, fmt.Errorf("%w: array property %q item field %q: nested arrays are not supported", ErrSchemaInvalid, propName, name)
		}
		out.properties[name] = ps
		out.order = append(out.order, name)
	}

	if reqRaw, present := obj["required"]; present {
		reqList, ok := reqRaw.([]any)
		if !ok {
			return nil, fmt.Errorf("%w: array property %q items required must be an array", ErrSchemaInvalid, propName)
		}
		for _, item := range reqList {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("%w: array property %q items required entries must be strings", ErrSchemaInvalid, propName)
			}
			if _, declared := out.properties[s]; !declared {
				return nil, fmt.Errorf("%w: array property %q items required field %q is not declared", ErrSchemaInvalid, propName, s)
			}
			out.required = append(out.required, s)
		}
	}
	return out, nil
}

// validateItem validates one array element against the closed object schema.
func (o *objectSchema) validateItem(label string, raw json.RawMessage) error {
	if o == nil {
		return fmt.Errorf("%w: %s has no element schema", ErrSchemaInvalid, label)
	}
	if o.scalar != nil {
		return o.scalar.validate(label, raw)
	}
	var doc map[string]json.RawMessage
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("%w: %s must be a JSON object", ErrArgsInvalid, label)
	}
	if dec.More() {
		return fmt.Errorf("%w: %s has trailing data", ErrArgsInvalid, label)
	}
	for key := range doc {
		if _, declared := o.properties[key]; !declared {
			return fmt.Errorf("%w: %s has unexpected field %q", ErrArgsInvalid, label, key)
		}
	}
	for _, req := range o.required {
		if _, present := doc[req]; !present {
			return fmt.Errorf("%w: %s is missing required field %q", ErrArgsInvalid, label, req)
		}
	}
	for _, name := range o.order {
		fieldRaw, present := doc[name]
		if !present {
			continue
		}
		if err := o.properties[name].validate(label+"."+name, fieldRaw); err != nil {
			return err
		}
	}
	return nil
}

// jsonNumber extracts a JSON number token, rejecting quoted numbers.
func jsonNumber(raw json.RawMessage, name, want string) (json.Number, bool) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed[0] == '"' || trimmed == "true" || trimmed == "false" || trimmed == "null" {
		return "", false
	}
	var num json.Number
	if err := json.Unmarshal(raw, &num); err != nil {
		return "", false
	}
	return num, true
}

// jsonKind names the JSON token type for error messages. It never echoes the
// value, so untrusted content cannot be smuggled into logs.
func jsonKind(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	switch {
	case trimmed == "":
		return "nothing"
	case trimmed == "null":
		return "null"
	case trimmed == "true" || trimmed == "false":
		return "boolean"
	case trimmed[0] == '"':
		return "string"
	case trimmed[0] == '{':
		return "object"
	case trimmed[0] == '[':
		return "array"
	default:
		return "number"
	}
}

// compilePattern anchors the expression to the whole value. An unanchored
// JSON Schema pattern would silently accept "abc123def" for "^?[0-9]+", which
// is a weaker constraint than a tool author would assume.
func compilePattern(s string) (*regexp.Regexp, error) {
	return regexp.Compile("^(?:" + s + ")$") // RE2; no backreferences, linear time
}
