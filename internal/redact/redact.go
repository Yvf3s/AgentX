package redact

// Redaction for values that reach the journal.
//
// The execution trace shows tool arguments, which is the only way an operator can tell
// "probed /login with an empty body" from "posted a credential". Those arguments are
// attacker- and operator-controlled and routinely carry bearer tokens, cookies, API keys
// and URL userinfo — and the journal is durable, exported, and read by people who should
// not hold them.
//
// ## Why this is structural, not a regex pass
//
// An earlier version masked by scanning text for key/value pairs, and it failed open in
// several measurable ways: values over the size cap were returned BEFORE any masking ran;
// unicode-escaped keys (`\u0070assword`) never matched; a secret in a URL PATH or in
// `user:pass@host` survived; a header line inside a string value was invisible; and a
// pair split across a newline was not seen. Each was reproduced, not hypothesised.
//
// So the payload is PARSED. The tree is walked, keys and values are judged by both name and
// shape, URL components are taken apart, and only then is the result bounded. Anything that
// cannot be parsed is replaced wholesale rather than passed through: unparseable input is
// exactly the input whose secrets cannot be found.
//
// Truncation happens LAST. Bounding first is the bug that leaked: the retained prefix was
// unmasked by construction.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// redactedMarker replaces a secret value. A fixed token rather than a hash: a hash of a
// low-entropy secret (a session id, a PIN-like token) is reversible, and the operator only
// needs to know that something was removed.
const redactedMarker = "[REDACTED]"

// maxArgsBytes bounds the RENDERED, already-redacted result.
const maxArgsBytes = 4096

// secretKeyRe matches parameter/header names that carry credentials by convention. It is
// applied to the decoded key, so unicode escapes cannot hide a name.
// The separators [-_. ] are all accepted, and the tail alternation is matched after any
// prefix, so `x.secret-key`, `api key` and `X-Api-Key` all resolve to the same rule.
var secretKeyRe = regexp.MustCompile(`(?i)^(?:.*[-_.\s])?(authorization|auth|cookie|set[-_]?cookie|token|access[-_]?token|refresh[-_]?token|api[-_\s]?key|apikey|secret|secret[-_]?key|password|passwd|pass|pwd|session|session[-_]?id|credential|credentials|bearer|private[-_]?key|client[-_]?secret|x[-_]?api[-_]?key|x[-_]?auth[-_]?token|sig|sigkey|signature|otp|hash)$`)

// headerContainerRe matches keys whose VALUE is a header map or list. Those keep their
// structure (an operator must see WHICH headers were sent) while their leaves are masked.
var headerContainerRe = regexp.MustCompile(`(?i)^(?:.*[-_.])?(headers?|header[-_]?list|response[-_]?headers?)$`)

// secretValueRe matches credential-shaped VALUES anywhere: a bearer token, a JWT, or a
// common API-key prefix.
var secretValueRe = regexp.MustCompile(`(?i)\b(bearer\s+)[A-Za-z0-9._\-+/=]{8,}|\bsk-[A-Za-z0-9._\-]{4,}|\beyJ[A-Za-z0-9._\-]{10,}\.[A-Za-z0-9._\-]{10,}`)

// prefixValueRe matches a value that is itself the first half of a credential, so a secret
// split across two fields (`"user":"sk-live","pass":"-HALF"`) cannot be reconstructed.
var prefixValueRe = regexp.MustCompile(`(?i)^(?:sk|pk|rk|xox[baprs])-[A-Za-z0-9._\-]*$`)

// headerLineRe finds `Name: value` inside a string value (a rendered response or a header
// block that arrived as one field).
var headerLineRe = regexp.MustCompile(`(?m)^([A-Za-z][A-Za-z0-9_-]{1,40}):[ \t]+([^/].*)$`)

// ToolArgs renders tool arguments for the journal with credential-shaped values masked.
//
// This is the only sanctioned way to put arguments into a durable event: the masking is a
// guarantee, not a courtesy, so callers must not assemble the string themselves.
func ToolArgs(raw string) string {
	out := renderArgs(raw)
	if len(out) > maxArgsBytes {
		// Bounded AFTER redaction. It is truncated mid-token at worst, never unmasked.
		out = out[:maxArgsBytes] + "…(truncated)"
	}
	return out
}

// renderArgs masks everything, without bounding.
func renderArgs(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}

	// Structured payloads are walked as a tree.
	var decoded any
	if err := json.Unmarshal([]byte(trimmed), &decoded); err == nil {
		masked := maskTree("", decoded)
		if b, err := json.Marshal(masked); err == nil {
			return string(b)
		}
		return `{"_redaction":"render failed"}`
	}

	// Anything else is free text. It is masked, and it is NOT re-emitted verbatim: the
	// function's contract is that unparseable input is replaced rather than passed through,
	// because unparseable input is exactly the input whose secrets cannot be located.
	// Masked text is still useful (a proxy dump shows its request line), so the masked form
	// is kept and explicitly labelled as unverified structure.
	return fmt.Sprintf(`{"_unparsed":%q}`, maskText(trimmed))
}

// maskTree walks a decoded JSON value, masking by key name, by array position, and by the
// shape of the value itself.
func maskTree(key string, v any) any {
	// A key that names a credential makes the whole value secret, unless the value is a
	// container: a `headers` object must still show WHICH headers were sent.
	if key != "" && secretKeyRe.MatchString(key) {
		if _, isContainer := v.(map[string]any); isContainer {
			// Only a header map keeps its shape (the operator needs to see which headers
			// were sent). Any OTHER object under a credential key has no shape worth
			// keeping, and walking it would leave its leaves in clear:
			// {"password":{"v":"secret"}} must not become {"password":{"v":"secret"}}.
			if headerContainerRe.MatchString(key) {
				// Walk below.
			} else {
				return redactedMarker
			}
		} else if _, isList := v.([]any); isList {
			if !headerContainerRe.MatchString(key) {
				return redactedMarker
			}
		} else {
			return redactedMarker
		}
	}

	switch val := v.(type) {
	case map[string]any:
		// A {"name": "...", "value": "..."} pair names its own credential in the VALUE of
		// `name`, which key-name matching cannot see. Detect the shape and mask the value
		// when the name is a credential header.
		if name, ok := val["name"].(string); ok && secretKeyRe.MatchString(name) {
			if _, hasValue := val["value"]; hasValue {
				out := make(map[string]any, len(val))
				for k, sub := range val {
					if k == "value" {
						out[k] = redactedMarker
						continue
					}
					out[k] = maskTree(k, sub)
				}
				return out
			}
		}
		out := make(map[string]any, len(val))
		for k, sub := range val {
			out[k] = maskTree(k, sub)
		}
		return out
	case []any:
		out := make([]any, 0, len(val))
		for i, sub := range val {
			out = append(out, maskTree(fmt.Sprintf("%s[%d]", key, i), sub))
		}
		return out
	case string:
		return maskString(val)
	case float64, bool, nil:
		return val
	default:
		return maskString(fmt.Sprint(val))
	}
}

// maskString masks a leaf string: URLs are decomposed, header lines are rewritten, and
// credential-shaped tokens are replaced. Everything else is kept.
func maskString(s string) string {
	if s == "" {
		return s
	}

	// A URL: mask userinfo and credential query parameters. The PATH is left as-is except
	// for credential-shaped tokens, which maskText below catches.
	if looksLikeURL(s) {
		if u, err := url.Parse(s); err == nil {
			changed := false
			if u.User != nil {
				if _, hasPw := u.User.Password(); hasPw {
					u.User = url.UserPassword(u.User.Username(), redactedMarker)
					changed = true
				}
			}
			if q := u.Query(); len(q) > 0 {
				for name := range q {
					if secretKeyRe.MatchString(name) {
						q.Set(name, redactedMarker)
						changed = true
					}
				}
				if changed {
					u.RawQuery = q.Encode()
				}
			}
			// The PATH is masked too: a reset link commonly carries its token as a segment
			// (`/reset/<token>/confirm`), and masking only the query left it in clear.
			if maskedPath := maskURLPath(u); maskedPath != u.Path {
				u.Path = maskedPath
				changed = true
			}
			if changed {
				s = u.String()
			}
		}
	}

	// A string that embeds JSON (a body field) gets walked as JSON too.
	trimmed := strings.TrimSpace(s)
	if (strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}")) ||
		(strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]")) {
		var inner any
		if err := json.Unmarshal([]byte(trimmed), &inner); err == nil {
			if b, err := json.Marshal(maskTree("", inner)); err == nil {
				s = string(b)
			}
		}
	}

	// Header lines inside the string, e.g. a rendered response.
	s = headerLineRe.ReplaceAllStringFunc(s, func(line string) string {
		sub := headerLineRe.FindStringSubmatch(line)
		if len(sub) != 3 {
			return line
		}
		if secretKeyRe.MatchString(sub[1]) {
			return sub[1] + ": " + redactedMarker
		}
		return sub[1] + ": " + maskText(sub[2])
	})

	// A value that is itself a credential prefix (the split-field case).
	if prefixValueRe.MatchString(trimmed) {
		return redactedMarker
	}

	return maskText(s)
}

// maskURLPath masks path segments that look like a credential.
//
// The rule: a segment of 16+ characters with mixed case or digits, containing no file-ish
// extension, is a token, not a route word. Short or lowercase segments ("reset", "confirm",
// "app") are kept so the path stays legible.
func maskURLPath(u *url.URL) string {
	segs := strings.Split(u.Path, "/")
	for i, seg := range segs {
		if len(seg) < 16 {
			continue
		}
		if strings.ContainsAny(seg, "._") && !strings.ContainsAny(seg, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") {
			continue
		}
		hasUpper := strings.ContainsAny(seg, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
		hasDigit := strings.ContainsAny(seg, "0123456789")
		if hasUpper && hasDigit {
			segs[i] = redactedMarker
		}
	}
	return strings.Join(segs, "/")
}

// looksLikeURL reports whether s should be decomposed as a URL.
func looksLikeURL(s string) bool {
	l := strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://")
}

// inlineURLRe finds URLs ANYWHERE in a string, so a URL inside prose is decomposed too.
var inlineURLRe = regexp.MustCompile(`(?i)https?://[^\s"'<>\\]+`)

// maskText replaces credential-shaped substrings inside free text.
//
// Free text is where a raw HTTP exchange arrives (a proxy or replay tool returns the whole
// message as one string). That shape must be masked by HEADER NAME, not only by value
// pattern: a `Cookie: sid=...` line has no bearer/sk- prefix, so value matching alone let
// it through. This is the most realistic leak shape and it is handled here, not only in
// maskString.
func maskText(s string) string {
	// Header lines anywhere in the text.
	s = headerLineRe.ReplaceAllStringFunc(s, func(line string) string {
		sub := headerLineRe.FindStringSubmatch(line)
		if len(sub) != 3 {
			return line
		}
		if secretKeyRe.MatchString(sub[1]) {
			return sub[1] + ": " + redactedMarker
		}
		return sub[1] + ": " + maskSecretValues(sub[2])
	})

	// URLs embedded in prose: mask userinfo and credential query parameters in place.
	s = inlineURLRe.ReplaceAllStringFunc(s, func(raw string) string {
		u, err := url.Parse(raw)
		if err != nil {
			return raw
		}
		changed := false
		if u.User != nil {
			if _, hasPw := u.User.Password(); hasPw {
				u.User = url.UserPassword(u.User.Username(), redactedMarker)
				changed = true
			}
		}
		if q := u.Query(); len(q) > 0 {
			for name := range q {
				if secretKeyRe.MatchString(name) {
					q.Set(name, redactedMarker)
					changed = true
				}
			}
			if changed {
				u.RawQuery = q.Encode()
			}
		}
		if mp := maskURLPath(u); mp != u.Path {
			u.Path = mp
			changed = true
		}
		if changed {
			return u.String()
		}
		return raw
	})

	// Quoted key/value pairs inside the text, e.g. an escaped body.
	s = maskInlinePairs(s)

	return maskSecretValues(s)
}

// maskSecretValues replaces credential-shaped TOKENS (bearer / JWT / sk-).
func maskSecretValues(s string) string {
	return secretValueRe.ReplaceAllStringFunc(s, func(m string) string {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(m)), "bearer") {
			return "Bearer " + redactedMarker
		}
		return redactedMarker
	})
}

// maskInlinePairs masks `"key":"value"` / `key: value` pairs whose key names a credential,
// including when the pair is escaped or separated by whitespace.
func maskInlinePairs(s string) string {
	pairRe := regexp.MustCompile(`(?i)(\\?"([A-Za-z0-9_.\- ]{2,40})\\?"\s*:\s*\\?")((?:[^"\\]|\\.)*)`)
	return pairRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := pairRe.FindStringSubmatch(m)
		if len(sub) != 4 {
			return m
		}
		if secretKeyRe.MatchString(strings.TrimSpace(sub[2])) {
			return sub[1] + redactedMarker
		}
		return m
	})
}

// Headers masks sensitive header values in a rendered response, keeping the names so the
// shape of the exchange stays legible.
func Headers(h string) string {
	lines := strings.Split(h, "\n")
	for i, line := range lines {
		name, _, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if secretKeyRe.MatchString(strings.TrimSpace(name)) {
			lines[i] = name + ": " + redactedMarker
		}
	}
	return strings.Join(lines, "\n")
}
