package attack

import (
	"errors"
	"net/url"
	"path"
	"sort"
	"strings"
)

// Errors reported by path normalization.
var (
	// ErrInvalidPath reports a path that cannot be safely turned into a candidate.
	ErrInvalidPath = errors.New("attack: path rejected by normalization")
	// ErrPathTooLong reports a path that exceeds MaxPathLen/MaxURLPathLen.
	ErrPathTooLong = errors.New("attack: path exceeds the length bound")
)

// NormalizedPath is the result of normalizing an untrusted path string.
type NormalizedPath struct {
	// Path is the cleaned path (always starts with "/"), WITHOUT the query.
	Path string
	// RawQuery is the cleaned query string, without a leading "?".
	RawQuery string
	// ParamNames are the sorted, bounded parameter names.
	ParamNames []string
	// ParamCount is how many parameters were present BEFORE bounding.
	ParamCount int
}

// NormalizePath validates and canonicalizes a path that came from an untrusted source
// (an HTML href, a robots Disallow line, a sitemap <loc>).
//
// What it guarantees to its callers:
//   - the result is a root-relative path, never an absolute URL or scheme;
//   - the path cannot escape its origin (no "//host", no "..", no backslash tricks);
//   - percent-encoding is decoded ONCE and then re-encoded canonically, so "%2e%2e"
//     cannot smuggle a traversal past a downstream check that only looks for "..";
//   - userinfo ("user:pass@") and any scheme are rejected outright;
//   - length and parameter-count bounds are enforced here, not at the prompt.
//
// A caller that gets ErrInvalidPath must DROP the value. Dropping is not silent: the
// caller accumulates a Truncation.InvalidPaths count so a truncated inventory is never
// presented as a complete one.
func NormalizePath(raw string) (NormalizedPath, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return NormalizedPath{}, ErrInvalidPath
	}
	if len(s) > MaxPathLen {
		return NormalizedPath{}, ErrPathTooLong
	}

	// Reject anything that is not a relative path before parsing. A scheme or an
	// authority in an "href" is exactly how a cross-origin target would be introduced.
	low := strings.ToLower(s)
	for _, bad := range []string{"http:", "https:", "ftp:", "file:", "javascript:", "data:", "mailto:", "tel:"} {
		if strings.HasPrefix(low, bad) {
			return NormalizedPath{}, ErrInvalidPath
		}
	}
	if strings.HasPrefix(s, "//") || strings.HasPrefix(s, `\\`) {
		return NormalizedPath{}, ErrInvalidPath // protocol-relative: another host
	}
	if !strings.HasPrefix(s, "/") {
		return NormalizedPath{}, ErrInvalidPath
	}

	// Split query BEFORE decoding so an encoded "&" cannot fabricate parameters.
	rawPath, rawQuery, _ := strings.Cut(s[1:], "?")

	// ENCODED SLASHES are rejected outright.
	//
	// url.PathUnescape deliberately leaves "%2F"/"%2f" encoded (a Go design decision: an
	// encoded slash is not a separator). That means a segment check on the decoded string
	// would see "..%2F..%2Fetc%2Fpasswd" as ONE segment and miss the traversal entirely —
	// which is exactly what the Phase 4 lab proved (the hostile href
	// "/files?name=..%2F..%2Fetc%2Fpasswd" survived into the snapshot).
	//
	// A legitimate same-origin path never needs an encoded separator: a real path uses "/".
	// Rejecting it loses nothing and closes the ambiguity between "one weird filename" and
	// "two directory levels".
	//
	// The check covers the PATH and the QUERY. A traversal is just as usable from a
	// parameter value ("/files?name=..%2F..%2Fetc%2Fpasswd") as from the path itself, and
	// that is precisely the form the Phase 4 lab advertised.
	for _, part := range []string{rawPath, rawQuery} {
		lower := strings.ToLower(part)
		if strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
			return NormalizedPath{}, ErrInvalidPath
		}
		// An encoded dot pair is traversal regardless of what surrounds it.
		if strings.Contains(lower, "%2e%2e") {
			return NormalizedPath{}, ErrInvalidPath
		}
	}

	// Decode once, then look for traversal in the DECODED form.
	decoded, err := url.PathUnescape(rawPath)
	if err != nil {
		return NormalizedPath{}, ErrInvalidPath
	}
	if strings.Contains(decoded, `\`) || strings.Contains(decoded, "\x00") {
		return NormalizedPath{}, ErrInvalidPath
	}
	// Any decoded segment that is exactly ".." would escape the origin. This is checked
	// on the RAW decoded string BEFORE path.Clean, because Clean silently resolves
	// "/a/%2e%2e/x" to "/x" — which is not an escape, but is also not what the target
	// advertised. A caller must see it rejected, not quietly rewritten.
	for _, seg := range strings.Split(decoded, "/") {
		if seg == ".." {
			return NormalizedPath{}, ErrInvalidPath
		}
	}
	cleaned := path.Clean("/" + decoded)
	if strings.Contains(cleaned, "..") {
		return NormalizedPath{}, ErrInvalidPath
	}
	if len(cleaned) > MaxURLPathLen {
		return NormalizedPath{}, ErrPathTooLong
	}

	np := NormalizedPath{Path: cleaned}

	// Parameter names are derived from the RAW query, bounded and sorted so the
	// candidate id and the rendered prompt are stable.
	if rawQuery != "" {
		vals, perr := url.ParseQuery(rawQuery)
		if perr != nil {
			// A malformed query is not worth a candidate: drop it rather than guess.
			return NormalizedPath{}, ErrInvalidPath
		}
		np.ParamCount = len(vals)
		names := make([]string, 0, len(vals))
		for k := range vals {
			k = strings.TrimSpace(k)
			if k == "" || len(k) > MaxParamNameLen {
				continue
			}
			names = append(names, k)
		}
		sort.Strings(names)
		if len(names) > MaxQueryParams {
			names = names[:MaxQueryParams]
		}
		np.ParamNames = names
		np.RawQuery = canonicalQuery(vals, names)
	}
	return np, nil
}

// canonicalQuery re-encodes the kept parameters in a stable order, bounded by
// MaxQueryParams and MaxParamValueLen.
func canonicalQuery(vals url.Values, names []string) string {
	if len(names) == 0 {
		return ""
	}
	var q strings.Builder
	for _, name := range names {
		vs := vals[name]
		for _, v := range vs {
			if len(v) > MaxParamValueLen {
				v = v[:MaxParamValueLen]
			}
			if q.Len() > 0 {
				q.WriteByte('&')
			}
			q.WriteString(url.QueryEscape(name))
			q.WriteByte('=')
			q.WriteString(url.QueryEscape(v))
		}
	}
	return q.String()
}

// String renders the normalized path back into a root-relative URL.
func (p NormalizedPath) String() string {
	if p.RawQuery == "" {
		return p.Path
	}
	return p.Path + "?" + p.RawQuery
}

// CanonicalPathKey returns a comparison key for matching an observed path against an
// expected one during evaluation.
//
// It is the same normalization the candidate pipeline applies, with one difference: a
// path that cannot be normalized is returned as-is (lowercased), so the evaluator can
// still report a mismatch instead of crashing on a hostile value.
func CanonicalPathKey(raw string) string {
	if np, err := NormalizePath(raw); err == nil {
		return np.Path
	}
	// Fall back to a best-effort key: strip the query, trim a trailing slash.
	p, _, _ := strings.Cut(strings.TrimSpace(raw), "?")
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = strings.TrimSuffix(p, "/")
	if p == "" {
		p = "/"
	}
	return p
}
