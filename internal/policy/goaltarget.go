package policy

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// Deriving a run's authorization from the operator's own words.
//
// PROJECT_SPEC §1 (as amended): "测试边界：用户指定的范围". The operator names the
// target in natural language; this file turns that sentence into the single origin
// the run is held to.
//
// ## Why this is not an LLM decision
//
// "所有权限决策必须独立于 LLM" still holds. The input here is the operator's
// REQUEST BODY, parsed by deterministic Go code (regex + net/url), and the result is
// persisted on the run before any model runs. A model can neither add a candidate nor
// influence which one is chosen: it only ever receives the goal as text afterwards.
//
// ## Why it refuses ambiguity instead of guessing
//
// Free text can name more than one host ("compare a.example and b.example"). Picking
// one would silently authorize a target the operator did not single out, and picking
// all would authorize more than they asked for. Both are scope decisions this code has
// no business making, so an ambiguous goal yields no derived target and the caller is
// told to state the target explicitly.
//
// ## Why a missing scheme defaults to http
//
// A bare "host:port" is how an operator writes a recon target. Defaulting to http can
// only produce a FALSE NEGATIVE (an https-only target is refused and the operator
// rewrites it with https://), never a false positive: the derived origin is still
// exactly one scheme+host+port triple, and the safety floor in target.Resolve
// (metadata/loopback/private blocking) is unaffected.

var (
	// urlRe matches a token that already carries an http(s) scheme.
	//
	// The character class must exclude CJK. The original `[^\s,...]` treated Chinese as
	// URL content, so "测试http://h:17903并且拿到flag" captured
	// "http://h:17903并且拿到flag" — ParseOrigin then rejected it and DeriveTarget returned
	// ok=false SILENTLY, leaving the run with no authorization boundary. Excluding the CJK
	// blocks makes the URL end where the operator's sentence continues.
	urlRe = regexp.MustCompile(`(?i)\bhttps?://[^\s,;'"<>()\[\]{}|\\^\x60\x{4e00}-\x{9fff}\x{3000}-\x{303f}\x{ff00}-\x{ffef}]+`)
	// ipRe matches a bare IPv4 literal with an optional port.
	ipRe = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?\b`)
	// hostRe matches a bare DNS name with an optional port. The TLD must be
	// alphabetic so version strings like "1.2.3" are not mistaken for hosts.
	hostRe = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}(?::\d{1,5})?\b`)
)

// trailingJunk is trimmed from the end of a matched token: ASCII sentence punctuation
// plus the CJK punctuation that ends a clause in a Chinese goal (the common case here).
const trailingJunk = `.,;:!?)]}"'。，；：！？）】》、`

// DeriveTarget extracts the single target the operator named in goal text.
//
// Returns:
//   - ("", false, nil) when the goal names no target. The caller keeps the legacy
//     behaviour: a run with no target and no deployment scope authorizes nothing on
//     the network, which is visible in the workspace rather than silent.
//   - (target, true, nil) when exactly one distinct target was named. target is a
//     normalised "scheme://host:port" URL accepted by ParseOrigin.
//   - ("", false, err) when target-like tokens were found but cannot be used safely
//     (more than one distinct target, or a token that does not parse). The caller must
//     surface the reason and ask for an explicit target instead of guessing.
func DeriveTarget(goal string) (string, bool, error) {
	candidates, credential := targetCandidates(goal)
	if ok := len(candidates) > 0; !ok && credential != "" {
		// A target-like URL carrying user:pass@ was found. Say so explicitly: silently
		// treating the goal as target-less would hide a credential that should not be
		// in a goal at all.
		return "", false, fmt.Errorf(
			"任务描述里的目标包含凭据（%s），不接受带账号密码的目标地址", credential)
	}
	if len(candidates) == 0 {
		return "", false, nil
	}

	type key struct {
		host string
		port int
	}
	seen := make(map[key]string, len(candidates))
	var bad []string
	for _, raw := range candidates {
		origin, err := ParseOrigin(raw)
		if err != nil {
			// A token that looks like a target but does not parse is reported, not
			// dropped: silently ignoring it would hide a typo'd authorization.
			bad = append(bad, fmt.Sprintf("%q (%v)", raw, err))
			continue
		}
		seen[key{origin.Host, origin.Port}] = origin.String()
	}

	if len(seen) > 1 {
		distinct := make([]string, 0, len(seen))
		for _, t := range seen {
			distinct = append(distinct, t)
		}
		return "", false, fmt.Errorf(
			"目标不唯一：任务描述里出现了 %d 个不同目标（%s）。请只指定一个目标，或在「目标地址」字段显式填写",
			len(seen), strings.Join(distinct, "、"))
	}
	if len(seen) == 1 {
		for _, t := range seen {
			return t, true, nil
		}
	}
	// Only unparseable tokens: say so rather than pretending nothing was named.
	return "", false, fmt.Errorf("任务描述里的目标无法解析：%s", strings.Join(bad, "; "))
}

// targetCandidates returns normalised candidate URLs found in text, in order.
//
// Matching is done in one pass over the text with the three patterns tried at each
// position, longest-first. Doing it as three independent scans would double-count: a
// goal containing "https://example.com" matches the URL pattern AND the bare-host
// pattern inside it, which then looks like two different targets (:443 vs :80) and
// makes every https goal look ambiguous.
func targetCandidates(text string) (urls []string, credential string) {
	seen := make(map[string]struct{})
	add := func(raw string) {
		t, hadCred := normaliseCandidate(raw)
		if hadCred {
			if credential == "" {
				credential = strings.TrimSpace(raw)
			}
			return
		}
		if t == "" {
			return
		}
		if _, dup := seen[t]; dup {
			return
		}
		seen[t] = struct{}{}
		urls = append(urls, t)
	}

	// Consume the text left to right; whenever a URL matches, skip past it so the
	// bare patterns cannot re-match its host.
	rest := text
	for len(rest) > 0 {
		loc := urlRe.FindStringIndex(rest)
		if loc == nil {
			break
		}
		add(rest[loc[0]:loc[1]])
		rest = rest[loc[1]:]
	}

	// No scheme present anywhere else: the bare patterns are unambiguous. Strip the
	// URL spans so a host inside an already-counted URL is not counted again.
	stripped := urlRe.ReplaceAllString(text, " ")
	for _, m := range ipRe.FindAllString(stripped, -1) {
		add(m)
	}
	for _, m := range hostRe.FindAllString(stripped, -1) {
		add(m)
	}
	return urls, credential
}

// normaliseCandidate trims trailing punctuation, supplies the default scheme, and
// reports whether the token carried credentials (which disqualify it).
func normaliseCandidate(raw string) (string, bool) {
	t := strings.TrimSpace(raw)
	t = strings.TrimRight(t, trailingJunk)
	if t == "" {
		return "", false
	}
	if !strings.Contains(t, "://") {
		t = "http://" + t
	}
	u, err := url.Parse(t)
	if err != nil || u.Host == "" {
		return "", false
	}
	// A credential in a target URL is a secret channel, not an authorization.
	if u.User != nil {
		return "", true
	}
	return t, false
}
