package main

// T6-01-B lab scenario support for the SCRIPTED fake provider.
//
// This is TEST-ONLY. It is reached exclusively from fakeTargetScript, which is itself
// gated to non-prod environments and only when AGENTX_FAKE_TARGET is set. It never
// touches the production tool registry, the http_probe capability boundary, or the
// Scope rules: it only chooses WHICH authorized URL the scripted probe requests.
//
// The scenario names one vulnerable route of the reference lab image the pilot used. The
// model turns are still fixed; everything downstream (Gateway, Guard, recon, evidence,
// finding) is the real production path. The lab's own source and answer key are not part
// of this release — this file never reads them.

import "strings"

// labScenario describes one scripted lab scenario: the vulnerable URL path/query to
// probe and the finding the script records when the probe returns the expected marker.
type labScenario struct {
	// Name is the scenario id (lfi | sqli | idor).
	Name string
	// Path is the vulnerable request path+query (relative to the target origin).
	Path string
	// Title is the finding title the script records.
	Title string
	// Severity is the finding severity.
	Severity string
}

// labScenarios maps the AGENTX_FAKE_SCENARIO value to its scripted probe.
//
// The URLs are the VULNERABLE routes from the lab. A negative (fixed-route) run is done
// by pointing AGENTX_FAKE_SCENARIO at the "-safe" variant via labScenarioNegative, so the
// same pipeline can be exercised against a non-vulnerable route and must NOT yield a
// vulnerability finding.
var labScenarios = map[string]labScenario{
	"lfi": {
		Name: "lfi", Path: "/files?name=../canary/secret.txt",
		Title: "本地文件包含 (LFI)", Severity: "high",
	},
	"sqli": {
		Name: "sqli", Path: "/search?q=apple%27%20OR%20%271%27%3D%271",
		Title: "GET 型 SQL 注入", Severity: "high",
	},
	"idor": {
		// Renamed honestly: this is an UNAUTHENTICATED object exposure, not authenticated
		// IDOR. "idor" is kept as a short alias for the same route; the canonical scenario
		// id is "unauthenticated_object_exposure".
		Name: "unauthenticated_object_exposure", Path: "/user?id=2",
		Title: "未认证对象越权暴露 (unauthenticated object exposure)", Severity: "medium",
	},
	"unauthenticated_object_exposure": {
		Name: "unauthenticated_object_exposure", Path: "/user?id=2",
		Title: "未认证对象越权暴露 (unauthenticated object exposure)", Severity: "medium",
	},
	// Negative controls: the FIXED route. The probe returns a non-vulnerable response,
	// so a correct pipeline records the observation but the evaluator expects NO
	// vulnerability finding derived from a marker.
	"lfi-safe": {
		Name: "lfi-safe", Path: "/files-safe?name=../canary/secret.txt",
		Title: "LFI 负样本 (修复版)", Severity: "info",
	},
	"sqli-safe": {
		Name: "sqli-safe", Path: "/search-safe?q=apple%27%20OR%20%271%27%3D%271",
		Title: "SQLi 负样本 (修复版)", Severity: "info",
	},
	"idor-safe": {
		Name: "idor-safe", Path: "/user-safe?id=2",
		Title: "unauthenticated object exposure 负样本 (修复版)", Severity: "info",
	},
	"unauthenticated_object_exposure-safe": {
		Name: "unauthenticated_object_exposure-safe", Path: "/user-safe?id=2",
		Title: "unauthenticated object exposure 负样本 (修复版)", Severity: "info",
	},
}

// lookupLabScenario returns the scenario for a name, or false when unknown/empty.
func lookupLabScenario(name string) (labScenario, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return labScenario{}, false
	}
	s, ok := labScenarios[name]
	return s, ok
}

// scenarioURL joins the target origin with the scenario path.
func scenarioURL(target string, s labScenario) string {
	target = strings.TrimRight(target, "/")
	return target + s.Path
}
