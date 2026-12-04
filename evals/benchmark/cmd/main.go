//go:build eval

// Benchmark evaluator CLI (T6-02-P0).
//
// Reads persisted runs/findings/evidence from PostgreSQL, scores them against a
// machine-readable Ground Truth, and prints metrics. It measures PIPELINE quality on
// recorded data; it does NOT measure model quality.
//
// Run:
//
//	DATABASE_URL=... go run -tags=eval ./evals/benchmark \
//	    -groundtruth evals/benchmark/groundtruth.json \
//	    -runs run-aaa,run-bbb,run-ccc \
//	    [-json out.json] [-config evals/benchmark/benchmark.config.json]
//
// The ground truth is read ONLY here. It is never passed to a model.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Yvf3s/agentx/evals/benchmark"
	"github.com/Yvf3s/agentx/internal/config"
	"github.com/Yvf3s/agentx/internal/store"
)

func main() {
	gtPath := flag.String("groundtruth", "evals/benchmark/groundtruth.json", "path to the machine-readable ground truth")
	runsFlag := flag.String("runs", "", "comma-separated run ids to score (required)")
	jsonOut := flag.String("json", "", "write the machine-readable report to this path")
	configPath := flag.String("config", "", "optional benchmark config file to echo into the report")
	scenariosFlag := flag.String("scenarios", "", "optional run=scenario pairs, comma-separated (e.g. run-a=lfi,run-b=sqli); enables NOT_EVALUABLE classification of failed runs")
	flag.Parse()

	if strings.TrimSpace(*runsFlag) == "" {
		fmt.Fprintln(os.Stderr, "benchmark: -runs is required")
		os.Exit(2)
	}
	runIDs := splitCSV(*runsFlag)

	gt, err := loadGroundTruth(*gtPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "benchmark: %v\n", err)
		os.Exit(1)
	}
	if err := gt.Validate(); err != nil {
		fmt.Fprintf(os.Stderr, "benchmark: %v\n", err)
		os.Exit(1)
	}

	dsn := strings.TrimSpace(os.Getenv("DATABASE_URL"))
	if dsn == "" {
		fmt.Fprintln(os.Stderr, "benchmark: DATABASE_URL is required")
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st, err := store.Open(ctx, config.DB{URL: dsn, MaxConns: 4, ConnectTimeout: 5 * time.Second})
	if err != nil {
		fmt.Fprintf(os.Stderr, "benchmark: open db: %v\n", err)
		os.Exit(1)
	}
	defer st.Close()

	scenarioMap := parseScenarioMap(*scenariosFlag)
	loader := &benchmark.Loader{Pool: st.Pool(), GT: gt, ScenarioMap: scenarioMap}
	runs, err := loader.LoadRuns(ctx, runIDs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "benchmark: %v\n", err)
		os.Exit(1)
	}

	metrics := benchmark.Evaluate(gt, runs)

	report := benchmark.Report{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		GroundTruth: gt,
		RunIDs:      runIDs,
		Metrics:     metrics,
		Notes: []string{
			"This measures PIPELINE quality on recorded data, NOT model quality.",
			"Informational findings are excluded from TP/FP; only findings that name a scenario are vulnerability claims.",
			"A vulnerability claim is a TP only if it cites evidence whose excerpt contains the scenario marker.",
			"Provider failures, tool failures and scope rejections are counted separately from detection misses.",
		},
	}
	if *configPath != "" {
		cfgBytes, cerr := os.ReadFile(*configPath)
		if cerr != nil {
			fmt.Fprintf(os.Stderr, "benchmark: read config: %v\n", cerr)
			os.Exit(1)
		}
		report.Config = json.RawMessage(cfgBytes)
	}

	md := benchmark.RenderMarkdown(report)
	fmt.Print(md)

	if *jsonOut != "" {
		b, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "benchmark: marshal: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile(*jsonOut, b, 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "benchmark: write json: %v\n", err)
			os.Exit(1)
		}
	}
}

func loadGroundTruth(path string) (benchmark.GroundTruth, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return benchmark.GroundTruth{}, fmt.Errorf("read ground truth: %w", err)
	}
	var gt benchmark.GroundTruth
	if err := json.Unmarshal(b, &gt); err != nil {
		return benchmark.GroundTruth{}, fmt.Errorf("parse ground truth: %w", err)
	}
	return gt, nil
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// parseScenarioMap parses "run=scenario,run=scenario" into a map.
func parseScenarioMap(s string) map[string]string {
	out := map[string]string{}
	for _, pair := range splitCSV(s) {
		if k, v, ok := strings.Cut(pair, "="); ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
