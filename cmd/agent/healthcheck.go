package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"
)

// runHealthcheck probes the locally running cockpit over HTTP.
//
// It is the container healthcheck: unlike `version` (which prints a constant and
// passes even if the server is wedged), this exercises the real listener and the
// API's own authorization path. A 200 or 401 both prove the server answers; only a
// connection failure, timeout, or 5xx is unhealthy.
func runHealthcheck(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flagSet("healthcheck")
	url := fs.String("url", "http://127.0.0.1:8787/api/v1/session", "URL to probe")
	timeout := fs.Duration("timeout", 3*time.Second, "probe timeout")
	if !parseFlags(fs, args, stderr) {
		return exitUsage
	}

	probeCtx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, *url, nil)
	if err != nil {
		fmt.Fprintf(stderr, "healthcheck: bad url: %v\n", err)
		return exitUsage
	}

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fmt.Fprintf(stderr, "healthcheck: %v\n", err)
		return exitUnavailable
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)

	// Any 2xx/3xx/401 means the server is alive and routing. 5xx means it is broken.
	switch {
	case resp.StatusCode >= 500:
		fmt.Fprintf(stderr, "healthcheck: server returned %d\n", resp.StatusCode)
		return exitUnavailable
	case resp.StatusCode >= 200 && resp.StatusCode < 500:
		fmt.Fprintf(stdout, "healthcheck: ok (%d)\n", resp.StatusCode)
		return exitOK
	default:
		fmt.Fprintf(stderr, "healthcheck: unexpected status %d\n", resp.StatusCode)
		return exitUnavailable
	}
}
