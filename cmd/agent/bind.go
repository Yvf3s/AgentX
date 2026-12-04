package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
)

// bindAllowed decides whether serve may bind the requested host.
//
// The cockpit is loopback-only. There is exactly one exception: inside a container
// the network namespace is the boundary, so the agent may bind its interface —
// but ONLY when it has positively detected that it is running in a container.
//
// A plain environment variable is not evidence: any host process can export it.
// Detection therefore reads something only a containerised process can see.
//
// Returns (allow, reason).
func bindAllowed(host string, getenv func(string) string, inContainer func() bool) (bool, string) {
	loopback := host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "[::1]"
	if loopback {
		return true, ""
	}
	// Not loopback: an explicit operator opt-in AND real containerisation.
	if getenv("AGENTX_CONTAINER_BIND") != "1" {
		return false, "the cockpit is loopback-only"
	}
	if !inContainer() {
		return false, "AGENTX_CONTAINER_BIND=1 was set, but this process is not running in a container"
	}
	return true, ""
}

// isContainer reports whether this process is running inside a container.
//
// Evidence is taken from the filesystem, not the environment:
//   - /.dockerenv exists (Docker / Podman with docker-compat layouts)
//   - /run/.containerenv exists (Podman)
//   - the process's own cgroup path names a container runtime
//
// Any of these counts as positive evidence; absence of all three means "not a
// container", which keeps a host process on loopback.
func isContainer() bool {
	for _, marker := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(marker); err == nil {
			return true
		}
	}
	// cgroup v2 exposes the container id in /proc/self/cgroup on Docker/Kubernetes.
	if data, err := os.ReadFile(filepath.Join("/proc/self/cgroup")); err == nil {
		s := string(data)
		for _, hint := range []string{"docker", "kubepods", "containerd", "libpod", "lxc"} {
			if strings.Contains(s, hint) {
				return true
			}
		}
	}
	return false
}

// listenHost extracts the host portion of an addr, tolerating IPv6 brackets.
func listenHost(addr string) (string, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "", err
	}
	return host, nil
}
