#!/bin/sh
# Egress policy for the unrestricted-shell (route B) container.
#
# WHY THIS EXISTS
# ---------------
# With AGENT_SHELL_UNRESTRICTED the Bash tool is a full command runner: curl, nmap,
# sqlmap, ffuf, nc, everything. The tool-level guards (http_probe GET-only, WebFetch
# scope check, custom-tool approval) are all bypassable by a single shell command, so
# they are no longer the boundary. THIS is the boundary.
#
# POLICY: ALL OUTBOUND ALLOWED, with a small set of things that are never a target.
#
# A target may be a public CTF box, a customer's host, a LAN address, anything the
# operator points at. An allow-list cannot express that — every new target would mean
# editing config and restarting the container. So the default is: anything the operator
# names works, immediately.
#
# What stays refused, because it is never a legitimate target:
#   - cloud metadata endpoints   (169.254.169.254, 169.254.170.2, 100.100.100.200)
#                                reaching these hands over the host's cloud credentials;
#                                this is SSRF escalation, not assessment.
#   - the Docker bridge gateway  (the host's own door, not a target)
#   - anything in AGENTX_EGRESS_DENY (operator's own exclusions)
#
# WHAT THIS DOES *NOT* PROTECT
# ----------------------------
# Be explicit, because this is the trade the operator chose: the container can reach the
# public internet and the LAN. The remaining guards are the container boundary (no docker
# socket, read-only root, non-root process, no privileged, resource limits) and the drops
# below — NOT a network allow-list. Anything that must never be touched has to be named
# in AGENTX_EGRESS_DENY.
#
# This script needs CAP_NET_ADMIN. It exits non-zero when iptables is missing or the
# capability is absent, so a deployment that thinks it is protected cannot silently run
# without rules.
set -eu

if ! command -v iptables >/dev/null 2>&1; then
  echo "egress-guard: iptables not present; refusing to start without egress rules" >&2
  exit 1
fi

# The chain is rebuilt from scratch each start so a restart cannot accumulate stale rules.
iptables -N AGENTX_EGRESS 2>/dev/null || iptables -F AGENTX_EGRESS
iptables -C OUTPUT -j AGENTX_EGRESS 2>/dev/null || iptables -I OUTPUT 1 -j AGENTX_EGRESS

# --- always allowed -----------------------------------------------------------
# Loopback: the app talks to itself (healthcheck, SSE). Never leaves the namespace.
iptables -A AGENTX_EGRESS -o lo -j ACCEPT

# Established/related replies for connections we opened.
iptables -A AGENTX_EGRESS -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# DNS (docker embedded resolver 127.0.0.11, or any resolver the operator configured).
iptables -A AGENTX_EGRESS -p udp --dport 53 -j ACCEPT
iptables -A AGENTX_EGRESS -p tcp --dport 53 -j ACCEPT

# --- hard denials: never a legitimate target ----------------------------------
# Cloud metadata. Reaching these hands over the host's cloud credentials; no operator
# intent makes that a "target". Dropped before the catch-all ACCEPT below.
for m in 169.254.169.254 169.254.170.2 100.100.100.200; do
  iptables -A AGENTX_EGRESS -d "$m" -j DROP
done

# Docker bridge gateways: the host's own door. A target is something the operator named;
# the bridge gateway is infrastructure that happens to be reachable.
# AGENTX_EGRESS_ALLOW_HOST_GATEWAY=1 lifts it for the case where the host itself is the
# authorized target.
# The default gateway is read from BOTH sources: `ip route` when iproute2 is present and
# /proc/net/route otherwise. The first version of this script relied on `ip` alone, which
# is NOT in the slim base — the command failed silently, the gateway rule was never added,
# and the container looked protected while it was not. A missing tool must not weaken a
# security rule.
if [ "${AGENTX_EGRESS_ALLOW_HOST_GATEWAY:-0}" != "1" ]; then
  gateways=""
  if command -v ip >/dev/null 2>&1; then
    gateways=$(ip -4 route 2>/dev/null | awk '/^default/ {print $3}')
  fi
  if [ -z "$gateways" ] && [ -r /proc/net/route ]; then
    # /proc/net/route encodes the gateway as little-endian hex, e.g. 010017AC = 172.23.0.1.
    # Parsed with shell arithmetic rather than awk strtonum: mawk (Debian's default awk)
    # does not implement strtonum, and a silent parse failure here would silently drop
    # the gateway rule — the exact class of bug this block exists to fix.
    for hex in $(awk 'NR>1 && $2=="00000000" {print $3}' /proc/net/route 2>/dev/null); do
      b1=$((0x${hex#??????}))
      b2=$((0x$(echo "$hex" | cut -c5-6)))
      b3=$((0x$(echo "$hex" | cut -c3-4)))
      b4=$((0x$(echo "$hex" | cut -c1-2)))
      gateways="$gateways $b1.$b2.$b3.$b4"
    done
  fi
  if [ -z "$gateways" ]; then
    echo "egress-guard: WARNING could not determine the default gateway; only 172.17.0.1 is dropped" >&2
  fi
  for gw in $gateways; do
    iptables -A AGENTX_EGRESS -d "$gw" -j DROP
  done
  # The classic docker0 gateway, in case the default route points elsewhere.
  iptables -A AGENTX_EGRESS -d 172.17.0.1 -j DROP
fi

# --- operator denials ---------------------------------------------------------
# AGENTX_EGRESS_DENY is comma-separated IP or IP:port entries to refuse.
# Use it for "everything is fair game except this one host I must not touch".
if [ -n "${AGENTX_EGRESS_DENY:-}" ]; then
  IFS=','
  for entry in $AGENTX_EGRESS_DENY; do
    entry=$(echo "$entry" | tr -d ' ')
    [ -z "$entry" ] && continue
    case "$entry" in
      *:*)
        ip=${entry%:*}; port=${entry##*:}
        iptables -A AGENTX_EGRESS -d "$ip" -p tcp --dport "$port" -j DROP
        ;;
      *)
        iptables -A AGENTX_EGRESS -d "$entry" -j DROP
        ;;
    esac
  done
  unset IFS
fi

# --- everything else ----------------------------------------------------------
# The drops above already ran, so metadata and the host gateway stay refused.
iptables -A AGENTX_EGRESS -j ACCEPT

echo "egress-guard: all outbound allowed EXCEPT cloud metadata, the host gateway${AGENTX_EGRESS_DENY:+ and [${AGENTX_EGRESS_DENY}]}"
