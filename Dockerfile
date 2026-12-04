# syntax=docker/dockerfile:1.7
#
# AgentX production image — multi-arch (linux/amd64 and linux/arm64).
#
# THE ARCHITECTURE IS DERIVED, NOT HARDCODED.
#
# This file used to pin `--platform=linux/arm64` and `GOARCH=arm64` at four places, which made
# a correct cross-compile impossible without editing the Dockerfile. Nothing in the code or the
# dependency graph is architecture-specific — `CGO_ENABLED=0 GOARCH=amd64 go build` produces a
# working static binary — so the pin was a deployment decision leaking into the build script.
#
# BuildKit supplies TARGETARCH for the platform being built, so the same file now produces the
# right image on either host:
#   docker build --platform linux/amd64 ...   -> amd64
#   docker build --platform linux/arm64 ...   -> arm64
# `make docker-build` defaults to the host's own architecture.
#
# NOTE ON THE `syntax=` LINE: it pins the BuildKit frontend by TAG, so every build must
# resolve `docker/dockerfile:1.7` from a registry before it starts. With a registry mirror
# that cannot answer (or no network), the build dies with
#   failed to resolve source metadata for docker.io/docker/dockerfile:1.7
# before compiling anything — a build failure that has nothing to do with this repo.
# `make docker-build` therefore falls back to a plain build with the directive stripped
# (this Dockerfile uses no frontend-only syntax). Keep the line for reproducible builds;
# do not assume it is always resolvable.
#
# Multi-stage:
#   web-builder  Node builds the static Next.js export
#   go-builder   Go compiles the agent binary with the export embedded
#   runtime      minimal base + the single static binary
#
# The runtime base is selected by the BASE build arg so the image-evaluation
# harness can build the same Dockerfile against each candidate.

# Pinned by digest (PROJECT_SPEC §7.3: pin versions AND image digests). A tag can
# move; a digest cannot. Bump deliberately and re-run the image evaluation.
ARG BASE=debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
# TARGETARCH is BuildKit's own build arg; declaring it here makes it available to every
# FROM line below, and each stage re-declares it before RUN uses it.
ARG TARGETARCH

# ---------- frontend ----------
# NO --platform ON THE FROM LINES, ON PURPOSE.
#
# `--platform=linux/${TARGETARCH}` does not work: TARGETARCH is populated only AFTER a FROM
# line is evaluated, so the substitution is empty and BuildKit fails with
#   failed to parse platform linux/: "" is an invalid component
# Omitting the flag makes each stage default to the TARGET platform, which is exactly what a
# multi-arch build needs. The architecture is applied where it actually matters: GOARCH below.
FROM node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb AS web-builder
ARG TARGETARCH
WORKDIR /src/web
COPY web/package.json web/pnpm-lock.yaml* ./
# sharp is an optional Next image dependency; static export does not need its
# build script, so allow-list it (or skip) to satisfy pnpm's build gate.
RUN corepack enable && pnpm config set ignore-scripts true \
    && pnpm install --frozen-lockfile=false
COPY web/ ./
RUN pnpm build

# ---------- node runtime (for MCP servers) ----------
# Playwright MCP is `npx @playwright/mcp`, so a server that speaks MCP over stdio needs a
# Node runtime in the FINAL image — the web-builder stage's Node is discarded with it.
#
# Copying the binary out of the same pinned node image rather than apt-installing nodejs:
# the distro package is a different major version with a different npm, and an MCP server
# resolving its own dependencies against that npm is a class of failure nobody would think
# to look for.
#
# Cost: about 110 MB. It is only reached when an operator attaches an MCP server; the agent
# itself does not need Node.
FROM node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb AS node-runtime

# ---------- backend ----------
FROM golang:1.26-bookworm@sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52 AS go-builder
ARG TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# Take the built export from the web-builder stage (web/out is dockerignored).
COPY --from=web-builder /src/web/out ./internal/webui/dist
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/agentx ./cmd/agent


# ---------- runtime ----------
FROM ${BASE}
# The slim base ships NO CA bundle, so every outbound TLS call (the real LLM provider
# included) fails with "x509: certificate signed by unknown authority". ca-certificates
# is the only runtime package this image needs; it is installed in the same layer as the
# user so it costs one layer and stays pinned by the base digest.
#
# MIRROR: deb.debian.org is not reachable from every build host (the T8 build host could
# not connect to it at all). The default keeps the official source; a build that needs a
# mirror passes --build-arg MIRROR=http://mirrors.tuna.tsinghua.edu.cn/debian .
ARG MIRROR=""
ARG WITH_TOOLS=0
RUN if [ -n "$MIRROR" ]; then \
        printf 'deb %s trixie main contrib non-free\ndeb %s trixie-updates main contrib non-free\n' "$MIRROR" "$MIRROR" \
            > /etc/apt/sources.list.d/debian.list \
        && rm -f /etc/apt/sources.list.d/debian.sources; \
    fi \
    && apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && if [ "$WITH_TOOLS" = "1" ]; then \
        apt-get install -y --no-install-recommends \
            curl wget ffuf gobuster nikto nmap netcat-openbsd dnsutils whois traceroute \
            sqlmap jq git python3 openssl \
            iptables iproute2 \
        && rm -rf /var/lib/apt/lists/*; \
    fi \
    && groupadd -g 10001 agentx \
    && useradd -u 10001 -g 10001 -s /usr/sbin/nologin -m -d /home/agentx agentx \
    && mkdir -p /home/agentx/.npm /home/agentx/.cache \
    && chown -R 10001:10001 /home/agentx
COPY --from=node-runtime /usr/local/bin/node /usr/local/bin/node
COPY --from=node-runtime /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -sf /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -sf /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx \
    && node --version && npx --version

# Pre-install the browser Playwright MCP drives.
#
# Without this the first `browser_navigate` downloads Chromium at run time, which takes
# minutes and fails the MCP handshake with "initialize: context deadline exceeded" — a
# message that points at the protocol rather than at a missing browser. Installing it here
# makes the image self-contained and the first call fast.
#
# The cache lives under the agent user's HOME because the entrypoint drops privileges to
# uid 10001 before exec'ing; a root-owned cache is unreadable to it.
ENV PLAYWRIGHT_BROWSERS_PATH=/home/agentx/.cache/ms-playwright
RUN npm install -g @playwright/mcp@0.0.86 \
    && npx --yes playwright@latest install --with-deps chromium \
    && chown -R 10001:10001 /home/agentx/.cache \
    && rm -rf /root/.npm /var/lib/apt/lists/*

COPY --from=go-builder /out/agentx /usr/local/bin/agentx
COPY --from=go-builder /src/tests/fixtures /app/fixtures
COPY --chmod=0755 scripts/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY --chmod=0755 scripts/egress-guard.sh /usr/local/bin/egress-guard.sh
# NOTE: no USER directive. The entrypoint applies the egress allow-list as root (iptables
# needs it) and then drops to uid 10001 with setpriv before exec'ing the agent. The final
# process is still unprivileged; only the rule setup runs as root, for milliseconds.
WORKDIR /app
# An MCP server launched with `npx` writes to $HOME/.npm. Without HOME the child inherits
# /root from the entrypoint's root phase, which uid 10001 cannot write to, and every npx
# startup fails or hangs on a cache lock — the failure surfaces as "initialize: context
# deadline exceeded", which points at the protocol rather than at permissions.
ENV APP_ENV=prod
ENV HOME=/home/agentx
EXPOSE 8787
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
