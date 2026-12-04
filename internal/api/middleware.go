package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strings"
	"time"
)

// ctxKey is the private context key type.
type ctxKey int

const (
	ctxRequestID ctxKey = iota
	ctxSession
)

// requestIDFrom returns the request id from the context, or "".
func requestIDFrom(ctx context.Context) string {
	if v, ok := ctx.Value(ctxRequestID).(string); ok {
		return v
	}
	return ""
}

// withRequestID assigns a request id and echoes it back.
func withRequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get("X-Request-ID")
		if id == "" || len(id) > 128 {
			buf := make([]byte, 8)
			_, _ = rand.Read(buf)
			id = hex.EncodeToString(buf)
		}
		w.Header().Set("X-Request-ID", id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxRequestID, id)))
	})
}

// maxBodyBytes bounds a request body. A larger body is refused with 413.
const maxBodyBytes = 1 << 20 // 1 MiB

// maxUploadBytes bounds the ONE endpoint that legitimately receives a large body.
//
// A skill package is a zip of documentation: the reference implementation is 1.3 MiB packed
// and ships 27 reference documents. The 1 MiB default is right for every JSON endpoint and
// wrong for this one, and the failure it produced was misleading — the handler's own 64 MiB
// cap never got a chance, so the operator saw "archive too large" for a 1.3 MiB file.
const maxUploadBytes = 64 << 20 // 64 MiB

// uploadPaths are the endpoints that may receive more than maxBodyBytes.
//
// A path allow-list, not a size negotiation: the default stays strict, and widening it is a
// deliberate act for a named endpoint rather than something a caller can ask for.
var uploadPaths = map[string]bool{
	"/api/v1/skills/import": true,
}

// limitBody caps the request body size.
func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil {
			limit := int64(maxBodyBytes)
			if uploadPaths[r.URL.Path] {
				limit = maxUploadBytes
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
		}
		next.ServeHTTP(w, r)
	})
}

// recoverPanic turns a handler panic into a 500 rather than a dropped connection.
func recoverPanic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				writeError(w, r, CodeInternal, "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// securityHeaders sets conservative headers for every response.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// sameOrigin rejects a state-changing request whose Origin does not match the
// request host. This is the CSRF defence for a cookie-authenticated API.
func sameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		// The session bootstrap is the one unauthenticated mutation. It is protected
		// by Sec-Fetch-Site (browser) or requires an explicit Origin, rather than
		// being rejected for lacking Origin like an authenticated mutation.
		if r.URL.Path == "/api/v1/session" {
			if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
				writeError(w, r, CodeForbidden, "cross-site bootstrap refused")
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		origin := r.Header.Get("Origin")
		if origin == "" {
			// Same-origin form posts from a browser always carry Origin; a missing
			// Origin on a mutating request is refused.
			writeError(w, r, CodeForbidden, "missing origin")
			return
		}
		// Compare the origin host to the request host.
		if !originMatchesHost(origin, r.Host) {
			writeError(w, r, CodeForbidden, "origin mismatch")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// originMatchesHost reports whether an Origin header matches the request host.
func originMatchesHost(origin, host string) bool {
	origin = strings.TrimSuffix(origin, "/")
	for _, scheme := range []string{"http://", "https://"} {
		if strings.HasPrefix(origin, scheme) {
			return strings.EqualFold(strings.TrimPrefix(origin, scheme), host)
		}
	}
	return false
}

// timeout bounds a request's lifetime.
func timeout(d time.Duration) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if isLongRunning(r.URL.Path) {
				// Still bounded, just by the handler: give it the maximum a server row can
				// declare, plus a small margin for the spawn.
				ctx, cancel := context.WithTimeout(r.Context(), 310*time.Second)
				defer cancel()
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), d)
			defer cancel()
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// isLongRunning reports whether the path may exceed the global deadline.
func isLongRunning(path string) bool {
	return strings.HasPrefix(path, "/api/v1/mcp_servers/") && strings.HasSuffix(path, "/probe")
}
