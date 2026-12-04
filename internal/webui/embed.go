// Package webui serves the statically exported Next.js cockpit from the Go binary.
//
// The frontend is built with `next build` (static export) into dist/, which is
// embedded here. There is no Node server in production: Go serves the static files
// and the API from the same origin.
//
// If the frontend has not been built, the embedded FS contains only a placeholder
// page, so the Go binary still runs and the API is usable.
package webui

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

//go:embed all:dist
var distFS embed.FS

// FS returns the embedded frontend, rooted at dist/.
func FS() (fs.FS, error) {
	return fs.Sub(distFS, "dist")
}

// Handler serves the static frontend with SPA-style fallback: a request for a
// path that is not a real file returns index.html, so client-side routes and deep
// links work after a refresh. API paths are never handled here (the router sends
// them elsewhere), so a missing API route never falls back to HTML.
func Handler() (http.Handler, error) {
	root, err := FS()
	if err != nil {
		return nil, err
	}
	fileServer := http.FileServer(http.FS(root))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clean := path.Clean("/" + r.URL.Path)
		// Never serve HTML for an API path.
		if strings.HasPrefix(clean, "/api/") {
			http.NotFound(w, r)
			return
		}

		// Serve a real file if it exists.
		if clean != "/" {
			if f, err := root.Open(strings.TrimPrefix(clean, "/")); err == nil {
				_ = f.Close()
				// Hashed assets are immutable; HTML is not.
				if strings.HasPrefix(clean, "/_next/static/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				fileServer.ServeHTTP(w, r)
				return
			}
		}

		// Fallback to index.html for client-side routes.
		w.Header().Set("Cache-Control", "no-cache")
		serveIndex(w, r, root)
	}), nil
}

// serveIndex writes index.html.
func serveIndex(w http.ResponseWriter, r *http.Request, root fs.FS) {
	data, err := fs.ReadFile(root, "index.html")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(data)
}
