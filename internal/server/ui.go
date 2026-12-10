package server

import (
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// uiCSP is the content security policy of pages.
const uiCSP = "default-src 'none'; " +
	"script-src 'self'; " +
	"style-src 'self'; " +
	"img-src 'self' data:; " +
	"font-src 'self'; " +
	"connect-src 'self'; " +
	"base-uri 'none'; " +
	"form-action 'self'; " +
	"frame-ancestors 'none'; " +
	"require-trusted-types-for 'script'; " +
	"trusted-types vue"

// uiHandler serves the interface, falling back to index.html for client routes.
func uiHandler(ui fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
			return
		}

		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if name == "" || !isFile(ui, name) {
			// Never answer an asset request with index.html.
			if strings.HasPrefix(name, "assets/") {
				writeError(w, http.StatusNotFound, "not_found", "no such asset")
				return
			}
			name = "index.html"
		}
		if !isFile(ui, name) {
			writeError(w, http.StatusServiceUnavailable, "ui_not_built", "the web interface is not part of this build")
			return
		}

		h := w.Header()
		h.Set("Content-Security-Policy", uiCSP)
		if strings.HasPrefix(name, "assets/") {
			h.Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			h.Set("Cache-Control", "no-cache")
		}
		http.ServeFileFS(w, r, ui, name) //nolint:gosec // name is cleaned, checked by isFile, and an fs.FS cannot resolve outside its root
	})
}

func isFile(fsys fs.FS, name string) bool {
	if fsys == nil || !fs.ValidPath(name) {
		return false
	}
	info, err := fs.Stat(fsys, name)
	return err == nil && info.Mode().IsRegular()
}
