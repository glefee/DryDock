package server

import (
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// docsLanguages lists the published languages; the last one is the fallback.
var docsLanguages = []string{"fr", "en"}

// docsComponent is the Antora component every language publishes.
const docsComponent = "drydock"

// docsHandler serves the embedded documentation under /docs/<language>/.
func docsHandler(docs fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
			return
		}

		rel := strings.TrimPrefix(path.Clean("/"+strings.TrimPrefix(r.URL.Path, "/docs")), "/")
		lang, rest, _ := strings.Cut(rel, "/")

		if !isDocsLanguage(lang) {
			redirectToDocsHome(w, r, preferredDocsLanguage(r.Header.Get("Accept-Language")))
			return
		}
		if !isFile(docs, lang+"/"+docsComponent+"/index.html") {
			writeError(w, http.StatusServiceUnavailable, "docs_not_built", "the documentation is not part of this build")
			return
		}
		if rest == "" {
			redirectToDocsHome(w, r, lang)
			return
		}

		name := lang + "/" + rest
		if !isFile(docs, name) {
			name += "/index.html"
		}
		status := http.StatusOK
		if !isFile(docs, name) {
			name = lang + "/404.html"
			status = http.StatusNotFound
		}

		h := w.Header()
		h.Set("Content-Security-Policy", uiCSP)
		h.Set("Cache-Control", "no-cache")
		if status == http.StatusNotFound {
			serveNotFoundPage(w, docs, name)
			return
		}
		http.ServeFileFS(w, r, docs, name) //nolint:gosec // name is cleaned, checked by isFile, and an fs.FS cannot resolve outside its root
	})
}

// redirectToDocsHome redirects to the start page of a language.
func redirectToDocsHome(w http.ResponseWriter, r *http.Request, lang string) {
	for _, known := range docsLanguages {
		if lang == known {
			http.Redirect(w, r, "/docs/"+known+"/"+docsComponent+"/", http.StatusFound) //nolint:gosec // known comes from the docsLanguages allowlist
			return
		}
	}
	writeError(w, http.StatusNotFound, "not_found", "no such documentation language")
}

func serveNotFoundPage(w http.ResponseWriter, docs fs.FS, name string) {
	body, err := fs.ReadFile(docs, name)
	if err != nil {
		writeError(w, http.StatusNotFound, "not_found", "no such documentation page")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write(body) //nolint:gosec // body is a page of the embedded site, not request data
}

func isDocsLanguage(lang string) bool {
	for _, known := range docsLanguages {
		if lang == known {
			return true
		}
	}
	return false
}

// preferredDocsLanguage picks a language from an Accept-Language header.
func preferredDocsLanguage(header string) string {
	for _, part := range strings.Split(header, ",") {
		tag, _, _ := strings.Cut(strings.TrimSpace(part), ";")
		primary, _, _ := strings.Cut(strings.ToLower(tag), "-")
		if isDocsLanguage(primary) {
			return primary
		}
	}
	return docsLanguages[len(docsLanguages)-1]
}
