// Package feedtest serves frozen copies of the vulnerability feeds, for
// tests and local development: the results do not depend on the network or
// on the day.
package feedtest

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"embed"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"strings"
)

//go:embed data
var data embed.FS

var (
	productRE = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)
	cveRE     = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,7}$`)
)

// Handler serves "/<feed>/all.zip", "/kev.json", "/epss.csv.gz",
// "/eol/<product>/" and "/api/cve/<id>".
func Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /kev.json", func(w http.ResponseWriter, _ *http.Request) {
		raw, _ := data.ReadFile("data/kev.json")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	})
	mux.HandleFunc("GET /epss.csv.gz", func(w http.ResponseWriter, _ *http.Request) {
		raw, _ := data.ReadFile("data/epss.csv")
		w.Header().Set("Content-Type", "application/gzip")
		zipped := gzip.NewWriter(w)
		_, _ = zipped.Write(raw)
		_ = zipped.Close()
	})
	mux.HandleFunc("GET /eol/{product}/", func(w http.ResponseWriter, r *http.Request) {
		product := r.PathValue("product")
		if !productRE.MatchString(product) {
			http.NotFound(w, r)
			return
		}
		raw, err := data.ReadFile("data/eol/" + product + ".json")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(raw) //nolint:gosec // G705: an embedded JSON file, chosen by a checked name, served as JSON
	})
	mux.HandleFunc("GET /api/cve/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !cveRE.MatchString(id) {
			http.NotFound(w, r)
			return
		}
		raw, err := data.ReadFile("data/cve/" + id + ".json")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(raw) //nolint:gosec // G705: an embedded JSON file, chosen by a checked name, served as JSON
	})
	mux.HandleFunc("GET /{feed}/all.zip", func(w http.ResponseWriter, r *http.Request) {
		archive, err := Archive(r.PathValue("feed"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		_, _ = w.Write(archive)
	})
	return mux
}

// Archive returns the "all.zip" of a feed, "Rocky Linux" for instance.
func Archive(feed string) ([]byte, error) {
	if strings.ContainsAny(feed, "/\\.") {
		return nil, fs.ErrNotExist
	}
	dir := path.Join("data", feed)
	entries, err := data.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	archive := zip.NewWriter(&out)
	for _, entry := range entries {
		raw, err := data.ReadFile(path.Join(dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		file, err := archive.Create(entry.Name())
		if err != nil {
			return nil, err
		}
		if _, err := file.Write(raw); err != nil {
			return nil, err
		}
	}
	if err := archive.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
