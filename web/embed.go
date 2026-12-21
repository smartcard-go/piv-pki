// Package web embeds the compiled SvelteKit static SPA (web/build) and serves
// it with an index.html fallback for client-side routes.
package web

import (
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"strings"
)

//go:embed all:build
var buildFS embed.FS

var inlineScriptRe = regexp.MustCompile(`(?is)<script(?:\s[^>]*)?>(.*?)</script>`)

// ScriptCSPHashes returns CSP source expressions ('sha256-...') for every
// inline <script> block in the embedded index.html so the server can enforce
// script-src without 'unsafe-inline'.
func ScriptCSPHashes() []string {
	data, err := fs.ReadFile(buildFS, "build/index.html")
	if err != nil {
		return nil
	}
	matches := inlineScriptRe.FindAllSubmatch(data, -1)
	var hashes []string
	for _, m := range matches {
		if len(m) < 2 || len(m[1]) == 0 {
			continue
		}
		sum := sha256.Sum256(m[1])
		hashes = append(hashes, "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'")
	}
	return hashes
}

// Handler returns an http.Handler serving the embedded SvelteKit SPA.
func Handler() http.Handler {
	sub, err := fs.Sub(buildFS, "build")
	if err != nil {
		panic(err)
	}
	fileServer := http.FileServer(http.FS(sub))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clean := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
		if clean == "" || clean == "." {
			serveIndex(w, sub)
			return
		}
		if f, err := sub.Open(clean); err == nil {
			stat, statErr := f.Stat()
			_ = f.Close()
			if statErr == nil && !stat.IsDir() {
				fileServer.ServeHTTP(w, r)
				return
			}
		}
		// SPA fallback
		serveIndex(w, sub)
	})
}

func serveIndex(w http.ResponseWriter, sub fs.FS) {
	data, err := fs.ReadFile(sub, "index.html")
	if err != nil {
		http.Error(w, "web UI not built (run: npm --prefix web run build)", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(data)
}
