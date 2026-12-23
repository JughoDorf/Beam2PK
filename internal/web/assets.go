package web

import (
	"embed"
	"net/http"
	"strings"
)

//go:generate go run ./pack
//go:embed static/*
var assets embed.FS

func serveAsset(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Path
	if name == "/" {
		name = "/index.html"
	}
	mime := map[string]string{"/login.html": "text/html; charset=utf-8", "/login.js": "text/javascript; charset=utf-8", "/index.html": "text/html", "/app.css": "text/css", "/app.js": "text/javascript", "/mark.svg": "image/svg+xml"}[name]
	if mime == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Vary", "Accept-Encoding")
	w.Header().Set("Content-Type", mime+"; charset=utf-8")
	for _, v := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		if strings.TrimSpace(v) == "gzip" {
			if gz, e := assets.ReadFile("static" + name + ".gz"); e == nil {
				w.Header().Set("Content-Encoding", "gzip")
				w.Write(gz)
				return
			}
		}
	}
	b, e := assets.ReadFile("static" + name)
	if e != nil {
		http.NotFound(w, r)
		return
	}
	w.Write(b)
}

// ServeStatic exposes only the compiled, allowlisted UI to the local SSH client.
func ServeStatic(w http.ResponseWriter, r *http.Request) { serveAsset(w, r) }
