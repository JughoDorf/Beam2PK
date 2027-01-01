// Package uifiles is the allowlist shared by the build tool and HTTP server.
// It must stay independent of package web and of the generated resources.
package uifiles

type File struct {
	Name string
	MIME string
}

func List() []File {
	return []File{
		{"app.css", "text/css"},
		{"app.js", "text/javascript"},
		{"index.html", "text/html"},
		{"login.html", "text/html"},
		{"login.js", "text/javascript"},
		{"mark.svg", "image/svg+xml"},
	}
}
