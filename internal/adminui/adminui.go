// Package adminui serves the admin single-page application built from web/. The build
// writes into dist/, which is embedded in the binary; the API it calls checks permissions.
package adminui

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// dist holds the build output; the repository keeps only dist/.gitkeep, so a build
// without the UI still compiles and shows a notice instead.
//
//go:embed all:dist
var dist embed.FS

const notBuilt = `<!doctype html><title>Drawbridge admin</title><p>The admin UI has not been built.
Build the container image, or run <code>npm run build</code> in <code>web/</code>.</p>`

// Handler serves the application under /admin/. Paths that are not files get index.html,
// so the application's own routes survive a reload.
func Handler() http.Handler {
	root, _ := fs.Sub(dist, "dist")
	files := http.FileServerFS(root)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; form-action 'self'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")

		rel := strings.TrimPrefix(path.Clean(r.URL.Path), "/admin")
		rel = strings.TrimPrefix(rel, "/")
		if rel == "" || !exists(root, rel) {
			h.Set("Cache-Control", "no-store")
			if !exists(root, "index.html") {
				h.Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write([]byte(notBuilt))
				return
			}
			http.ServeFileFS(w, r, root, "index.html")
			return
		}
		if strings.HasPrefix(rel, "assets/") {
			h.Set("Cache-Control", "public, max-age=31536000, immutable") // file names carry a content hash
		}
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/" + rel
		files.ServeHTTP(w, r2)
	})
}

func exists(root fs.FS, name string) bool {
	st, err := fs.Stat(root, name)
	return err == nil && !st.IsDir()
}
