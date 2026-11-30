package app

import (
	"io/fs"
	"net/http"
	"strings"

	"github.com/razzie-cloud/access-gateway/internal/web"
)

var staticFS, _ = fs.Sub(web.Assets, "static")

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		s.methodNotAllowed(w, r, "GET, HEAD")
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/static/")
	if !fs.ValidPath(name) {
		s.writeError(w, r, http.StatusNotFound, http.StatusText(http.StatusNotFound))
		return
	}
	info, err := fs.Stat(staticFS, name)
	if err != nil || !info.Mode().IsRegular() {
		s.writeError(w, r, http.StatusNotFound, http.StatusText(http.StatusNotFound))
		return
	}
	response := &assetResponse{ResponseWriter: w, cacheable: r.Header.Get("Range") == "" && r.URL.RawQuery == "" && !r.URL.ForceQuery}
	http.ServeFileFS(response, r, staticFS, name)
	if response.status >= 400 {
		// FileServer authors plain-text errors (including invalid ranges). Replace
		// only those bodies; successful assets and redirects pass through directly.
		w.Header().Del("Content-Length")
		s.writeError(w, r, response.status, http.StatusText(response.status))
	}
}

type assetResponse struct {
	http.ResponseWriter
	status    int
	cacheable bool
}

func (w *assetResponse) WriteHeader(status int) {
	if w.status != 0 {
		return
	}
	w.status = status
	if status == http.StatusOK && w.cacheable {
		w.Header().Set("Cache-Control", "public, max-age=60, s-maxage=300")
	}
	if status < 400 {
		w.ResponseWriter.WriteHeader(status)
	}
}

func (w *assetResponse) Write(data []byte) (int, error) {
	if w.status >= 400 {
		return len(data), nil
	}
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(data)
}
