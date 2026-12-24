package webserver

import (
	"errors"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path"
	"strings"
)

func init() {
	// Fixed types so behaviour never depends on the host's mime database.
	// application/wasm is required for streaming WebAssembly compilation.
	for ext, typ := range map[string]string{
		".wasm": "application/wasm", ".js": "text/javascript; charset=utf-8", ".mjs": "text/javascript; charset=utf-8",
		".css": "text/css; charset=utf-8", ".html": "text/html; charset=utf-8", ".json": "application/json",
		".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon", ".txt": "text/plain; charset=utf-8",
		".webmanifest": "application/manifest+json",
	} {
		if err := mime.AddExtensionType(ext, typ); err != nil {
			panic(err)
		}
	}
}

// staticHandler serves GET and HEAD from root. Paths and symlinks cannot
// escape the root, directories are served only through an index.html, and any
// path segment starting with "." is hidden.
type staticHandler struct {
	files http.Handler
}

func newStatic(root *os.Root) http.Handler {
	return &staticHandler{files: http.FileServer(rootFS{root})}
}

func (h *staticHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	upath := r.URL.Path
	if !strings.HasPrefix(upath, "/") {
		upath = "/" + upath
	}
	if hidden(path.Clean(upath)) {
		http.NotFound(w, r)
		return
	}
	// Revalidate on every load: a stale copy of the app is a stale copy of the
	// code that handles your secrets. Validators keep this cheap.
	w.Header().Set("Cache-Control", "no-cache")
	h.files.ServeHTTP(w, r)
}

// hidden reports whether any segment of a cleaned path is a dotfile.
func hidden(p string) bool {
	for seg := range strings.SplitSeq(p, "/") {
		if strings.HasPrefix(seg, ".") && seg != "" {
			return true
		}
	}
	return false
}

// rootFS adapts os.Root to http.FileSystem. It returns *os.File directly so
// net/http keeps its sendfile fast path.
type rootFS struct{ root *os.Root }

func (f rootFS) Open(name string) (http.File, error) {
	name = strings.TrimPrefix(path.Clean("/"+name), "/")
	if name == "" {
		name = "."
	}
	file, err := f.root.Open(name)
	if err != nil {
		return nil, mapErr(err)
	}
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, mapErr(err)
	}
	if info.IsDir() {
		// No directory listings: only a directory with an index.html is served.
		idx, err := f.root.Stat(path.Join(name, "index.html"))
		if err != nil || !idx.Mode().IsRegular() {
			file.Close()
			return nil, fs.ErrNotExist
		}
	} else if !info.Mode().IsRegular() {
		file.Close()
		return nil, fs.ErrNotExist
	}
	return file, nil
}

// mapErr hides internal details, such as a root escape attempt, behind a 404.
func mapErr(err error) error {
	if errors.Is(err, fs.ErrPermission) {
		return fs.ErrPermission
	}
	return fs.ErrNotExist
}
