package webserver

import (
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
)

// FileHash identifies one served file.
type FileHash struct {
	Path   string // URL path, for example "/foreversafe.wasm"
	Size   int64
	SHA256 string // lowercase hex
}

// Manifest lists every file the server would serve with its SHA-256, sorted by
// path. The server logs it at startup so the code delivered to the browser can
// be compared with a published release (threat T-1). Hidden files and anything
// os.Root refuses to open are left out, exactly as when serving.
func Manifest(root *os.Root) ([]FileHash, error) {
	var out []FileHash
	err := fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p != "." && strings.HasPrefix(d.Name(), ".") {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		f, err := root.Open(p)
		if err != nil {
			return nil
		}
		defer f.Close()
		h := sha256.New()
		n, err := io.Copy(h, f)
		if err != nil {
			return err
		}
		out = append(out, FileHash{Path: "/" + path.Clean(p), Size: n, SHA256: fmt.Sprintf("%x", h.Sum(nil))})
		return nil
	})
	slices.SortFunc(out, func(a, b FileHash) int { return strings.Compare(a.Path, b.Path) })
	return out, err
}
