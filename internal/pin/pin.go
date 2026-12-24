// Package pin writes the integrity pins of the web client into its index.html and checks them.
//
// The page is the root of trust: index.html lists the SHA-384 subresource-integrity value of every
// script, module and stylesheet it loads, and the SHA-256 of the files a Worker loads, which the
// browser cannot check by itself (worker.js, wasm_exec.js and foreversafe.wasm). The pinned page code
// (app.js) verifies those before starting the cryptography module. A file that no longer matches
// is not run. This does not defend against a server that also rewrites index.html; it makes the
// delivered bundle verifiable against a published release and stops a mixed or tampered bundle.
package pin

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	begin = "<!-- pins:begin -->"
	end   = "<!-- pins:end -->"

	// Guard is the classic script that reports failed loads; it runs before everything else.
	guard = "integrity-guard.js"
	// Entry is the module that starts the app; its imports are preloaded with their own pins.
	entry = "app.js"
	// WDSEntry registers the design system's elements.
	wdsEntry = "wds/wds.js"
)

// classic are scripts that are not ES modules, so they are not preloaded as modules.
var classic = map[string]bool{guard: true, "wds/theme-init.js": true, "worker.js": true, "wasm_exec.js": true}

// workerFiles are the files a Worker loads, pinned by SHA-256 in the page's metadata.
var workerFiles = []string{"foreversafe.wasm", "wasm_exec.js", "worker.js"}

func sri(data []byte) string {
	sum := sha512.Sum384(data)
	return "sha384-" + base64.StdEncoding.EncodeToString(sum[:])
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// block computes the pins of the Worker files that exist and the generated head tags, with a marker
// where the metadata tag goes.
func block(root string) (pins map[string]string, rest string, err error) {
	read := func(name string) ([]byte, error) { return os.ReadFile(filepath.Join(root, filepath.FromSlash(name))) }

	pins = map[string]string{}
	for _, name := range workerFiles {
		data, err := read(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, "", err
		}
		pins[name] = sha256Hex(data)
	}

	var modules []string
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".") && rel != "." {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(rel, ".js") && !classic[rel] && rel != entry && rel != wdsEntry {
			modules = append(modules, rel)
		}
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	sort.Strings(modules)

	var b strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&b, "  "+format+"\n", a...) }
	hash := func(name string) (string, error) {
		data, err := read(name)
		if err != nil {
			return "", err
		}
		return sri(data), nil
	}
	for _, c := range []struct{ format, name string }{
		{`<script src="/%s" integrity="%s"></script>`, guard},
		{`<script src="/%s" integrity="%s"></script>`, "wds/theme-init.js"},
		{`<link rel="stylesheet" href="/%s" integrity="%s">`, "wds/wds.css"},
	} {
		h, err := hash(c.name)
		if err != nil {
			return nil, "", err
		}
		line(c.format, c.name, h)
	}
	line("%s", metaMarker)
	for _, m := range modules {
		h, err := hash(m)
		if err != nil {
			return nil, "", err
		}
		line(`<link rel="modulepreload" href="/%s" integrity="%s">`, m, h)
	}
	for _, name := range []string{wdsEntry, entry} {
		h, err := hash(name)
		if err != nil {
			return nil, "", err
		}
		line(`<script type="module" src="/%s" integrity="%s"></script>`, name, h)
	}
	return pins, b.String(), nil
}

const metaMarker = "@@meta@@"

func meta(pins map[string]string) string {
	j, _ := json.Marshal(pins)
	return fmt.Sprintf(`<meta name="foreversafe-pins" content='%s'>`, j)
}

// split returns the text before the begin marker, the generated block and the text from the end marker.
func split(page string) (head, middle, tail string, err error) {
	i, j := strings.Index(page, begin), strings.Index(page, end)
	if i < 0 || j < i {
		return "", "", "", fmt.Errorf("index.html needs %s and %s markers around the pinned tags", begin, end)
	}
	return page[:i+len(begin)], page[i+len(begin) : j], page[j:], nil
}

// Apply rewrites the pinned block of root/index.html for the files currently in root.
func Apply(root string) error {
	file := filepath.Join(root, "index.html")
	page, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	head, _, tail, err := split(string(page))
	if err != nil {
		return err
	}
	pins, rest, err := block(root)
	if err != nil {
		return err
	}
	out := head + "\n" + strings.Replace(rest, metaMarker, meta(pins), 1) + "  " + tail
	return os.WriteFile(file, []byte(out), 0o644)
}

// Check reports every way root/index.html disagrees with the files in root. Worker files that
// are not present (a source checkout before `make web`) are not compared.
func Check(root string) error {
	page, err := os.ReadFile(filepath.Join(root, "index.html"))
	if err != nil {
		return err
	}
	_, middle, _, err := split(string(page))
	if err != nil {
		return err
	}
	pins, rest, err := block(root)
	if err != nil {
		return err
	}

	var problems []string
	have := map[string]string{}
	var lines []string
	for _, l := range strings.Split(strings.TrimSpace(middle), "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, `<meta name="foreversafe-pins"`) {
			i, j := strings.Index(l, "'"), strings.LastIndex(l, "'")
			if i < 0 || j <= i || json.Unmarshal([]byte(l[i+1:j]), &have) != nil {
				problems = append(problems, "the foreversafe-pins metadata is not valid JSON")
			}
			lines = append(lines, metaMarker)
			continue
		}
		lines = append(lines, l)
	}
	var want []string
	for _, l := range strings.Split(strings.TrimSpace(rest), "\n") {
		want = append(want, strings.TrimSpace(l))
	}
	if !bytes.Equal([]byte(strings.Join(lines, "\n")), []byte(strings.Join(want, "\n"))) {
		problems = append(problems, "the integrity attributes do not match the files: run `make web`")
	}
	for name, h := range pins {
		if have[name] != h {
			problems = append(problems, fmt.Sprintf("pin for %s is %q, the file hashes to %q", name, have[name], h))
		}
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}
