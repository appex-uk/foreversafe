package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/text"
)

func TestRewriteLinks(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{"published document and heading", "[Guide](guide.md#start)", `href="/docs/guide/#start"`, false},
		{"unpublished source", "[File](source.txt)", "File (not published on this site)", false},
		{"external link", "[Example](https://example.com/)", `href="https://example.com/"`, false},
		{"missing source", "[Missing](missing.md)", "missing.md", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			sourcePath := filepath.Join(dir, "page.md")
			for _, name := range []string{"guide.md", "source.txt"} {
				if err := os.WriteFile(filepath.Join(dir, name), nil, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			source := []byte(tc.input)
			markdown := goldmark.New()
			tree := markdown.Parser().Parse(text.NewReader(source))
			err := rewriteLinks(tree, sourcePath, map[string]string{filepath.Join(dir, "guide.md"): "/docs/guide/"})
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("expected error containing %q, got %v", tc.want, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var output bytes.Buffer
			if err := markdown.Renderer().Render(&output, source, tree); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(output.String(), tc.want) {
				t.Errorf("rendered %q, want %q", output.String(), tc.want)
			}
		})
	}
}
