package main

import (
	"bytes"
	"fmt"
	"html/template"
	"net/url"
	"os"
	"path/filepath"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	extensionast "github.com/yuin/goldmark/extension/ast"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/text"
)

type document struct {
	Slug  string
	Title string
}

type category struct {
	Title       string
	Description string
	Draft       bool
	Documents   []document
}

var categories = []category{
	{"Personal users", "Getting started, vault backups, recovery contacts and troubleshooting.", false, []document{
		{"getting-started", "Getting started"}, {"user-guide", "User guide"}, {"quick-starts", "Quick starts"}, {"product-overview", "Personal and hosted vaults"},
	}},
	{"Operators", "Configuration, deployment and operational boundaries.", false, []document{
		{"configuration", "Configuration and deployment"}, {"server", "Server guide"}, {"operations", "Operations and recovery"}, {"operational-controls", "Operational controls"},
	}},
	{"Contributors", "Architecture, setup and test workflows.", false, []document{
		{"architecture", "Architecture"}, {"contributing", "Contributor guide"}, {"browser-tests", "Browser tests"}, {"wasm-api", "Wasm API"},
	}},
	{"Maintainers", "Candidate verification and release security.", false, []document{
		{"release-candidates", "Release candidates"}, {"release-security", "Release and update security"}, {"desktop-runtime-matrix", "Desktop runtime matrix"},
	}},
	{"Security", "Threat model, trust boundaries and format.", false, []document{
		{"security", "Security overview"}, {"threat-model", "Threat model"}, {"format", "File format"},
	}},
	{"Draft hosted design", "Design references, not complete production guarantees.", true, []document{
		{"authorization", "Identity and authorization"}, {"enrolment", "Enrolment and recovery"}, {"sync", "Synchronization"}, {"hosted-api", "Hosted API"}, {"item-objects", "Item objects"},
	}},
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: foreversafe-website-docs REPOSITORY_ROOT OUTPUT_DIRECTORY")
		os.Exit(2)
	}
	if err := build(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func build(root, out string) error {
	docs := make(map[string]string)
	for _, category := range categories {
		for _, doc := range category.Documents {
			docs[filepath.Join(root, "docs", doc.Slug+".md")] = "/docs/" + doc.Slug + "/"
		}
	}

	index, err := template.ParseFiles(filepath.Join(root, "website", "docs", "index.html"))
	if err != nil {
		return err
	}
	if err := writeTemplate(filepath.Join(out, "docs", "index.html"), index, categories); err != nil {
		return err
	}
	page, err := template.ParseFiles(filepath.Join(root, "website", "docs", "page.html"))
	if err != nil {
		return err
	}
	markdown := goldmark.New(goldmark.WithExtensions(extension.GFM), goldmark.WithParserOptions(parser.WithAutoHeadingID()))
	for _, category := range categories {
		for _, doc := range category.Documents {
			sourcePath := filepath.Join(root, "docs", doc.Slug+".md")
			source, err := os.ReadFile(sourcePath)
			if err != nil {
				return fmt.Errorf("read %s: %w", sourcePath, err)
			}
			tree := markdown.Parser().Parse(text.NewReader(source))
			if err := rewriteLinks(tree, sourcePath, docs); err != nil {
				return err
			}
			var content bytes.Buffer
			if err := markdown.Renderer().Render(&content, source, tree); err != nil {
				return fmt.Errorf("render %s: %w", sourcePath, err)
			}
			// Goldmark's default renderer omits raw HTML and unsafe link protocols.
			data := struct {
				Title   string
				Draft   bool
				Content template.HTML
			}{doc.Title, category.Draft, template.HTML(content.String())}
			if err := writeTemplate(filepath.Join(out, "docs", doc.Slug, "index.html"), page, data); err != nil {
				return err
			}
		}
	}
	return nil
}

func rewriteLinks(tree ast.Node, sourcePath string, docs map[string]string) error {
	var unpublished []*ast.Link
	err := ast.Walk(tree, func(node ast.Node, entering bool) (ast.WalkStatus, error) {
		if entering {
			if table, ok := node.(*extensionast.Table); ok {
				table.SetAttributeString("class", []byte("wds-table"))
			}
		}
		link, ok := node.(*ast.Link)
		if !entering || !ok {
			return ast.WalkContinue, nil
		}
		target, err := url.Parse(string(link.Destination))
		if err != nil {
			return ast.WalkStop, fmt.Errorf("%s: invalid link %q: %w", sourcePath, link.Destination, err)
		}
		if target.IsAbs() || target.Host != "" || target.Path == "" {
			return ast.WalkContinue, nil
		}
		path := filepath.Clean(filepath.Join(filepath.Dir(sourcePath), filepath.FromSlash(target.Path)))
		if dest, ok := docs[path]; ok {
			target.Path = dest
			link.Destination = []byte(target.String())
		} else {
			if _, err := os.Stat(path); err != nil {
				return ast.WalkStop, fmt.Errorf("%s: linked source %q: %w", sourcePath, link.Destination, err)
			}
			unpublished = append(unpublished, link)
		}
		return ast.WalkContinue, nil
	})
	if err != nil {
		return err
	}
	for _, link := range unpublished {
		parent := link.Parent()
		for child := link.FirstChild(); child != nil; {
			next := child.NextSibling()
			link.RemoveChild(link, child)
			parent.InsertBefore(parent, link, child)
			child = next
		}
		parent.InsertBefore(parent, link, ast.NewString([]byte(" (not published on this site)")))
		parent.RemoveChild(parent, link)
	}
	return nil
}

func writeTemplate(path string, tmpl *template.Template, data any) error {
	var output bytes.Buffer
	if err := tmpl.Execute(&output, data); err != nil {
		return fmt.Errorf("render %s: %w", path, err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path, output.Bytes(), 0o644); err != nil {
		return err
	}
	return nil
}
