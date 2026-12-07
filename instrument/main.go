// instrument prepares a vuls-data-update checkout for an audit run: it
// installs the auditjson package as pkg/fetch/util/auditjson and routes every
// json/v2 Unmarshal, UnmarshalRead and UnmarshalDecode call under pkg/fetch
// (tests aside) through it.
//
// Usage: go run ./instrument [-auditjson auditjson/auditjson.go] <vuls-data-update checkout>
package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const jsonPath = "encoding/json/v2"

var funcs = map[string]bool{"Unmarshal": true, "UnmarshalRead": true, "UnmarshalDecode": true}

func main() {
	src := flag.String("auditjson", filepath.Join("auditjson", "auditjson.go"), "source of the auditjson package")
	flag.Parse()
	if flag.NArg() != 1 {
		log.Fatal("usage: instrument [-auditjson file] <vuls-data-update checkout>")
	}
	if err := run(flag.Arg(0), *src); err != nil {
		log.Fatal(err)
	}
}

func run(root, src string) error {
	module, err := modulePath(filepath.Join(root, "go.mod"))
	if err != nil {
		return fmt.Errorf("read module path: %w", err)
	}

	pkgDir := filepath.Join(root, "pkg", "fetch", "util", "auditjson")
	bs, err := os.ReadFile(src)
	if err != nil {
		return fmt.Errorf("read %s: %w", src, err)
	}
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		return fmt.Errorf("mkdir %s: %w", pkgDir, err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "auditjson.go"), bs, 0o644); err != nil {
		return fmt.Errorf("install auditjson: %w", err)
	}
	importPath := module + "/pkg/fetch/util/auditjson"

	var nfiles, ncalls int
	if err := filepath.WalkDir(filepath.Join(root, "pkg", "fetch"), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path == pkgDir || d.Name() == "testdata" {
				return fs.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		n, err := rewrite(path, importPath)
		if err != nil {
			return fmt.Errorf("rewrite %s: %w", path, err)
		}
		if n > 0 {
			nfiles++
			ncalls += n
		}
		return nil
	}); err != nil {
		return fmt.Errorf("walk pkg/fetch: %w", err)
	}

	if ncalls == 0 {
		return errors.New("found no json/v2 decode call to route")
	}
	fmt.Printf("routed %d decode calls in %d files through %s\n", ncalls, nfiles, importPath)
	return nil
}

func modulePath(gomod string) (string, error) {
	f, err := os.Open(gomod)
	if err != nil {
		return "", err
	}
	defer f.Close()

	s := bufio.NewScanner(f)
	for s.Scan() {
		if m, ok := strings.CutPrefix(strings.TrimSpace(s.Text()), "module "); ok {
			return strings.Trim(strings.TrimSpace(m), `"`), nil
		}
	}
	if err := s.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("no module line in %s", gomod)
}

// rewrite routes the decode calls of one file and reports how many it
// changed. A file that does not import json/v2 is left alone.
func rewrite(path, importPath string) (int, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
	if err != nil {
		return 0, fmt.Errorf("parse: %w", err)
	}

	var spec *ast.ImportSpec
	for _, s := range f.Imports {
		if p, err := strconv.Unquote(s.Path.Value); err == nil && p == jsonPath {
			spec = s
		}
	}
	if spec == nil {
		return 0, nil
	}
	name := "json"
	if spec.Name != nil {
		name = spec.Name.Name
	}
	if name == "_" || name == "." {
		return 0, nil
	}

	// A package name in a selector is left unresolved by the parser (Obj is
	// nil), unlike a local variable that happens to share the name.
	isPkg := func(e ast.Expr) bool {
		id, ok := e.(*ast.Ident)
		return ok && id.Name == name && id.Obj == nil
	}

	n := 0
	ast.Inspect(f, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || !isPkg(sel.X) || !funcs[sel.Sel.Name] {
			return true
		}
		sel.X.(*ast.Ident).Name = "auditjson"
		n++
		return true
	})
	if n == 0 {
		return 0, nil
	}

	// Keep the json/v2 import compiling when nothing else in the file uses it.
	used := false
	ast.Inspect(f, func(node ast.Node) bool {
		if sel, ok := node.(*ast.SelectorExpr); ok && isPkg(sel.X) {
			used = true
		}
		return !used
	})
	if !used {
		spec.Name = ast.NewIdent("_")
	}

	added := false
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.IMPORT {
			continue
		}
		gd.Specs = append(gd.Specs, &ast.ImportSpec{
			Name: ast.NewIdent("auditjson"),
			Path: &ast.BasicLit{Kind: token.STRING, Value: strconv.Quote(importPath)},
		})
		added = true
		break
	}
	if !added {
		return 0, errors.New("no import declaration to extend")
	}

	var buf bytes.Buffer
	if err := format.Node(&buf, fset, f); err != nil {
		return 0, fmt.Errorf("format: %w", err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		return 0, fmt.Errorf("write: %w", err)
	}
	return n, nil
}
