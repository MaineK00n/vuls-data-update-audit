// instrument prepares a vuls-data-update checkout for an audit run. It
// installs auditjson, auditxml and audityaml under pkg/fetch/util and routes
// the decode calls under pkg/fetch (tests aside) through them:
//
//	json.Unmarshal, json.UnmarshalRead, json.UnmarshalDecode (json/v2)
//	                                     → auditjson.Unmarshal, …
//	xml.Unmarshal(b, v)                  → auditxml.Unmarshal(b, v)
//	xml.NewDecoder(r).Decode(v)          → auditxml.DecodeReader(r, v)
//	d := xml.NewDecoder(r)               → d := auditxml.NewDecoder(r)
//	d.Decode(v), d.DecodeElement(v, s)   → auditxml.Decode(d, v), auditxml.DecodeElement(d, v, s)
//	yaml.Unmarshal(b, v)                 → audityaml.Unmarshal(b, v)
//	yaml.NewDecoder(r).Decode(v)         → audityaml.DecodeReader(r, v)
//	d.Decode(v)                          → audityaml.Decode(d, v)
//	x.Data.Decode(v)                     → audityaml.NodeDecode(&x.Data, v)
//
// A decoder variable d is one assigned an xml.NewDecoder or a
// yaml.NewDecoder in the same file, and Data a field that some struct of the
// package declares as a yaml.Node, so that other Decode methods are left
// alone.
//
// Usage: go run ./instrument [-auditjson file] [-auditxml file] [-audityaml file] <vuls-data-update checkout>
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

// An auditor is one of the audit packages and the calls it takes over.
type auditor struct {
	name   string // package name, and the directory under pkg/fetch/util
	src    string // its source file
	routes func(f *ast.File, dir, pkg string) (calls int, changed bool)
	calls  int
	files  int
}

func main() {
	jsonSrc := flag.String("auditjson", filepath.Join("auditjson", "auditjson.go"), "source of the auditjson package")
	xmlSrc := flag.String("auditxml", filepath.Join("auditxml", "auditxml.go"), "source of the auditxml package")
	yamlSrc := flag.String("audityaml", filepath.Join("audityaml", "audityaml.go"), "source of the audityaml package")
	flag.Parse()
	if flag.NArg() != 1 {
		log.Fatal("usage: instrument [-auditjson file] [-auditxml file] [-audityaml file] <vuls-data-update checkout>")
	}
	auditors := []*auditor{
		{name: "auditjson", src: *jsonSrc, routes: routeJSON},
		{name: "auditxml", src: *xmlSrc, routes: routeXML},
		{name: "audityaml", src: *yamlSrc, routes: routeYAML},
	}
	if err := run(flag.Arg(0), auditors); err != nil {
		log.Fatal(err)
	}
}

func run(root string, auditors []*auditor) error {
	module, err := modulePath(filepath.Join(root, "go.mod"))
	if err != nil {
		return fmt.Errorf("read module path: %w", err)
	}

	skip := make(map[string]bool)
	for _, a := range auditors {
		dir := filepath.Join(root, "pkg", "fetch", "util", a.name)
		bs, err := os.ReadFile(a.src)
		if err != nil {
			return fmt.Errorf("read %s: %w", a.src, err)
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("mkdir %s: %w", dir, err)
		}
		if err := os.WriteFile(filepath.Join(dir, a.name+".go"), bs, 0o644); err != nil {
			return fmt.Errorf("install %s: %w", a.name, err)
		}
		skip[dir] = true
	}

	var files []string
	if err := filepath.WalkDir(filepath.Join(root, "pkg", "fetch"), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skip[path] || d.Name() == "testdata" {
				return fs.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
			files = append(files, path)
		}
		return nil
	}); err != nil {
		return fmt.Errorf("walk pkg/fetch: %w", err)
	}

	if err := findNodeFields(files); err != nil {
		return err
	}
	for _, path := range files {
		if err := rewrite(path, module, auditors); err != nil {
			return fmt.Errorf("rewrite %s: %w", path, err)
		}
	}

	for _, a := range auditors {
		if a.calls == 0 {
			return fmt.Errorf("found no decode call to route through %s", a.name)
		}
		fmt.Printf("routed %d decode calls in %d files through %s\n", a.calls, a.files, a.name)
	}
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

// rewrite routes the decode calls of one file.
func rewrite(path, module string, auditors []*auditor) error {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
	if err != nil {
		return fmt.Errorf("parse: %w", err)
	}

	changed := false
	for _, a := range auditors {
		n, ok := a.routes(f, filepath.Dir(path), a.name)
		if !ok {
			continue
		}
		if err := addImport(f, a.name, module+"/pkg/fetch/util/"+a.name); err != nil {
			return err
		}
		a.calls += n
		if n > 0 {
			a.files++
		}
		changed = true
	}
	if !changed {
		return nil
	}

	var buf bytes.Buffer
	if err := format.Node(&buf, fset, f); err != nil {
		return fmt.Errorf("format: %w", err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	return nil
}

// imported finds the import of path in f and the name the file uses for it.
func imported(f *ast.File, path, def string) (*ast.ImportSpec, string) {
	for _, s := range f.Imports {
		if p, err := strconv.Unquote(s.Path.Value); err == nil && p == path {
			name := def
			if s.Name != nil {
				name = s.Name.Name
			}
			if name == "_" || name == "." {
				return nil, ""
			}
			return s, name
		}
	}
	return nil, ""
}

// pkgIdent reports whether e names the imported package name: the parser
// leaves a package name unresolved (Obj is nil), unlike a local variable that
// happens to share it.
func pkgIdent(e ast.Expr, name string) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == name && id.Obj == nil
}

// keepCompiling blanks an import that nothing in the file uses any more.
func keepCompiling(f *ast.File, spec *ast.ImportSpec, name string) {
	used := false
	ast.Inspect(f, func(node ast.Node) bool {
		if sel, ok := node.(*ast.SelectorExpr); ok && pkgIdent(sel.X, name) {
			used = true
		}
		return !used
	})
	if !used {
		spec.Name = ast.NewIdent("_")
	}
}

func addImport(f *ast.File, name, path string) error {
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.IMPORT {
			continue
		}
		gd.Specs = append(gd.Specs, &ast.ImportSpec{
			Name: ast.NewIdent(name),
			Path: &ast.BasicLit{Kind: token.STRING, Value: strconv.Quote(path)},
		})
		return nil
	}
	return errors.New("no import declaration to extend")
}

var jsonFuncs = map[string]bool{"Unmarshal": true, "UnmarshalRead": true, "UnmarshalDecode": true}

func routeJSON(f *ast.File, _, audit string) (int, bool) {
	spec, name := imported(f, "encoding/json/v2", "json")
	if spec == nil {
		return 0, false
	}
	n := 0
	ast.Inspect(f, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || !pkgIdent(sel.X, name) || !jsonFuncs[sel.Sel.Name] {
			return true
		}
		sel.X = ast.NewIdent(audit)
		n++
		return true
	})
	if n > 0 {
		keepCompiling(f, spec, name)
	}
	return n, n > 0
}

// decoderRoutes says how a package with Unmarshal and NewDecoder is routed.
type decoderRoutes struct {
	importPath string
	name       string         // the package's default name
	tapNew     bool           // NewDecoder assigned to a variable becomes audit.NewDecoder
	methods    map[string]int // decoder methods to route, with their numbers of arguments
}

// routeDecoders routes Unmarshal, NewDecoder(r).Decode(v) and the methods of
// the variables assigned a NewDecoder. It also reports the routing of the
// node decodes routeYAML adds, through extra.
func routeDecoders(f *ast.File, r decoderRoutes, audit string, extra func(*ast.CallExpr, *ast.SelectorExpr) bool) (int, bool) {
	spec, name := imported(f, r.importPath, r.name)
	if spec == nil {
		return 0, false
	}
	isNewDecoder := func(e ast.Expr) (*ast.CallExpr, bool) {
		call, ok := e.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return nil, false
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		return call, ok && pkgIdent(sel.X, name) && sel.Sel.Name == "NewDecoder"
	}

	decoders := make(map[*ast.Object]bool)
	tapped := 0
	ast.Inspect(f, func(node ast.Node) bool {
		var lhs []*ast.Ident
		var rhs []ast.Expr
		switch s := node.(type) {
		case *ast.AssignStmt:
			if len(s.Lhs) != len(s.Rhs) {
				return true
			}
			for _, e := range s.Lhs {
				id, _ := e.(*ast.Ident)
				lhs = append(lhs, id)
			}
			rhs = s.Rhs
		case *ast.ValueSpec:
			if len(s.Names) != len(s.Values) {
				return true
			}
			lhs, rhs = s.Names, s.Values
		default:
			return true
		}
		for i, e := range rhs {
			call, ok := isNewDecoder(e)
			if !ok || lhs[i] == nil || lhs[i].Obj == nil {
				continue
			}
			if r.tapNew {
				call.Fun.(*ast.SelectorExpr).X = ast.NewIdent(audit)
				tapped++
			}
			decoders[lhs[i].Obj] = true
		}
		return true
	})

	n := 0
	ast.Inspect(f, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if pkgIdent(sel.X, name) && sel.Sel.Name == "Unmarshal" {
			sel.X = ast.NewIdent(audit)
			n++
			return true
		}
		if inner, ok := isNewDecoder(sel.X); ok && sel.Sel.Name == "Decode" && len(call.Args) == 1 {
			call.Fun = &ast.SelectorExpr{X: ast.NewIdent(audit), Sel: ast.NewIdent("DecodeReader")}
			call.Args = append([]ast.Expr{inner.Args[0]}, call.Args...)
			n++
			return true
		}
		if id, ok := sel.X.(*ast.Ident); ok && id.Obj != nil && decoders[id.Obj] {
			if nargs, ok := r.methods[sel.Sel.Name]; ok && len(call.Args) == nargs {
				call.Fun = &ast.SelectorExpr{X: ast.NewIdent(audit), Sel: ast.NewIdent(sel.Sel.Name)}
				call.Args = append([]ast.Expr{id}, call.Args...)
				n++
				return true
			}
		}
		if extra != nil && extra(call, sel) {
			n++
		}
		return true
	})
	if n == 0 && tapped == 0 {
		return 0, false
	}
	keepCompiling(f, spec, name)
	return n, true
}

func routeXML(f *ast.File, _, audit string) (int, bool) {
	return routeDecoders(f, decoderRoutes{
		importPath: "encoding/xml",
		name:       "xml",
		tapNew:     true,
		methods:    map[string]int{"Decode": 1, "DecodeElement": 2},
	}, audit, nil)
}

const yamlPath = "gopkg.in/yaml.v3"

// nodeFields are, per package directory, the names of the struct fields
// declared as a yaml.Node (true) or a *yaml.Node (false).
var nodeFields = make(map[string]map[string]bool)

func findNodeFields(files []string) error {
	for _, path := range files {
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
		spec, name := imported(f, yamlPath, "yaml")
		if spec == nil {
			continue
		}
		ast.Inspect(f, func(node ast.Node) bool {
			st, ok := node.(*ast.StructType)
			if !ok {
				return true
			}
			for _, fld := range st.Fields.List {
				t, value := fld.Type, true
				if star, ok := t.(*ast.StarExpr); ok {
					t, value = star.X, false
				}
				sel, ok := t.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Node" {
					continue
				}
				if id, ok := sel.X.(*ast.Ident); !ok || id.Name != name {
					continue
				}
				for _, n := range fld.Names {
					dir := filepath.Dir(path)
					if nodeFields[dir] == nil {
						nodeFields[dir] = make(map[string]bool)
					}
					nodeFields[dir][n.Name] = value
				}
			}
			return true
		})
	}
	return nil
}

func routeYAML(f *ast.File, dir, audit string) (int, bool) {
	fields := nodeFields[dir]
	return routeDecoders(f, decoderRoutes{
		importPath: yamlPath,
		name:       "yaml",
		methods:    map[string]int{"Decode": 1},
	}, audit, func(call *ast.CallExpr, sel *ast.SelectorExpr) bool {
		// x.Data.Decode(v), where Data is a yaml.Node field.
		if sel.Sel.Name != "Decode" || len(call.Args) != 1 {
			return false
		}
		field, ok := sel.X.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		value, ok := fields[field.Sel.Name]
		if !ok {
			return false
		}
		var node ast.Expr = field
		if value {
			node = &ast.UnaryExpr{Op: token.AND, X: field}
		}
		call.Fun = &ast.SelectorExpr{X: ast.NewIdent(audit), Sel: ast.NewIdent("NodeDecode")}
		call.Args = append([]ast.Expr{node}, call.Args...)
		return true
	})
}
