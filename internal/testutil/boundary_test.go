package testutil

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

func TestManticoreImportsStayInsideAdapters(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "third_party" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, "internal/adapters/") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		providerRoot := "github.com/TheManticoreProject/"
		manticorePrefix := providerRoot + "Manticore"
		winaclPrefix := providerRoot + "winacl"
		for _, imp := range f.Imports {
			value, _ := strconv.Unquote(imp.Path.Value)
			if strings.HasPrefix(value, manticorePrefix) || strings.HasPrefix(value, winaclPrefix) {
				t.Errorf("forbidden provider import outside internal/adapters: %s imports %s", rel, value)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestInvestigatorLinksOnlyReadAdapterSurfaces(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	const module = "github.com/Ganron007/AD-IOE"
	forbidden := map[string]bool{
		module + "/internal/adapters/smb":             true,
		module + "/internal/adapters/rpc":             true,
		module + "/internal/adapters/directory":       true,
		module + "/internal/adapters/kerberos":        true,
		module + "/internal/adapters/acl/modify":      true,
		module + "/internal/adapters/keycred/compose": true,
	}

	// Direct tree checks remain as a fast guard against dead-code imports in
	// read-side packages and investigator packs.
	checkTree := func(dir string, forbidden map[string]bool) {
		t.Helper()
		fset := token.NewFileSet()
		err := filepath.WalkDir(filepath.Join(root, filepath.FromSlash(dir)), func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			for _, imp := range f.Imports {
				value, _ := strconv.Unquote(imp.Path.Value)
				if forbidden[value] {
					t.Errorf("%s imports mutating adapter package %s", filepath.ToSlash(rel), value)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	checkTree("internal/packs/investigate", forbidden)
	checkTree("internal/adapters/smb/read", map[string]bool{module + "/internal/adapters/smb": true})
	checkTree("internal/adapters/rpc/read", map[string]bool{module + "/internal/adapters/rpc": true})
	checkTree("internal/adapters/directory/read", map[string]bool{module + "/internal/adapters/directory": true})

	// Transitive dependency graph of every read-only/investigator binary. This
	// catches indirect linkage such as smb/read -> kerberos (the regression this
	// test was strengthened for) even when the direct import is in another
	// package. Build a first-party import graph from non-test Go files.
	graph := map[string][]string{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if path != root && (name == "third_party" || name == "testdata" || name == ".git" || name == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		dir := filepath.ToSlash(filepath.Dir(rel))
		if dir == "." {
			return nil
		}
		pkg := module + "/" + dir
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			value, _ := strconv.Unquote(imp.Path.Value)
			if value == module || strings.HasPrefix(value, module+"/") {
				graph[pkg] = append(graph[pkg], value)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	investigatorTools := []string{"adforensics", "reghive", "adsnap", "netenum", "capscope", "ticketkit", "workspace"}
	for _, tool := range investigatorTools {
		start := module + "/cmd/adioe-" + tool
		if _, ok := graph[start]; !ok {
			t.Fatalf("missing first-party package %s", start)
		}
		visited := map[string]bool{}
		queue := []string{start}
		for len(queue) > 0 {
			pkg := queue[0]
			queue = queue[1:]
			if visited[pkg] {
				continue
			}
			visited[pkg] = true
			if forbidden[pkg] {
				t.Errorf("investigator binary adioe-%s transitively imports mutating adapter package %s", tool, pkg)
				continue
			}
			queue = append(queue, graph[pkg]...)
		}
	}
}

func TestPacksDoNotDialOrListenDirectly(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	forbidden := map[string]bool{
		"Dial": true, "DialTimeout": true, "DialTCP": true, "DialUDP": true, "DialIP": true,
		"Listen": true, "ListenPacket": true, "ListenTCP": true, "ListenUDP": true,
	}
	fset := token.NewFileSet()
	err := filepath.WalkDir(filepath.Join(root, "internal", "packs"), func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkg, ok := sel.X.(*ast.Ident)
			if ok && pkg.Name == "net" && forbidden[sel.Sel.Name] {
				t.Errorf("%s calls net.%s directly; use the policy-pinned adapter endpoint instead", filepath.ToSlash(rel), sel.Sel.Name)
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestNoIBMiReferencesOutsideVendoredCopy(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "third_party" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			value, _ := strconv.Unquote(imp.Path.Value)
			lower := strings.ToLower(value)
			if strings.Contains(lower, "/ibmi") || strings.Contains(lower, "/encoding/ebcdic") {
				t.Errorf("forbidden IBM i import: %s imports %s", rel, value)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
