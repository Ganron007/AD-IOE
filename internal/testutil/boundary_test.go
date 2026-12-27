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
	forbidden := map[string]bool{
		"github.com/Ganron007/AD-IOE/internal/adapters/smb":             true,
		"github.com/Ganron007/AD-IOE/internal/adapters/rpc":             true,
		"github.com/Ganron007/AD-IOE/internal/adapters/directory":       true,
		"github.com/Ganron007/AD-IOE/internal/adapters/kerberos":        true,
		"github.com/Ganron007/AD-IOE/internal/adapters/acl/modify":      true,
		"github.com/Ganron007/AD-IOE/internal/adapters/keycred/compose": true,
	}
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
	checkTree("internal/adapters/smb/read", map[string]bool{"github.com/Ganron007/AD-IOE/internal/adapters/smb": true})
	checkTree("internal/adapters/rpc/read", map[string]bool{"github.com/Ganron007/AD-IOE/internal/adapters/rpc": true})
	checkTree("internal/adapters/directory/read", map[string]bool{"github.com/Ganron007/AD-IOE/internal/adapters/directory": true})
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
