package lint

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// sourceMarker must appear in the comment of a const declaration that introduces a numeric
// literal, naming where the value comes from (a standard, the paper, or a derivation).
const sourceMarker = "Source:"

// codeRoots are the directories whose non-test code must contain no magic numbers.
var codeRoots = []string{"../../internal", "../../cmd"}

// TestNoMagicNumbers enforces plan ground rule 4: outside config, code may contain no numeric
// literal other than 0 and 1, except inside a const declaration whose comment cites its source
// with "Source:". Test files and testdata are exempt.
func TestNoMagicNumbers(t *testing.T) {
	fset := token.NewFileSet()
	var violations []string
	for _, root := range codeRoots {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && d.Name() == "testdata" {
				return filepath.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
			if err != nil {
				return err
			}
			violations = append(violations, check(fset, f)...)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range violations {
		t.Error(v)
	}
}

func check(fset *token.FileSet, f *ast.File) []string {
	var out []string
	sourced := map[ast.Node]bool{}
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs := spec.(*ast.ValueSpec)
			if hasSource(gd.Doc) || hasSource(vs.Doc) || hasSource(vs.Comment) {
				sourced[vs] = true
			}
		}
	}
	var stack []ast.Node
	ast.Inspect(f, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		lit, ok := n.(*ast.BasicLit)
		if !ok || (lit.Kind != token.INT && lit.Kind != token.FLOAT && lit.Kind != token.IMAG) {
			return true
		}
		if isZeroOrOne(lit.Value) {
			return true
		}
		for _, anc := range stack {
			if sourced[anc] {
				return true
			}
		}
		out = append(out, fset.Position(lit.Pos()).String()+": numeric literal "+lit.Value+
			" must come from config or a const declaration with a \""+sourceMarker+"\" comment")
		return true
	})
	return out
}

func hasSource(cg *ast.CommentGroup) bool {
	return cg != nil && strings.Contains(cg.Text(), sourceMarker)
}

func isZeroOrOne(v string) bool {
	if n, err := strconv.ParseInt(strings.ReplaceAll(v, "_", ""), 0, 64); err == nil {
		return n == 0 || n == 1
	}
	if x, err := strconv.ParseFloat(v, 64); err == nil {
		return x == 0 || x == 1
	}
	return false
}
