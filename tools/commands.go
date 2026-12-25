// Command commands checks the TCG directory against the Go registry.
// Run it from the repository root. With -write it refreshes the generated
// columns and links. Reviewers supply the decision text for each operation.
package main

import (
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const guide = "docs/tcg/commands.md"

func main() {
	log.SetFlags(0)
	write := flag.Bool("write", false, "update existing rows in place")
	flag.Parse()
	data, err := os.ReadFile(guide)
	if err != nil {
		log.Fatal(err)
	}
	lines := strings.Split(string(data), "\n")
	rows := readRegistry()
	checkParity(rows, *write)
	n := 0
	for i, line := range lines {
		if !strings.HasPrefix(line, "| §") {
			continue
		}
		columns := strings.SplitN(line, "|", 6)
		if len(columns) != 6 || n >= len(rows) || strings.TrimSpace(columns[2]) != "`"+rows[n].name+"`" {
			log.Fatalf("%s:%d: add or reorder command decisions to match the registry", guide, i+1)
		}
		_, decision, ok := strings.Cut(columns[4], " · ")
		if !ok || strings.TrimSpace(decision) == "" {
			log.Fatalf("%s:%d: missing decision", guide, i+1)
		}
		lines[i] = rows[n].prefix + decision + "|" + columns[5]
		if lines[i] != line && !*write {
			log.Fatalf("%s:%d: stale entry for %s, run make update-commands", guide, i+1, rows[n].name)
		}
		n++
	}
	if n == 0 || n != len(rows) {
		log.Fatalf("found %d rows for %d handlers", n, len(rows))
	}
	if *write {
		if err := os.WriteFile(guide, []byte(strings.Join(lines, "\n")), 0644); err != nil {
			log.Fatal(err)
		}
	}
	fmt.Printf("Verified %d command rows in TCG order\n", n)
}

type row struct{ name, prefix string }

// Derive source links from declarations so ordinary edits cannot leave line
// numbers stale.
func readRegistry() []row {
	fset := token.NewFileSet()
	locations := map[string]string{}
	clauses := map[string]string{}
	sectionNumber := regexp.MustCompile(`§[0-9]+\.[0-9]+`)
	paths, err := filepath.Glob("tpmsim/*.go")
	if err != nil {
		log.Fatal(err)
	}
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if err != nil {
			log.Fatal(err)
		}
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil {
				clauses[fn.Name.Name] = sectionNumber.FindString(fn.Doc.Text())
				locations[fn.Name.Name] = fmt.Sprintf("../../%s#L%d", filepath.ToSlash(path), fset.Position(fn.Pos()).Line)
			}
		}
	}
	src, err := os.ReadFile("tpmsim/registry.go")
	if err != nil {
		log.Fatal(err)
	}
	// Expect a standalone section comment immediately above each registry
	// entry.
	section := regexp.MustCompile("(?m)^\\s*// §([0-9]+\\.[0-9]+)\\s+(?:tpm2\\.TPMCC|mlkem768\\.CC|wire\\.CC)\\w+:\\s*\\{")
	name := regexp.MustCompile(`name:\s*"(TPM2_\w+)"`)
	run := regexp.MustCompile(`run:\s*(\w+)`)
	handles := regexp.MustCompile(`handles:\s*(\d+)`)
	auth := regexp.MustCompile(`auth:\s*\[\]int\{([^}]*)\}`)
	platform := regexp.MustCompile(`platform:\s*true\b`)
	mlkem := regexp.MustCompile(`mlkem:\s*true\b`)
	policyExtensions := regexp.MustCompile(`policyExtensions:\s*true\b`)
	digestCommands := regexp.MustCompile(`digestCommands:\s*true\b`)
	var rows []row
	before, registry, found := strings.Cut(string(src), "var commands =")
	if !found {
		log.Fatal("command registry not found")
	}
	table := strings.SplitN(registry, "\n}", 2)
	entries := section.FindAllStringSubmatchIndex(table[0], -1)
	entry := regexp.MustCompile(`(?m)^\s*\w+\.\w+:\s*\{`)
	if len(entries) != len(entry.FindAllStringIndex(table[0], -1)) {
		log.Fatal("expected a Part 3 section per command")
	}
	for i, pos := range entries {
		end := len(table[0])
		if i+1 < len(entries) {
			end = entries[i+1][0]
		}
		clause := table[0][pos[2]:pos[3]]
		body := table[0][pos[1]:end]
		op, handler := name.FindStringSubmatch(body), run.FindStringSubmatch(body)
		if op == nil || handler == nil || locations[handler[1]] == "" {
			log.Fatalf("incomplete command in §%s", clause)
		}
		if clauses[handler[1]] != "§"+clause {
			log.Fatalf("%s needs a matching Part 3 §%s comment", handler[1], clause)
		}
		profile, count, roles := "Both", "0", "–"
		if mlkem.MatchString(body) {
			profile = "ML-KEM"
		} else if digestCommands.MatchString(body) {
			profile = "Digest"
		} else if policyExtensions.MatchString(body) {
			profile = "Policy"
		} else if platform.MatchString(body) {
			profile = "Platform"
		}
		if m := handles.FindStringSubmatch(body); m != nil {
			count = m[1]
		}
		if m := auth.FindStringSubmatch(body); m != nil {
			roles = m[1]
		}
		// pos[2] points at the clause digits within the registry substring.
		line := 1 + strings.Count(before, "\n") + strings.Count(registry[:pos[2]], "\n")
		prefix := fmt.Sprintf("| §%s · %s | `%s` | %s / %s | [rules](../../tpmsim/registry.go#L%d) → [`%s`](%s) · ", clause, profile, op[1], count, roles, line, handler[1], locations[handler[1]])
		rows = append(rows, row{op[1], prefix})
	}
	return rows
}

// checkParity keeps the reviewed evidence next to the executable case.
// A test link proves the case exists. Only a reviewer can judge its scope.
func checkParity(rows []row, write bool) {
	const path = "docs/conformance/parity.md"
	data, err := os.ReadFile(path)
	if err != nil {
		log.Fatal(err)
	}
	tests := testLocations()
	link := regexp.MustCompile(`^\[(Test\w+)\]\([^)]*\)$`)
	lines := strings.Split(string(data), "\n")
	n := 0
	for i, line := range lines {
		if !strings.HasPrefix(line, "| `TPM2_") {
			continue
		}
		c := strings.Split(line, "|")
		if len(c) != 6 || n >= len(rows) || strings.TrimSpace(c[1]) != "`"+rows[n].name+"`" {
			log.Fatalf("%s:%d: expected a parity row in registry order", path, i+1)
		}
		var reference bool
		switch strings.TrimSpace(c[2]) {
		case "Microsoft", "Both", "Different", "wolfTPM":
			reference = true
		case "Local":
		default:
			log.Fatalf("%s:%d: unknown evidence category", path, i+1)
		}
		m := link.FindStringSubmatch(strings.TrimSpace(c[3]))
		if m == nil || strings.TrimSpace(c[4]) == "" {
			log.Fatalf("%s:%d: supply a test and describe the checked behavior", path, i+1)
		}
		target := tests[testID{m[1], reference}]
		if target == "" {
			log.Fatalf("%s:%d: missing or ambiguous %s test %s", path, i+1, strings.TrimSpace(c[2]), m[1])
		}
		c[3] = fmt.Sprintf(" [%s](%s) ", m[1], target)
		lines[i] = strings.Join(c, "|")
		if !write && lines[i] != line {
			log.Fatalf("%s:%d: stale test link, run make update-commands", path, i+1)
		}
		n++
	}
	if n != len(rows) {
		log.Fatalf("%s: found %d rows for %d handlers", path, n, len(rows))
	}
	if write {
		if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0644); err != nil {
			log.Fatal(err)
		}
	}
	fmt.Printf("Verified %d command evidence links\n", n)
}

type testID struct {
	name      string
	reference bool
}

func testLocations() map[testID]string {
	fset := token.NewFileSet()
	tests := make(map[testID]string)
	for _, dir := range []string{"tpmsim", "tpmsim/conformance", "refsim"} {
		paths, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
		if err != nil {
			log.Fatal(err)
		}
		for _, path := range paths {
			file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				log.Fatal(err)
			}
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Recv != nil || !strings.HasPrefix(fn.Name.Name, "Test") {
					continue
				}
				id := testID{fn.Name.Name, dir == "refsim"}
				if _, exists := tests[id]; exists {
					tests[id] = "" // ambiguous across packages
					continue
				}
				tests[id] = fmt.Sprintf("../../%s#L%d", filepath.ToSlash(path), fset.Position(fn.Pos()).Line)
			}
		}
	}
	return tests
}
