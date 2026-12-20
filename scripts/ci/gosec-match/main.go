package main

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/scanner"
	"go/token"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

const newFormatHeader = "# format: rule_id<TAB>path<TAB>symbol<TAB>code_hash<TAB>occurrence<TAB>justification"

type findingKey struct {
	ruleID, path, symbol, codeHash string
	occurrence                     int
}

type finding struct {
	key        findingKey
	lineSpec   string
	start, end int
	col        int
}

type gosecReport struct {
	Issues []struct {
		RuleID string          `json:"rule_id"`
		File   string          `json:"file"`
		Line   json.RawMessage `json:"line"`
		Column json.RawMessage `json:"column"`
	} `json:"Issues"`
}

type parsedFile struct {
	fset *token.FileSet
	ast  *ast.File
	src  []byte
}

func main() {
	rootDir := flag.String("root", ".", "repository root directory")
	jsonPath := flag.String("json", "", "path to gosec JSON report")
	allowPath := flag.String("allowlist", "", "path to gosec allowlist TSV")
	emitPath := flag.String("emit-key", "", "convert 4-column allowlist TSV ('-' for stdin) to 6-column TSV on stdout")
	flag.Parse()

	if *emitPath != "" {
		if *jsonPath != "" || *allowPath != "" {
			fatalf("cannot combine --emit-key with --json or --allowlist")
		}
		if err := runEmitKey(*rootDir, *emitPath); err != nil {
			fatalf("%v", err)
		}
		return
	}
	if *jsonPath == "" || *allowPath == "" {
		fatalf("usage: gosec-match --root <dir> --json <report.json> --allowlist <allowlist.tsv>")
	}
	count, err := runVerify(*rootDir, *jsonPath, *allowPath)
	if err != nil {
		fatalf("%v", err)
	}
	fmt.Println(count)
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "gosec-match: "+format+"\n", args...)
	os.Exit(1)
}

func readFileViaRoot(filePath string) ([]byte, error) {
	abs, err := filepath.Abs(filePath)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(filepath.Dir(abs))
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.ReadFile(filepath.Base(abs))
}

func runVerify(rootDir, jsonPath, allowPath string) (int, error) {
	jsonData, err := readFileViaRoot(jsonPath)
	if err != nil {
		return 0, fmt.Errorf("read gosec report: %w", err)
	}
	allowData, err := readFileViaRoot(allowPath)
	if err != nil {
		return 0, fmt.Errorf("read allowlist: %w", err)
	}
	findings, err := loadFindings(rootDir, jsonData)
	if err != nil {
		return 0, err
	}
	allowed, ordered, err := loadAllowlist(allowData)
	if err != nil {
		return 0, err
	}
	found := make(map[findingKey]bool, len(findings))
	var unapproved, stale []findingKey
	var unapprovedLines []string
	for _, f := range findings {
		found[f.key] = true
		if !allowed[f.key] {
			unapproved = append(unapproved, f.key)
			unapprovedLines = append(unapprovedLines, f.lineSpec)
		}
	}
	for _, k := range ordered {
		if !found[k] {
			stale = append(stale, k)
		}
	}
	if len(unapproved) > 0 {
		fmt.Fprintln(os.Stderr, "gosec check failed: unallowlisted findings detected")
		for i, k := range unapproved {
			fmt.Fprintf(os.Stderr, "%s\t%s\t%s\t%s\t%d\t%s\n", k.ruleID, k.path, k.symbol, k.codeHash, k.occurrence, unapprovedLines[i])
		}
		return 0, errors.New("unallowlisted findings")
	}
	if len(stale) > 0 {
		fmt.Fprintln(os.Stderr, "gosec check failed: stale allowlist entries detected")
		for _, k := range stale {
			fmt.Fprintf(os.Stderr, "%s\t%s\t%s\t%s\t%d\n", k.ruleID, k.path, k.symbol, k.codeHash, k.occurrence)
		}
		return 0, errors.New("stale allowlist entries")
	}
	return len(findings), nil
}

func runEmitKey(rootDir, inputPath string) error {
	var data []byte
	var err error
	if inputPath == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = readFileViaRoot(inputPath)
	}
	if err != nil {
		return fmt.Errorf("read input TSV: %w", err)
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return fmt.Errorf("open root %s: %w", rootDir, err)
	}
	defer root.Close()

	type row struct {
		raw, justification string
		item               finding
		isEntry            bool
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	rows := make([]row, 0, len(lines))
	entryIdx := make([]int, 0, len(lines))
	cache := make(map[string]*parsedFile)

	for i, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			if strings.HasPrefix(line, "# format:") {
				line = newFormatHeader
			}
			rows = append(rows, row{raw: line})
			continue
		}
		parts := strings.SplitN(line, "\t", 4)
		if len(parts) != 4 {
			return fmt.Errorf("line %d: expected 4 tab-separated columns", i+1)
		}
		rel, err := normalizeRelPath(rootDir, parts[1])
		if err != nil {
			return fmt.Errorf("line %d: %w", i+1, err)
		}
		start, end, err := parseLineRange(parts[2])
		if err != nil {
			return fmt.Errorf("line %d: %w", i+1, err)
		}
		sym, hash, err := inspectCached(root, cache, rel, start, end)
		if err != nil {
			return fmt.Errorf("line %d (%s:%s): %w", i+1, rel, parts[2], err)
		}
		entryIdx = append(entryIdx, len(rows))
		rows = append(rows, row{
			isEntry:       true,
			justification: parts[3],
			item:          finding{key: findingKey{ruleID: parts[0], path: rel, symbol: sym, codeHash: hash}, lineSpec: parts[2], start: start, end: end},
		})
	}
	slices.SortStableFunc(entryIdx, func(a, b int) int {
		return cmp.Or(cmp.Compare(rows[a].item.start, rows[b].item.start), cmp.Compare(rows[a].item.end, rows[b].item.end))
	})
	counts := make(map[findingKey]int, len(entryIdx))
	for _, idx := range entryIdx {
		k := rows[idx].item.key
		counts[k]++
		rows[idx].item.key.occurrence = counts[k]
	}
	for _, r := range rows {
		if !r.isEntry {
			fmt.Println(r.raw)
			continue
		}
		k := r.item.key
		fmt.Printf("%s\t%s\t%s\t%s\t%d\t%s\n", k.ruleID, k.path, k.symbol, k.codeHash, k.occurrence, r.justification)
	}
	return nil
}

func loadFindings(rootDir string, data []byte) ([]finding, error) {
	var report gosecReport
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("parse gosec JSON: %w", err)
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, fmt.Errorf("open root %s: %w", rootDir, err)
	}
	defer root.Close()

	cache := make(map[string]*parsedFile)
	findings := make([]finding, 0, len(report.Issues))
	for i, issue := range report.Issues {
		if issue.RuleID == "" {
			return nil, fmt.Errorf("issue %d: missing rule_id", i+1)
		}
		rel, err := normalizeRelPath(rootDir, issue.File)
		if err != nil {
			return nil, fmt.Errorf("issue %d (%s): %w", i+1, issue.RuleID, err)
		}
		spec, ok := rawScalar(issue.Line)
		if !ok {
			return nil, fmt.Errorf("issue %d (%s %s): invalid line field", i+1, issue.RuleID, rel)
		}
		start, end, err := parseLineRange(spec)
		if err != nil {
			return nil, fmt.Errorf("issue %d (%s %s): %w", i+1, issue.RuleID, rel, err)
		}
		sym, hash, err := inspectCached(root, cache, rel, start, end)
		if err != nil {
			return nil, fmt.Errorf("issue %d (%s %s:%s): %w", i+1, issue.RuleID, rel, spec, err)
		}
		findings = append(findings, finding{
			key:      findingKey{ruleID: issue.RuleID, path: rel, symbol: sym, codeHash: hash},
			lineSpec: spec, start: start, end: end, col: parseCol(issue.Column),
		})
	}
	slices.SortFunc(findings, func(a, b finding) int {
		return cmp.Or(
			cmp.Compare(a.key.ruleID, b.key.ruleID),
			cmp.Compare(a.key.path, b.key.path),
			cmp.Compare(a.key.symbol, b.key.symbol),
			cmp.Compare(a.key.codeHash, b.key.codeHash),
			cmp.Compare(a.start, b.start),
			cmp.Compare(a.end, b.end),
			cmp.Compare(a.col, b.col),
		)
	})
	counts := make(map[findingKey]int, len(findings))
	for i := range findings {
		base := findings[i].key
		counts[base]++
		findings[i].key.occurrence = counts[base]
	}
	return findings, nil
}

func loadAllowlist(data []byte) (map[findingKey]bool, []findingKey, error) {
	lines := strings.Split(string(data), "\n")
	allowed := make(map[findingKey]bool, len(lines))
	ordered := make([]findingKey, 0, len(lines))
	seen := make(map[findingKey]int, len(lines))
	for i, line := range lines {
		line = strings.TrimSuffix(line, "\r")
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "\t", 6)
		if len(parts) != 6 {
			return nil, nil, fmt.Errorf("allowlist line %d: expected 6 tab-separated columns", i+1)
		}
		occ, err := strconv.Atoi(parts[4])
		if err != nil || occ < 1 {
			return nil, nil, fmt.Errorf("allowlist line %d: invalid occurrence %q", i+1, parts[4])
		}
		if parts[0] == "" || parts[1] == "" || parts[2] == "" || parts[3] == "" || strings.TrimSpace(parts[5]) == "" {
			return nil, nil, fmt.Errorf("allowlist line %d: empty required field", i+1)
		}
		k := findingKey{ruleID: parts[0], path: path.Clean(filepath.ToSlash(parts[1])), symbol: parts[2], codeHash: parts[3], occurrence: occ}
		if prev, dup := seen[k]; dup {
			return nil, nil, fmt.Errorf("allowlist line %d: duplicate entry (matches line %d)", i+1, prev)
		}
		seen[k] = i + 1
		allowed[k] = true
		ordered = append(ordered, k)
	}
	return allowed, ordered, nil
}

func normalizeRelPath(rootDir, rawFile string) (string, error) {
	if rawFile == "" {
		return "", errors.New("empty file path")
	}
	rel := rawFile
	if filepath.IsAbs(rawFile) {
		absRoot, err := filepath.Abs(rootDir)
		if err != nil {
			return "", err
		}
		absFile := filepath.Clean(rawFile)
		if r, ok := relWithin(absRoot, absFile); ok {
			rel = r
		} else if er, e1 := filepath.EvalSymlinks(absRoot); e1 == nil {
			if ef, e2 := filepath.EvalSymlinks(absFile); e2 == nil {
				if r, ok := relWithin(er, ef); ok {
					rel = r
				}
			}
		}
	}
	cleaned := path.Clean(filepath.ToSlash(rel))
	if cleaned == "." || cleaned == ".." || path.IsAbs(cleaned) || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("file path %q is outside root %q", rawFile, rootDir)
	}
	return cleaned, nil
}

func relWithin(base, target string) (string, bool) {
	r, err := filepath.Rel(base, target)
	if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return "", false
	}
	return r, true
}

func rawScalar(raw json.RawMessage) (string, bool) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return "", false
	}
	if strings.HasPrefix(s, "\"") {
		var out string
		return out, json.Unmarshal(raw, &out) == nil
	}
	return s, true
}

func parseCol(raw json.RawMessage) int {
	s, ok := rawScalar(raw)
	if !ok {
		return 0
	}
	if before, _, cut := strings.Cut(s, "-"); cut {
		s = before
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func parseLineRange(spec string) (int, int, error) {
	s := strings.TrimSpace(spec)
	if a, b, cut := strings.Cut(s, "-"); cut {
		start, e1 := strconv.Atoi(a)
		end, e2 := strconv.Atoi(b)
		if e1 != nil || e2 != nil || start < 1 || end < start {
			return 0, 0, fmt.Errorf("invalid line range %q", spec)
		}
		return start, end, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 {
		return 0, 0, fmt.Errorf("invalid line number %q", spec)
	}
	return n, n, nil
}

func inspectCached(root *os.Root, cache map[string]*parsedFile, rel string, start, end int) (string, string, error) {
	pf, ok := cache[rel]
	if !ok {
		src, err := root.ReadFile(filepath.FromSlash(rel))
		if err != nil {
			return "", "", fmt.Errorf("read %s: %w", rel, err)
		}
		fset := token.NewFileSet()
		af, err := parser.ParseFile(fset, rel, src, 0)
		if err != nil {
			return "", "", fmt.Errorf("parse %s: %w", rel, err)
		}
		pf = &parsedFile{fset: fset, ast: af, src: src}
		cache[rel] = pf
	}
	hash, err := hashLineRange(rel, pf.src, start, end)
	if err != nil {
		return "", "", err
	}
	return resolveSymbol(pf.fset, pf.ast, start), hash, nil
}

func resolveSymbol(fset *token.FileSet, file *ast.File, start int) string {
	for _, decl := range file.Decls {
		if start < fset.Position(decl.Pos()).Line || start > fset.Position(decl.End()).Line {
			continue
		}
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv != nil && len(d.Recv.List) > 0 {
				if recv := formatRecvType(d.Recv.List[0].Type); recv != "" {
					return fmt.Sprintf("(%s).%s", recv, d.Name.Name)
				}
			}
			return d.Name.Name
		case *ast.GenDecl:
			kind := map[token.Token]string{token.CONST: "const", token.VAR: "var", token.TYPE: "type"}[d.Tok]
			if kind == "" {
				continue
			}
			for _, spec := range d.Specs {
				if start < fset.Position(spec.Pos()).Line || start > fset.Position(spec.End()).Line {
					continue
				}
				switch s := spec.(type) {
				case *ast.ValueSpec:
					names := make([]string, 0, len(s.Names))
					for _, id := range s.Names {
						names = append(names, id.Name)
					}
					return fmt.Sprintf("<%s:%s>", kind, strings.Join(names, ","))
				case *ast.TypeSpec:
					return fmt.Sprintf("<%s:%s>", kind, s.Name.Name)
				}
			}
			return fmt.Sprintf("<%s>", kind)
		}
	}
	return "<file>"
}

func formatRecvType(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.StarExpr:
		if inner := formatRecvType(e.X); inner != "" {
			return "*" + inner
		}
	case *ast.Ident:
		return e.Name
	case *ast.IndexExpr:
		return formatRecvType(e.X)
	case *ast.IndexListExpr:
		return formatRecvType(e.X)
	}
	return ""
}

func hashLineRange(rel string, src []byte, start, end int) (string, error) {
	type tokItem struct {
		tok token.Token
		lit string
	}
	var scanErr error
	var s scanner.Scanner
	fset := token.NewFileSet()
	f := fset.AddFile(rel, fset.Base(), len(src))
	s.Init(f, src, func(pos token.Position, msg string) {
		if scanErr == nil {
			scanErr = fmt.Errorf("scan %s:%d: %s", rel, pos.Line, msg)
		}
	}, 0)
	var toks []tokItem
	for {
		pos, tok, lit := s.Scan()
		if tok == token.EOF {
			break
		}
		if tok == token.ILLEGAL {
			return "", fmt.Errorf("illegal token in %s:%d", rel, fset.Position(pos).Line)
		}
		line := fset.Position(pos).Line
		if line < start {
			continue
		}
		if line > end {
			break
		}
		toks = append(toks, tokItem{tok: tok, lit: lit})
	}
	if scanErr != nil {
		return "", scanErr
	}
	for len(toks) > 0 && toks[len(toks)-1].tok == token.SEMICOLON && toks[len(toks)-1].lit == "\n" {
		toks = toks[:len(toks)-1]
	}
	if len(toks) == 0 {
		return "", fmt.Errorf("no Go tokens in %s:%d-%d", rel, start, end)
	}
	h := sha256.New()
	for _, t := range toks {
		fmt.Fprintf(h, "%s:%d:%s\n", t.tok.String(), len(t.lit), t.lit)
	}
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:8]), nil
}
