package endpoints

import (
	"fmt"
	"sort"
	"strings"
)

// collectUnsupported summarizes `unsupported_web` facts emitted by
// rules/endpoint-facts/unsupported.yaml into deterministic coverage-gap lines
// matching Rust's format ("<Framework> (<Lang>): <file>[ and N other files]").
func collectUnsupported(facts []Fact) []string {
	byLabel := map[string]map[string]bool{}
	for _, f := range facts {
		if f.Kind != "unsupported_web" || f.Label == "" || unsupportedExcluded(f.File) {
			continue
		}
		if byLabel[f.Label] == nil {
			byLabel[f.Label] = map[string]bool{}
		}
		byLabel[f.Label][f.File] = true
	}
	var out []string
	for label, files := range byLabel {
		list := make([]string, 0, len(files))
		for file := range files {
			list = append(list, file)
		}
		sort.Strings(list)
		where := list[0]
		switch len(list) {
		case 1:
		case 2:
			where += " and 1 other file"
		default:
			where += fmt.Sprintf(" and %d other files", len(list)-1)
		}
		out = append(out, fmt.Sprintf("%s: %s", label, where))
	}
	sort.Strings(out)
	return out
}

func unsupportedExcluded(file string) bool {
	for _, part := range strings.Split(file, "/") {
		switch part {
		case "examples", "example", "benches", "target", "test", "tests", "__tests__", "mocks", "fixtures", "testdata":
			return true
		}
	}
	return false
}

func mergeUnsupportedLines(lists ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, list := range lists {
		for _, line := range list {
			if line == "" || seen[line] {
				continue
			}
			seen[line] = true
			out = append(out, line)
		}
	}
	sort.Strings(out)
	return out
}
