package reachability

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// parseYarnLock builds a direct-root reachability graph from a Yarn v1 or
// Yarn Berry (v2+) yarn.lock file plus its sibling package.json.
func parseYarnLock(raw []byte, pkgJSON []byte) *npmGraph {
	directs := readPkgJSONDirectDeps(pkgJSON)
	if len(directs) == 0 {
		return nil
	}
	depsByPkg := map[string]map[string]bool{}
	var curPkgs []string
	inDeps := false
	depIndent := -1

	addEdge := func(from, to string) {
		if from == "" || to == "" {
			return
		}
		if depsByPkg[from] == nil {
			depsByPkg[from] = map[string]bool{}
		}
		depsByPkg[from][to] = true
	}

	for _, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if indent == 0 {
			inDeps = false
			depIndent = -1
			curPkgs = nil
			if trimmed == "__metadata:" || !strings.HasSuffix(trimmed, ":") {
				continue
			}
			header := strings.TrimSuffix(trimmed, ":")
			seen := map[string]bool{}
			for _, spec := range splitYarnHeaderSpecs(header) {
				if name := yarnSpecPkgName(spec); name != "" && !seen[name] {
					seen[name] = true
					curPkgs = append(curPkgs, name)
					if depsByPkg[name] == nil {
						depsByPkg[name] = map[string]bool{}
					}
				}
			}
			continue
		}
		if len(curPkgs) == 0 {
			continue
		}
		if inDeps && indent > depIndent {
			depName := parseLockDepName(trimmed)
			for _, pkg := range curPkgs {
				addEdge(pkg, depName)
			}
			continue
		}
		inDeps = false
		depIndent = -1
		switch trimmed {
		case "dependencies:", "optionalDependencies:", "peerDependencies:":
			inDeps = true
			depIndent = indent
		}
	}
	if len(depsByPkg) == 0 {
		return nil
	}
	return buildGraphFromEdges(directs, depsByPkg)
}

func splitYarnHeaderSpecs(header string) []string {
	var out []string
	inQuote := false
	start := 0
	for i := 0; i < len(header); i++ {
		switch header[i] {
		case '"', '\'':
			inQuote = !inQuote
		case ',':
			if !inQuote {
				out = append(out, strings.TrimSpace(header[start:i]))
				start = i + 1
			}
		}
	}
	if tail := strings.TrimSpace(header[start:]); tail != "" {
		out = append(out, tail)
	}
	return out
}

// yarnSpecPkgName extracts the package name from Yarn header specs such as
// `"lodash@^4.17.21"`, `"@babel/core@npm:^7.24.0"`, or `semver@^7.5.0`.
func yarnSpecPkgName(spec string) string {
	s := strings.Trim(strings.TrimSpace(spec), `"'`)
	if s == "" {
		return ""
	}
	searchFrom := 0
	if strings.HasPrefix(s, "@") {
		slash := strings.IndexByte(s, '/')
		if slash < 0 {
			return ""
		}
		searchFrom = slash + 1
	}
	at := strings.IndexByte(s[searchFrom:], '@')
	if at < 0 {
		return s
	}
	return s[:searchFrom+at]
}

// parseLockDepName extracts the dependency name from a Yarn v1 (`lodash "^4.17.21"`),
// Yarn Berry (`"@babel/core": "npm:^7.24.0"`), or pnpm (`lodash: 4.17.21`) line.
func parseLockDepName(trimmed string) string {
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return ""
	}
	if strings.HasPrefix(trimmed, `"`) || strings.HasPrefix(trimmed, `'`) {
		q := trimmed[0]
		if end := strings.IndexByte(trimmed[1:], q); end > 0 {
			return trimmed[1 : 1+end]
		}
	}
	if colon := strings.IndexByte(trimmed, ':'); colon > 0 {
		return strings.Trim(strings.TrimSpace(trimmed[:colon]), `"'`)
	}
	fields := strings.Fields(trimmed)
	if len(fields) >= 2 {
		return strings.Trim(fields[0], `"'`)
	}
	return ""
}

// parsePnpmLock builds a direct-root reachability graph from pnpm-lock.yaml
// (v6 and v9 formats), falling back to sibling package.json for direct roots.
func parsePnpmLock(raw []byte, pkgJSON []byte) *npmGraph {
	directs := map[string]bool{}
	for d := range readPkgJSONDirectDeps(pkgJSON) {
		directs[d] = true
	}
	depsByPkg := map[string]map[string]bool{}

	section := ""
	inImporterDeps := false
	importerDepsIndent := -1
	curPkg := ""
	inPkgDeps := false
	pkgDepsIndent := -1

	addEdge := func(from, to string) {
		if from == "" || to == "" {
			return
		}
		if depsByPkg[from] == nil {
			depsByPkg[from] = map[string]bool{}
		}
		depsByPkg[from][to] = true
	}

	for _, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimRight(rawLine, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if indent == 0 {
			inImporterDeps = false
			inPkgDeps = false
			curPkg = ""
			switch {
			case trimmed == "importers:":
				section = "importers"
			case trimmed == "packages:" || trimmed == "snapshots:":
				section = "packages"
			case trimmed == "dependencies:" || trimmed == "devDependencies:" || trimmed == "optionalDependencies:":
				section = "root_deps"
			default:
				section = ""
			}
			continue
		}
		switch section {
		case "root_deps":
			if indent == 2 {
				if name := parseLockDepName(trimmed); name != "" {
					directs[name] = true
				}
			}
		case "importers":
			if inImporterDeps && indent > importerDepsIndent {
				if indent == importerDepsIndent+2 {
					if name := parseLockDepName(trimmed); name != "" {
						directs[name] = true
					}
				}
				continue
			}
			inImporterDeps = false
			switch trimmed {
			case "dependencies:", "devDependencies:", "optionalDependencies:", "peerDependencies:":
				inImporterDeps = true
				importerDepsIndent = indent
			}
		case "packages":
			if indent == 2 && strings.HasSuffix(trimmed, ":") {
				curPkg = pnpmKeyPkgName(strings.TrimSuffix(trimmed, ":"))
				inPkgDeps = false
				pkgDepsIndent = -1
				if curPkg != "" && depsByPkg[curPkg] == nil {
					depsByPkg[curPkg] = map[string]bool{}
				}
				continue
			}
			if curPkg == "" {
				continue
			}
			if inPkgDeps && indent > pkgDepsIndent {
				if indent == pkgDepsIndent+2 {
					addEdge(curPkg, parseLockDepName(trimmed))
				}
				continue
			}
			inPkgDeps = false
			pkgDepsIndent = -1
			switch trimmed {
			case "dependencies:", "optionalDependencies:", "peerDependencies:":
				inPkgDeps = true
				pkgDepsIndent = indent
			}
		}
	}
	if len(directs) == 0 || len(depsByPkg) == 0 {
		return nil
	}
	return buildGraphFromEdges(directs, depsByPkg)
}

// pnpmKeyPkgName parses package keys in pnpm-lock.yaml:
// `/lodash@4.17.21`, `/@babel/core@7.24.0`, `lodash@4.17.21(foo@1.0.0)`,
// or v5 `/lodash/4.17.21`.
func pnpmKeyPkgName(rawKey string) string {
	k := strings.Trim(strings.TrimSpace(rawKey), `"'`)
	k = strings.TrimPrefix(k, "/")
	if k == "" {
		return ""
	}
	// Strip peer dependency suffix `(...)`.
	if paren := strings.IndexByte(k, '('); paren > 0 {
		k = k[:paren]
	}
	searchFrom := 0
	if strings.HasPrefix(k, "@") {
		slash := strings.IndexByte(k, '/')
		if slash < 0 {
			return ""
		}
		searchFrom = slash + 1
	}
	if at := strings.IndexByte(k[searchFrom:], '@'); at > 0 {
		return k[:searchFrom+at]
	}
	if slash := strings.IndexByte(k[searchFrom:], '/'); slash > 0 {
		return k[:searchFrom+slash]
	}
	return k
}

func readPkgJSONDirectDeps(raw []byte) map[string]bool {
	if len(raw) == 0 {
		return nil
	}
	var manifest struct {
		Dependencies         map[string]string `json:"dependencies"`
		DevDependencies      map[string]string `json:"devDependencies"`
		OptionalDependencies map[string]string `json:"optionalDependencies"`
		PeerDependencies     map[string]string `json:"peerDependencies"`
	}
	if json.Unmarshal(raw, &manifest) != nil {
		return nil
	}
	out := map[string]bool{}
	for _, m := range []map[string]string{manifest.Dependencies, manifest.DevDependencies, manifest.OptionalDependencies, manifest.PeerDependencies} {
		for name := range m {
			out[name] = true
		}
	}
	return out
}

func buildGraphFromEdges(directs map[string]bool, depsByPkg map[string]map[string]bool) *npmGraph {
	reach := map[string]map[string]bool{}
	for direct := range directs {
		if _, exists := depsByPkg[direct]; !exists {
			continue
		}
		seen := map[string]bool{direct: true}
		for queue := []string{direct}; len(queue) > 0; queue = queue[1:] {
			cur := queue[0]
			if reach[cur] == nil {
				reach[cur] = map[string]bool{}
			}
			reach[cur][direct] = true
			for dep := range depsByPkg[cur] {
				if !seen[dep] {
					seen[dep] = true
					queue = append(queue, dep)
				}
			}
		}
	}
	g := &npmGraph{roots: map[string][]string{}, bins: map[string][]string{}}
	for pkg, roots := range reach {
		for r := range roots {
			g.roots[pkg] = append(g.roots[pkg], r)
		}
		sort.Strings(g.roots[pkg])
	}
	return g
}

// --- Poetry lockfile graph (Python) ---

type pyGraph struct {
	roots map[string][]string // normalized PyPI dist -> sorted normalized direct deps pulling it in
}

func pyNormDist(name string) string {
	return pyNameSeparators.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "-")
}

var (
	tomlKVRe     = regexp.MustCompile(`^\s*([A-Za-z0-9_.-]+|"[^"]+"|'[^']+')\s*=\s*(.+)$`)
	pep508DistRe = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9_.-]*)`)
	quotedItemRe = regexp.MustCompile(`["']([^"']+)["']`)
)

func (inv *inventory) poetryGraph(target string) *pyGraph {
	if inv.poetryLocks == nil {
		inv.poetryLocks = map[string]*pyGraph{}
	}
	dir := filepath.Join(inv.root, filepath.Dir(filepath.FromSlash(target)))
	if g, ok := inv.poetryLocks[dir]; ok {
		return g
	}
	inv.poetryLocks[dir] = nil
	lockPath := filepath.Join(dir, "poetry.lock")
	lockRaw, err := os.ReadFile(lockPath)
	if err != nil {
		return nil
	}
	pyprojRaw, err := os.ReadFile(filepath.Join(dir, "pyproject.toml"))
	if err != nil {
		return nil
	}
	g := parsePoetryLock(lockRaw, pyprojRaw)
	inv.poetryLocks[dir] = g
	return g
}

func parsePoetryLock(lockRaw []byte, pyprojectRaw []byte) *pyGraph {
	directs := parsePyprojectDirectDeps(pyprojectRaw)
	if len(directs) == 0 {
		return nil
	}
	depsByPkg := map[string]map[string]bool{}
	curPkg := ""
	inDeps := false
	for _, rawLine := range strings.Split(string(lockRaw), "\n") {
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line == "[[package]]" {
			curPkg = ""
			inDeps = false
			continue
		}
		if strings.HasPrefix(line, "[") {
			inDeps = line == "[package.dependencies]"
			continue
		}
		m := tomlKVRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		key := strings.Trim(m[1], `"'`)
		val := strings.TrimSpace(m[2])
		if !inDeps && curPkg == "" && key == "name" {
			curPkg = pyNormDist(strings.Trim(val, `"'`))
			if curPkg != "" && depsByPkg[curPkg] == nil {
				depsByPkg[curPkg] = map[string]bool{}
			}
			continue
		}
		if inDeps && curPkg != "" {
			dep := pyNormDist(key)
			if dep != "" && dep != "python" {
				depsByPkg[curPkg][dep] = true
			}
		}
	}
	if len(depsByPkg) == 0 {
		return nil
	}
	reach := map[string]map[string]bool{}
	for direct := range directs {
		if _, ok := depsByPkg[direct]; !ok {
			continue
		}
		seen := map[string]bool{direct: true}
		for queue := []string{direct}; len(queue) > 0; queue = queue[1:] {
			cur := queue[0]
			if reach[cur] == nil {
				reach[cur] = map[string]bool{}
			}
			reach[cur][direct] = true
			for dep := range depsByPkg[cur] {
				if !seen[dep] {
					seen[dep] = true
					queue = append(queue, dep)
				}
			}
		}
	}
	g := &pyGraph{roots: map[string][]string{}}
	for pkg, roots := range reach {
		for r := range roots {
			g.roots[pkg] = append(g.roots[pkg], r)
		}
		sort.Strings(g.roots[pkg])
	}
	return g
}

func parsePyprojectDirectDeps(raw []byte) map[string]bool {
	out := map[string]bool{}
	section := ""
	inProjDepsArray := false
	for _, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			inProjDepsArray = false
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		if section == "project" || strings.HasPrefix(section, "project.optional-dependencies") {
			if !inProjDepsArray && strings.HasPrefix(line, "dependencies") && strings.Contains(line, "[") {
				inProjDepsArray = true
			}
			if inProjDepsArray || strings.HasPrefix(section, "project.optional-dependencies") {
				for _, m := range quotedItemRe.FindAllStringSubmatch(line, -1) {
					if dm := pep508DistRe.FindStringSubmatch(strings.TrimSpace(m[1])); dm != nil {
						if d := pyNormDist(dm[1]); d != "" && d != "python" {
							out[d] = true
						}
					}
				}
				if strings.Contains(line, "]") {
					inProjDepsArray = false
				}
			}
			continue
		}
		if section == "tool.poetry.dependencies" ||
			section == "tool.poetry.dev-dependencies" ||
			(strings.HasPrefix(section, "tool.poetry.group.") && strings.HasSuffix(section, ".dependencies")) {
			if m := tomlKVRe.FindStringSubmatch(line); m != nil {
				d := pyNormDist(strings.Trim(m[1], `"'`))
				if d != "" && d != "python" {
					out[d] = true
				}
			}
		}
	}
	return out
}
