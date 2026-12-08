package endpoints

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/bhanuharya/secure-development-tools/internal/finding"
	"gopkg.in/yaml.v3"
)

// RuleUndocumentedRoute is emitted when a repository commits an OpenAPI or
// Swagger specification and an implemented route is missing from it (OWASP API9).
const RuleUndocumentedRoute = "scp.endpoints.undocumented-route"

const maxOpenAPISpecBytes = 4 * 1024 * 1024

type openAPIDoc struct {
	OpenAPI  string `yaml:"openapi"`
	Swagger  string `yaml:"swagger"`
	BasePath string `yaml:"basePath"`
	Servers  []struct {
		URL string `yaml:"url"`
	} `yaml:"servers"`
	Paths map[string]map[string]any `yaml:"paths"`
}

type parsedOpenAPISpec struct {
	relPath   string
	scope     string          // "." for repo root, or service directory prefix (e.g. "svc-orders")
	basePaths []string        // normalized non-empty base paths (e.g. "/api/v1")
	ops       map[string]bool // "METHOD /norm/path" -> true
	pathsAny  map[string]bool // "/norm/path" -> true (any documented method)
}

var (
	driftParamBraceRe = regexp.MustCompile(`\{[^/}]+\}`)
	driftParamColonRe = regexp.MustCompile(`/:([A-Za-z_][A-Za-z0-9_-]*)`)
	serverVarRe       = regexp.MustCompile(`\{[^/}]+\}`)

	// operationalOrDocsPathRe skips health probes, metrics, version/status
	// endpoints, and interactive API documentation routes that teams routinely
	// omit from OpenAPI specifications.
	operationalOrDocsPathRe = regexp.MustCompile(
		`(?i)^(?:/|/favicon\.ico|/actuator(?:/.*)?|/swagger(?:-ui)?(?:/.*)?|/openapi(?:\.(?:json|ya?ml))?(?:/.*)?|/v[23]/api-docs(?:/.*)?|/api-docs(?:/.*)?|/docs(?:/.*)?|/redoc(?:/.*)?)$` +
			`|(?i)/(?:health|healthz|live|livez|ready|readyz|ping|metrics|prometheus|status|version|info)$`,
	)

	validOpenAPIMethods = map[string]string{
		"get":     "GET",
		"post":    "POST",
		"put":     "PUT",
		"patch":   "PATCH",
		"delete":  "DELETE",
		"head":    "HEAD",
		"options": "OPTIONS",
		"trace":   "TRACE",
	}
)

func analyzeOpenAPIDrift(root string, inv *Inventory) []*finding.Finding {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil
	}
	if resolved, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = resolved
	}
	specs := discoverOpenAPISpecs(absRoot)
	if len(specs) == 0 {
		return nil
	}

	byService := map[string][]Route{}
	var services []string
	for _, rt := range inv.Routes {
		rt = effective(rt)
		if _, ok := byService[rt.Service]; !ok {
			services = append(services, rt.Service)
		}
		byService[rt.Service] = append(byService[rt.Service], rt)
	}
	sort.Strings(services)

	var out []*finding.Finding
	for _, svc := range services {
		routes := byService[svc]
		applicable := specsForService(specs, svc, routes)
		if len(applicable) == 0 {
			continue
		}
		// Soundness guard: a checked-in OpenAPI spec must overlap at least one
		// route path in this service before flagging drift, so third-party
		// partner client SDK specs (committed for codegen) never produce noise.
		var boundSpecs []parsedOpenAPISpec
		for _, sp := range applicable {
			if specHasPathOverlap(sp, routes) {
				boundSpecs = append(boundSpecs, sp)
			}
		}
		if len(boundSpecs) == 0 {
			continue
		}
		primarySpec := boundSpecs[0].relPath
		for _, rt := range routes {
			if shouldSkipDriftRoute(rt) {
				continue
			}
			if routeDocumentedInAny(rt, boundSpecs) {
				continue
			}
			out = append(out, undocumentedRouteFinding(rt, primarySpec))
		}
	}
	return out
}

func specHasPathOverlap(spec parsedOpenAPISpec, routes []Route) bool {
	for _, rt := range routes {
		if shouldSkipDriftRoute(rt) {
			continue
		}
		candidates := []string{rt.Path}
		if rt.ExternalPath != "" && rt.ExternalPath != rt.Path {
			candidates = append(candidates, rt.ExternalPath)
		}
		for _, rawPath := range candidates {
			norm := normalizeDriftPath(rawPath)
			if spec.pathsAny[norm] {
				return true
			}
			for _, bp := range spec.basePaths {
				if spec.pathsAny[joinBasePath(bp, norm)] {
					return true
				}
				if trimmed, ok := trimBasePath(norm, bp); ok && spec.pathsAny[trimmed] {
					return true
				}
			}
		}
	}
	return false
}

func shouldSkipDriftRoute(rt Route) bool {
	if rt.Protection == ProtDenied {
		return true
	}
	if rt.Method == "OPTIONS" || rt.Method == "HEAD" {
		return true
	}
	if strings.Contains(rt.Path, "*") {
		return true
	}
	if operationalOrDocsPathRe.MatchString(rt.Path) {
		return true
	}
	if rt.ExternalPath != "" && operationalOrDocsPathRe.MatchString(rt.ExternalPath) {
		return true
	}
	return false
}

func routeDocumentedInAny(rt Route, specs []parsedOpenAPISpec) bool {
	candidates := []string{rt.Path}
	if rt.ExternalPath != "" && rt.ExternalPath != rt.Path {
		candidates = append(candidates, rt.ExternalPath)
	}
	for _, spec := range specs {
		for _, rawPath := range candidates {
			norm := normalizeDriftPath(rawPath)
			if spec.matches(rt.Method, norm) {
				return true
			}
			for _, bp := range spec.basePaths {
				if prefixed := joinBasePath(bp, norm); spec.matches(rt.Method, prefixed) {
					return true
				}
				if trimmed, ok := trimBasePath(norm, bp); ok && spec.matches(rt.Method, trimmed) {
					return true
				}
			}
		}
	}
	return false
}

func (s parsedOpenAPISpec) matches(method, normPath string) bool {
	if method == "ANY" {
		return s.pathsAny[normPath]
	}
	return s.ops[method+" "+normPath]
}

func specsForService(specs []parsedOpenAPISpec, svc string, routes []Route) []parsedOpenAPISpec {
	var local, rootSpecs []parsedOpenAPISpec
	svcNorm := filepath.ToSlash(filepath.Clean(strings.TrimSpace(svc)))
	for _, sp := range specs {
		if sp.scope == "." {
			rootSpecs = append(rootSpecs, sp)
			continue
		}
		if svcNorm != "" && svcNorm != "." && (svcNorm == sp.scope || strings.HasPrefix(svcNorm, sp.scope+"/")) {
			local = append(local, sp)
			continue
		}
		// Match if any route in this service lives under the spec's scope directory.
		for _, rt := range routes {
			if rt.File == sp.scope || strings.HasPrefix(rt.File, sp.scope+"/") {
				local = append(local, sp)
				break
			}
		}
	}
	if len(local) > 0 {
		return local
	}
	return rootSpecs
}

func discoverOpenAPISpecs(absRoot string) []parsedOpenAPISpec {
	var specs []parsedOpenAPISpec
	_ = filepath.WalkDir(absRoot, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if isSkippedOpenAPIDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		rel, rerr := filepath.Rel(absRoot, p)
		if rerr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if !isCandidateOpenAPIFilename(relSlash) {
			return nil
		}
		if info, ierr := d.Info(); ierr == nil && info.Size() > maxOpenAPISpecBytes {
			return nil
		}
		raw, ok := readConfinedFile(absRoot, relSlash)
		if !ok {
			return nil
		}
		spec, ok := parseOpenAPISpec(relSlash, raw)
		if !ok {
			return nil
		}
		specs = append(specs, spec)
		return nil
	})
	sort.Slice(specs, func(i, j int) bool {
		return specs[i].relPath < specs[j].relPath
	})
	return specs
}

func isSkippedOpenAPIDir(name string) bool {
	switch strings.ToLower(name) {
	case ".git", ".secure-dev", "node_modules", "vendor", "target", "dist", "build",
		"out", "reports", "test", "tests", "__tests__", "testdata", "fixtures",
		"examples", "example", "samples", ".venv", "venv", "bin", "obj",
		".idea", ".gradle", ".mvn":
		return true
	}
	return false
}

func isCandidateOpenAPIFilename(relSlash string) bool {
	base := strings.ToLower(filepath.Base(relSlash))
	// Never treat sdt's own exported inventory as a hand-authored API spec.
	if base == "endpoints-openapi.json" {
		return false
	}
	ext := filepath.Ext(base)
	if ext != ".yaml" && ext != ".yml" && ext != ".json" {
		return false
	}
	stem := strings.TrimSuffix(base, ext)
	switch stem {
	case "openapi", "swagger", "openapi-spec", "api-spec":
		return true
	}
	if strings.Contains(stem, "openapi") || strings.Contains(stem, "swagger") {
		return true
	}
	if stem == "api" {
		dir := strings.ToLower(filepath.Base(filepath.Dir(filepath.FromSlash(relSlash))))
		switch dir {
		case "api", "docs", "doc", "spec", "specs", "openapi", "swagger":
			return true
		}
	}
	return false
}

func parseOpenAPISpec(relSlash string, raw []byte) (parsedOpenAPISpec, bool) {
	var doc openAPIDoc
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return parsedOpenAPISpec{}, false
	}
	isOAS3 := strings.HasPrefix(strings.TrimSpace(doc.OpenAPI), "3.") || strings.HasPrefix(strings.TrimSpace(doc.OpenAPI), "2.")
	isSwagger2 := strings.HasPrefix(strings.TrimSpace(doc.Swagger), "2.")
	if (!isOAS3 && !isSwagger2) || len(doc.Paths) == 0 {
		return parsedOpenAPISpec{}, false
	}

	baseSet := map[string]bool{}
	var basePaths []string
	addBase := func(rawBP string) {
		bp := extractServerBasePath(rawBP)
		if bp == "" || bp == "/" || baseSet[bp] {
			return
		}
		baseSet[bp] = true
		basePaths = append(basePaths, bp)
	}
	if doc.BasePath != "" {
		addBase(doc.BasePath)
	}
	for _, srv := range doc.Servers {
		addBase(srv.URL)
	}
	sort.Strings(basePaths)

	ops := map[string]bool{}
	pathsAny := map[string]bool{}
	for rawPath, pathItem := range doc.Paths {
		if !strings.HasPrefix(strings.TrimSpace(rawPath), "/") {
			continue
		}
		norm := normalizeDriftPath(rawPath)
		for key := range pathItem {
			method, ok := validOpenAPIMethods[strings.ToLower(strings.TrimSpace(key))]
			if !ok {
				continue
			}
			ops[method+" "+norm] = true
			pathsAny[norm] = true
			for _, bp := range basePaths {
				full := joinBasePath(bp, norm)
				ops[method+" "+full] = true
				pathsAny[full] = true
			}
		}
	}
	if len(ops) == 0 {
		return parsedOpenAPISpec{}, false
	}

	return parsedOpenAPISpec{
		relPath:   relSlash,
		scope:     specScopeDir(relSlash),
		basePaths: basePaths,
		ops:       ops,
		pathsAny:  pathsAny,
	}, true
}

func extractServerBasePath(rawURL string) string {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return ""
	}
	// Replace OpenAPI server URL template variables (`https://{env}.example.com/api/v1`)
	// with a valid host placeholder so url.Parse cleanly isolates the path.
	sanitized := serverVarRe.ReplaceAllString(u, "placeholder")
	if strings.HasPrefix(sanitized, "/") {
		return normalizeDriftPath(sanitized)
	}
	parsed, err := url.Parse(sanitized)
	if err != nil {
		return ""
	}
	if parsed.Path == "" || parsed.Path == "/" {
		return ""
	}
	return normalizeDriftPath(parsed.Path)
}

func specScopeDir(relSlash string) string {
	dir := filepath.ToSlash(filepath.Dir(filepath.FromSlash(relSlash)))
	if dir == "" || dir == "." {
		return "."
	}
	// Strip conventional spec/doc/resource subdirectories to find the owning service dir.
	for _, suffix := range []string{
		"/src/main/resources/static",
		"/src/main/resources/public",
		"/src/main/resources",
		"src/main/resources/static",
		"src/main/resources/public",
		"src/main/resources",
	} {
		if dir == suffix {
			return "."
		}
		if strings.HasSuffix(dir, suffix) {
			dir = strings.TrimSuffix(dir, suffix)
			dir = strings.TrimRight(dir, "/")
			if dir == "" {
				return "."
			}
			break
		}
	}
	for {
		base := strings.ToLower(filepath.Base(dir))
		switch base {
		case "docs", "doc", "api", "apis", "spec", "specs", "openapi", "swagger", "static", "public", "resources":
			parent := filepath.ToSlash(filepath.Dir(filepath.FromSlash(dir)))
			if parent == dir || parent == "" || parent == "." {
				return "."
			}
			dir = parent
			continue
		}
		break
	}
	return dir
}

func normalizeDriftPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	if q := strings.IndexByte(p, '?'); q >= 0 {
		p = p[:q]
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = driftParamBraceRe.ReplaceAllString(p, "{}")
	p = driftParamColonRe.ReplaceAllString(p, "/{}")
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	return p
}

func joinBasePath(basePath, routePath string) string {
	bp := strings.TrimRight(basePath, "/")
	if bp == "" || bp == "/" {
		return routePath
	}
	if routePath == "/" {
		return bp
	}
	if strings.HasPrefix(routePath, bp+"/") || routePath == bp {
		return routePath
	}
	return bp + routePath
}

func trimBasePath(routePath, basePath string) (string, bool) {
	bp := strings.TrimRight(basePath, "/")
	if bp == "" || bp == "/" {
		return "", false
	}
	if routePath == bp {
		return "/", true
	}
	if strings.HasPrefix(routePath, bp+"/") {
		return strings.TrimPrefix(routePath, bp), true
	}
	return "", false
}

func undocumentedRouteFinding(rt Route, specFile string) *finding.Finding {
	msg := fmt.Sprintf("%s %s is implemented in code but missing from OpenAPI specification %s. Undocumented (shadow) endpoints bypass API gateway schema validation, rate limiting, and security review (OWASP API9). Add the operation to %s or remove the route if obsolete.",
		rt.Method, rt.shownPath(), specFile, specFile)
	f := newConventionFinding(rt, RuleUndocumentedRoute,
		"Implemented route is missing from the OpenAPI specification",
		fmt.Sprintf("Document this operation in %s (including its auth scheme and parameters), or remove the route if it is an unused or legacy endpoint.", specFile),
		[]string{"CWE-1059"}, "warning", msg)
	f.Confidence = "medium"
	f.Metadata["specFile"] = specFile
	return f
}
