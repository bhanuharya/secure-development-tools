package endpoints

import (
	"bytes"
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
	relPath     string
	scope       string          // "." for repo root, or service directory prefix (e.g. "svc-orders")
	basePaths   []string        // normalized non-empty base paths and gateway suffixes (e.g. "/api/v1")
	ops         map[string]bool // "METHOD /norm/path" -> true
	pathsAny    map[string]bool // "/norm/path" -> true (any documented method)
	strippedOps map[string]bool // "METHOD /stripped/path" -> true (after stripping standard /api/vN from spec paths)
	strippedAny map[string]bool // "/stripped/path" -> true
}

var (
	driftParamBraceRe = regexp.MustCompile(`\{[^/}]+\}`)
	driftParamColonRe = regexp.MustCompile(`/:([A-Za-z_][A-Za-z0-9_-]*)`)
	serverPortVarRe   = regexp.MustCompile(`:\{[^/}]+\}`)
	serverVarRe       = regexp.MustCompile(`\{[^/}]+\}`)
	apiVersionSegRe   = regexp.MustCompile(`(?i)^v\d+(?:\.\d+)?$`)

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

	nonSpecBasenames = map[string]bool{
		"endpoints-openapi.json": true,
		"package.json":           true,
		"package-lock.json":      true,
		"npm-shrinkwrap.json":    true,
		"pnpm-lock.yaml":         true,
		"composer.json":          true,
		"composer.lock":          true,
		"tsconfig.json":          true,
		"jsconfig.json":          true,
		"renovate.json":          true,
		".eslintrc.json":         true,
		".prettierrc.json":       true,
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
		applicable := specsForService(specs, svc, services, routes)
		if len(applicable) == 0 {
			continue
		}

		var checkable []Route
		for _, rt := range routes {
			if !shouldSkipDriftRoute(rt) {
				checkable = append(checkable, rt)
			}
		}
		if len(checkable) == 0 {
			continue
		}
		commonPrefix := commonRoutePrefix(checkable)

		// Soundness guard: a checked-in OpenAPI spec must overlap at least one
		// route path in this service before flagging drift, so third-party
		// partner client SDK specs (committed for codegen) never produce noise.
		var boundSpecs []parsedOpenAPISpec
		for _, sp := range applicable {
			if specHasPathOverlap(sp, checkable, commonPrefix) {
				boundSpecs = append(boundSpecs, sp)
			}
		}
		if len(boundSpecs) == 0 {
			continue
		}

		var undocumented []Route
		documented := 0
		for _, rt := range checkable {
			if routeDocumentedInAny(rt, boundSpecs, commonPrefix) {
				documented++
			} else {
				undocumented = append(undocumented, rt)
			}
		}
		if len(undocumented) == 0 {
			continue
		}

		// When specs document less than half of the service's checkable routes,
		// emit one summary finding per service instead of per-route noise.
		if documented*2 < len(checkable) {
			out = append(out, sparseSpecSummaryFinding(svc, boundSpecs, documented, len(checkable), undocumented))
			continue
		}

		primarySpec := boundSpecs[0].relPath
		for _, rt := range undocumented {
			out = append(out, undocumentedRouteFinding(rt, primarySpec))
		}
	}
	return out
}

func isStandardAPIPrefixSegment(seg string) bool {
	lower := strings.ToLower(seg)
	return lower == "api" || lower == "rest" || apiVersionSegRe.MatchString(lower)
}

func pathHasVersionSegment(normPath string) bool {
	for _, seg := range strings.Split(strings.Trim(normPath, "/"), "/") {
		if apiVersionSegRe.MatchString(seg) {
			return true
		}
	}
	return false
}

func pathHasLiteralSegment(normPath string) bool {
	for _, seg := range strings.Split(strings.Trim(normPath, "/"), "/") {
		if seg != "" && seg != "{}" {
			return true
		}
	}
	return false
}

// stripStandardAPIPrefixes returns progressive paths obtained by stripping
// leading API/version segments (e.g. /api/v1/items/list -> /v1/items/list,
// /items/list) while always keeping at least one non-empty path segment.
func stripStandardAPIPrefixes(normPath string) []string {
	segs := strings.Split(strings.Trim(normPath, "/"), "/")
	var out []string
	for i := 0; i < len(segs)-1; i++ {
		if !isStandardAPIPrefixSegment(segs[i]) {
			break
		}
		cand := "/" + strings.Join(segs[i+1:], "/")
		if pathHasLiteralSegment(cand) {
			out = append(out, cand)
		}
	}
	return out
}

// commonRoutePrefix returns the longest common leading literal path prefix
// shared by at least two checkable routes (e.g. "/svc/api/v1") when all routes
// sit under one servlet/gateway context prefix.
func commonRoutePrefix(routes []Route) string {
	if len(routes) < 2 {
		return ""
	}
	firstSegs := strings.Split(strings.Trim(normalizeDriftPath(routes[0].Path), "/"), "/")
	if len(firstSegs) < 2 {
		return ""
	}
	commonLen := len(firstSegs) - 1 // leave at least one trailing segment
	for _, rt := range routes[1:] {
		segs := strings.Split(strings.Trim(normalizeDriftPath(rt.Path), "/"), "/")
		limit := commonLen
		if len(segs)-1 < limit {
			limit = len(segs) - 1
		}
		j := 0
		for j < limit && segs[j] == firstSegs[j] && segs[j] != "" && segs[j] != "{}" {
			j++
		}
		commonLen = j
		if commonLen == 0 {
			return ""
		}
	}
	if commonLen == 0 {
		return ""
	}
	return "/" + strings.Join(firstSegs[:commonLen], "/")
}

func specHasPathOverlap(spec parsedOpenAPISpec, routes []Route, commonPrefix string) bool {
	for _, rt := range routes {
		if specMatchesRoutePath(spec, rt, commonPrefix) {
			return true
		}
	}
	return false
}

func specMatchesRoutePath(spec parsedOpenAPISpec, rt Route, commonPrefix string) bool {
	for _, norm := range routeCandidateNormPaths(rt) {
		if spec.pathsAny[norm] {
			return true
		}
		for _, bp := range spec.basePaths {
			if spec.pathsAny[joinBasePath(bp, norm)] {
				return true
			}
			if trimmed, ok := trimBasePath(norm, bp); ok && pathHasLiteralSegment(trimmed) && spec.pathsAny[trimmed] {
				return true
			}
		}
		// Match gateway-relative specs (e.g. /items/list under /v1/svc/core)
		// against app-prefixed code routes (e.g. /api/v1/items/list).
		for _, stripped := range strippedRouteVariants(norm, commonPrefix) {
			if spec.pathsAny[stripped] {
				return true
			}
		}
		if !pathHasVersionSegment(norm) && pathHasLiteralSegment(norm) && spec.strippedAny[norm] {
			return true
		}
	}
	return false
}

func strippedRouteVariants(norm, commonPrefix string) []string {
	var out []string
	seen := map[string]bool{norm: true}
	add := func(p string) {
		if p != "" && p != "/" && !seen[p] && pathHasLiteralSegment(p) {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, p := range stripStandardAPIPrefixes(norm) {
		add(p)
	}
	if commonPrefix != "" {
		if trimmed, ok := trimBasePath(norm, commonPrefix); ok {
			add(trimmed)
			for _, p := range stripStandardAPIPrefixes(trimmed) {
				add(p)
			}
		}
	}
	return out
}

func routeCandidateNormPaths(rt Route) []string {
	raws := []string{rt.Path}
	if rt.ExternalPath != "" && rt.ExternalPath != rt.Path {
		raws = append(raws, rt.ExternalPath)
	}
	out := make([]string, 0, len(raws))
	seen := map[string]bool{}
	for _, r := range raws {
		norm := normalizeDriftPath(r)
		if !seen[norm] {
			seen[norm] = true
			out = append(out, norm)
		}
	}
	return out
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

func routeDocumentedInAny(rt Route, specs []parsedOpenAPISpec, commonPrefix string) bool {
	norms := routeCandidateNormPaths(rt)
	for _, spec := range specs {
		for _, norm := range norms {
			if spec.matches(rt.Method, norm) {
				return true
			}
			for _, bp := range spec.basePaths {
				if prefixed := joinBasePath(bp, norm); spec.matches(rt.Method, prefixed) {
					return true
				}
				if trimmed, ok := trimBasePath(norm, bp); ok && pathHasLiteralSegment(trimmed) && spec.matches(rt.Method, trimmed) {
					return true
				}
			}
			// Match gateway-relative spec paths against app-prefixed code routes
			// (e.g. spec /items/list under /v1/svc/core vs code /api/v1/items/list).
			for _, stripped := range strippedRouteVariants(norm, commonPrefix) {
				if spec.matches(rt.Method, stripped) {
					return true
				}
			}
			// Reverse direction: unversioned code path matching a /api/vN spec path,
			// only when the code path carries no conflicting version segment.
			if !pathHasVersionSegment(norm) && pathHasLiteralSegment(norm) && spec.matchesStripped(rt.Method, norm) {
				return true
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

func (s parsedOpenAPISpec) matchesStripped(method, normPath string) bool {
	if method == "ANY" {
		return s.strippedAny[normPath]
	}
	return s.strippedOps[method+" "+normPath]
}

// specsForService returns every OpenAPI/Swagger spec applicable to svc,
// including specs in subfolders (e.g. openapi.json at root and
// app/api/openapi.yaml). In a monorepo, specs inside another service's
// directory are kept scoped to that service.
func specsForService(specs []parsedOpenAPISpec, svc string, allServices []string, routes []Route) []parsedOpenAPISpec {
	svcNorm := filepath.ToSlash(filepath.Clean(strings.TrimSpace(svc)))
	var out []parsedOpenAPISpec
	seen := map[string]bool{}
	add := func(sp parsedOpenAPISpec) {
		if !seen[sp.relPath] {
			seen[sp.relPath] = true
			out = append(out, sp)
		}
	}

	belongsToOtherService := func(relPath string) bool {
		for _, other := range allServices {
			otherNorm := filepath.ToSlash(filepath.Clean(strings.TrimSpace(other)))
			if otherNorm == "" || otherNorm == "." || otherNorm == svcNorm {
				continue
			}
			if relPath == otherNorm || strings.HasPrefix(relPath, otherNorm+"/") {
				return true
			}
		}
		return false
	}

	if svcNorm == "" || svcNorm == "." {
		for _, sp := range specs {
			if !belongsToOtherService(sp.relPath) {
				add(sp)
			}
		}
		return out
	}

	for _, sp := range specs {
		if sp.relPath == svcNorm || strings.HasPrefix(sp.relPath, svcNorm+"/") {
			add(sp)
			continue
		}
		if sp.scope == svcNorm || strings.HasPrefix(svcNorm, sp.scope+"/") {
			add(sp)
			continue
		}
		if sp.scope == "." && !belongsToOtherService(sp.relPath) {
			add(sp)
			continue
		}
		for _, rt := range routes {
			if sp.scope != "." && (rt.File == sp.scope || strings.HasPrefix(rt.File, sp.scope+"/")) {
				add(sp)
				break
			}
		}
	}
	return out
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
		if !ok || !looksLikeOpenAPISpec(raw) {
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
	case ".git", ".secure-dev", ".openapi-generator",
		"node_modules", "vendor", "target", "dist", "build",
		"out", "reports", "test", "tests", "__tests__", "testdata", "fixtures",
		"examples", "example", "samples", ".venv", "venv", "bin", "obj",
		".idea", ".gradle", ".mvn":
		return true
	}
	return false
}

func isCandidateOpenAPIFilename(relSlash string) bool {
	base := strings.ToLower(filepath.Base(relSlash))
	if nonSpecBasenames[base] || strings.HasPrefix(base, ".openapi-generator") {
		return false
	}
	ext := filepath.Ext(base)
	return ext == ".yaml" || ext == ".yml" || ext == ".json"
}

func looksLikeOpenAPISpec(raw []byte) bool {
	return bytes.Contains(raw, []byte("paths")) &&
		(bytes.Contains(raw, []byte("openapi")) || bytes.Contains(raw, []byte("swagger")))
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
	addBasePath := func(bp string) {
		if bp == "" || bp == "/" || baseSet[bp] {
			return
		}
		baseSet[bp] = true
		basePaths = append(basePaths, bp)
	}
	addBase := func(rawBP string) {
		bp := extractServerBasePath(rawBP)
		if bp == "" || bp == "/" {
			return
		}
		addBasePath(bp)
		// Also record trailing suffixes when a server URL includes a gateway
		// prefix ahead of the app's own base path (e.g. "/gateway/api/v1" -> "/api/v1").
		parts := strings.Split(strings.Trim(bp, "/"), "/")
		for i := 1; i < len(parts); i++ {
			addBasePath("/" + strings.Join(parts[i:], "/"))
		}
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
	strippedOps := map[string]bool{}
	strippedAny := map[string]bool{}
	for rawPath, pathItem := range doc.Paths {
		if !strings.HasPrefix(strings.TrimSpace(rawPath), "/") {
			continue
		}
		norm := normalizeDriftPath(rawPath)
		normStripped := stripStandardAPIPrefixes(norm)
		for key := range pathItem {
			method, ok := validOpenAPIMethods[strings.ToLower(strings.TrimSpace(key))]
			if !ok {
				continue
			}
			ops[method+" "+norm] = true
			pathsAny[norm] = true
			for _, sp := range normStripped {
				strippedOps[method+" "+sp] = true
				strippedAny[sp] = true
			}
			for _, bp := range basePaths {
				full := joinBasePath(bp, norm)
				ops[method+" "+full] = true
				pathsAny[full] = true
				if stripped, ok := trimBasePath(norm, bp); ok {
					ops[method+" "+stripped] = true
					pathsAny[stripped] = true
				}
			}
		}
	}
	if len(ops) == 0 {
		return parsedOpenAPISpec{}, false
	}

	return parsedOpenAPISpec{
		relPath:     relSlash,
		scope:       specScopeDir(relSlash),
		basePaths:   basePaths,
		ops:         ops,
		pathsAny:    pathsAny,
		strippedOps: strippedOps,
		strippedAny: strippedAny,
	}, true
}

func extractServerBasePath(rawURL string) string {
	u := strings.TrimSpace(rawURL)
	if u == "" {
		return ""
	}
	if strings.HasPrefix(u, "/") && !strings.HasPrefix(u, "//") {
		return normalizeDriftPath(u)
	}
	// Replace scheme/host/port template variables without altering path variables
	// so URLs like `{protocol}://{host}:{port}/api/v1` parse cleanly.
	if schemeIdx := strings.Index(u, "://"); schemeIdx >= 0 {
		rest := u[schemeIdx+3:]
		slashIdx := strings.IndexByte(rest, '/')
		if slashIdx < 0 {
			return ""
		}
		pathPart := rest[slashIdx:]
		if q := strings.IndexAny(pathPart, "?#"); q >= 0 {
			pathPart = pathPart[:q]
		}
		if pathPart == "" || pathPart == "/" {
			return ""
		}
		return normalizeDriftPath(pathPart)
	}
	sanitized := serverPortVarRe.ReplaceAllString(u, ":80")
	sanitized = serverVarRe.ReplaceAllString(sanitized, "placeholder")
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
		case "docs", "doc", "api", "apis", "spec", "specs", "openapi", "swagger", "static", "public", "resources", "generated":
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
	severity := "warning" // canonical medium for public or unknown routes
	if rt.Protection == ProtAuthenticated || rt.Protection == ProtRole {
		severity = "low"
	}
	msg := fmt.Sprintf("%s %s is implemented in code but missing from OpenAPI specification %s. Undocumented (shadow) endpoints bypass API gateway schema validation, rate limiting, and security review (OWASP API9). Add the operation to %s or remove the route if obsolete.",
		rt.Method, rt.shownPath(), specFile, specFile)
	f := newConventionFinding(rt, RuleUndocumentedRoute,
		"Implemented route is missing from the OpenAPI specification",
		fmt.Sprintf("Document this operation in %s (including its auth scheme and parameters), or remove the route if it is an unused or legacy endpoint.", specFile),
		[]string{"CWE-1059"}, severity, msg)
	f.Confidence = "medium"
	f.Metadata["specFile"] = specFile
	return f
}

func sparseSpecSummaryFinding(svc string, boundSpecs []parsedOpenAPISpec, documented, total int, undocumented []Route) *finding.Finding {
	primarySpec := boundSpecs[0].relPath
	specPaths := make([]string, 0, len(boundSpecs))
	for _, sp := range boundSpecs {
		specPaths = append(specPaths, sp.relPath)
	}

	severity := "low"
	for _, rt := range undocumented {
		if rt.Protection != ProtAuthenticated && rt.Protection != ProtRole {
			severity = "warning"
			break
		}
	}

	var msg string
	if svc != "" && svc != "." {
		msg = fmt.Sprintf("%d of %d routes are documented for service %s across %s (%d undocumented). OpenAPI coverage is below half of implemented routes; update the specification or remove obsolete routes so gateway validation and security review cover the full surface (OWASP API9).",
			documented, total, svc, strings.Join(specPaths, ", "), len(undocumented))
	} else {
		msg = fmt.Sprintf("%d of %d routes are documented across %s (%d undocumented). OpenAPI coverage is below half of implemented routes; update the specification or remove obsolete routes so gateway validation and security review cover the full surface (OWASP API9).",
			documented, total, strings.Join(specPaths, ", "), len(undocumented))
	}

	line := 1
	f := &finding.Finding{
		SchemaVersion: finding.SchemaVersion,
		Scanner:       finding.ScannerID{Adapter: "endpoints", Tool: "endpoints"},
		Category:      finding.CatSAST,
		Rule: finding.Rule{
			ID:   RuleUndocumentedRoute,
			Name: "OpenAPI specification covers less than half of implemented routes",
			Help: fmt.Sprintf("Bring %s up to date with all implemented routes (including auth schemes and parameters), or remove obsolete routes.", strings.Join(specPaths, ", ")),
			CWE:  []string{"CWE-1059"},
		},
		Severity:      finding.MapSeverity(severity),
		Confidence:    "medium",
		Message:       msg,
		Location:      &finding.Location{Path: primarySpec, StartLine: &line, EndLine: &line},
		BaselineState: finding.StateUnknown,
		Redaction:     finding.Redaction{Applied: true},
		Metadata: map[string]any{
			"endpoint":           svc,
			"service":            svc,
			"specFile":           primarySpec,
			"specFiles":          specPaths,
			"documentedRoutes":   documented,
			"totalRoutes":        total,
			"undocumentedRoutes": len(undocumented),
			"summary":            true,
		},
	}
	f.Fingerprint = finding.Fingerprint{
		Algorithm: finding.FingerprintVersion,
		Value:     finding.FingerprintValue(finding.CatSAST, "endpoints", RuleUndocumentedRoute, primarySpec, "sparse-spec:"+svc),
	}
	return f
}
