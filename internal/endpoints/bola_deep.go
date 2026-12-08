package endpoints

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// nonObjectInputIDRe lists query/body identifier names that normally select
// shared catalog items, public reference data, pagination cursors, or request
// tracing metadata rather than a user-owned record.
var nonObjectInputIDRe = regexp.MustCompile(
	`(?i)^(?:` +
		`request|trace|correlation|span|app|application_client|oauth_client|device|installation|` +
		`product|item|sku|category|catalog|symbol|ticker|stock|market|exchange|instrument|asset|security|issuer|` +
		`country|currency|region|zone|locale|language|bank|branch|plan|package|tier|` +
		`role|permission|group|channel|provider|partner|merchant|vendor|campaign|promo|coupon|template|` +
		`event|topic|cursor|last|next|after|before|parent|chain|network|broker` +
		`)_?(?:id|uuid)$`,
)

// objectInputNameRe matches query/body parameter names that identify a specific
// record (e.g. orderId, order_id, accountUUID, clientCode, account_no, acntNo,
// cif, sid, id) without matching English words ending in "id" such as valid,
// paid, void, bid, or grid.
var objectInputNameRe = regexp.MustCompile(
	`^(?:[a-z][a-z0-9_]*_(?:id|uuid)|[A-Za-z][A-Za-z0-9]*(?:Id|ID|Uuid|UUID)|id|ID|uuid|UUID|` +
		`(?i:client_?code|acnt_?no|acnt_?number|account_?no|account_?number|cif|cif_?no|cif_?number|sid|sid_?no))$`,
)

// Query/body object-ID extractors across Express/NestJS, Go, Python, Java, and Rust.
var (
	// Express / JS / TS: req.query.orderId, req.body['order_id'], @Query('orderId'), @Body('orderId')
	jsReqPropIDRe     = regexp.MustCompile(`\b(?:req|request)\.(?:query|body)\.(?:([A-Za-z_][A-Za-z0-9_]*))`)
	jsReqBracketIDRe  = regexp.MustCompile(`\b(?:req|request)\.(?:query|body)\s*\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\]`)
	jsReqDestructIDRe = regexp.MustCompile(`\{([^}\n]{1,200})\}\s*=\s*(?:req|request)\.(?:query|body)\b`)
	nestParamDecoRe   = regexp.MustCompile(`@(?:Query|Body)\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]`)

	// Go: c.Query("order_id"), c.DefaultQuery(...), c.QueryParam(...), r.URL.Query().Get(...), FormValue(...)
	goQueryParamRe  = regexp.MustCompile(`\b(?:Query|DefaultQuery|GetQuery|QueryParam|FormValue|PostForm)\s*\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']`)
	goURLQueryGetRe = regexp.MustCompile(`URL\.Query\(\)\.Get\s*\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']`)
	goBindCallRe    = regexp.MustCompile(`\b(?:ShouldBind\w*|BindJSON|BindQuery|Bind\w*|BodyParser|Unmarshal|NewDecoder)\s*\(`)
	goStructFieldRe = regexp.MustCompile(`\b(?:req|body|payload|input|cmd|dto|params|query|q)\.([A-Z][A-Za-z0-9_]*)\b`)

	// Python: request.args.get("order_id"), request.json["order_id"], request.query_params.get(...), FastAPI param
	pyReqGetRe     = regexp.MustCompile(`\b(?:request|req)\.(?:args|form|json|query_params|values)\s*(?:\.\s*get\s*\(|\[)\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]`)
	pyGetJSONRe    = regexp.MustCompile(`get_json\s*\([^)]*\)\s*(?:\.\s*get\s*\(|\[)\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]`)
	pyDefHeaderRe  = regexp.MustCompile(`(?s)^[ \t]*(?:async\s+)?def\s+[A-Za-z_]\w*\s*\(([^)]*)\)`)
	pyTypedParamRe = regexp.MustCompile(`\b([A-Za-z][A-Za-z0-9_]*)\s*(?::|=)`)
	pyBodyAttrIDRe = regexp.MustCompile(`\b(?:body|payload|req|request_body|data|cmd|dto)\.([A-Za-z][A-Za-z0-9_]*)\b`)

	// Java: @RequestParam("orderId"), @RequestParam(name="orderId"), @RequestParam Long orderId, getParameter("orderId"), @RequestBody dto.getOrderId()
	javaReqParamQuotedRe = regexp.MustCompile(`@RequestParam\s*\(\s*(?:(?:value|name)\s*=\s*)?"([A-Za-z_][A-Za-z0-9_]*)"`)
	javaReqParamVarRe    = regexp.MustCompile(`@RequestParam(?:\s*\([^)]*\))?\s+(?:final\s+)?[A-Za-z0-9_<>?,.\[\]]+\s+([A-Za-z_][A-Za-z0-9_]*)`)
	javaGetParamRe       = regexp.MustCompile(`\bgetParameter\s*\(\s*"([A-Za-z_][A-Za-z0-9_]*)"\s*\)`)
	javaReqBodyMarkerRe  = regexp.MustCompile(`@RequestBody\b`)
	javaBodyGetterIDRe   = regexp.MustCompile(`\b[a-z][A-Za-z0-9_]*\.get([A-Z][A-Za-z0-9_]*)\s*\(\s*\)`)

	// Rust: web::Query<...>, web::Json<...>, web::Form<...> binding variable and its field accesses
	rustExtractorVarRe = regexp.MustCompile(`\b([a-z_][a-z0-9_]*)\s*:\s*(?:actix_web::)?web::(?:Query|Json|Form)\s*<`)
)

func isObjectInputParam(name string) bool {
	name = strings.TrimSpace(name)
	if name == "" || nonObjectParamRe.MatchString(name) || nonObjectInputIDRe.MatchString(name) {
		return false
	}
	return objectInputNameRe.MatchString(name)
}

// objectInputParams extracts high-precision object-identifying parameter names
// read from HTTP query strings, form fields, or JSON request bodies inside a
// handler body when the URL path itself has no `{id}` template parameter.
func objectInputParams(framework, body string) []string {
	if strings.TrimSpace(body) == "" {
		return nil
	}
	nonLog := stripLogCalls(body)
	var out []string
	seen := map[string]bool{}
	add := func(raw string) {
		name := strings.TrimSpace(raw)
		if !isObjectInputParam(name) || seen[name] {
			return
		}
		seen[name] = true
		out = append(out, name)
	}

	switch langForRoute(framework, "") {
	case "js":
		for _, m := range jsReqPropIDRe.FindAllStringSubmatch(nonLog, -1) {
			add(m[1])
		}
		for _, m := range jsReqBracketIDRe.FindAllStringSubmatch(nonLog, -1) {
			add(m[1])
		}
		for _, m := range jsReqDestructIDRe.FindAllStringSubmatch(nonLog, -1) {
			for _, part := range strings.Split(m[1], ",") {
				p := strings.TrimSpace(part)
				if colon := strings.IndexByte(p, ':'); colon >= 0 {
					p = strings.TrimSpace(p[:colon])
				}
				if eq := strings.IndexByte(p, '='); eq >= 0 {
					p = strings.TrimSpace(p[:eq])
				}
				add(p)
			}
		}
		for _, m := range nestParamDecoRe.FindAllStringSubmatch(nonLog, -1) {
			add(m[1])
		}
	case "go":
		for _, m := range goQueryParamRe.FindAllStringSubmatch(nonLog, -1) {
			add(m[1])
		}
		for _, m := range goURLQueryGetRe.FindAllStringSubmatch(nonLog, -1) {
			add(m[1])
		}
		if goBindCallRe.MatchString(nonLog) {
			for _, m := range goStructFieldRe.FindAllStringSubmatch(nonLog, -1) {
				add(lowerFirst(m[1]))
			}
		}
	case "python":
		for _, m := range pyReqGetRe.FindAllStringSubmatch(nonLog, -1) {
			add(m[1])
		}
		for _, m := range pyGetJSONRe.FindAllStringSubmatch(nonLog, -1) {
			add(m[1])
		}
		if hdr := pyDefHeaderRe.FindStringSubmatch(nonLog); len(hdr) > 1 {
			for _, m := range pyTypedParamRe.FindAllStringSubmatch(hdr[1], -1) {
				add(m[1])
			}
		}
		for _, m := range pyBodyAttrIDRe.FindAllStringSubmatch(nonLog, -1) {
			add(m[1])
		}
	case "java":
		for _, m := range javaReqParamQuotedRe.FindAllStringSubmatch(nonLog, -1) {
			add(m[1])
		}
		for _, m := range javaReqParamVarRe.FindAllStringSubmatch(nonLog, -1) {
			add(m[1])
		}
		for _, m := range javaGetParamRe.FindAllStringSubmatch(nonLog, -1) {
			add(m[1])
		}
		if javaReqBodyMarkerRe.MatchString(nonLog) {
			for _, m := range javaBodyGetterIDRe.FindAllStringSubmatch(nonLog, -1) {
				add(lowerFirst(m[1]))
			}
		}
	case "rust":
		vars := rustExtractorVarRe.FindAllStringSubmatch(nonLog, -1)
		for _, vm := range vars {
			v := vm[1]
			fieldRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(v) + `\.([A-Za-z_][A-Za-z0-9_]*)\b`)
			for _, fm := range fieldRe.FindAllStringSubmatch(nonLog, -1) {
				add(fm[1])
			}
		}
	}
	return out
}

var (
	jsBodyForwardMarkerRe   = regexp.MustCompile(`\b(?:req|request)\.(?:body|query)\b|@(?:Body|Query)\s*\(`)
	pyBodyForwardMarkerRe   = regexp.MustCompile(`\b(?:request|req)\.(?:json|form|args|query_params|values)\b|get_json\s*\(|\b(?:body|payload|dto|req|cmd|data)\s*:`)
	javaBodyForwardMarkerRe = regexp.MustCompile(`@(?:RequestBody|ModelAttribute|RequestParam)\b`)
	calleeDotFieldIDRe      = regexp.MustCompile(`\b(?:req|body|payload|input|cmd|dto|params|query|q|data|request)\.([A-Za-z_][A-Za-z0-9_]*)\b`)
)

// handlerHasBodyOrQueryInput reports whether a handler receives structured
// request body or query input that may be forwarded into a 1-hop service callee.
func handlerHasBodyOrQueryInput(framework, body string) bool {
	if strings.TrimSpace(body) == "" {
		return false
	}
	switch langForRoute(framework, "") {
	case "java":
		return javaBodyForwardMarkerRe.MatchString(body)
	case "go":
		return goBindCallRe.MatchString(body) || goQueryParamRe.MatchString(body) || goURLQueryGetRe.MatchString(body)
	case "js":
		return jsBodyForwardMarkerRe.MatchString(body)
	case "python":
		return pyBodyForwardMarkerRe.MatchString(body)
	case "rust":
		return rustExtractorVarRe.MatchString(body)
	}
	return false
}

// objectCalleeInputParams extracts object-identifying DTO/body fields read
// inside an unambiguous 1-hop service callee when the handler itself forwards
// a bound request body/DTO without unpacking fields in the controller.
func objectCalleeInputParams(framework, calleeBody string) []string {
	if strings.TrimSpace(calleeBody) == "" {
		return nil
	}
	nonLog := stripLogCalls(calleeBody)
	var out []string
	seen := map[string]bool{}
	add := func(raw string) {
		name := strings.TrimSpace(raw)
		if !isObjectInputParam(name) || seen[name] {
			return
		}
		seen[name] = true
		out = append(out, name)
	}
	switch langForRoute(framework, "") {
	case "java":
		for _, m := range javaBodyGetterIDRe.FindAllStringSubmatch(nonLog, -1) {
			add(lowerFirst(m[1]))
		}
	case "go":
		for _, m := range goStructFieldRe.FindAllStringSubmatch(nonLog, -1) {
			add(lowerFirst(m[1]))
		}
	default:
		for _, m := range calleeDotFieldIDRe.FindAllStringSubmatch(nonLog, -1) {
			add(m[1])
		}
	}
	return out
}

func lowerFirst(s string) string {
	if s == "" {
		return s
	}
	if s[0] >= 'A' && s[0] <= 'Z' {
		return strings.ToLower(s[:1]) + s[1:]
	}
	return s
}

// langForRoute normalizes framework/file into one of the five source languages
// handled by BOLA handler/callee extraction.
func langForRoute(framework, file string) string {
	switch {
	case strings.HasPrefix(framework, "spring"):
		return "java"
	case framework == "flask" || framework == "fastapi":
		return "python"
	case framework == "express" || framework == "nestjs":
		return "js"
	case framework == "actix":
		return "rust"
	case framework != "":
		return "go"
	}
	switch strings.ToLower(filepath.Ext(file)) {
	case ".java":
		return "java"
	case ".py":
		return "python"
	case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs":
		return "js"
	case ".rs":
		return "rust"
	default:
		return "go"
	}
}

// calleeIndex caches per-service source file listings, file contents,
// pre-indexed function/method declarations, entity definitions, and caller
// receiver hints during a single AnalyzeWithRoot / EvaluateInvariants run.
type calleeIndex struct {
	absRoot      string
	files        map[string][]byte            // relSlash -> bytes
	svcFiles     map[string][]string          // "svcRoot|lang" -> sorted relSlash files
	svcDecls     map[string]*serviceDeclIndex // "svcRoot|lang" -> pre-indexed declarations & entities
	svcRootCache map[string]string            // "svc|fileDir" -> resolved service root
	callerHints  map[string]*callerHintTable  // "lang|relSlash" -> cached receiver/import hints
	defCache     map[declSlotKey]*calleeDef   // lazy cached extracted callee definitions
	bodyEval     map[declSlotKey]calleeEval   // memoized principal/sink evaluation per callee
}

type declSlotKey struct {
	file   string
	offset int
}

type declSlot struct {
	file      string
	offset    int
	startLine int
	hints     []string
}

type entitySlot struct {
	file   string
	offset int
}

type calleeEval struct {
	hasPrincipal bool
	directSink   string
}

type serviceDeclIndex struct {
	declsByName    map[string][]declSlot
	fileDecls      map[string]map[string][]declSlot
	fileHints      map[string][]string
	entitiesByNorm map[string][]entitySlot
}

type callerHintTable struct {
	byRecv map[string][]string
	byFunc map[string][]string
}

func newCalleeIndex(absRoot string) *calleeIndex {
	return &calleeIndex{
		absRoot:      absRoot,
		files:        map[string][]byte{},
		svcFiles:     map[string][]string{},
		svcDecls:     map[string]*serviceDeclIndex{},
		svcRootCache: map[string]string{},
		callerHints:  map[string]*callerHintTable{},
		defCache:     map[declSlotKey]*calleeDef{},
		bodyEval:     map[declSlotKey]calleeEval{},
	}
}

func (idx *calleeIndex) readFile(relSlash string) ([]byte, bool) {
	if raw, ok := idx.files[relSlash]; ok {
		return raw, raw != nil
	}
	raw, ok := readConfinedFile(idx.absRoot, relSlash)
	if !ok {
		idx.files[relSlash] = nil
		return nil, false
	}
	idx.files[relSlash] = raw
	return raw, true
}

const (
	maxCalleeIndexFiles = 600
	maxCalleeFileBytes  = 512 * 1024
)

func (idx *calleeIndex) serviceRootFor(rt Route) string {
	svc := strings.TrimSpace(rt.Service)
	dir := filepath.ToSlash(filepath.Dir(filepath.FromSlash(rt.File)))
	cacheKey := svc + "|" + dir
	if cached, ok := idx.svcRootCache[cacheKey]; ok {
		return cached
	}
	res := "."
	if svc != "" && svc != "." {
		cand := filepath.ToSlash(filepath.Clean(svc))
		if !strings.HasPrefix(cand, "..") {
			if info, err := os.Stat(filepath.Join(idx.absRoot, filepath.FromSlash(cand))); err == nil && info.IsDir() {
				if rt.File == cand || strings.HasPrefix(rt.File, cand+"/") {
					res = cand
				}
			}
		}
	}
	if res == "." {
		// Walk upward from rt.File looking for a language project manifest.
		for cur := dir; cur != "" && cur != "."; cur = filepath.ToSlash(filepath.Dir(filepath.FromSlash(cur))) {
			found := false
			for _, marker := range []string{"pom.xml", "build.gradle", "build.gradle.kts", "go.mod", "package.json", "Cargo.toml", "pyproject.toml"} {
				if _, err := os.Stat(filepath.Join(idx.absRoot, filepath.FromSlash(cur), marker)); err == nil {
					res = cur
					found = true
					break
				}
			}
			if found {
				break
			}
		}
	}
	idx.svcRootCache[cacheKey] = res
	return res
}

func (idx *calleeIndex) filesForService(svcRoot, lang string) []string {
	key := svcRoot + "|" + lang
	if cached, ok := idx.svcFiles[key]; ok {
		return cached
	}
	searchAbs := idx.absRoot
	if svcRoot != "" && svcRoot != "." {
		searchAbs = filepath.Join(idx.absRoot, filepath.FromSlash(svcRoot))
	}
	var out []string
	_ = filepath.WalkDir(searchAbs, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if isSkippedCalleeDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if len(out) >= maxCalleeIndexFiles {
			return filepath.SkipAll
		}
		if !matchesCalleeLangFile(d.Name(), lang) {
			return nil
		}
		if info, ierr := d.Info(); ierr == nil && info.Size() > maxCalleeFileBytes {
			return nil
		}
		rel, rerr := filepath.Rel(idx.absRoot, p)
		if rerr != nil {
			return nil
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	sort.Strings(out)
	idx.svcFiles[key] = out
	return out
}

func isSkippedCalleeDir(name string) bool {
	switch strings.ToLower(name) {
	case ".git", "node_modules", "vendor", "target", "build", "dist", "out", "reports",
		"test", "tests", "__tests__", "testdata", "fixtures", "mocks", "mock",
		".venv", "venv", "__pycache__", ".gradle", ".mvn", ".idea":
		return true
	}
	return false
}

func matchesCalleeLangFile(name, lang string) bool {
	lower := strings.ToLower(name)
	switch lang {
	case "java":
		return strings.HasSuffix(lower, ".java") &&
			!strings.HasSuffix(lower, "test.java") &&
			!strings.HasSuffix(lower, "tests.java") &&
			!strings.HasSuffix(lower, "it.java")
	case "go":
		return strings.HasSuffix(lower, ".go") && !strings.HasSuffix(lower, "_test.go")
	case "js":
		if strings.Contains(lower, ".test.") || strings.Contains(lower, ".spec.") || strings.HasSuffix(lower, ".d.ts") {
			return false
		}
		switch filepath.Ext(lower) {
		case ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs":
			return true
		}
		return false
	case "python":
		return strings.HasSuffix(lower, ".py") &&
			!strings.HasPrefix(lower, "test_") &&
			!strings.HasSuffix(lower, "_test.py")
	case "rust":
		return strings.HasSuffix(lower, ".rs") && !strings.HasSuffix(lower, "_test.rs")
	}
	return false
}

type candidateCall struct {
	label    string // display label e.g. "orderService.getOrder"
	receiver string // immediate receiver/module name (empty for bare or this/self)
	modPath  string // full Rust module path when `a::b::fn` is used
	name     string // called function/method identifier
	isSelf   bool   // called on `this.` or `self.`
	hasArgs  bool   // true when call passes at least one argument
}

var (
	// Matches `a.b.fn(`, `a::b::fn(`, or bare `fn(`.
	calleeCallExprRe = regexp.MustCompile(`((?:[A-Za-z_$][A-Za-z0-9_$]*(?:\.|::))*)([A-Za-z_$][A-Za-z0-9_$]*)\s*\(`)

	// Boring built-in/framework/response/utility identifiers that are never
	// domain service/repository helpers worth resolving across files.
	boringCalleeNames = map[string]bool{
		// Control flow / language keywords
		"if": true, "for": true, "while": true, "switch": true, "catch": true, "return": true,
		"sizeof": true, "typeof": true, "await": true, "async": true, "func": true, "function": true,
		"def": true, "fn": true, "match": true, "loop": true, "new": true, "delete": true, "throw": true,
		"super": true, "this": true, "self": true, "class": true, "import": true, "require": true,
		// Common framework / stdlib / serialization / response helpers
		"ok": true, "Ok": true, "Err": true, "Some": true, "None": true,
		"json": true, "JSON": true, "send": true, "status": true, "Status": true, "String": true,
		"Write": true, "WriteHeader": true, "Error": true, "Errorf": true, "New": true,
		"Param": true, "Query": true, "DefaultQuery": true, "GetQuery": true, "QueryParam": true,
		"FormValue": true, "PostForm": true, "Header": true, "GetHeader": true, "Cookie": true,
		"Bind": true, "BindJSON": true, "ShouldBind": true, "ShouldBindJSON": true, "BodyParser": true,
		"Marshal": true, "Unmarshal": true, "Encode": true, "Decode": true, "NewDecoder": true, "NewEncoder": true,
		"Atoi": true, "Itoa": true, "ParseInt": true, "ParseUint": true, "ParseFloat": true, "ParseBool": true, "Parse": true,
		"Sprintf": true, "Printf": true, "Println": true, "Print": true,
		"len": true, "cap": true, "make": true, "append": true, "copy": true, "close": true, "panic": true,
		"int": true, "str": true, "float": true, "bool": true, "list": true, "dict": true, "set": true, "tuple": true,
		"Depends": true, "HTTPException": true, "JSONResponse": true, "Response": true, "jsonify": true, "abort": true,
		"orElse": true, "orElseThrow": true, "orElseGet": true, "isPresent": true, "isEmpty": true,
		"of": true, "ofNullable": true, "empty": true, "stream": true, "map": true, "filter": true, "collect": true,
		"toList": true, "toString": true, "valueOf": true, "equals": true, "hashCode": true, "trim": true,
		"build": true, "builder": true, "body": true, "headers": true, "finish": true, "unwrap": true, "expect": true,
		"clone": true, "into": true, "from": true, "as_str": true, "to_string": true, "to_owned": true,
		"get": true, "Get": true, "Set": true, "put": true, "Put": true,
		"next": true, "end": true, "render": true, "redirect": true,
	}

	boringReceiverNames = map[string]bool{
		"fmt": true, "strings": true, "bytes": true, "strconv": true, "time": true, "math": true,
		"json": true, "http": true, "errors": true, "context": true, "log": true, "slog": true, "zap": true,
		"os": true, "io": true, "filepath": true, "path": true, "regexp": true, "sort": true, "sync": true,
		"c": true, "ctx": true, "r": true, "w": true, "req": true, "res": true, "resp": true, "request": true, "response": true,
		"ResponseEntity": true, "Optional": true, "Objects": true, "Collections": true, "Arrays": true, "List": true, "Map": true, "Set": true,
		"String": true, "Integer": true, "Long": true, "UUID": true, "BigDecimal": true, "LocalDate": true, "LocalDateTime": true, "Instant": true,
		"HttpResponse": true, "web": true, "std": true, "serde_json": true,
		"console": true, "Math": true, "Object": true, "Array": true, "Number": true, "Date": true, "Promise": true, "JSON": true,
	}
)

// extractCandidateCalls returns deduplicated non-boring 1-hop calls made inside
// the body portion of handlerBody (excluding the handler's own signature).
func extractCandidateCalls(lang, handlerBody string) []candidateCall {
	bodyStart := handlerBodyContentOffset(lang, handlerBody)
	if bodyStart < 0 || bodyStart >= len(handlerBody) {
		return nil
	}
	content := stripLogCalls(handlerBody[bodyStart:])
	matches := calleeCallExprRe.FindAllStringSubmatchIndex(content, -1)
	if len(matches) == 0 {
		return nil
	}
	var out []candidateCall
	seen := map[string]bool{}
	for _, m := range matches {
		fullStart := m[0]
		chain := content[m[2]:m[3]]
		name := content[m[4]:m[5]]
		openParen := m[1] - 1

		// Skip method/function definitions or constructor `new Foo(`.
		if isPrecededByDeclOrNew(content, fullStart) {
			continue
		}
		if len(name) < 2 || boringCalleeNames[name] {
			continue
		}

		// Determine receiver / module path.
		var receiver, modPath string
		isSelf := false
		if chain != "" {
			if strings.Contains(chain, "::") {
				trimmed := strings.TrimSuffix(chain, "::")
				parts := strings.Split(trimmed, "::")
				var cleanParts []string
				for _, p := range parts {
					if p == "" || p == "crate" || p == "self" || p == "super" {
						continue
					}
					cleanParts = append(cleanParts, p)
				}
				if len(cleanParts) > 0 {
					modPath = strings.Join(cleanParts, "/")
					receiver = cleanParts[len(cleanParts)-1]
				}
			} else {
				trimmed := strings.TrimSuffix(chain, ".")
				parts := strings.Split(trimmed, ".")
				// Strip leading `this`/`self` when chained (e.g. `this.orderService.getOrder`).
				if len(parts) == 1 && (parts[0] == "this" || parts[0] == "self") {
					isSelf = true
				} else {
					receiver = parts[len(parts)-1]
				}
			}
			if receiver != "" && boringReceiverNames[receiver] {
				continue
			}
		}

		// Check whether arguments are non-empty.
		closeEnd := scanBalancedCallEnd(content, openParen)
		hasArgs := false
		if closeEnd > openParen+2 {
			argText := strings.TrimSpace(content[openParen+1 : closeEnd-1])
			hasArgs = argText != ""
		}

		label := name
		if modPath != "" {
			label = strings.ReplaceAll(modPath, "/", "::") + "::" + name
		} else if receiver != "" {
			label = receiver + "." + name
		}
		key := label + "|" + receiver
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, candidateCall{
			label:    label,
			receiver: receiver,
			modPath:  modPath,
			name:     name,
			isSelf:   isSelf,
			hasArgs:  hasArgs,
		})
	}
	return out
}

func handlerBodyContentOffset(lang, handlerBody string) int {
	if lang == "python" {
		// Advance past the `def ...(...):` header (supports multi-line signatures).
		openParen := strings.IndexByte(handlerBody, '(')
		if openParen >= 0 {
			afterParen := scanBalancedCallEnd(handlerBody, openParen)
			if colon := strings.IndexByte(handlerBody[afterParen:], ':'); colon >= 0 {
				return afterParen + colon + 1
			}
		}
		if idx := strings.Index(handlerBody, ":\n"); idx >= 0 {
			return idx + 2
		}
		if idx := strings.IndexByte(handlerBody, '\n'); idx >= 0 {
			return idx + 1
		}
		return -1
	}
	// Rust: rsFindBodyBrace already skips attributes, strings, raw strings, and comments.
	if lang == "rust" {
		if open := rsFindBodyBrace(handlerBody, 0); open >= 0 {
			return open + 1
		}
		return -1
	}
	// Java / JS / TS / Go: find the opening `{` of the handler body while
	// skipping strings, comments, and decorator/annotation argument lists
	// such as `@GetMapping("/api/orders/{orderId}")` or `@GetMapping(value = {"/a"})`.
	src := []byte(handlerBody)
	n := len(src)
	quote := byte(0)
	for i := 0; i < n; i++ {
		c := src[i]
		if quote != 0 {
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		if next, ok := skipComment(src, i); ok {
			i = next - 1
			continue
		}
		if c == '"' || c == '\'' || c == '`' {
			quote = c
			continue
		}
		if c == '@' {
			// Skip `@AnnotationName(...)` completely so `{...}` inside annotation
			// strings or array attributes never masquerades as the method body.
			j := i + 1
			for j < n && ((src[j] >= 'a' && src[j] <= 'z') || (src[j] >= 'A' && src[j] <= 'Z') || (src[j] >= '0' && src[j] <= '9') || src[j] == '_' || src[j] == '.') {
				j++
			}
			for j < n && (src[j] == ' ' || src[j] == '\t') {
				j++
			}
			if j < n && src[j] == '(' {
				i = scanBalancedCallEnd(handlerBody, j) - 1
				continue
			}
		}
		if c == '{' {
			return i + 1
		}
	}
	return -1
}

func isPrecededByDeclOrNew(content string, pos int) bool {
	i := pos - 1
	for i >= 0 && (content[i] == ' ' || content[i] == '\t') {
		i--
	}
	if i < 0 {
		return false
	}
	if content[i] == '@' || content[i] == '#' {
		return true
	}
	end := i + 1
	for i >= 0 && ((content[i] >= 'a' && content[i] <= 'z') || (content[i] >= 'A' && content[i] <= 'Z') || content[i] == '_') {
		i--
	}
	word := content[i+1 : end]
	switch word {
	case "new", "func", "function", "def", "fn", "class", "interface", "struct", "type", "import", "from":
		return true
	}
	return false
}

// resolveOneHopCallee inspects 1-hop service/helper calls from handlerBody when
// the handler itself has no principal check and no direct DB sink.
//
// Soundness rules:
//   - If ANY unambiguously resolved 1-hop callee performs a principal or
//     ownership check, returns ("", "", true) so the route is treated as bound.
//   - Otherwise, if an unambiguously resolved 1-hop callee invoked with
//     arguments performs direct data access, returns ("<callee> -> <sink>", calleeBody, false).
//   - Ambiguous (>1 match) or unresolved callees stay silent.
func resolveOneHopCallee(idx *calleeIndex, rt Route, handlerFile, handlerBody string, handlerEndLine int) (access string, accessBody string, calleeHasPrincipal bool) {
	if idx == nil || strings.TrimSpace(handlerBody) == "" {
		return "", "", false
	}
	if strings.TrimSpace(handlerFile) == "" {
		handlerFile = rt.File
	}
	lang := langForRoute(rt.Framework, handlerFile)
	calls := extractCandidateCalls(lang, handlerBody)
	if len(calls) == 0 {
		return "", "", false
	}
	handlerSrc, _ := idx.readFile(handlerFile)
	svcRoot := idx.serviceRootFor(rt)
	sidx := idx.serviceIndexFor(svcRoot, lang)
	callerHints := idx.callerHintTableFor(lang, handlerFile, handlerSrc)

	firstAccess := ""
	firstBody := ""
	for _, call := range calls {
		def, ok := idx.resolveUniqueCallee(lang, rt, handlerFile, handlerSrc, handlerBody, handlerEndLine, sidx, callerHints, call)
		if !ok || def == nil || strings.TrimSpace(def.body) == "" {
			continue
		}
		ev := idx.evalCallee(def)
		if ev.hasPrincipal {
			return "", "", true
		}
		if firstAccess == "" && call.hasArgs && ev.directSink != "" {
			firstAccess = call.label + " -> " + ev.directSink
			firstBody = def.body
		}
	}
	return firstAccess, firstBody, false
}

type calleeDef struct {
	file      string
	offset    int
	startLine int
	body      string
	hints     []string // normalized class/struct/implements/file stem names
}

func (idx *calleeIndex) evalCallee(def *calleeDef) calleeEval {
	key := declSlotKey{file: def.file, offset: def.offset}
	if ev, ok := idx.bodyEval[key]; ok {
		return ev
	}
	ev := calleeEval{
		hasPrincipal: hasPrincipalOrOwnershipCheck(def.body),
	}
	if !ev.hasPrincipal {
		ev.directSink = findDirectDataAccess(def.body)
	}
	idx.bodyEval[key] = ev
	return ev
}

var (
	// Single-line per-language declaration regexes (using [ \t], never \s across
	// newlines) so each file in a service is scanned once in linear time.
	javaMethodDeclAllRe = regexp.MustCompile(`(?m)^[ \t]*(?:(?:public|protected|private|static|final|synchronized|default|abstract|native)[ \t]+)*(?:<[^>\n]+>[ \t]+)?[A-Za-z_][A-Za-z0-9_<>?.,\[\] \t]*[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*\(`)
	goFuncDeclAllRe     = regexp.MustCompile(`(?m)^func[ \t]+(?:\([^)\n]*\)[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*\(`)
	jsFuncDeclAllRe     = regexp.MustCompile(
		`(?m)^[ \t]*(?:` +
			`(?:export[ \t]+(?:default[ \t]+)?)?(?:async[ \t]+)?function[ \t]+([A-Za-z_$][A-Za-z0-9_$]*)[ \t]*(?:<[^>\n]*>)?[ \t]*\(` +
			`|(?:export[ \t]+)?(?:const|let|var)[ \t]+([A-Za-z_$][A-Za-z0-9_$]*)[ \t]*(?::[^=\n]+)?=[ \t]*(?:async[ \t]+)?(?:\([^)\n]*\)|[A-Za-z_$][\w$]*)[ \t]*=>` +
			`|(?:(?:public|private|protected|static|readonly|override)[ \t]+)*(?:async[ \t]+)?([A-Za-z_$][A-Za-z0-9_$]*)[ \t]*(?:<[^>\n]*>)?[ \t]*\([^;\n]*\)[ \t]*(?::[ \t]*[^{\n;]+)?\{` +
			`)`,
	)
	pyDefDeclAllRe  = regexp.MustCompile(`(?m)^[ \t]*(?:async[ \t]+)?def[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*\(`)
	rustFnDeclAllRe = regexp.MustCompile(`(?m)^[ \t]*(?:pub(?:\([^)\n]*\))?[ \t]+)?(?:async[ \t]+)?fn[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*(?:<[^>\n]*>)?[ \t]*\(`)

	javaClassHeaderRe = regexp.MustCompile(`(?m)\bclass[ \t]+([A-Za-z_][A-Za-z0-9_]*)(?:<[^>\n]+>)?(?:[ \t]+extends[ \t]+([A-Za-z_][A-Za-z0-9_]*))?(?:[ \t]+implements[ \t]+([A-Za-z0-9_, \t<>]+))?`)
	tsClassHeaderRe   = regexp.MustCompile(`(?m)\bclass[ \t]+([A-Za-z_][A-Za-z0-9_]*)(?:<[^>\n]+>)?(?:[ \t]+extends[ \t]+([A-Za-z_][A-Za-z0-9_]*))?(?:[ \t]+implements[ \t]+([A-Za-z0-9_, \t<>]+))?`)
	pyClassHeaderRe   = regexp.MustCompile(`(?m)^class[ \t]+([A-Za-z_][A-Za-z0-9_]*)\b`)
	goRecvTypeRe      = regexp.MustCompile(`^func[ \t]*\([ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]+\*?([A-Za-z_][A-Za-z0-9_]*)[ \t]*\)`)
	rustImplHeaderRe  = regexp.MustCompile(`(?m)\bimpl(?:<[^>\n]+>)?[ \t]+(?:[A-Za-z0-9_:]+[ \t]+for[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)`)

	entityDeclJavaRe   = regexp.MustCompile(`(?m)\b(?:class|record|interface)[ \t]+([A-Za-z_][A-Za-z0-9_]*)\b`)
	entityDeclGoRe     = regexp.MustCompile(`(?m)\btype[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]+struct\b`)
	entityDeclJSRe     = regexp.MustCompile(`(?m)\b(?:class|interface|type)[ \t]+([A-Za-z_][A-Za-z0-9_]*)\b`)
	entityDeclPythonRe = regexp.MustCompile(`(?m)^class[ \t]+([A-Za-z_][A-Za-z0-9_]*)\b`)
	entityDeclRustRe   = regexp.MustCompile(`(?m)\bstruct[ \t]+([A-Za-z_][A-Za-z0-9_]*)\b`)

	// File-level caller receiver/import hint regexes (run once per caller file).
	callerJavaFieldRe    = regexp.MustCompile(`\b([A-Z][A-Za-z0-9_]*)(?:<[^>\n]+>)?[ \t]+([a-z_][A-Za-z0-9_]*)\b`)
	callerTSTypeRe       = regexp.MustCompile(`\b([A-Za-z_$][A-Za-z0-9_$]*)[ \t]*:[ \t]*([A-Z][A-Za-z0-9_]*)`)
	callerJSImportRe     = regexp.MustCompile(`(?m)^[ \t]*import[ \t]+(?:\*[ \t]+as[ \t]+([A-Za-z_$][\w$]*)|([A-Za-z_$][\w$]*)|\{([^}\n]+)\})[ \t]+from[ \t]+['"]([^'"]+)['"]`)
	callerJSRequireRe    = regexp.MustCompile(`(?m)^[ \t]*(?:const|let|var)[ \t]+(?:([A-Za-z_$][\w$]*)|\{([^}\n]+)\})[ \t]*=[ \t]*require[ \t]*\([ \t]*['"]([^'"]+)['"][ \t]*\)`)
	callerGoFieldRe      = regexp.MustCompile(`(?m)\b([A-Za-z_][A-Za-z0-9_]*)[ \t]+\*?(?:[a-z0-9_]+\.)?([A-Z][A-Za-z0-9_]*)`)
	callerGoMethodRecvRe = regexp.MustCompile(`(?m)^func[ \t]*\([ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]+\*?([A-Z][A-Za-z0-9_]*)[ \t]*\)`)
	callerPyImportAsRe   = regexp.MustCompile(`(?m)^[ \t]*import[ \t]+([A-Za-z0-9_.]+)[ \t]+as[ \t]+([A-Za-z_][A-Za-z0-9_]*)\b`)
	callerPyFromImportRe = regexp.MustCompile(`(?m)^[ \t]*from[ \t]+([A-Za-z0-9_.]+)[ \t]+import[ \t]+([^#\n]+)`)
)

var nonDeclMethodNames = map[string]bool{
	"if": true, "for": true, "while": true, "switch": true, "catch": true,
	"return": true, "throw": true, "new": true, "super": true, "this": true,
	"synchronized": true, "assert": true, "else": true, "constructor": true,
}

func (idx *calleeIndex) serviceIndexFor(svcRoot, lang string) *serviceDeclIndex {
	key := svcRoot + "|" + lang
	if cached, ok := idx.svcDecls[key]; ok {
		return cached
	}
	sidx := &serviceDeclIndex{
		declsByName:    map[string][]declSlot{},
		fileDecls:      map[string]map[string][]declSlot{},
		fileHints:      map[string][]string{},
		entitiesByNorm: map[string][]entitySlot{},
	}
	files := idx.filesForService(svcRoot, lang)
	for _, rel := range files {
		src, ok := idx.readFile(rel)
		if !ok || len(src) == 0 {
			continue
		}
		idx.indexFileInto(sidx, lang, rel, src)
	}
	idx.svcDecls[key] = sidx
	return sidx
}

func (idx *calleeIndex) indexFileInto(sidx *serviceDeclIndex, lang, rel string, src []byte) {
	if _, already := sidx.fileDecls[rel]; already {
		return
	}
	hints := collectFileHints(lang, rel, src)
	sidx.fileHints[rel] = hints
	perFile := map[string][]declSlot{}
	sidx.fileDecls[rel] = perFile

	var declRe *regexp.Regexp
	switch lang {
	case "java":
		declRe = javaMethodDeclAllRe
	case "go":
		declRe = goFuncDeclAllRe
	case "js":
		declRe = jsFuncDeclAllRe
	case "python":
		declRe = pyDefDeclAllRe
	case "rust":
		declRe = rustFnDeclAllRe
	}
	if declRe != nil {
		locs := declRe.FindAllSubmatchIndex(src, -1)
		curOffset := 0
		curLine := 1
		for _, loc := range locs {
			start := loc[0]
			name := ""
			for g := 2; g+1 < len(loc); g += 2 {
				if loc[g] >= 0 && loc[g+1] > loc[g] {
					name = string(src[loc[g]:loc[g+1]])
					break
				}
			}
			if name == "" || nonDeclMethodNames[name] {
				continue
			}
			if lang == "java" {
				if !isConcreteJavaMethodDecl(src, start, loc[1]-1) {
					continue
				}
			}
			// Advance line counter monotonically instead of rescanning from byte 0.
			for curOffset < start {
				if src[curOffset] == '\n' {
					curLine++
				}
				curOffset++
			}
			slotHints := hints
			if lang == "go" {
				lineEnd := start
				for lineEnd < len(src) && src[lineEnd] != '\n' {
					lineEnd++
				}
				if m := goRecvTypeRe.FindSubmatch(src[start:lineEnd]); len(m) > 1 {
					slotHints = appendUniqueHint(append([]string{}, hints...), normalizeHint(string(m[1])))
				}
			}
			slot := declSlot{
				file:      rel,
				offset:    start,
				startLine: curLine,
				hints:     slotHints,
			}
			sidx.declsByName[name] = append(sidx.declsByName[name], slot)
			perFile[name] = append(perFile[name], slot)
		}
	}

	// Index entity/model definitions once per file (skipping controller/service/repository files).
	baseLower := strings.ToLower(filepath.Base(rel))
	if !strings.Contains(baseLower, "controller") && !strings.Contains(baseLower, "service") && !strings.Contains(baseLower, "repository") {
		var entRe *regexp.Regexp
		switch lang {
		case "java":
			entRe = entityDeclJavaRe
		case "go":
			entRe = entityDeclGoRe
		case "js":
			entRe = entityDeclJSRe
		case "python":
			entRe = entityDeclPythonRe
		case "rust":
			entRe = entityDeclRustRe
		}
		if entRe != nil {
			for _, m := range entRe.FindAllSubmatchIndex(src, -1) {
				norm := normalizeHint(string(src[m[2]:m[3]]))
				if norm != "" {
					sidx.entitiesByNorm[norm] = append(sidx.entitiesByNorm[norm], entitySlot{file: rel, offset: m[0]})
				}
			}
		}
	}
}

// isConcreteJavaMethodDecl filters out statement lines (`return foo(`, `throw new`)
// and abstract/interface method signatures ending in `;` before `{`.
func isConcreteJavaMethodDecl(src []byte, lineStart, openParen int) bool {
	i := lineStart
	for i < openParen && (src[i] == ' ' || src[i] == '\t') {
		i++
	}
	if i >= openParen {
		return false
	}
	wStart := i
	for i < openParen && ((src[i] >= 'a' && src[i] <= 'z') || (src[i] >= 'A' && src[i] <= 'Z') || src[i] == '_') {
		i++
	}
	switch string(src[wStart:i]) {
	case "return", "throw", "new", "else", "case", "yield", "package", "import", "if", "for", "while", "switch", "catch":
		return false
	}
	// Find matching `)` of parameter list and verify `{` appears before `;`.
	depth := 0
	quote := byte(0)
	afterParen := -1
	for j := openParen; j < len(src); j++ {
		c := src[j]
		if quote != 0 {
			if c == '\\' {
				j++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				afterParen = j + 1
			}
		}
		if afterParen >= 0 {
			break
		}
	}
	if afterParen < 0 {
		return false
	}
	limit := afterParen + 240
	if limit > len(src) {
		limit = len(src)
	}
	for j := afterParen; j < limit; j++ {
		c := src[j]
		if c == '{' {
			return true
		}
		if c == ';' {
			return false
		}
	}
	return false
}

func (idx *calleeIndex) materializeSlot(lang string, slot declSlot) (*calleeDef, bool) {
	key := declSlotKey{file: slot.file, offset: slot.offset}
	if cached, ok := idx.defCache[key]; ok {
		return cached, cached != nil
	}
	src, ok := idx.readFile(slot.file)
	if !ok {
		idx.defCache[key] = nil
		return nil, false
	}
	var body string
	switch lang {
	case "python":
		body, _, ok = extractPythonDefFromLine(src, slot.startLine)
	case "rust":
		body, _, ok = extractRustBalancedBlock(src, slot.offset, slot.offset)
	default:
		body, _, ok = extractBalancedBlock(src, slot.offset, slot.offset)
	}
	if !ok || strings.TrimSpace(body) == "" {
		idx.defCache[key] = nil
		return nil, false
	}
	def := &calleeDef{
		file:      slot.file,
		offset:    slot.offset,
		startLine: slot.startLine,
		body:      body,
		hints:     slot.hints,
	}
	idx.defCache[key] = def
	return def, true
}

func isHandlerSelfSlot(slot declSlot, rt Route, handlerFile string, handlerEndLine int) bool {
	if slot.file != handlerFile || slot.file != rt.File {
		return false
	}
	if slot.startLine == rt.Line || (handlerEndLine > 0 && slot.startLine >= rt.Line && slot.startLine <= handlerEndLine) {
		return true
	}
	if slot.startLine > rt.Line && slot.startLine <= rt.Line+6 {
		return true
	}
	return false
}

func (idx *calleeIndex) filterSlots(slots []declSlot, rt Route, handlerFile string, handlerEndLine int) []declSlot {
	if len(slots) == 0 {
		return nil
	}
	var out []declSlot
	for _, s := range slots {
		if isHandlerSelfSlot(s, rt, handlerFile, handlerEndLine) {
			continue
		}
		out = append(out, s)
	}
	return out
}

func (idx *calleeIndex) materializeUnique(lang string, slots []declSlot, handlerBody string) (*calleeDef, bool) {
	var matched *calleeDef
	for _, slot := range slots {
		def, ok := idx.materializeSlot(lang, slot)
		if !ok || def.body == handlerBody {
			continue
		}
		if matched != nil {
			return nil, false // ambiguous (>1 concrete match)
		}
		matched = def
	}
	return matched, matched != nil
}

func (idx *calleeIndex) resolveUniqueCallee(
	lang string,
	rt Route,
	handlerFile string,
	handlerSrc []byte,
	handlerBody string,
	handlerEndLine int,
	sidx *serviceDeclIndex,
	callerHints *callerHintTable,
	call candidateCall,
) (*calleeDef, bool) {
	// Ensure handlerFile is indexed even if it was outside maxCalleeIndexFiles.
	if _, ok := sidx.fileDecls[handlerFile]; !ok && len(handlerSrc) > 0 {
		idx.indexFileInto(sidx, lang, handlerFile, handlerSrc)
	}

	// Self/this calls only resolve within the handler's own file.
	if call.isSelf {
		sameFile := idx.filterSlots(sidx.fileDecls[handlerFile][call.name], rt, handlerFile, handlerEndLine)
		if len(sameFile) == 0 {
			return nil, false
		}
		return idx.materializeUnique(lang, sameFile, handlerBody)
	}

	// Bare call with no receiver: check same file first, then same package / imports.
	if call.receiver == "" {
		sameFile := idx.filterSlots(sidx.fileDecls[handlerFile][call.name], rt, handlerFile, handlerEndLine)
		if len(sameFile) == 1 {
			if def, ok := idx.materializeUnique(lang, sameFile, handlerBody); ok {
				return def, true
			}
		} else if len(sameFile) > 1 {
			return nil, false
		}
	}

	allSlots := idx.filterSlots(sidx.declsByName[call.name], rt, handlerFile, handlerEndLine)
	if len(allSlots) == 0 {
		return nil, false
	}

	// Filter by Rust module path when explicit (`order_service::get_order` or `use ...::get_order`).
	if lang == "rust" {
		modSuffix := call.modPath
		if modSuffix == "" {
			if parts := rustUseModuleParts(handlerSrc, call.name); len(parts) > 0 {
				modSuffix = strings.Join(parts, "/")
			}
		}
		if modSuffix != "" {
			var modMatches []declSlot
			for _, s := range allSlots {
				if rustFileMatchesModule(s.file, modSuffix) {
					modMatches = append(modMatches, s)
				}
			}
			if len(modMatches) == 1 {
				return idx.materializeUnique(lang, modMatches, handlerBody)
			}
			if len(modMatches) > 1 {
				return nil, false
			}
		}
	}

	// Build receiver/import hints from cached caller table (O(1) lookup, zero regex compiles).
	hints := callerHints.hintsFor(call)

	// Filter by receiver / declared-type / import hints BEFORE extracting any bodies.
	if len(hints) > 0 {
		var hinted []declSlot
		for _, s := range allSlots {
			if slotMatchesAnyHint(s.hints, hints) {
				hinted = append(hinted, s)
			}
		}
		if len(hinted) == 1 {
			return idx.materializeUnique(lang, hinted, handlerBody)
		}
		if len(hinted) > 1 {
			return nil, false
		}
		// If a receiver was explicitly specified (e.g. `orderService.getOrder`)
		// and NO candidate matched any hint (receiver name or declared type),
		// do NOT fall back to an unrelated class with the same method name.
		if call.receiver != "" {
			return nil, false
		}
	}

	// Bare call in Go: prefer sibling files in the same package directory.
	if call.receiver == "" && lang == "go" {
		pkgDir := filepath.ToSlash(filepath.Dir(filepath.FromSlash(handlerFile)))
		var pkgMatches []declSlot
		for _, s := range allSlots {
			if filepath.ToSlash(filepath.Dir(filepath.FromSlash(s.file))) == pkgDir {
				pkgMatches = append(pkgMatches, s)
			}
		}
		if len(pkgMatches) == 1 {
			return idx.materializeUnique(lang, pkgMatches, handlerBody)
		}
		if len(pkgMatches) > 1 {
			return nil, false
		}
	}

	// Bare call with a single unique definition in the service.
	if call.receiver == "" && len(allSlots) == 1 {
		return idx.materializeUnique(lang, allSlots, handlerBody)
	}
	return nil, false
}

func (t *callerHintTable) hintsFor(call candidateCall) []string {
	var hints []string
	if call.receiver != "" {
		hints = appendUniqueHint(hints, normalizeHint(call.receiver))
		if t != nil {
			for _, h := range t.byRecv[call.receiver] {
				hints = appendUniqueHint(hints, h)
			}
		}
		return hints
	}
	if t != nil {
		for _, h := range t.byFunc[call.name] {
			hints = appendUniqueHint(hints, h)
		}
	}
	return hints
}

func (idx *calleeIndex) callerHintTableFor(lang, rel string, src []byte) *callerHintTable {
	key := lang + "|" + rel
	if cached, ok := idx.callerHints[key]; ok {
		return cached
	}
	tbl := &callerHintTable{
		byRecv: map[string][]string{},
		byFunc: map[string][]string{},
	}
	idx.callerHints[key] = tbl
	if len(src) == 0 {
		return tbl
	}
	text := string(src)
	addRecv := func(recv, hint string) {
		if recv == "" || hint == "" {
			return
		}
		tbl.byRecv[recv] = appendUniqueHint(tbl.byRecv[recv], hint)
	}
	addFunc := func(fn, hint string) {
		if fn == "" || hint == "" {
			return
		}
		tbl.byFunc[fn] = appendUniqueHint(tbl.byFunc[fn], hint)
	}

	switch lang {
	case "java":
		for _, m := range callerJavaFieldRe.FindAllStringSubmatch(text, -1) {
			addRecv(m[2], normalizeHint(m[1]))
		}
	case "js":
		for _, m := range callerTSTypeRe.FindAllStringSubmatch(text, -1) {
			addRecv(m[1], normalizeHint(m[2]))
		}
		for _, m := range callerJSImportRe.FindAllStringSubmatch(text, -1) {
			stem := normalizeImportStem(m[4])
			if m[1] != "" {
				addRecv(m[1], stem)
			}
			if m[2] != "" {
				addRecv(m[2], stem)
			}
			if m[3] != "" {
				for _, part := range strings.Split(m[3], ",") {
					fields := strings.Fields(strings.TrimSpace(part))
					if len(fields) == 0 {
						continue
					}
					local := fields[len(fields)-1]
					addRecv(local, stem)
					addFunc(local, stem)
				}
			}
		}
		for _, m := range callerJSRequireRe.FindAllStringSubmatch(text, -1) {
			stem := normalizeImportStem(m[3])
			if m[1] != "" {
				addRecv(m[1], stem)
			}
			if m[2] != "" {
				for _, part := range strings.Split(m[2], ",") {
					p := strings.TrimSpace(part)
					if colon := strings.IndexByte(p, ':'); colon >= 0 {
						p = strings.TrimSpace(p[colon+1:])
					}
					if p != "" {
						addRecv(p, stem)
						addFunc(p, stem)
					}
				}
			}
		}
	case "go":
		for _, m := range callerGoFieldRe.FindAllStringSubmatch(text, -1) {
			addRecv(m[1], normalizeHint(m[2]))
		}
		for _, m := range callerGoMethodRecvRe.FindAllStringSubmatch(text, -1) {
			addRecv(m[1], normalizeHint(m[2]))
		}
	case "python":
		for _, m := range callerPyImportAsRe.FindAllStringSubmatch(text, -1) {
			addRecv(m[2], normalizeImportStem(strings.ReplaceAll(m[1], ".", "/")))
		}
		for _, m := range callerPyFromImportRe.FindAllStringSubmatch(text, -1) {
			modStem := normalizeImportStem(strings.ReplaceAll(m[1], ".", "/"))
			for _, part := range strings.Split(m[2], ",") {
				fields := strings.Fields(strings.TrimSpace(part))
				if len(fields) == 0 {
					continue
				}
				if len(fields) >= 3 && fields[1] == "as" {
					addRecv(fields[2], normalizeHint(fields[0]))
					addRecv(fields[2], modStem)
				} else {
					addRecv(fields[0], modStem)
					addFunc(fields[0], modStem)
				}
			}
		}
	}
	return tbl
}

func collectFileHints(lang, rel string, src []byte) []string {
	var hints []string
	base := filepath.Base(rel)
	stem := strings.TrimSuffix(base, filepath.Ext(base))
	hints = appendUniqueHint(hints, normalizeHint(stem))
	// Include parent directory name only when the language qualifies calls by
	// directory name (Go packages, Rust mod.rs, Python __init__.py, JS index.*).
	dirBase := filepath.Base(filepath.Dir(filepath.FromSlash(rel)))
	if dirBase != "" && dirBase != "." && dirBase != "/" {
		if lang == "go" ||
			(lang == "rust" && stem == "mod") ||
			(lang == "python" && stem == "__init__") ||
			(lang == "js" && stem == "index") {
			hints = appendUniqueHint(hints, normalizeHint(dirBase))
		}
	}

	switch lang {
	case "java":
		for _, m := range javaClassHeaderRe.FindAllStringSubmatch(string(src), -1) {
			hints = appendUniqueHint(hints, normalizeHint(m[1]))
			if m[2] != "" {
				hints = appendUniqueHint(hints, normalizeHint(m[2]))
			}
			if m[3] != "" {
				for _, iface := range strings.Split(m[3], ",") {
					iface = strings.TrimSpace(iface)
					if lt := strings.IndexByte(iface, '<'); lt >= 0 {
						iface = iface[:lt]
					}
					hints = appendUniqueHint(hints, normalizeHint(iface))
				}
			}
		}
	case "js":
		for _, m := range tsClassHeaderRe.FindAllStringSubmatch(string(src), -1) {
			hints = appendUniqueHint(hints, normalizeHint(m[1]))
			if m[2] != "" {
				hints = appendUniqueHint(hints, normalizeHint(m[2]))
			}
			if m[3] != "" {
				for _, iface := range strings.Split(m[3], ",") {
					hints = appendUniqueHint(hints, normalizeHint(strings.TrimSpace(iface)))
				}
			}
		}
	case "python":
		for _, m := range pyClassHeaderRe.FindAllStringSubmatch(string(src), -1) {
			hints = appendUniqueHint(hints, normalizeHint(m[1]))
		}
	case "rust":
		for _, m := range rustImplHeaderRe.FindAllStringSubmatch(string(src), -1) {
			hints = appendUniqueHint(hints, normalizeHint(m[1]))
		}
	}
	return hints
}

func slotMatchesAnyHint(defHints, hints []string) bool {
	for _, h := range hints {
		if h == "" {
			continue
		}
		for _, dh := range defHints {
			if dh == "" {
				continue
			}
			if dh == h || dh == h+"impl" || dh == "default"+h || (len(h) >= 4 && dh == h+"service") {
				return true
			}
		}
	}
	return false
}

func normalizeHint(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func normalizeImportStem(spec string) string {
	spec = strings.TrimSpace(spec)
	base := filepath.Base(spec)
	base = strings.TrimSuffix(base, filepath.Ext(base))
	return normalizeHint(base)
}

func appendUniqueHint(list []string, h string) []string {
	if h == "" {
		return list
	}
	for _, existing := range list {
		if existing == h {
			return list
		}
	}
	return append(list, h)
}
