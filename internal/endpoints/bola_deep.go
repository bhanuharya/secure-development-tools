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

// calleeIndex caches per-service source file listings and file contents during
// a single AnalyzeWithRoot / EvaluateInvariants run so 1-hop callee lookup does
// not repeatedly walk the filesystem.
type calleeIndex struct {
	absRoot  string
	files    map[string][]byte   // relSlash -> bytes
	svcFiles map[string][]string // "svcRoot|lang" -> sorted relSlash files
}

func newCalleeIndex(absRoot string) *calleeIndex {
	return &calleeIndex{
		absRoot:  absRoot,
		files:    map[string][]byte{},
		svcFiles: map[string][]string{},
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
	if svc != "" && svc != "." {
		cand := filepath.ToSlash(filepath.Clean(svc))
		if !strings.HasPrefix(cand, "..") {
			if info, err := os.Stat(filepath.Join(idx.absRoot, filepath.FromSlash(cand))); err == nil && info.IsDir() {
				if rt.File == cand || strings.HasPrefix(rt.File, cand+"/") {
					return cand
				}
			}
		}
	}
	// Walk upward from rt.File looking for a language project manifest.
	dir := filepath.ToSlash(filepath.Dir(filepath.FromSlash(rt.File)))
	for cur := dir; cur != "" && cur != "."; cur = filepath.ToSlash(filepath.Dir(filepath.FromSlash(cur))) {
		for _, marker := range []string{"pom.xml", "build.gradle", "build.gradle.kts", "go.mod", "package.json", "Cargo.toml", "pyproject.toml"} {
			if _, err := os.Stat(filepath.Join(idx.absRoot, filepath.FromSlash(cur), marker)); err == nil {
				return cur
			}
		}
	}
	return "."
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
//     ownership check, returns ("", true) so the route is treated as bound.
//   - Otherwise, if an unambiguously resolved 1-hop callee invoked with
//     arguments performs direct data access, returns ("<callee> -> <sink>", false).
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
	svcFiles := idx.filesForService(svcRoot, lang)

	firstAccess := ""
	firstBody := ""
	for _, call := range calls {
		calleeBody, ok := idx.resolveUniqueCallee(lang, rt, handlerFile, handlerSrc, handlerBody, handlerEndLine, svcFiles, call)
		if !ok || strings.TrimSpace(calleeBody) == "" {
			continue
		}
		if hasPrincipalOrOwnershipCheck(calleeBody) {
			return "", "", true
		}
		if firstAccess == "" && call.hasArgs {
			if sink := findDirectDataAccess(calleeBody); sink != "" {
				firstAccess = call.label + " -> " + sink
				firstBody = calleeBody
			}
		}
	}
	return firstAccess, firstBody, false
}

type calleeDef struct {
	file      string
	startLine int
	body      string
	hints     []string // normalized class/struct/implements/file stem names
}

func (idx *calleeIndex) resolveUniqueCallee(
	lang string,
	rt Route,
	handlerFile string,
	handlerSrc []byte,
	handlerBody string,
	handlerEndLine int,
	svcFiles []string,
	call candidateCall,
) (string, bool) {
	declRe := calleeDeclRegex(lang, call.name)
	if declRe == nil {
		return "", false
	}

	// Self/this calls only resolve within the handler's own file.
	if call.isSelf {
		defs := idx.findDefsInFile(lang, handlerFile, handlerSrc, declRe, rt, handlerFile, handlerBody, handlerEndLine)
		if len(defs) == 1 {
			return defs[0].body, true
		}
		return "", false
	}

	// Build receiver/import hints from the caller's file.
	hints := extractCallerReceiverHints(lang, handlerSrc, call)

	// Bare call with no receiver: check same file first, then same package / imports.
	if call.receiver == "" {
		if defs := idx.findDefsInFile(lang, handlerFile, handlerSrc, declRe, rt, handlerFile, handlerBody, handlerEndLine); len(defs) == 1 {
			return defs[0].body, true
		} else if len(defs) > 1 {
			return "", false
		}
	}

	var allMatches []calleeDef
	for _, rel := range svcFiles {
		src, ok := idx.readFile(rel)
		if !ok {
			continue
		}
		if !declRe.Match(src) {
			continue
		}
		defs := idx.findDefsInFile(lang, rel, src, declRe, rt, handlerFile, handlerBody, handlerEndLine)
		allMatches = append(allMatches, defs...)
	}
	if len(allMatches) == 0 {
		return "", false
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
			var modMatches []calleeDef
			for _, d := range allMatches {
				if rustFileMatchesModule(d.file, modSuffix) {
					modMatches = append(modMatches, d)
				}
			}
			if len(modMatches) == 1 {
				return modMatches[0].body, true
			}
			if len(modMatches) > 1 {
				return "", false
			}
		}
	}

	// Filter by receiver / declared-type / import hints.
	if len(hints) > 0 {
		var hinted []calleeDef
		for _, d := range allMatches {
			if defMatchesAnyHint(d, hints) {
				hinted = append(hinted, d)
			}
		}
		if len(hinted) == 1 {
			return hinted[0].body, true
		}
		if len(hinted) > 1 {
			return "", false
		}
		// If a receiver was explicitly specified (e.g. `orderService.getOrder`)
		// and NO candidate matched any hint (receiver name or declared type),
		// do NOT fall back to an unrelated class with the same method name.
		if call.receiver != "" {
			return "", false
		}
	}

	// Bare call in Go: prefer sibling files in the same package directory.
	if call.receiver == "" && lang == "go" {
		pkgDir := filepath.ToSlash(filepath.Dir(filepath.FromSlash(handlerFile)))
		var pkgMatches []calleeDef
		for _, d := range allMatches {
			if filepath.ToSlash(filepath.Dir(filepath.FromSlash(d.file))) == pkgDir {
				pkgMatches = append(pkgMatches, d)
			}
		}
		if len(pkgMatches) == 1 {
			return pkgMatches[0].body, true
		}
		if len(pkgMatches) > 1 {
			return "", false
		}
	}

	// Bare call with a single unique definition in the service.
	if call.receiver == "" && len(allMatches) == 1 {
		return allMatches[0].body, true
	}
	return "", false
}

func calleeDeclRegex(lang, name string) *regexp.Regexp {
	q := regexp.QuoteMeta(name)
	switch lang {
	case "java":
		return regexp.MustCompile(`(?m)^\s*(?:(?:public|protected|private|static|final|synchronized|default)\s+)*(?:<[^>\n]+>\s+)?[A-Za-z_][A-Za-z0-9_<>?.,\[\]\s]*\s+` + q + `\s*\(`)
	case "go":
		return regexp.MustCompile(`(?m)^func\s+(?:\([^)]*\)\s+)?` + q + `\s*\(`)
	case "js":
		return regexp.MustCompile(`(?m)^\s*(?:(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+` + q + `\s*(?:<[^>\n]*>)?\s*\(|(?:export\s+)?(?:const|let|var)\s+` + q + `\s*(?::[^=\n]+)?=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>|(?:(?:public|private|protected|static|readonly|override)\s+)*(?:async\s+)?` + q + `\s*(?:<[^>\n]*>)?\s*\([^;\n]*\)\s*(?::\s*[^{\n;]+)?\{)`)
	case "python":
		return regexp.MustCompile(`(?m)^[ \t]*(?:async\s+)?def\s+` + q + `\s*\(`)
	case "rust":
		return regexp.MustCompile(`(?m)^\s*(?:pub(?:\s*\([^)]*\))?\s+)?(?:async\s+)?fn\s+` + q + `\s*(?:<[^>]*>)?\s*\(`)
	}
	return nil
}

var (
	javaClassHeaderRe = regexp.MustCompile(`(?m)\bclass\s+([A-Za-z_][A-Za-z0-9_]*)(?:<[^>\n]+>)?(?:\s+extends\s+([A-Za-z_][A-Za-z0-9_]*))?(?:\s+implements\s+([A-Za-z0-9_,\s<>]+))?`)
	tsClassHeaderRe   = regexp.MustCompile(`(?m)\bclass\s+([A-Za-z_][A-Za-z0-9_]*)(?:<[^>\n]+>)?(?:\s+extends\s+([A-Za-z_][A-Za-z0-9_]*))?(?:\s+implements\s+([A-Za-z0-9_,\s<>]+))?`)
	pyClassHeaderRe   = regexp.MustCompile(`(?m)^class\s+([A-Za-z_][A-Za-z0-9_]*)\b`)
	goRecvTypeRe      = regexp.MustCompile(`^func\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s+\*?([A-Za-z_][A-Za-z0-9_]*)\s*\)`)
	rustImplHeaderRe  = regexp.MustCompile(`(?m)\bimpl(?:<[^>\n]+>)?\s+(?:[A-Za-z0-9_:]+\s+for\s+)?([A-Za-z_][A-Za-z0-9_]*)`)
)

func (idx *calleeIndex) findDefsInFile(
	lang, rel string,
	src []byte,
	declRe *regexp.Regexp,
	rt Route,
	handlerFile string,
	handlerBody string,
	handlerEndLine int,
) []calleeDef {
	locs := declRe.FindAllIndex(src, -1)
	if len(locs) == 0 {
		return nil
	}
	fileHints := collectFileHints(lang, rel, src)
	var out []calleeDef
	for _, loc := range locs {
		startLine := lineNumberAt(src, loc[0])
		if rel == handlerFile && rel == rt.File {
			// Never resolve a call back to the handler itself.
			if startLine == rt.Line || (handlerEndLine > 0 && startLine >= rt.Line && startLine <= handlerEndLine) {
				continue
			}
			// Guard against decorator/annotation line slightly before def/method line.
			if startLine > rt.Line && startLine <= rt.Line+6 {
				continue
			}
		}
		var body string
		var ok bool
		switch lang {
		case "python":
			body, _, ok = extractPythonDefFromLine(src, startLine)
		case "rust":
			body, _, ok = extractRustBalancedBlock(src, loc[0], loc[0])
		default:
			body, _, ok = extractBalancedBlock(src, loc[0], loc[0])
		}
		if !ok || strings.TrimSpace(body) == "" {
			continue
		}
		if body == handlerBody {
			continue
		}
		hints := append([]string{}, fileHints...)
		if lang == "go" {
			if m := goRecvTypeRe.FindStringSubmatch(body); len(m) > 1 {
				hints = appendUniqueHint(hints, normalizeHint(m[1]))
			}
		}
		out = append(out, calleeDef{
			file:      rel,
			startLine: startLine,
			body:      body,
			hints:     hints,
		})
	}
	return out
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

func extractCallerReceiverHints(lang string, callerSrc []byte, call candidateCall) []string {
	var hints []string
	if call.receiver != "" {
		hints = appendUniqueHint(hints, normalizeHint(call.receiver))
	}
	if len(callerSrc) == 0 {
		return hints
	}
	text := string(callerSrc)
	recv := call.receiver
	qRecv := regexp.QuoteMeta(recv)
	qName := regexp.QuoteMeta(call.name)

	switch lang {
	case "java":
		if recv != "" {
			// Match field or constructor parameter declaration: `OrderService orderService`
			re := regexp.MustCompile(`\b([A-Z][A-Za-z0-9_]*)(?:<[^>\n]+>)?\s+` + qRecv + `\b`)
			for _, m := range re.FindAllStringSubmatch(text, -1) {
				hints = appendUniqueHint(hints, normalizeHint(m[1]))
			}
		}
	case "js":
		if recv != "" {
			// TypeScript field/param annotation: `orderService: OrderService`
			reType := regexp.MustCompile(`\b` + qRecv + `\s*:\s*([A-Z][A-Za-z0-9_]*)`)
			for _, m := range reType.FindAllStringSubmatch(text, -1) {
				hints = appendUniqueHint(hints, normalizeHint(m[1]))
			}
			// ES import / require of receiver
			reImp := regexp.MustCompile(`(?m)(?:import\s+(?:\*\s+as\s+)?` + qRecv + `|import\s+\{[^}\n]*\b` + qRecv + `\b[^}\n]*\})\s+from\s+['"]([^'"]+)['"]`)
			for _, m := range reImp.FindAllStringSubmatch(text, -1) {
				hints = appendUniqueHint(hints, normalizeImportStem(m[1]))
			}
			reReq := regexp.MustCompile(`(?m)(?:const|let|var)\s+(?:` + qRecv + `|\{[^}\n]*\b` + qRecv + `\b[^}\n]*\})\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)`)
			for _, m := range reReq.FindAllStringSubmatch(text, -1) {
				hints = appendUniqueHint(hints, normalizeImportStem(m[1]))
			}
		} else {
			// Bare imported function: `import { getOrder } from './order.service'`
			reImp := regexp.MustCompile(`(?m)import\s+\{[^}\n]*\b` + qName + `\b[^}\n]*\}\s+from\s+['"]([^'"]+)['"]`)
			for _, m := range reImp.FindAllStringSubmatch(text, -1) {
				hints = appendUniqueHint(hints, normalizeImportStem(m[1]))
			}
			reReq := regexp.MustCompile(`(?m)(?:const|let|var)\s+\{[^}\n]*\b` + qName + `\b[^}\n]*\}\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)`)
			for _, m := range reReq.FindAllStringSubmatch(text, -1) {
				hints = appendUniqueHint(hints, normalizeImportStem(m[1]))
			}
		}
	case "go":
		if recv != "" {
			// Struct field declaration: `orderSvc *OrderService` or `orderSvc service.OrderService`
			reField := regexp.MustCompile(`(?m)\b` + qRecv + `\s+\*?(?:[a-z0-9_]+\.)?([A-Z][A-Za-z0-9_]*)`)
			for _, m := range reField.FindAllStringSubmatch(text, -1) {
				hints = appendUniqueHint(hints, normalizeHint(m[1]))
			}
			// Method receiver declaration: `func (h *OrderHandler) GetOrder(...)`
			reMethodRecv := regexp.MustCompile(`(?m)^func\s*\(\s*` + qRecv + `\s+\*?([A-Z][A-Za-z0-9_]*)\s*\)`)
			for _, m := range reMethodRecv.FindAllStringSubmatch(text, -1) {
				hints = appendUniqueHint(hints, normalizeHint(m[1]))
			}
		}
	case "python":
		if recv != "" {
			// `import services.order_service as svc` or `from services import order_service as svc`
			reAs := regexp.MustCompile(`(?m)^\s*import\s+([A-Za-z0-9_.]+)\s+as\s+` + qRecv + `\b`)
			for _, m := range reAs.FindAllStringSubmatch(text, -1) {
				hints = appendUniqueHint(hints, normalizeImportStem(strings.ReplaceAll(m[1], ".", "/")))
			}
			reFromAs := regexp.MustCompile(`(?m)^\s*from\s+[A-Za-z0-9_.]+\s+import\s+[^#\n]*\b([A-Za-z0-9_]+)\s+as\s+` + qRecv + `\b`)
			for _, m := range reFromAs.FindAllStringSubmatch(text, -1) {
				hints = appendUniqueHint(hints, normalizeHint(m[1]))
			}
		} else {
			// `from order_service import get_order`
			reFrom := regexp.MustCompile(`(?m)^\s*from\s+([A-Za-z0-9_.]+)\s+import\s+[^#\n]*\b` + qName + `\b`)
			for _, m := range reFrom.FindAllStringSubmatch(text, -1) {
				hints = appendUniqueHint(hints, normalizeImportStem(strings.ReplaceAll(m[1], ".", "/")))
			}
		}
	}
	return hints
}

func defMatchesAnyHint(d calleeDef, hints []string) bool {
	for _, h := range hints {
		if h == "" {
			continue
		}
		for _, dh := range d.hints {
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
