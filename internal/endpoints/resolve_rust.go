package endpoints

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// This file resolves actix-web routes (Rust) from the facts of rules/endpoint-facts/rust.yaml.
//
// actix-web registers routes with method chains. Every call on a chain (.wrap, .route,
// .service, .configure, .to) is matched from the chain's first token, so the start offset of
// its fact names the level it belongs to: an application (App::new()), a scope, a resource,
// or the ServiceConfig parameter of a configure function. A scope or resource sits in the
// .service(...) argument that contains it; a configure function sits under each .configure
// call that names it. Middleware (.wrap) covers its whole level, wherever it is written in
// the chain. Other Rust web frameworks are listed as unsupported, so a report can say the
// endpoint list misses their routes.

// rsUnsupported are the Rust web frameworks whose routes this version does not read.
var rsUnsupported = map[string]string{
	"axum": "axum", "rocket": "Rocket", "warp": "warp", "poem": "Poem", "salvo": "Salvo", "tide": "Tide",
}

var (
	rsMethods = map[string]string{"get": "GET", "post": "POST", "put": "PUT", "patch": "PATCH", "delete": "DELETE",
		"head": "HEAD", "options": "OPTIONS", "trace": "TRACE", "connect": "CONNECT"}
	// A path parameter with a regex ({id:\d+}) or a tail ({tail}*) is the parameter.
	rsParamRe = regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_]*)(:[^}]*)?\}\*?`)
	// from_fn(f), wrap_fn(f): the gate is the function passed in, not the adapter.
	rsAdapterRe = regexp.MustCompile(`(^|::)(from_fn|wrap_fn)$`)
	// web::get(), web::route(), web::method(Method::PUT), Route::new()
	rsTargetRe = regexp.MustCompile(`^\s*(?:[A-Za-z_][A-Za-z0-9_]*::)*([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	// Method::POST, http::Method::GET, guard::Put()
	rsMethodRe   = regexp.MustCompile(`(?:Method::|guard::)([A-Za-z]+)`)
	rsPathRe     = regexp.MustCompile(`^(?:[A-Za-z_][A-Za-z0-9_]*::)*([A-Za-z_][A-Za-z0-9_]*)$`)
	rsClosureRe  = regexp.MustCompile(`(?s)^\s*(?:move\s*)?\|\s*(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)[^|]*\|(.*)$`)
	rsAttrArgRe  = regexp.MustCompile(`\b(method|wrap)\s*=\s*"([^"]*)"`)
	rsTestItemRe = regexp.MustCompile(`^\s*(?:#\[[^\]]*\]\s*)*`)
)

type rsFile struct {
	path   string
	src    string
	tests  [][2]int // byte ranges of test-only items
	consts map[string]string
	levels map[int]*rsLevel // by the offset of the chain's first token
	facts  []Fact
}

// rsLevel is one chain: an application, scope, resource or ServiceConfig, and what it wraps.
type rsLevel struct {
	file  *rsFile
	base  int
	kind  string // app, scope, resource, config, other
	path  string // scope or resource path, as written
	paths []string
	line  int
	mws   []rsMW
	cfgFn *rsConfigFn // the configure function whose parameter this level is
}

type rsMW struct {
	expr  string
	file  string
	line  int
	place string
}

type rsConfigFn struct {
	name, param string
	file        *rsFile
	start, end  int
	line        int
	callers     []*rsLevel // the levels whose .configure(...) names it
}

type rsHandler struct {
	name    string
	file    *rsFile
	methods []string
	path    string
	wraps   []string
	line    int
	reached bool
}

type rsParam struct {
	text, outer string
	line        int
}

// rsCtx is what a route inherits from the levels around it.
type rsCtx struct {
	prefixes []string
	mws      []rsMW // outermost first
	unknown  string
}

type rsResolver struct {
	root       string
	matcher    *gateMatcher
	files      map[string]*rsFile
	configFns  map[string][]*rsConfigFn
	handlers   map[string][]*rsHandler
	extractors map[string][]rsParam // "service\x00fn" -> parameters that may authenticate
	routes     []Route
	notes      []string
}

// resolveRust resolves the actix-web files among the Rust web facts and lists the Rust web
// frameworks it cannot read, one line each with the files that use it.
func resolveRust(facts []Fact, root string, gates *gateMatcher) ([]Route, []string, []string) {
	actix := map[string]bool{}
	others := map[string]map[string]bool{}
	byFile := map[string][]Fact{}
	for _, f := range facts {
		if !strings.HasSuffix(f.File, ".rs") || rsExcluded(f.File) {
			continue
		}
		byFile[f.File] = append(byFile[f.File], f)
		if f.Kind != "rust_web" {
			continue
		}
		fw := f.Metavars["$FW"]
		if fw == "actix_web" {
			actix[f.File] = true
		} else if name, ok := rsUnsupported[fw]; ok {
			if others[name] == nil {
				others[name] = map[string]bool{}
			}
			others[name][f.File] = true
		}
	}
	unsupported := rsUnsupportedLines(others)
	if len(actix) == 0 {
		return nil, nil, unsupported
	}
	r := &rsResolver{root: root, matcher: gates, files: map[string]*rsFile{}, configFns: map[string][]*rsConfigFn{},
		handlers: map[string][]*rsHandler{}, extractors: map[string][]rsParam{}}
	paths := make([]string, 0, len(actix))
	for p := range actix {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(p)))
		if err != nil {
			r.notes = append(r.notes, fmt.Sprintf("%s: not readable (%v)", p, err))
			continue
		}
		r.files[p] = r.index(p, string(raw), byFile[p])
	}
	r.resolve(paths)
	return dedupeRustRoutes(r.routes), r.notes, unsupported
}

func rsUnsupportedLines(others map[string]map[string]bool) []string {
	var out []string
	for name, files := range others {
		list := make([]string, 0, len(files))
		for f := range files {
			list = append(list, f)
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
		out = append(out, fmt.Sprintf("%s (Rust): %s", name, where))
	}
	sort.Strings(out)
	return out
}

// rsExcluded keeps examples, benchmarks and build output out: they are not the service's API.
func rsExcluded(file string) bool {
	for _, part := range strings.Split(file, "/") {
		switch part {
		case "examples", "benches", "target", "tests":
			return true
		}
	}
	return false
}

// index reads one file's facts: test items, constants, configure functions, route
// attributes, extractors and the levels of its chains.
func (r *rsResolver) index(path, src string, facts []Fact) *rsFile {
	f := &rsFile{path: path, src: src, consts: map[string]string{}, levels: map[int]*rsLevel{}}
	for _, fact := range facts {
		if fact.Kind == "rust_test" {
			if end := rsItemEnd(src, fact.End); end > fact.Start {
				f.tests = append(f.tests, [2]int{fact.Start, end})
			}
		}
	}
	for _, fact := range facts {
		if f.inTest(fact.Start) {
			continue
		}
		f.facts = append(f.facts, fact)
		switch fact.Kind {
		case "rust_const":
			f.consts[fact.Metavars["$N"]] = fact.Metavars["$V"]
		case "actix_config_fn":
			fn := &rsConfigFn{name: fact.Metavars["$F"], param: fact.Metavars["$C"], file: f, start: fact.Start,
				end: fact.End, line: fact.MetavarLines["$F"]}
			r.configFns[fn.name] = append(r.configFns[fn.name], fn)
		case "actix_handler":
			h := &rsHandler{name: fact.Metavars["$F"], file: f, path: fact.Metavars["$P"], line: fact.Line}
			if m := rsMethods[fact.Metavars["$A"]]; m != "" {
				h.methods = []string{m}
			}
			for _, arg := range rsAttrArgRe.FindAllStringSubmatch(f.text(fact, "$REST"), -1) {
				if arg[1] == "method" {
					h.methods = append(h.methods, strings.ToUpper(arg[2]))
				} else {
					h.wraps = append(h.wraps, arg[2])
				}
			}
			if len(h.methods) == 0 {
				h.methods = []string{"ANY"}
			}
			r.handlers[h.name] = append(r.handlers[h.name], h)
		case "actix_extractor":
			text := strings.TrimSpace(f.text(fact, "$T"))
			key := serviceOf(r.root, path) + "\x00" + fact.Metavars["$F"]
			r.extractors[key] = append(r.extractors[key], rsParam{
				text: f.text(fact, "$P") + ": " + text, outer: rsOuterType(text), line: fact.MetavarLines["$P"]})
		}
	}
	for _, fact := range f.facts {
		switch fact.Kind {
		case "actix_wrap", "actix_route", "actix_resource_route", "actix_resource_to", "actix_service", "actix_configure":
			level := r.level(f, fact.Start, fact.Line)
			if fact.Kind == "actix_wrap" {
				level.mws = append(level.mws, rsMW{f.text(fact, "$M"), path, fact.MetavarLines["$M"], ""})
			}
		}
	}
	return f
}

func (f *rsFile) inTest(offset int) bool {
	for _, t := range f.tests {
		if offset >= t[0] && offset < t[1] {
			return true
		}
	}
	return false
}

// text is a metavariable's source text (Opengrep's abstract content drops "::").
func (f *rsFile) text(fact Fact, name string) string {
	span, ok := fact.MetavarSpans[name]
	if !ok || span[0] < 0 || span[1] > len(f.src) || span[0] > span[1] {
		return fact.Metavars[name]
	}
	return f.src[span[0]:span[1]]
}

// level returns the level whose chain starts at base, classifying it on first use.
func (r *rsResolver) level(f *rsFile, base, line int) *rsLevel {
	if l, ok := f.levels[base]; ok {
		return l
	}
	l := &rsLevel{file: f, base: base, kind: "other", line: line}
	f.levels[base] = l
	head := f.src[base:]
	head = strings.TrimPrefix(head, "actix_web::")
	for _, fact := range f.facts {
		if fact.Start != base && fact.Start != base+len("actix_web::") {
			continue
		}
		switch fact.Kind {
		case "actix_app":
			l.kind = "app"
		case "actix_scope", "actix_resource":
			l.kind = strings.TrimPrefix(fact.Kind, "actix_")
			l.path = f.text(fact, "$P")
			l.line = fact.Line
		}
	}
	if l.kind == "other" {
		for _, fns := range r.configFns {
			for _, fn := range fns {
				if fn.file == f && base > fn.start && base < fn.end && rsStartsWithIdent(head, fn.param) {
					l.kind, l.cfgFn = "config", fn
				}
			}
		}
	}
	return l
}

func rsStartsWithIdent(text, ident string) bool {
	if ident == "" || !strings.HasPrefix(text, ident) {
		return false
	}
	rest := text[len(ident):]
	return rest == "" || !(rest[0] == '_' || rest[0] >= 'a' && rest[0] <= 'z' || rest[0] >= 'A' && rest[0] <= 'Z' ||
		rest[0] >= '0' && rest[0] <= '9')
}

// resolve links configure calls to their functions, then reads every route.
func (r *rsResolver) resolve(paths []string) {
	for _, p := range paths {
		f := r.files[p]
		if f == nil {
			continue
		}
		for _, fact := range f.facts {
			if fact.Kind != "actix_configure" {
				continue
			}
			name := rsConfigureTarget(f.text(fact, "$F"))
			targets := r.lookupConfig(f.path, name)
			if len(targets) == 0 {
				r.notes = append(r.notes, fmt.Sprintf("%s:%d .configure(%s): the function was not found",
					f.path, fact.Line, strings.TrimSpace(f.text(fact, "$F"))))
			}
			for _, fn := range targets {
				fn.callers = append(fn.callers, f.levels[fact.Start])
			}
		}
	}
	for _, p := range paths {
		f := r.files[p]
		if f == nil {
			continue
		}
		for _, fact := range f.facts {
			level := f.levels[fact.Start]
			switch fact.Kind {
			case "actix_route":
				if level.kind == "resource" {
					continue // a resource's .route takes one argument
				}
				path, ok := r.pathArg(f, f.text(fact, "$P"))
				if !ok {
					r.notes = append(r.notes, fmt.Sprintf("%s:%d route path %s is not a literal or a string constant",
						f.path, fact.MetavarLines["$P"], strings.TrimSpace(f.text(fact, "$P"))))
					continue
				}
				for _, ctx := range r.contexts(level, 0) {
					r.target(f, f.text(fact, "$T"), ctx.under(path, nil), fact.MetavarLines["$P"])
				}
			case "actix_resource_route":
				if level.kind == "resource" {
					for _, ctx := range r.contexts(level, 0) {
						r.target(f, f.text(fact, "$T"), ctx, level.line)
					}
				}
			case "actix_resource_to":
				if level.kind == "resource" {
					for _, ctx := range r.contexts(level, 0) {
						r.add(f.path, ctx, "ANY", strings.TrimSpace(f.text(fact, "$H")), level.line, nil, "")
					}
				}
			case "actix_service":
				for _, name := range rsServiceNames(f.text(fact, "$A")) {
					for _, h := range r.lookupHandler(f.path, name) {
						h.reached = true
						for _, ctx := range r.contexts(level, 0) {
							r.handler(h, ctx)
						}
					}
				}
			}
		}
	}
	// Handlers and configure functions nothing reached: their routes are listed as unknown.
	for _, name := range sortedKeys(r.handlers) {
		for _, h := range r.handlers[name] {
			if !h.reached {
				r.handler(h, rsCtx{unknown: fmt.Sprintf("handler %s has a route attribute, and no .service call registers it",
					h.name)})
			}
		}
	}
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// contexts returns what a level inherits, one context per way it is reached.
func (r *rsResolver) contexts(l *rsLevel, depth int) []rsCtx {
	if depth > 16 {
		return []rsCtx{{unknown: "the registrations nest deeper than this scan follows"}}
	}
	own := func(parent rsCtx) rsCtx {
		ctx := parent
		place := "the application"
		switch l.kind {
		case "scope", "resource":
			if path, ok := r.pathArg(l.file, l.path); ok {
				ctx = parent.under(path, nil)
			} else {
				ctx.unknown = fmt.Sprintf("the %s path %s is not a literal or a string constant", l.kind, strings.TrimSpace(l.path))
			}
			place = l.kind + " " + joinPaths(ctx.prefixes, "")
		case "config":
			place = "the configuration of " + l.cfgFn.name
		}
		mws := make([]rsMW, 0, len(l.mws))
		for _, mw := range l.mws {
			mw.place = place
			mws = append(mws, mw)
		}
		ctx.mws = append(append([]rsMW{}, ctx.mws...), mws...)
		return ctx
	}
	switch l.kind {
	case "app":
		return []rsCtx{own(rsCtx{})}
	case "config":
		if len(l.cfgFn.callers) == 0 {
			return []rsCtx{own(rsCtx{unknown: fmt.Sprintf("%s takes a ServiceConfig, and no .configure call names it",
				l.cfgFn.name)})}
		}
		var out []rsCtx
		for _, caller := range l.cfgFn.callers {
			for _, parent := range r.contexts(caller, depth+1) {
				out = append(out, own(parent))
			}
		}
		return out
	}
	// A scope, resource or other chain: the innermost .service(...) argument holding it.
	if parent := r.serviceParent(l); parent != nil {
		var out []rsCtx
		for _, ctx := range r.contexts(parent, depth+1) {
			out = append(out, own(ctx))
		}
		return out
	}
	what := "routes registered on " + strings.Fields(l.file.src[l.base:min(l.base+40, len(l.file.src))] + " ")[0]
	if l.kind == "scope" || l.kind == "resource" {
		what = fmt.Sprintf("the %s %s", l.kind, strings.TrimSpace(l.path))
	}
	return []rsCtx{own(rsCtx{unknown: what + " is not registered where this scan can follow it (a variable or a function's return value)"})}
}

// serviceParent is the level of the innermost .service(...) whose argument contains l.
func (r *rsResolver) serviceParent(l *rsLevel) *rsLevel {
	var best *Fact
	for i := range l.file.facts {
		fact := &l.file.facts[i]
		if fact.Kind != "actix_service" {
			continue
		}
		span, ok := fact.MetavarSpans["$A"]
		if !ok || l.base < span[0] || l.base >= span[1] {
			continue
		}
		if best == nil || span[1]-span[0] < best.MetavarSpans["$A"][1]-best.MetavarSpans["$A"][0] {
			best = fact
		}
	}
	if best == nil {
		return nil
	}
	return l.file.levels[best.Start]
}

func (c rsCtx) under(path string, mws []rsMW) rsCtx {
	next := rsCtx{prefixes: append(append([]string{}, c.prefixes...), path), unknown: c.unknown}
	next.mws = append(append([]rsMW{}, c.mws...), mws...)
	return next
}

// target reads web::get().to(h), web::route().guard(guard::Post()).to(h),
// web::method(Method::PUT).to(h) and their own .wrap(...).
func (r *rsResolver) target(f *rsFile, text string, ctx rsCtx, line int) {
	method := "ANY"
	if m := rsTargetRe.FindStringSubmatch(text); m != nil {
		if verb, ok := rsMethods[m[1]]; ok {
			method = verb
		}
	}
	for _, call := range rsCalls(text, "method", "guard") {
		if m := rsMethodRe.FindStringSubmatch(call); m != nil {
			if verb, ok := rsMethods[strings.ToLower(m[1])]; ok {
				method = verb
			}
		}
	}
	handlers := rsCalls(text, "to")
	if len(handlers) == 0 {
		return
	}
	var mws []rsMW
	for _, w := range append(rsCalls(text, "wrap"), rsCalls(text, "wrap_fn")...) {
		mws = append(mws, rsMW{w, f.path, line, "the route"})
	}
	r.add(f.path, ctx, method, handlers[len(handlers)-1], line, mws, "")
}

// rsCalls returns the argument text of every .name(...) call in text.
func rsCalls(text string, names ...string) []string {
	var out []string
	for _, name := range names {
		needle := "." + name + "("
		for at := 0; ; {
			i := strings.Index(text[at:], needle)
			if i < 0 {
				break
			}
			open := at + i + len(needle) - 1
			close := rsClose(text, open)
			if close < 0 {
				break
			}
			out = append(out, strings.TrimSpace(text[open+1:close]))
			at = close
		}
	}
	return out
}

// handler adds the routes of a handler with a route attribute.
func (r *rsResolver) handler(h *rsHandler, ctx rsCtx) {
	var mws []rsMW
	for _, w := range h.wraps {
		mws = append(mws, rsMW{w, h.file.path, h.line, "the handler attribute"})
	}
	inner := ctx.under(h.path, nil)
	for _, m := range h.methods {
		r.add(h.file.path, inner, m, h.name, h.line, mws, h.name)
	}
}

// rsConfigureTarget names the function .configure(...) calls: f, module::f, or the call in
// |cfg| f(cfg, &state) that passes the closure's parameter on.
func rsConfigureTarget(arg string) string {
	arg = strings.TrimSpace(arg)
	if m := rsPathRe.FindStringSubmatch(arg); m != nil {
		return m[1]
	}
	m := rsClosureRe.FindStringSubmatch(arg)
	if m == nil {
		return ""
	}
	call := regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*&?(?:mut\s+)?` + regexp.QuoteMeta(m[1]) + `\b`)
	if c := call.FindStringSubmatch(m[2]); c != nil {
		return c[1]
	}
	return ""
}

// rsServiceNames lists the handlers a .service(...) argument names: f, module::f or a tuple.
func rsServiceNames(arg string) []string {
	arg = strings.TrimSpace(arg)
	if strings.HasPrefix(arg, "(") && strings.HasSuffix(arg, ")") {
		var out []string
		for _, part := range strings.Split(arg[1:len(arg)-1], ",") {
			out = append(out, rsServiceNames(part)...)
		}
		return out
	}
	if m := rsPathRe.FindStringSubmatch(arg); m != nil {
		return []string{m[1]}
	}
	return nil
}

// lookupConfig finds configure functions by name: in the caller's file first, then its service.
func (r *rsResolver) lookupConfig(from, name string) []*rsConfigFn {
	var same, service []*rsConfigFn
	home := serviceOf(r.root, from)
	for _, fn := range r.configFns[name] {
		if fn.file.path == from {
			same = append(same, fn)
		} else if serviceOf(r.root, fn.file.path) == home {
			service = append(service, fn)
		}
	}
	if len(same) > 0 {
		return same
	}
	return service
}

func (r *rsResolver) lookupHandler(from, name string) []*rsHandler {
	var same, service []*rsHandler
	home := serviceOf(r.root, from)
	for _, h := range r.handlers[name] {
		if h.file.path == from {
			same = append(same, h)
		} else if serviceOf(r.root, h.file.path) == home {
			service = append(service, h)
		}
	}
	if len(same) > 0 {
		return same
	}
	return service
}

// pathArg reads a path argument: a string literal or a string constant of the same file.
func (r *rsResolver) pathArg(f *rsFile, text string) (string, bool) {
	text = strings.TrimSpace(text)
	if len(text) >= 2 && strings.HasPrefix(text, `"`) && strings.HasSuffix(text, `"`) && !strings.Contains(text[1:len(text)-1], `"`) {
		return text[1 : len(text)-1], true
	}
	if v, ok := f.consts[text]; ok {
		return v, true
	}
	return "", false
}

// add decides a route's protection: its own middleware first, then the levels around it,
// innermost first, then authentication extractors among the handler's parameters.
func (r *rsResolver) add(file string, ctx rsCtx, method, handler string, line int, mws []rsMW, fnName string) {
	path := normalizePath(rsParamRe.ReplaceAllString(joinPaths(ctx.prefixes, ""), "{$1}"))
	service := serviceOf(r.root, file)
	rt := Route{Service: service, Framework: "actix", Method: method, Path: path, Handler: handler, File: file,
		Line: line, Confidence: "high"}
	chain := append([]rsMW{}, mws...)
	for i := len(ctx.mws) - 1; i >= 0; i-- {
		chain = append(chain, ctx.mws[i])
	}
	authenticated, role := false, false
	var roles, others []string
	for _, mw := range chain {
		name := rsGateName(mw.expr)
		if !r.matcher.Matches(name) {
			others = append(others, fmt.Sprintf("%s:%d middleware %s on %s (does not match the gate list)",
				mw.file, mw.line, rsShown(mw.expr), mw.place))
			continue
		}
		authenticated = true
		rt.Evidence = append(rt.Evidence, fmt.Sprintf("%s:%d middleware %s on %s", mw.file, mw.line, rsShown(mw.expr), mw.place))
		if roleRe.MatchString(name) {
			role = true
			roles = append(roles, roleNames(mw.expr)...)
		}
	}
	if !authenticated {
		if fnName == "" {
			if m := rsPathRe.FindStringSubmatch(strings.TrimSpace(handler)); m != nil {
				fnName = m[1]
			}
		}
		for _, p := range r.extractors[service+"\x00"+fnName] {
			if p.outer != "" && p.outer != "Option" && r.matcher.Matches(p.outer) {
				authenticated, rt.Confidence = true, "medium"
				rt.Evidence = append(rt.Evidence, fmt.Sprintf("%s:%d handler %s takes %s, an authentication extractor",
					file, p.line, fnName, p.text))
				if roleRe.MatchString(p.outer) {
					role = true
				}
			}
		}
	}
	switch {
	case role:
		rt.Protection, rt.Roles = ProtRole, dedupe(roles)
	case authenticated:
		rt.Protection = ProtAuthenticated
	case ctx.unknown != "":
		rt.Protection, rt.Confidence = ProtUnknown, "low"
		rt.Evidence = append(rt.Evidence, fmt.Sprintf("%s:%d %s", file, line, ctx.unknown))
	default:
		rt.Protection = ProtPublic
		rt.Evidence = append(append(rt.Evidence, fmt.Sprintf("%s:%d no gate middleware on the route", file, line)), others...)
	}
	r.routes = append(r.routes, rt)
}

// rsOuterType is a parameter type's outer name: BearerAuth for BearerAuth, Json for
// web::Json<Login>, Option for Option<BearerAuth>.
func rsOuterType(text string) string {
	text = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(text), "&"))
	text = strings.TrimPrefix(text, "mut ")
	if i := strings.Index(text, "<"); i >= 0 {
		text = text[:i]
	}
	if m := rsPathRe.FindStringSubmatch(strings.TrimSpace(text)); m != nil {
		return m[1]
	}
	return ""
}

// rsGateName is the name a middleware is judged by: the function from_fn or wrap_fn wraps,
// else the callable itself (HttpAuthentication::bearer, Governor::new).
func rsGateName(expr string) string {
	name := callableName(expr)
	if rsAdapterRe.MatchString(name) {
		inner := strings.TrimSpace(expr[len(name):])
		inner = strings.TrimSuffix(strings.TrimPrefix(inner, "("), ")")
		return callableName(inner)
	}
	return name
}

// rsShown is a middleware as evidence shows it: from_fn(auth::jwt) as "auth::jwt (from_fn)",
// so the function that decides stays visible once evidence drops call arguments; anything
// else without its arguments.
func rsShown(expr string) string {
	expr = strings.Join(strings.Fields(expr), " ")
	if name := callableName(expr); rsAdapterRe.MatchString(name) {
		return rsGateName(expr) + " (" + name + ")"
	}
	return omitCallArguments(expr)
}

// dedupeRustRoutes merges a route reached twice in the same place: one protection keeps the
// route, different ones leave it unknown.
func dedupeRustRoutes(routes []Route) []Route {
	type key struct {
		method, path, file string
		line               int
	}
	index := map[key]int{}
	var out []Route
	for _, rt := range routes {
		k := key{rt.Method, rt.Path, rt.File, rt.Line}
		if i, ok := index[k]; ok {
			if out[i].Protection != rt.Protection {
				out[i].Protection, out[i].Confidence, out[i].Roles = ProtUnknown, "low", nil
				out[i].Evidence = append(out[i].Evidence, fmt.Sprintf("%s:%d reached again with other middleware", rt.File, rt.Line))
			}
			continue
		}
		index[k] = len(out)
		out = append(out, rt)
	}
	return out
}

// rsItemEnd returns the offset after the item that follows a test attribute ending at from:
// its closing brace, or its semicolon.
func rsItemEnd(src string, from int) int {
	i := from + len(rsTestItemRe.FindString(src[from:]))
	for i < len(src) {
		switch src[i] {
		case ';':
			return i + 1
		case '{':
			if close := rsClose(src, i); close > 0 {
				return close + 1
			}
			return len(src)
		}
		i++
	}
	return len(src)
}

// rsSkipNonCode advances past a Rust comment (line or nested block), string
// literal, raw string / raw byte string (r#"..."#, br#"..."#), or char literal
// ('a', '\n', '\”, '\u{...}') starting at src[i], while leaving lifetimes
// ('a, 'static) untouched. Returns the index immediately after the token.
func rsSkipNonCode(src string, i int) (int, bool) {
	n := len(src)
	if i >= n {
		return n, false
	}
	c := src[i]
	// Line comment: //...
	if c == '/' && i+1 < n && src[i+1] == '/' {
		j := i + 2
		for j < n && src[j] != '\n' {
			j++
		}
		return j, true
	}
	// Block comment: /* ... */ (Rust supports nested block comments).
	if c == '/' && i+1 < n && src[i+1] == '*' {
		depth := 1
		j := i + 2
		for j+1 < n && depth > 0 {
			if src[j] == '/' && src[j+1] == '*' {
				depth++
				j += 2
				continue
			}
			if src[j] == '*' && src[j+1] == '/' {
				depth--
				j += 2
				continue
			}
			j++
		}
		if depth > 0 {
			return n, true
		}
		return j, true
	}
	// Raw string / raw byte string: r"...", r#"..."#, br"...", br#"..."#.
	if (c == 'r' || (c == 'b' && i+1 < n && src[i+1] == 'r')) && (i == 0 || !rsWordByte(src[i-1])) {
		j := i + 1
		if c == 'b' {
			j++
		}
		hashes := 0
		for j < n && src[j] == '#' {
			hashes++
			j++
		}
		if j < n && src[j] == '"' {
			closer := `"` + strings.Repeat("#", hashes)
			if end := strings.Index(src[j+1:], closer); end >= 0 {
				return j + 1 + end + len(closer), true
			}
			return n, true
		}
	}
	// Quoted string literal: "..."
	if c == '"' {
		for j := i + 1; j < n; j++ {
			if src[j] == '\\' {
				j++
				continue
			}
			if src[j] == '"' {
				return j + 1, true
			}
		}
		return n, true
	}
	// Char literal: 'a', '\n', '\'', '\\', '\u{...}'; lifetimes ('a, 'static) are not quotes.
	if c == '\'' {
		if i+2 < n && src[i+1] == '\\' {
			// Start after the escaped byte (i+3) so '\'' does not stop on the escaped quote.
			limit := min(n, i+16)
			if end := strings.IndexByte(src[i+3:limit], '\''); end >= 0 {
				return i + 3 + end + 1, true
			}
		} else if i+2 < n && src[i+1] != '\'' && src[i+1] != '\n' && src[i+2] == '\'' {
			return i + 3, true
		}
	}
	return i, false
}

// rsFindBodyBrace scans forward from from to the first top-level `{` opening a
// Rust function or closure body, skipping comments, strings, char literals, and
// balanced `(...)` / `[...]` headers. Returns -1 if a top-level `;` appears first.
func rsFindBodyBrace(src string, from int) int {
	parenDepth, bracketDepth := 0, 0
	for i := from; i < len(src); i++ {
		if next, ok := rsSkipNonCode(src, i); ok {
			i = next - 1
			continue
		}
		switch src[i] {
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case '[':
			bracketDepth++
		case ']':
			if bracketDepth > 0 {
				bracketDepth--
			}
		case ';':
			if parenDepth == 0 && bracketDepth == 0 {
				return -1
			}
		case '{':
			if parenDepth == 0 && bracketDepth == 0 {
				return i
			}
		}
	}
	return -1
}

// rsClose returns the offset of the bracket closing src[open], skipping strings, raw strings,
// char literals and comments (lifetimes such as 'static are not quotes), or -1.
func rsClose(src string, open int) int {
	depth := 0
	for i := open; i < len(src); i++ {
		if next, ok := rsSkipNonCode(src, i); ok {
			i = next - 1
			continue
		}
		switch src[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func rsWordByte(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}
