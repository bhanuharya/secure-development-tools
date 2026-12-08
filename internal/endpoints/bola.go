package endpoints

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/bhanuharya/secure-development-tools/internal/config"
	"github.com/bhanuharya/secure-development-tools/internal/finding"
)

// AnalyzeWithRoot runs Analyze plus source-backed handler logic-abuse checks
// (BOLA/IDOR unscoped object access) and deterministic security invariants from
// .secure-dev/invariants.yaml when present. When root is empty, it falls back
// cleanly to route-only Analyze.
func AnalyzeWithRoot(root string, inv *Inventory, cfg config.EndpointsCfg) ([]*finding.Finding, error) {
	base, err := Analyze(inv, cfg)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(root) == "" || inv == nil || len(inv.Routes) == 0 {
		return base, nil
	}
	invDoc, err := LoadInvariants(root)
	if err != nil {
		return nil, err
	}
	rules, err := newConventionRules(cfg)
	if err != nil {
		return nil, err
	}
	cleanInv := sanitizeInventory(inv)
	bolaFindings := analyzeBOLA(root, cleanInv, rules)
	webhookFindings := analyzeWebhooks(root, cleanInv)
	driftFindings := analyzeOpenAPIDrift(root, cleanInv)
	invFindings := EvaluateInvariants(root, inv, invDoc)
	if len(bolaFindings) == 0 && len(webhookFindings) == 0 && len(driftFindings) == 0 && len(invFindings) == 0 {
		return base, nil
	}
	// Avoid duplicating a route that already received a higher-severity route finding.
	covered := make(map[string]bool, len(base))
	for _, f := range base {
		ep, _ := f.Metadata["endpoint"].(string)
		path := ""
		line := 0
		if f.Location != nil {
			path = f.Location.Path
			if f.Location.StartLine != nil {
				line = *f.Location.StartLine
			}
		}
		covered[fmt.Sprintf("%s|%s|%d", ep, path, line)] = true
	}
	merged := append([]*finding.Finding{}, base...)
	extra := make([]*finding.Finding, 0, len(bolaFindings)+len(webhookFindings)+len(driftFindings))
	extra = append(extra, bolaFindings...)
	extra = append(extra, webhookFindings...)
	extra = append(extra, driftFindings...)
	for _, f := range extra {
		ep, _ := f.Metadata["endpoint"].(string)
		key := fmt.Sprintf("%s|%s|%d", ep, f.Location.Path, *f.Location.StartLine)
		if covered[key] {
			continue
		}
		covered[key] = true
		merged = append(merged, f)
	}
	// Explicit repo security invariants are always reported (never masked by
	// heuristic convention warnings).
	merged = append(merged, invFindings...)
	sortFindings(merged)
	for i, f := range merged {
		f.ID = fmt.Sprintf("endpoints:%05d", i+1)
	}
	return merged, nil
}

// pathParamRe extracts `{name}` template parameters from normalized route paths.
var pathParamRe = regexp.MustCompile(`\{([A-Za-z_][A-Za-z0-9_-]*)\}`)

// nonObjectParamRe lists path parameters that typically select a catalog,
// language, format, or pagination slice rather than a user-owned record.
var nonObjectParamRe = regexp.MustCompile(`(?i)^(version|ver|v|lang|language|locale|country|currency|region|zone|format|ext|page|slug|category|type|kind|status|tag|topic|code|state)$`)

// objectParamRe identifies path parameters that name a specific object/record.
var objectParamRe = regexp.MustCompile(`(?i)^(id|uuid|guid|pk|key|.*_?id|.*Id|.*Uuid|.*UUID|account|order|user|invoice|wallet|payment|transfer|document|doc|file|record|profile|customer|client|client_?code|acnt_?no|acnt_?number|account_?no|account_?number|cif|cif_?no|cif_?number|sid|sid_?no|member|ticket|loan|card|project|org|tenant|subscription|session|tx|transaction)$`)

// directDataAccessRe matches unmistakable repository / ORM / SQL calls that
// fetch, update, or delete a record directly from a store.
var directDataAccessRe = regexp.MustCompile(
	`\b(` +
		`findById|getById|getReferenceById|deleteById|removeById|updateById|existsById|findOneById|` +
		`FindByID|FindById|GetByID|GetById|DeleteByID|DeleteById|UpdateByID|UpdateById|` +
		`findUnique|findUniqueOrThrow|findFirst|findFirstOrThrow|findByPk|findByIdAndUpdate|findByIdAndDelete|findByIdAndRemove|deleteOne|updateOne|findOneAndUpdate|findOneAndDelete|` +
		`get_object_or_404|QueryRow|QueryRowContext|ExecContext|` +
		`sqlx::query(?:_as|_scalar)?!?|query_as!|query_scalar!|` +
		`diesel::(?:delete|update)|` +
		`db\.(?:First|Take|Find|Delete|Updates|Update|Save|Model|Where|Exec|QueryRow|query|get|execute|scalar|scalars|delete)|` +
		`(?:objects|session)\.(?:get|filter|query|delete|execute|scalar|scalars)` +
		`)\s*\(` +
		`|(?:(?:::|\.)(find_by_id|delete_by_id|find_one|fetch_one|fetch_optional|fetch_all|get_result)(?:::<[^>]+>)?)\s*\(` +
		`|(?i)\b(?:SELECT\s+.+\s+FROM\s+\w+\s+WHERE|UPDATE\s+\w+\s+SET\s+.+\s+WHERE|DELETE\s+FROM\s+\w+\s+WHERE)\b`,
)

// ownershipQueryRe matches repository/ORM calls whose name or query explicitly
// scopes the object lookup to the caller, owner, user, account, or tenant.
var ownershipQueryRe = regexp.MustCompile(
	`(?i)\b(?:find|get|delete|remove|update|exists)\w*ByIdAnd(?:User|Owner|Tenant|Account|Member|Org|Organization|Customer|Client|Caller|Creator|Author)\w*\s*\(` +
		`|(?i)\b(?:find|get|delete|remove|update|exists)\w*_by_id_and_(?:user|owner|tenant|account|member|org|organization|customer|client|caller|creator|author)\w*\s*\(` +
		`|(?i)\b(?:find|get|delete|update)\w*(?:ForUser|ForOwner|ForTenant|OwnedBy|ByOwner|_for_user|_for_owner|_for_tenant|_owned_by)\w*\s*\(` +
		`|(?i)\bWHERE\b[^;'"` + "`" + `\n]*\b(?:user_id|owner_id|tenant_id|account_id|org_id|customer_id|client_id|created_by)\s*=` +
		`|(?i)\.(?:filter|filter_by|where)\s*\([^)]*\b(?:user_id|owner_id|tenant_id|account_id|org_id|customer_id|client_id|created_by)\s*={1,2}`,
)

// principalBindingRe detects references to the authenticated caller, principal,
// session user, JWT claims, tenant, or explicit ownership verification inside
// a handler signature or body.
var principalBindingRe = regexp.MustCompile(
	`\b(` +
		`Principal|Authentication|AuthenticationPrincipal|SecurityContextHolder|SecurityUtils|` +
		`getUserPrincipal|getCurrentUser|currentUser|current_user|get_current_user|loggedInUser|authUser|sessionUser|` +
		`AuthenticatedUser|AuthUser|CurrentUser|UserClaims|TokenClaims|ReqData|Identity|` +
		`req\.user|req\.auth|req\.session|request\.user|ctx\.user|context\.user|` +
		`c\.Locals|ctx\.Locals|c\.UserContext|r\.Context\(\)\.Value|` +
		`userFromContext|callerFromContext|principalFromContext|actorFromContext|tenantFromContext|` +
		`claims\.|jwtClaims|tokenClaims|` +
		`checkOwner\w*|verifyOwner\w*|assertOwner\w*|ensureOwner\w*|isOwner\w*|canAccess\w*|authorize\w*` +
		`)\b` +
		`|\.extensions\(\)\.(?:get|get_mut)\b` +
		`|\b(?:auth|bearer|token)\.token\s*\(` +
		`|(?i)\bc\.Get\s*\(\s*["'](?:user|uid|sub|subject|principal|claims|account|tenant|owner|caller|actor|member|auth)[^"']*["']\s*\)` +
		`|(?i)\b(?:caller|current|auth|session|logged_?in|verified)_?(?:user|account|tenant|owner|member|org)_?(?:id)?\b`,
)

// logCallStartRe matches the start of standalone logging calls and macros
// (single-line or multi-line), including bare Rust tracing/log macros
// (trace!, debug!, info!, warn!, error!), so logging caller identity does not
// falsely count as scoping data access to the caller.
var logCallStartRe = regexp.MustCompile(
	`(?im)(?:^|[;{}])\s*(?:` +
		`(?:this\.)?(?:log|logger|slog|zerolog|zap|console|fmt|logging)\s*\.\s*(?:trace|debug|info|warn|warning|error|fatal|log|print|printf|println|infof|debugf|warnf|errorf)|` +
		`(?:(?:tracing|log)::)?(?:trace|debug|info|warn|error)!|` +
		`(?:println|eprintln)!` +
		`)\s*\(`,
)

// objectPathParams returns the object-identifying `{param}` names in path.
func objectPathParams(path string) []string {
	matches := pathParamRe.FindAllStringSubmatch(path, -1)
	if len(matches) == 0 {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, m := range matches {
		name := m[1]
		if seen[name] || nonObjectParamRe.MatchString(name) {
			continue
		}
		if objectParamRe.MatchString(name) {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

type bolaCandidate struct {
	route           Route
	params          []string
	fromInput       bool
	dataAccess      string
	endLine         int
	backOfficeStaff bool
}

type boundPeer struct {
	handler string
	file    string
	line    int
}

// credentialOrContactWords are whole-word tokens in route paths or handler
// names that indicate a state-changing BOLA endpoint can take over an account.
var credentialOrContactWords = map[string]bool{
	"password": true,
	"passwd":   true,
	"pin":      true,
	"otp":      true,
	"email":    true,
	"mobile":   true,
	"phone":    true,
	"mfa":      true,
	"session":  true,
	"token":    true,
}

// splitIdentifierWords splits s on non-ASCII letters and camelCase boundaries,
// returning lowercased whole words ("reset-pin", "resetPin", "reset_pin" all
// yield "reset" and "pin"; "shipping", "mapping", "opinion", "tokenizer" stay
// intact and do not match "pin" or "token").
func splitIdentifierWords(s string) []string {
	var words []string
	n := len(s)
	start := -1
	isLower := func(b byte) bool { return b >= 'a' && b <= 'z' }
	isUpper := func(b byte) bool { return b >= 'A' && b <= 'Z' }
	isLetter := func(b byte) bool { return isLower(b) || isUpper(b) }
	for i := 0; i < n; i++ {
		b := s[i]
		if !isLetter(b) {
			if start >= 0 {
				words = append(words, strings.ToLower(s[start:i]))
				start = -1
			}
			continue
		}
		if start < 0 {
			start = i
			continue
		}
		prev := s[i-1]
		if isUpper(b) && (isLower(prev) || (i+1 < n && isLower(s[i+1]))) {
			words = append(words, strings.ToLower(s[start:i]))
			start = i
		}
	}
	if start >= 0 {
		words = append(words, strings.ToLower(s[start:]))
	}
	return words
}

func hasCredentialOrContactWord(s string) bool {
	for _, w := range splitIdentifierWords(s) {
		if credentialOrContactWords[w] {
			return true
		}
	}
	return false
}

// bolaImpact classifies a BOLA finding from its HTTP verb and target resource:
// state-changing credential/contact routes are account-takeover, other state
// changes are logic-abuse, and reads (GET/HEAD) are data-exposure.
func bolaImpact(rt Route) string {
	if !isStateChanging(rt.Method) {
		return "data-exposure"
	}
	if hasCredentialOrContactWord(rt.Path) || hasCredentialOrContactWord(rt.Handler) {
		return "account-takeover"
	}
	return "logic-abuse"
}

func analyzeBOLA(root string, inv *Inventory, rules *conventionRules) []*finding.Finding {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil
	}
	if resolved, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = resolved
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

	idx := newCalleeIndex(absRoot)
	var out []*finding.Finding
	for _, svc := range services {
		var candidates []bolaCandidate
		var peers []boundPeer
		for _, rt := range byService[svc] {
			// BOLA check targets authenticated user-facing routes: role-gated
			// admin endpoints and public/unknown/denied routes are handled by
			// route-level rules.
			if rt.Protection != ProtAuthenticated {
				continue
			}
			if rules.isPublicPath(rt.Path) {
				continue
			}
			body, handlerFile, endLine, ok := extractHandlerBodyWithIndex(idx, absRoot, rt)
			if !ok || strings.TrimSpace(body) == "" {
				continue // soundness: unreadable or unresolvable handler -> stay silent
			}
			params := objectPathParams(rt.Path)
			fromInput := false
			if len(params) == 0 {
				params = objectInputParams(rt.Framework, body)
				if len(params) > 0 {
					fromInput = true
				} else if !handlerHasBodyOrQueryInput(rt.Framework, body) {
					continue
				}
			}
			if hasPrincipalOrOwnershipCheck(body) {
				if len(params) > 0 {
					peers = append(peers, boundPeer{handler: rt.Handler, file: rt.File, line: rt.Line})
				}
				continue
			}
			access := findDirectDataAccess(body)
			calleeBody := ""
			if access == "" {
				var calleeBound bool
				access, calleeBody, calleeBound = resolveOneHopCallee(idx, rt, handlerFile, body, endLine)
				if calleeBound {
					if len(params) > 0 {
						peers = append(peers, boundPeer{handler: rt.Handler, file: rt.File, line: rt.Line})
					}
					continue
				}
				if access == "" {
					continue // soundness: only flag concrete direct or unambiguous 1-hop store access
				}
			}
			if len(params) == 0 {
				params = objectCalleeInputParams(rt.Framework, calleeBody)
				if len(params) == 0 {
					continue
				}
				fromInput = true
			}
			if isReferenceDataWithoutOwner(idx, rt, params, body, calleeBody) {
				continue
			}
			candidates = append(candidates, bolaCandidate{
				route:           rt,
				params:          params,
				fromInput:       fromInput,
				dataAccess:      access,
				endLine:         endLine,
				backOfficeStaff: isBackOfficeStaffRoute(rt),
			})
		}
		for _, cand := range candidates {
			out = append(out, bolaFinding(cand, peers))
		}
	}
	return out
}

// stripLogCalls removes standalone logging calls and macros (including
// multi-line calls and bare Rust info!/debug!/warn!/error!/trace! macros) by
// balancing parentheses from the opening `(` of each log call.
func stripLogCalls(code string) string {
	var b strings.Builder
	b.Grow(len(code))
	cursor := 0
	for cursor < len(code) {
		loc := logCallStartRe.FindStringIndex(code[cursor:])
		if loc == nil {
			b.WriteString(code[cursor:])
			break
		}
		matchStart := cursor + loc[0]
		openParen := cursor + loc[1] - 1
		// Keep a leading statement delimiter (`;`, `{`, `}`) matched by logCallStartRe.
		callStart := matchStart
		if code[callStart] == ';' || code[callStart] == '{' || code[callStart] == '}' {
			callStart++
		}
		b.WriteString(code[cursor:callStart])
		end := scanBalancedCallEnd(code, openParen)
		// Consume optional trailing whitespace + semicolon on the same line.
		for end < len(code) && (code[end] == ' ' || code[end] == '\t') {
			end++
		}
		if end < len(code) && code[end] == ';' {
			end++
		}
		b.WriteByte(' ')
		cursor = end
	}
	return b.String()
}

// scanBalancedCallEnd returns the offset immediately after the `)` closing
// code[openParen], skipping double-quoted strings and single-line single-quoted
// strings/chars. If unbalanced, it stops at the end of the line.
func scanBalancedCallEnd(code string, openParen int) int {
	depth := 0
	n := len(code)
	for i := openParen; i < n; i++ {
		switch code[i] {
		case '"':
			for i++; i < n && code[i] != '"'; i++ {
				if code[i] == '\\' {
					i++
				}
			}
		case '\'':
			// Skip JS/Python single-quoted string or Rust char literal only if
			// closed on the same line, so Rust lifetimes ('a, 'static) never
			// consume code past the line.
			lineEnd := i + 1
			for lineEnd < n && code[lineEnd] != '\n' {
				lineEnd++
			}
			for j := i + 1; j < lineEnd; j++ {
				if code[j] == '\\' {
					j++
					continue
				}
				if code[j] == '\'' {
					i = j
					break
				}
			}
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	// Unbalanced fallback: stop at end of the opening line.
	end := openParen
	for end < n && code[end] != '\n' {
		end++
	}
	return end
}

func findDirectDataAccess(code string) string {
	m := directDataAccessRe.FindStringSubmatch(code)
	if len(m) == 0 {
		return ""
	}
	if len(m) > 1 && m[1] != "" {
		return m[1]
	}
	if len(m) > 2 && m[2] != "" {
		return m[2]
	}
	// SQL match: return a short redacted summary rather than raw query text.
	upper := strings.ToUpper(strings.TrimSpace(m[0]))
	switch {
	case strings.HasPrefix(upper, "DELETE"):
		return "SQL DELETE ... WHERE"
	case strings.HasPrefix(upper, "UPDATE"):
		return "SQL UPDATE ... WHERE"
	default:
		return "SQL SELECT ... WHERE"
	}
}

func bolaFinding(cand bolaCandidate, peers []boundPeer) *finding.Finding {
	rt := cand.route
	paramKind := "object parameter"
	paramList := "{" + strings.Join(cand.params, "}, {") + "}"
	if cand.fromInput {
		paramKind = "query/body object parameter"
		paramList = strings.Join(cand.params, ", ")
	}
	peerNote := ""
	confidence := "medium"
	if len(peers) > 0 {
		confidence = "high"
		p := peers[0]
		name := p.handler
		if name == "" {
			name = "a peer handler"
		}
		peerNote = fmt.Sprintf(" Peer handler %s (%s:%d) in this service binds caller identity before accessing objects.", name, p.file, p.line)
	}
	backOfficeNote := ""
	if cand.backOfficeStaff {
		confidence = "low"
		backOfficeNote = " Route is under an admin, back-office, or internal prefix behind a role or staff gate, where cross-customer access may be intentional."
	}
	msg := fmt.Sprintf("%s %s accepts %s %s and performs direct store access (%s) without referencing the authenticated caller, owner, or tenant.%s%s Any logged-in user who guesses or enumerates %s may read or modify another user's record (BOLA/IDOR). Scope the query to the authenticated principal or tenant ID.",
		rt.Method, rt.shownPath(), paramKind, paramList, cand.dataAccess, peerNote, backOfficeNote, paramList)
	severity := "warning"
	if isStateChanging(rt.Method) {
		severity = "error"
	}
	f := newConventionFinding(rt, RuleBolaUnscopedObjectAccess,
		"Authenticated object route accesses store without caller ownership check",
		"Derive the caller or tenant identity from the verified session/token and filter the database query (or verify record ownership) before returning or mutating the object.",
		[]string{"CWE-639"}, severity, msg)
	if cand.endLine > rt.Line {
		endLine := cand.endLine
		f.Location.EndLine = &endLine
	}
	f.Confidence = confidence
	f.Metadata["objectParams"] = cand.params
	if cand.fromInput {
		f.Metadata["paramSource"] = "query/body"
	}
	if cand.backOfficeStaff {
		f.Metadata["backOfficeStaff"] = true
	}
	f.Metadata["dataAccess"] = cand.dataAccess
	f.Metadata["impact"] = bolaImpact(rt)
	return f
}

// readConfinedFile reads rel under absRoot, rejecting path traversal or symlink
// escapes outside absRoot.
func readConfinedFile(absRoot, rel string) ([]byte, bool) {
	if rel == "" || filepath.IsAbs(rel) {
		return nil, false
	}
	full := filepath.Join(absRoot, filepath.FromSlash(rel))
	resolved, err := filepath.EvalSymlinks(full)
	if err != nil {
		return nil, false
	}
	if resolved != absRoot && !strings.HasPrefix(resolved, absRoot+string(filepath.Separator)) {
		return nil, false
	}
	raw, err := os.ReadFile(resolved)
	if err != nil {
		return nil, false
	}
	return raw, true
}

// extractHandlerBody locates the route's handler source (signature + body) for
// Spring, Go, Express/NestJS, Flask/FastAPI, and Rust actix-web. It also returns
// the 1-based closing line in rt.File when the handler body is anchored at
// rt.Line (0 when the named handler lives elsewhere in the file or in a sibling
// file). Returns ("", 0, false) whenever the body cannot be located cleanly.
func extractHandlerBody(absRoot string, rt Route) (string, int, bool) {
	body, _, endLine, ok := extractHandlerBodyWithFile(absRoot, rt)
	return body, endLine, ok
}

// extractHandlerBodyWithFile behaves like extractHandlerBody and additionally
// returns the repo-relative slash path of the file containing the extracted body.
func extractHandlerBodyWithFile(absRoot string, rt Route) (string, string, int, bool) {
	return extractHandlerBodyWithIndex(nil, absRoot, rt)
}

func extractHandlerBodyWithIndex(idx *calleeIndex, absRoot string, rt Route) (string, string, int, bool) {
	var src []byte
	var ok bool
	if idx != nil {
		src, ok = idx.readFile(rt.File)
	} else {
		src, ok = readConfinedFile(absRoot, rt.File)
	}
	if !ok {
		return "", "", 0, false
	}
	switch {
	case strings.HasPrefix(rt.Framework, "spring"):
		body, endLine, ok := extractBraceDeclFromLine(src, rt.Line)
		return body, rt.File, endLine, ok
	case rt.Framework == "flask" || rt.Framework == "fastapi":
		body, endLine, ok := extractPythonDefFromLine(src, rt.Line)
		return body, rt.File, endLine, ok
	case rt.Framework == "nestjs":
		body, endLine, ok := extractBraceDeclFromLine(src, rt.Line)
		return body, rt.File, endLine, ok
	case rt.Framework == "express":
		if body, endLine, ok := extractInlineJSFromLine(src, rt.Line); ok {
			return body, rt.File, endLine, true
		}
		body, endLine, ok := extractNamedJSHandler(src, rt.Handler)
		return body, rt.File, endLine, ok
	case rt.Framework == "actix":
		if body, endLine, ok := extractInlineRustFromLine(src, rt.Line); ok {
			return body, rt.File, endLine, true
		}
		return extractNamedRustHandler(absRoot, rt.File, src, rt.Handler)
	default:
		// Go frameworks: gin, echo, fiber, chi, nethttp.
		if body, endLine, ok := extractInlineGoFromLine(src, rt.Line); ok {
			return body, rt.File, endLine, true
		}
		return extractNamedGoHandler(absRoot, rt.File, src, rt.Handler)
	}
}

// lineStartOffset returns the byte offset of 1-based line in src.
func lineStartOffset(src []byte, line int) int {
	if line <= 1 {
		return 0
	}
	cur := 1
	for i, b := range src {
		if b == '\n' {
			cur++
			if cur == line {
				return i + 1
			}
		}
	}
	return -1
}

// lineNumberAt returns the 1-based line number of byte offset in src.
func lineNumberAt(src []byte, offset int) int {
	if offset < 0 {
		return 0
	}
	if offset > len(src) {
		offset = len(src)
	}
	return 1 + bytes.Count(src[:offset], []byte{'\n'})
}

// extractBalancedBlock returns src[sigStart : closeBrace+1] and the 1-based
// line of closeBrace starting from the first `{` at or after searchFrom,
// skipping strings and // or /* */ comments.
func extractBalancedBlock(src []byte, sigStart, searchFrom int) (string, int, bool) {
	open := -1
	quote := byte(0)
	for i := searchFrom; i < len(src); i++ {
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
		if c == ';' {
			return "", 0, false // abstract/interface declaration without a body
		}
		if c == '{' {
			open = i
			break
		}
	}
	if open < 0 {
		return "", 0, false
	}
	depth := 0
	quote = 0
	for i := open; i < len(src); i++ {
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
		switch c {
		case '"', '\'', '`':
			quote = c
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return string(src[sigStart : i+1]), lineNumberAt(src, i), true
			}
		}
	}
	return "", 0, false
}

// extractBraceDeclFromLine extracts a Spring/NestJS annotated method starting
// at or just after rt.Line.
func extractBraceDeclFromLine(src []byte, line int) (string, int, bool) {
	start := lineStartOffset(src, line)
	if start < 0 {
		return "", 0, false
	}
	return extractBalancedBlock(src, start, start)
}

// extractPythonDefFromLine extracts the `def` / `async def` block at or after
// decorator line `line`, stopping when indentation returns to or left of `def`,
// and returns the 1-based line of the handler body's last non-blank line.
func extractPythonDefFromLine(src []byte, line int) (string, int, bool) {
	lines := strings.Split(string(src), "\n")
	if line < 1 || line > len(lines) {
		return "", 0, false
	}
	defIdx := -1
	defIndent := 0
	for i := line - 1; i < len(lines) && i < line+15; i++ {
		trimmed := strings.TrimLeft(lines[i], " \t")
		if strings.HasPrefix(trimmed, "def ") || strings.HasPrefix(trimmed, "async def ") {
			defIdx = i
			defIndent = len(lines[i]) - len(trimmed)
			break
		}
	}
	if defIdx < 0 {
		return "", 0, false
	}
	end := defIdx + 1
	lastBodyIdx := defIdx
	for end < len(lines) {
		l := lines[end]
		trimmed := strings.TrimSpace(l)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			end++
			continue
		}
		indent := len(l) - len(strings.TrimLeft(l, " \t"))
		if indent <= defIndent {
			break
		}
		lastBodyIdx = end
		end++
	}
	return strings.Join(lines[defIdx:end], "\n"), lastBodyIdx + 1, true
}

func extractInlineGoFromLine(src []byte, line int) (string, int, bool) {
	start := lineStartOffset(src, line)
	if start < 0 {
		return "", 0, false
	}
	endLine := start
	for endLine < len(src) && src[endLine] != '\n' {
		endLine++
	}
	idx := strings.Index(string(src[start:endLine]), "func(")
	if idx < 0 {
		idx = strings.Index(string(src[start:endLine]), "func (")
	}
	if idx < 0 {
		return "", 0, false
	}
	return extractBalancedBlock(src, start+idx, start+idx)
}

func extractInlineJSFromLine(src []byte, line int) (string, int, bool) {
	start := lineStartOffset(src, line)
	if start < 0 {
		return "", 0, false
	}
	endLine := start
	for endLine < len(src) && src[endLine] != '\n' {
		endLine++
	}
	lineText := string(src[start:endLine])
	if !strings.Contains(lineText, "=>") && !strings.Contains(lineText, "function") {
		return "", 0, false
	}
	return extractBalancedBlock(src, start, start)
}

func extractNamedJSHandler(src []byte, handler string) (string, int, bool) {
	name := trailingIdentifier(handler)
	if name == "" {
		return "", 0, false
	}
	re := regexp.MustCompile(`(?m)(?:^|\s)(?:async\s+)?(?:function\s+` + regexp.QuoteMeta(name) + `\s*\(|(?:const|let|var)\s+` + regexp.QuoteMeta(name) + `\s*=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>)`)
	loc := re.FindIndex(src)
	if loc == nil {
		return "", 0, false
	}
	body, _, ok := extractBalancedBlock(src, loc[0], loc[0])
	return body, 0, ok
}

func extractNamedGoHandler(absRoot, relFile string, src []byte, handler string) (string, string, int, bool) {
	name := trailingIdentifier(handler)
	if name == "" {
		return "", "", 0, false
	}
	re := regexp.MustCompile(`(?m)^func\s+(?:\([^)]*\)\s+)?` + regexp.QuoteMeta(name) + `\s*\(`)
	if loc := re.FindIndex(src); loc != nil {
		body, _, ok := extractBalancedBlock(src, loc[0], loc[0])
		return body, relFile, 0, ok
	}
	// Check sibling non-test .go files in the same package directory.
	pkgDir := filepath.Dir(filepath.FromSlash(relFile))
	absDir := filepath.Join(absRoot, pkgDir)
	entries, err := os.ReadDir(absDir)
	if err != nil {
		return "", "", 0, false
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		siblingRel := filepath.ToSlash(filepath.Join(pkgDir, e.Name()))
		if siblingRel == relFile {
			continue
		}
		sibSrc, ok := readConfinedFile(absRoot, siblingRel)
		if !ok {
			continue
		}
		if loc := re.FindIndex(sibSrc); loc != nil {
			body, _, ok := extractBalancedBlock(sibSrc, loc[0], loc[0])
			return body, siblingRel, 0, ok
		}
	}
	return "", "", 0, false
}

// extractInlineRustFromLine extracts an actix-web attribute macro handler
// (#[get(...)] async fn ...) or inline closure handler anchored at line.
func extractInlineRustFromLine(src []byte, line int) (string, int, bool) {
	start := lineStartOffset(src, line)
	if start < 0 {
		return "", 0, false
	}
	endLine := start
	for endLine < len(src) && src[endLine] != '\n' {
		endLine++
	}
	trimmed := strings.TrimSpace(string(src[start:endLine]))
	if strings.HasPrefix(trimmed, "#[") ||
		strings.HasPrefix(trimmed, "fn ") ||
		strings.HasPrefix(trimmed, "async fn ") ||
		strings.HasPrefix(trimmed, "pub ") {
		return extractRustBalancedBlock(src, start, start)
	}
	if bar := strings.IndexByte(trimmed, '|'); bar >= 0 && strings.Contains(trimmed[bar:], "{") {
		if relBar := bytes.IndexByte(src[start:endLine], '|'); relBar >= 0 {
			return extractRustBalancedBlock(src, start+relBar, start+relBar)
		}
	}
	return "", 0, false
}

// extractNamedRustHandler finds `fn <name>(...) { ... }` in src or matching
// Rust module files under the same crate. When handler carries a module path
// (e.g. `orders::get` or `crate::handlers::orders::get`), or src imports the
// handler via `use ...::<name>`, only files matching that module path are
// considered so same-name handlers in sibling modules are never confused.
func extractNamedRustHandler(absRoot, relFile string, src []byte, handler string) (string, string, int, bool) {
	name := trailingIdentifier(handler)
	if name == "" {
		return "", "", 0, false
	}
	modParts := rustModuleParts(handler)
	re := regexp.MustCompile(`(?m)^\s*(?:pub(?:\s*\([^)]*\))?\s+)?(?:async\s+)?fn\s+` + regexp.QuoteMeta(name) + `\s*(?:<[^>]*>)?\s*\(`)

	// Unqualified handler (or self::<name>): prefer the route's own file first.
	if len(modParts) == 0 {
		if loc := re.FindIndex(src); loc != nil {
			body, _, ok := extractRustBalancedBlock(src, loc[0], loc[0])
			return body, relFile, 0, ok
		}
		// Check whether src imports the handler from a specific module (`use foo::bar::name`).
		modParts = rustUseModuleParts(src, name)
	} else {
		// Qualified handler may live in an inline `mod <last> { ... }` inside src.
		if body, ok := extractRustInlineModHandler(src, modParts[len(modParts)-1], re); ok {
			return body, relFile, 0, true
		}
	}

	// Walk sibling .rs files in the same crate/src directory (skipping tests/ and target/).
	searchDir := filepath.Dir(filepath.FromSlash(relFile))
	for dir := searchDir; dir != "" && dir != "."; dir = filepath.Dir(dir) {
		if filepath.Base(dir) == "src" {
			searchDir = dir
			break
		}
		if _, err := os.Stat(filepath.Join(absRoot, dir, "Cargo.toml")); err == nil {
			searchDir = dir
			break
		}
	}
	absSearch := filepath.Join(absRoot, searchDir)
	modSuffix := strings.Join(modParts, "/")
	routeDir := filepath.ToSlash(filepath.Dir(filepath.FromSlash(relFile)))

	type rsCandidate struct {
		rel  string
		body string
	}
	var matches []rsCandidate
	_ = filepath.WalkDir(absSearch, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			base := d.Name()
			if base == "target" || base == "tests" || base == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".rs") || strings.HasSuffix(d.Name(), "_test.rs") {
			return nil
		}
		rel, rerr := filepath.Rel(absRoot, p)
		if rerr != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if relSlash == relFile {
			return nil
		}
		if modSuffix != "" && !rustFileMatchesModule(relSlash, modSuffix) {
			return nil
		}
		sibSrc, ok := readConfinedFile(absRoot, relSlash)
		if !ok {
			return nil
		}
		if loc := re.FindIndex(sibSrc); loc != nil {
			if body, _, ok := extractRustBalancedBlock(sibSrc, loc[0], loc[0]); ok {
				matches = append(matches, rsCandidate{rel: relSlash, body: body})
			}
		}
		return nil
	})
	if len(matches) == 1 {
		return matches[0].body, matches[0].rel, 0, true
	}
	if len(matches) > 1 && modSuffix != "" {
		// Disambiguate nested modules with the same suffix by preferring the
		// file directly relative to the route file's directory or crate src dir.
		wantDirect := []string{
			routeDir + "/" + modSuffix + ".rs",
			routeDir + "/" + modSuffix + "/mod.rs",
			filepath.ToSlash(searchDir) + "/" + modSuffix + ".rs",
			filepath.ToSlash(searchDir) + "/" + modSuffix + "/mod.rs",
		}
		for _, want := range wantDirect {
			want = strings.TrimPrefix(want, "./")
			for _, m := range matches {
				if m.rel == want {
					return m.body, m.rel, 0, true
				}
			}
		}
	}
	return "", "", 0, false
}

// rustModuleParts extracts normalized module path segments from a Rust handler
// path such as `crate::handlers::orders::get` -> `["handlers", "orders"]`.
func rustModuleParts(handler string) []string {
	h := strings.TrimSpace(handler)
	if !strings.Contains(h, "::") {
		return nil
	}
	raw := strings.Split(h, "::")
	raw = raw[:len(raw)-1]
	var out []string
	for _, seg := range raw {
		seg = strings.TrimSpace(seg)
		switch seg {
		case "", "crate", "self", "super":
			continue
		default:
			out = append(out, seg)
		}
	}
	return out
}

// rustUseModuleParts looks for `use <mod>::<name>` or `use <mod>::{..., <name>, ...}`
// in src to recover the module path of an imported bare handler identifier.
func rustUseModuleParts(src []byte, name string) []string {
	re := regexp.MustCompile(`(?m)^\s*(?:pub(?:\s*\([^)]*\))?\s+)?use\s+([A-Za-z0-9_:]+)::(?:` +
		regexp.QuoteMeta(name) + `\b|\{[^}\n]*\b` + regexp.QuoteMeta(name) + `\b[^}\n]*\})`)
	m := re.FindSubmatch(src)
	if len(m) < 2 {
		return nil
	}
	return rustModuleParts(string(m[1]) + "::" + name)
}

func rustFileMatchesModule(relSlash, modSuffix string) bool {
	noExt := strings.TrimSuffix(relSlash, ".rs")
	if noExt == modSuffix || strings.HasSuffix(noExt, "/"+modSuffix) {
		return true
	}
	if strings.HasSuffix(noExt, "/mod") {
		modDir := strings.TrimSuffix(noExt, "/mod")
		if modDir == modSuffix || strings.HasSuffix(modDir, "/"+modSuffix) {
			return true
		}
	}
	return false
}

func extractRustInlineModHandler(src []byte, modName string, fnRe *regexp.Regexp) (string, bool) {
	modRe := regexp.MustCompile(`(?m)^\s*(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+` + regexp.QuoteMeta(modName) + `\s*\{`)
	loc := modRe.FindIndex(src)
	if loc == nil {
		return "", false
	}
	s := string(src)
	open := loc[1] - 1
	closeIdx := rsClose(s, open)
	if closeIdx < 0 {
		return "", false
	}
	modBody := src[open : closeIdx+1]
	if fnLoc := fnRe.FindIndex(modBody); fnLoc != nil {
		if body, _, ok := extractRustBalancedBlock(modBody, fnLoc[0], fnLoc[0]); ok {
			return body, true
		}
	}
	return "", false
}

// extractRustBalancedBlock extracts a Rust fn/closure block starting from the
// first `{` at or after searchFrom, delegating Rust string/raw-string/char/
// lifetime/comment lexing to rsFindBodyBrace and rsClose in resolve_rust.go.
func extractRustBalancedBlock(src []byte, sigStart, searchFrom int) (string, int, bool) {
	s := string(src)
	open := rsFindBodyBrace(s, searchFrom)
	if open < 0 {
		return "", 0, false
	}
	closeIdx := rsClose(s, open)
	if closeIdx < 0 {
		return "", 0, false
	}
	return s[sigStart : closeIdx+1], lineNumberAt(src, closeIdx), true
}

func trailingIdentifier(handler string) string {
	h := strings.TrimSpace(handler)
	if h == "" || strings.ContainsAny(h, " \t\n(") {
		return ""
	}
	if sep := strings.LastIndex(h, "::"); sep >= 0 {
		h = h[sep+2:]
	}
	if dot := strings.LastIndexByte(h, '.'); dot >= 0 {
		h = h[dot+1:]
	}
	for i, r := range h {
		valid := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_' || r == '$' || (i > 0 && r >= '0' && r <= '9')
		if !valid {
			return ""
		}
	}
	return h
}
