package endpoints

import (
	"path/filepath"
	"regexp"
	"strings"
)

// explicitOwnershipCallRe matches calls whose name explicitly asserts or checks
// caller ownership or object-level authorization.
var explicitOwnershipCallRe = regexp.MustCompile(
	`\b(?:checkOwner\w*|verifyOwner\w*|assertOwner\w*|ensureOwner\w*|isOwner\w*|canAccess\w*|authorize\w*|requireOwner\w*|validateOwner\w*|checkAccess\w*|verifyAccess\w*|assertAccess\w*|ensureAccess\w*|belongsTo\w*)\s*\(`,
)

// auditFieldPattern matches actor/audit metadata field names (createdBy,
// lastModifiedBy, updatedBy, etc.) that record who changed a row rather than
// scoping which row may be read or modified.
const auditFieldPattern = `(?:created_?by|create_?by|updated_?by|update_?by|modified_?by|last_?modified_?by|last_?updated_?by|deleted_?by|removed_?by|archived_?by|edited_?by|changed_?by|audited_?by|audit_?by|audit_?user|performed_?by|action_?by|submitted_?by|reviewed_?by|approved_?by)(?:_?(?:id|user|name|login))?`

var (
	auditSetterStartRe  = regexp.MustCompile(`(?i)(?:\.|->)\s*(?:set|with)?_?` + auditFieldPattern + `\s*\(`)
	auditMethodRefRe    = regexp.MustCompile(`(?i)\b[A-Za-z_][A-Za-z0-9_.]*(?:\(\))?\s*\.\s*ifPresent\s*\([^)]*::\s*(?:set|with)?` + auditFieldPattern + `\s*\)`)
	auditFieldAssignRe  = regexp.MustCompile(`(?i)(?:\.|->|\[\s*["'])` + auditFieldPattern + `(?:["']\s*\])?\s*=`)
	auditKVStartRe      = regexp.MustCompile(`(?i)(?:["']` + auditFieldPattern + `["']|\b` + auditFieldPattern + `)\s*:\s*`)
	auditHelperCallRe   = regexp.MustCompile(`(?i)\b(?:auditLog|auditLogger|auditService|auditTrail)\s*\.\s*[A-Za-z_][A-Za-z0-9_]*\s*\(`)
	scopingCallExprRe   = regexp.MustCompile(`((?:[A-Za-z_$][A-Za-z0-9_$]*(?:\.|::))*)([A-Za-z_$][A-Za-z0-9_$]*)!?\s*\(`)
	principalTypeWordRe = regexp.MustCompile(`\b(?:Principal|Authentication|AuthenticationPrincipal|UserDetails|AuthenticatedUser|AuthUser|CurrentUser|UserClaims|TokenClaims|ReqData|Identity|Claims)\b`)
	principalParamName  = regexp.MustCompile(`(?i)^(?:current_?user|auth_?user|logged_?in_?user|session_?user|principal|caller(?:_?id)?|actor_?user)$`)
	javaTypedParamRe    = regexp.MustCompile(`\b(?:Principal|Authentication|UserDetails|AuthenticatedUser|AuthUser|CurrentUser|UserClaims|TokenClaims|Identity|Claims)(?:<[^>\n]+>)?\s+([A-Za-z_][A-Za-z0-9_]*)\b`)
	typedColonParamRe   = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\s*:\s*[^,)]*\b(?:Principal|Authentication|UserDetails|AuthenticatedUser|AuthUser|CurrentUser|UserClaims|TokenClaims|ReqData|Identity|Claims)\b`)
	pyDependsParamRe    = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^,=)]*)?=\s*Depends\s*\([^)]*(?:current_user|auth|principal|user|caller|session|token|identity)[^)]*\)`)
	localVarAssignRe    = regexp.MustCompile(`^\s*(?:(?:final|const|let|var|val|mut)\s+)*(?:[A-Za-z_][A-Za-z0-9_<>?.,\[\]\s]*\s+)?([A-Za-z_][A-Za-z0-9_]*)(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*)?\s*:?=\s*(.+)$`)
	binaryCompareRe     = regexp.MustCompile(`([^;{}()\n,&|]+?)\s*(===|!==|==|!=)\s*([^;{}()\n,&|]+)`)
	equalityMethodRe    = regexp.MustCompile(`([A-Za-z_$][A-Za-z0-9_$.()]*)\s*\.\s*(?:equals|equalsIgnoreCase|compareTo|contains|includes|has|isEqualTo|isNotEqualTo)\s*\(`)
	staticEqualityRe    = regexp.MustCompile(`\b(?:Objects\.equals|strings\.EqualFold|subtle\.ConstantTimeCompare)\s*\(`)
	membershipOpRe      = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_.]*)\s+(?:not\s+)?in\s+([A-Za-z_][A-Za-z0-9_.()]*)`)
	principalAuthzCall  = regexp.MustCompile(`([A-Za-z_$][A-Za-z0-9_$.]*)\s*\.\s*(?:isAdmin|isStaff|hasRole|hasAnyRole|hasAuthority|hasPermission|owns|canAccess|canEdit|canView|canManage|isOwner)\s*\(`)
	sqlUpdateAuditRe    = regexp.MustCompile(`(?i)\bUPDATE\s+\w+\s+SET\b[^;]*\b(?:updated_by|modified_by|last_modified_by|created_by|deleted_by)\s*=`)
	sqlWhereOwnerRe     = regexp.MustCompile(`(?i)\bWHERE\b[^;'"` + "`" + `\n]*\b(?:user_id|owner_id|tenant_id|account_id|org_id|customer_id|client_id|created_by)\s*=`)
)

var nonPrincipalVarNames = map[string]bool{
	"_": true, "err": true, "ok": true, "nil": true, "null": true, "none": true,
	"true": true, "false": true, "ctx": true, "c": true, "r": true, "w": true,
	"req": true, "res": true, "resp": true, "request": true, "response": true,
	"db": true, "tx": true, "id": true, "row": true, "rows": true, "record": true,
	"result": true, "out": true, "data": true, "body": true, "payload": true, "dto": true,
	"order": true, "account": true, "entity": true, "item": true, "obj": true, "model": true,
	"q": true, "query": true, "sql": true, "stmt": true, "return": true, "if": true,
}

var nonScopingCallNames = map[string]bool{
	// Principal extraction & optional unwrapping
	"getContext": true, "getAuthentication": true, "getPrincipal": true, "getUserPrincipal": true,
	"getCurrentUser": true, "getCurrentUserLogin": true, "get_current_user": true,
	"getName": true, "getUsername": true, "getUserId": true, "getId": true,
	"userFromContext": true, "callerFromContext": true, "principalFromContext": true,
	"actorFromContext": true, "tenantFromContext": true,
	"Locals": true, "UserContext": true, "Value": true, "extensions": true,
	"orElse": true, "orElseThrow": true, "orElseGet": true, "isPresent": true, "isEmpty": true,
	"unwrap": true, "expect": true, "map": true, "flatMap": true,
	// Formatting, conversion, response, logging, tracing, metrics
	"of": true, "ofNullable": true, "valueOf": true, "toString": true, "trim": true,
	"toLowerCase": true, "toUpperCase": true, "to_string": true, "as_str": true, "to_owned": true,
	"clone": true, "into": true, "from": true, "String": true, "str": true, "int": true, "len": true,
	"Sprintf": true, "Printf": true, "Println": true, "Print": true, "format": true,
	"JSON": true, "json": true, "send": true, "Send": true, "Write": true, "WriteHeader": true,
	"Ok": true, "ok": true, "Status": true, "status": true, "Header": true, "SetHeader": true,
	"SetTag": true, "SetAttribute": true, "AddEvent": true, "Record": true, "Inc": true, "Observe": true,
	"log": true, "info": true, "debug": true, "warn": true, "error": true, "trace": true,
	"Info": true, "Debug": true, "Warn": true, "Error": true, "Trace": true,
}

var trivialCompareLiterals = map[string]bool{
	"": true, "null": true, "nil": true, "none": true, "undefined": true,
	"\"\"": true, "''": true, "``": true, "true": true, "false": true, "0": true,
}

// hasPrincipalOrOwnershipCheck reports whether code scopes object access to the
// authenticated caller through a condition, ownership comparison, or query /
// repository argument. Logging calls and audit-field writes (createdBy,
// updatedBy, lastModifiedBy, etc.) do not count.
func hasPrincipalOrOwnershipCheck(code string) bool {
	if strings.TrimSpace(code) == "" {
		return false
	}
	nonLog := stripLogCalls(code)
	if ownershipQueryRe.MatchString(nonLog) {
		return true
	}
	if explicitOwnershipCallRe.MatchString(nonLog) {
		return true
	}

	cleaned := stripAuditFieldWrites(nonLog)
	sig, body := splitFuncSigAndBody(cleaned)
	vars := collectPrincipalVars(sig, body)
	if len(vars) == 0 && !principalBindingRe.MatchString(body) {
		return false
	}
	return hasScopingPrincipalUse(body, vars)
}

func stripAuditFieldWrites(code string) string {
	s := auditMethodRefRe.ReplaceAllString(code, " ")
	s = stripBalancedCallsByStart(s, auditSetterStartRe)
	s = stripBalancedCallsByStart(s, auditHelperCallRe)
	s = stripAuditAssignments(s)
	s = stripAuditKVEntries(s)
	return s
}

func stripBalancedCallsByStart(code string, startRe *regexp.Regexp) string {
	var b strings.Builder
	b.Grow(len(code))
	cursor := 0
	for cursor < len(code) {
		loc := startRe.FindStringIndex(code[cursor:])
		if loc == nil {
			b.WriteString(code[cursor:])
			break
		}
		matchStart := cursor + loc[0]
		openParen := cursor + loc[1] - 1
		b.WriteString(code[cursor:matchStart])
		end := scanBalancedCallEnd(code, openParen)
		b.WriteByte(' ')
		cursor = end
	}
	return b.String()
}

func stripAuditAssignments(code string) string {
	var b strings.Builder
	b.Grow(len(code))
	cursor := 0
	for cursor < len(code) {
		loc := auditFieldAssignRe.FindStringIndex(code[cursor:])
		if loc == nil {
			b.WriteString(code[cursor:])
			break
		}
		matchStart := cursor + loc[0]
		eqPos := cursor + loc[1] - 1
		// Leave comparisons (`==`, `!=`) intact.
		if (eqPos+1 < len(code) && code[eqPos+1] == '=') || (eqPos > 0 && (code[eqPos-1] == '!' || code[eqPos-1] == '=' || code[eqPos-1] == '<' || code[eqPos-1] == '>')) {
			b.WriteString(code[cursor : eqPos+1])
			cursor = eqPos + 1
			continue
		}
		b.WriteString(code[cursor:matchStart])
		end := scanStatementEnd(code, eqPos+1)
		b.WriteByte(' ')
		cursor = end
	}
	return b.String()
}

func stripAuditKVEntries(code string) string {
	var b strings.Builder
	b.Grow(len(code))
	cursor := 0
	for cursor < len(code) {
		loc := auditKVStartRe.FindStringIndex(code[cursor:])
		if loc == nil {
			b.WriteString(code[cursor:])
			break
		}
		matchStart := cursor + loc[0]
		valStart := cursor + loc[1]
		// Avoid stripping `::` (Rust path or Java method ref).
		if valStart < len(code) && code[valStart] == ':' {
			b.WriteString(code[cursor : valStart+1])
			cursor = valStart + 1
			continue
		}
		b.WriteString(code[cursor:matchStart])
		end := scanKVValueEnd(code, valStart)
		b.WriteByte(' ')
		cursor = end
	}
	return b.String()
}

func scanStatementEnd(code string, start int) int {
	depth := 0
	n := len(code)
	quote := byte(0)
	for i := start; i < n; i++ {
		c := code[i]
		if quote != 0 {
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			quote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			} else {
				return i
			}
		case ';', '\n':
			if depth == 0 {
				return i
			}
		}
	}
	return n
}

func scanKVValueEnd(code string, start int) int {
	depth := 0
	n := len(code)
	quote := byte(0)
	for i := start; i < n; i++ {
		c := code[i]
		if quote != 0 {
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			quote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
			} else {
				return i
			}
		case ',', ';', '\n':
			if depth == 0 {
				return i
			}
		}
	}
	return n
}

func splitFuncSigAndBody(code string) (string, string) {
	trimmed := strings.TrimSpace(code)
	if strings.HasPrefix(trimmed, "def ") || strings.HasPrefix(trimmed, "async def ") || strings.HasPrefix(trimmed, "@") && strings.Contains(trimmed, "\ndef ") {
		if off := handlerBodyContentOffset("python", code); off > 0 && off <= len(code) {
			return code[:off], code[off:]
		}
	}
	if off := handlerBodyContentOffset("java", code); off > 0 && off <= len(code) {
		return code[:off], code[off:]
	}
	return "", code
}

func collectPrincipalVars(sig, body string) map[string]bool {
	vars := map[string]bool{}
	addVar := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" || nonPrincipalVarNames[strings.ToLower(name)] {
			return
		}
		vars[name] = true
	}

	// 1. Extract principal parameters from the function signature.
	if sig != "" {
		for _, m := range javaTypedParamRe.FindAllStringSubmatch(sig, -1) {
			addVar(m[1])
		}
		for _, m := range typedColonParamRe.FindAllStringSubmatch(sig, -1) {
			addVar(m[1])
		}
		for _, m := range pyDependsParamRe.FindAllStringSubmatch(sig, -1) {
			addVar(m[1])
		}
		// Plain parameter names like `current_user`, `principal`, `authUser` in untyped Python/JS.
		if open := strings.IndexByte(sig, '('); open >= 0 {
			if closeEnd := scanBalancedCallEnd(sig, open); closeEnd > open+1 {
				paramList := sig[open+1 : closeEnd-1]
				for _, part := range strings.Split(paramList, ",") {
					for _, w := range regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`).FindAllString(part, -1) {
						if principalParamName.MatchString(w) {
							addVar(w)
						}
					}
				}
			}
		}
	}

	// 2. Extract local variables initialized purely from principal expressions
	//    (2 passes so `u := userFromContext(ctx); uid := u.ID` propagates).
	lines := strings.Split(body, "\n")
	for pass := 0; pass < 2; pass++ {
		for _, line := range lines {
			m := localVarAssignRe.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			lhs := strings.TrimSpace(m[1])
			rhs := strings.TrimSpace(m[2])
			// Skip direct DB/repo queries on the RHS (`order := orderRepo.findByIdAndUserId(...)`).
			if directDataAccessRe.MatchString(rhs) || ownershipQueryRe.MatchString(rhs) {
				continue
			}
			if principalBindingRe.MatchString(rhs) || exprMentionsAnyVar(rhs, vars) {
				addVar(lhs)
			}
		}
	}
	return vars
}

func exprMentionsAnyVar(expr string, vars map[string]bool) bool {
	if len(vars) == 0 || strings.TrimSpace(expr) == "" {
		return false
	}
	for v := range vars {
		if containsIdentifier(expr, v) {
			return true
		}
	}
	return false
}

func containsIdentifier(text, ident string) bool {
	if ident == "" || !strings.Contains(text, ident) {
		return false
	}
	n := len(text)
	m := len(ident)
	for i := 0; i+m <= n; {
		idx := strings.Index(text[i:], ident)
		if idx < 0 {
			return false
		}
		pos := i + idx
		leftOK := pos == 0 || !isIdentByte(text[pos-1])
		rightOK := pos+m == n || !isIdentByte(text[pos+m])
		if leftOK && rightOK {
			return true
		}
		i = pos + 1
	}
	return false
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func exprHasPrincipal(expr string, vars map[string]bool) bool {
	if strings.TrimSpace(expr) == "" {
		return false
	}
	return principalBindingRe.MatchString(expr) || exprMentionsAnyVar(expr, vars)
}

func isTrivialLiteralSide(s string) bool {
	trimmed := strings.ToLower(strings.TrimSpace(strings.Trim(s, "()!;")))
	if trivialCompareLiterals[trimmed] {
		return true
	}
	if strings.HasPrefix(trimmed, "len(") {
		return true
	}
	return false
}

func hasScopingPrincipalUse(body string, vars map[string]bool) bool {
	// 1. Direct authorization/role method called on a principal object (`currentUser.isAdmin()`, `user.hasRole(...)`).
	for _, m := range principalAuthzCall.FindAllStringSubmatch(body, -1) {
		if exprHasPrincipal(m[1], vars) {
			return true
		}
	}

	// 2. Ownership comparisons (`==`, `!=`, `===`, `!==`) where one side is a
	//    principal token and the other side is a non-trivial value (not null/nil/"").
	for _, m := range binaryCompareRe.FindAllStringSubmatch(body, -1) {
		lhs := strings.TrimSpace(m[1])
		rhs := strings.TrimSpace(m[3])
		if exprHasPrincipal(lhs, vars) && !isTrivialLiteralSide(rhs) {
			return true
		}
		if exprHasPrincipal(rhs, vars) && !isTrivialLiteralSide(lhs) {
			return true
		}
	}

	// 3. Equality / membership method calls (`order.getOwnerId().equals(currentUser)`, `Objects.equals(a, b)`).
	for _, loc := range equalityMethodRe.FindAllStringSubmatchIndex(body, -1) {
		recv := strings.TrimSpace(body[loc[2]:loc[3]])
		openParen := loc[1] - 1
		closeEnd := scanBalancedCallEnd(body, openParen)
		if closeEnd <= openParen+1 {
			continue
		}
		arg := strings.TrimSpace(body[openParen+1 : closeEnd-1])
		if exprHasPrincipal(recv, vars) && !isTrivialLiteralSide(arg) {
			return true
		}
		if exprHasPrincipal(arg, vars) && !isTrivialLiteralSide(recv) {
			return true
		}
	}
	for _, loc := range staticEqualityRe.FindAllStringIndex(body, -1) {
		openParen := loc[1] - 1
		closeEnd := scanBalancedCallEnd(body, openParen)
		if closeEnd <= openParen+1 {
			continue
		}
		args := strings.Split(body[openParen+1:closeEnd-1], ",")
		if len(args) >= 2 {
			a, b := strings.TrimSpace(args[0]), strings.TrimSpace(args[1])
			if (exprHasPrincipal(a, vars) && !isTrivialLiteralSide(b)) ||
				(exprHasPrincipal(b, vars) && !isTrivialLiteralSide(a)) {
				return true
			}
		}
	}
	for _, m := range membershipOpRe.FindAllStringSubmatch(body, -1) {
		if (exprHasPrincipal(m[1], vars) && !isTrivialLiteralSide(m[2])) ||
			(exprHasPrincipal(m[2], vars) && !isTrivialLiteralSide(m[1])) {
			return true
		}
	}

	// 4. Query, repository, filter, or non-setter/non-response call arguments.
	for _, m := range scopingCallExprRe.FindAllStringSubmatchIndex(body, -1) {
		fullStart := m[0]
		if isPrecededByDeclOrNew(body, fullStart) {
			continue
		}
		chain := body[m[2]:m[3]]
		name := body[m[4]:m[5]]
		openParen := m[1] - 1
		closeEnd := scanBalancedCallEnd(body, openParen)
		if closeEnd <= openParen+2 {
			continue
		}
		if isNonScopingCall(chain, name) {
			continue
		}
		argText := strings.TrimSpace(body[openParen+1 : closeEnd-1])
		if argText == "" || !exprHasPrincipal(argText, vars) {
			continue
		}
		// A SQL UPDATE whose SET writes an audit column and whose WHERE has no
		// owner column does not scope which record is changed.
		if sqlUpdateAuditRe.MatchString(argText) && !sqlWhereOwnerRe.MatchString(argText) {
			continue
		}
		return true
	}

	return false
}

func isNonScopingCall(chain, name string) bool {
	if nonScopingCallNames[name] {
		return true
	}
	// Plain setters/builders (`obj.setX(...)`, `obj.withX(...)`) mutate fields on
	// an object rather than scoping which object is fetched or updated.
	if chain != "" {
		if len(name) > 3 && strings.HasPrefix(name, "set") && name[3] >= 'A' && name[3] <= 'Z' {
			return true
		}
		if len(name) > 4 && strings.HasPrefix(name, "with") && name[4] >= 'A' && name[4] <= 'Z' {
			return true
		}
		if strings.HasPrefix(name, "set_") {
			return true
		}
	}
	if boringCalleeNames[name] {
		return true
	}
	if chain != "" {
		trimmed := strings.TrimRight(chain, ".:")
		parts := strings.FieldsFunc(trimmed, func(r rune) bool { return r == '.' || r == ':' })
		if len(parts) > 0 && boringReceiverNames[parts[len(parts)-1]] {
			return true
		}
	}
	return false
}

// --- Reference-data and back-office BOLA noise reduction (Item 5) ---

var ownerFieldWords = map[string]bool{
	"user": true, "users": true,
	"customer": true, "customers": true,
	"client": true, "clients": true,
	"account": true, "accounts": true, "acnt": true,
	"investor": true, "investors": true,
	"owner": true, "owners": true,
	"tenant": true, "tenants": true,
	"member": true, "members": true,
	"cif": true, "sid": true,
}

var referenceDataWords = map[string]bool{
	"category": true, "categories": true,
	"question": true, "questions": true,
	"choice": true, "choices": true,
	"type": true, "types": true,
	"status": true, "statuses": true,
	"config": true, "configs": true, "configuration": true, "configurations": true,
	"setting": true, "settings": true,
	"lookup": true, "lookups": true,
	"master": true, "masters": true,
}

var backOfficePrefixSegments = map[string]bool{
	"admin":       true,
	"back-office": true,
	"backoffice":  true,
	"back_office": true,
	"internal":    true,
}

var staffOrRoleGateWords = map[string]bool{
	"staff": true, "admin": true, "backoffice": true,
	"role": true, "roles": true, "permission": true, "permissions": true,
	"rbac": true, "acl": true, "operator": true, "internal": true,
	"employee": true, "support": true,
}

var (
	repoVarEntityRe     = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*(?:findById|getById|getReferenceById|deleteById|removeById|updateById|existsById|findOneById|findUnique|findFirst|findByPk|findByIdAndUpdate|findByIdAndDelete|findByIdAndRemove|deleteOne|updateOne|findOneAndUpdate|findOneAndDelete|FindByID|FindById|GetByID|GetById|DeleteByID|DeleteById|UpdateByID|UpdateById)\s*\(`)
	prismaModelEntityRe = regexp.MustCompile(`\bprisma\.([A-Za-z_][A-Za-z0-9_]*)\s*\.`)
	pyQueryModelRe      = regexp.MustCompile(`\b(?:db|session)\.query\s*\(\s*([A-Z][A-Za-z0-9_]*)`)
	goModelTypeRe       = regexp.MustCompile(`(?:\bvar\s+[A-Za-z_][A-Za-z0-9_]*\s+\*?([A-Z][A-Za-z0-9_]*)|&([A-Z][A-Za-z0-9_]*)\s*\{)`)
	rustQueryAsModelRe  = regexp.MustCompile(`\bsqlx::query_as!\s*\(\s*([A-Z][A-Za-z0-9_]*)`)
	sqlTableNameRe      = regexp.MustCompile(`(?i)\b(?:FROM|UPDATE|DELETE\s+FROM)\s+([A-Za-z_][A-Za-z0-9_]*)`)
	javaReturnEntityRe  = regexp.MustCompile(`\b(?:public|protected|private)\s+(?:ResponseEntity<|Optional<|List<)?([A-Z][A-Za-z0-9_]*)`)
	entitySuffixStripRe = regexp.MustCompile(`(?i)(?:Repository|Repo|Dao|DAO|Store|Mapper|Service|ServiceImpl|Impl|Controller|Handler|Entity|Model|DTO|Dto)$`)
)

func wordsContainAny(words []string, set map[string]bool) bool {
	for _, w := range words {
		if set[w] {
			return true
		}
	}
	return false
}

func isBackOfficePrefix(path string) bool {
	for _, seg := range strings.Split(strings.ToLower(path), "/") {
		seg = strings.TrimSpace(seg)
		if backOfficePrefixSegments[seg] {
			return true
		}
	}
	return false
}

func hasRoleOrStaffGate(rt Route) bool {
	if rt.Protection == ProtRole || len(rt.Roles) > 0 {
		return true
	}
	sources := append([]string{}, rt.Evidence...)
	if rt.UpstreamAuth != "" {
		sources = append(sources, rt.UpstreamAuth)
	}
	for _, src := range sources {
		words := splitIdentifierWords(src)
		for i, w := range words {
			if staffOrRoleGateWords[w] {
				return true
			}
			if w == "back" && i+1 < len(words) && words[i+1] == "office" {
				return true
			}
		}
	}
	return false
}

func isBackOfficeStaffRoute(rt Route) bool {
	if !hasRoleOrStaffGate(rt) {
		return false
	}
	if isBackOfficePrefix(rt.Path) {
		return true
	}
	if rt.ExternalPath != "" && isBackOfficePrefix(rt.ExternalPath) {
		return true
	}
	return false
}

// isReferenceDataWithoutOwner reports whether the route loads a reference-data
// lookup entity (category, question, choice, type, status, config, setting,
// lookup, master) that has no owner-like field (user, customer, client,
// account, investor, owner, tenant, member).
func isReferenceDataWithoutOwner(idx *calleeIndex, rt Route, params []string, handlerBody, calleeBody string) bool {
	// If any object parameter itself names an owner (userId, customerId, clientId,
	// accountNo, acntNo, cif, sid, etc.), this route targets a user/customer entity.
	for _, p := range params {
		if wordsContainAny(splitIdentifierWords(p), ownerFieldWords) {
			return false
		}
	}

	candidates := extractLoadedEntityNames(rt, handlerBody, calleeBody)
	if len(candidates) == 0 {
		return false
	}

	var refCandidates []string
	for _, name := range candidates {
		words := splitIdentifierWords(name)
		if wordsContainAny(words, ownerFieldWords) {
			return false
		}
		if wordsContainAny(words, referenceDataWords) {
			refCandidates = append(refCandidates, name)
		}
	}
	if len(refCandidates) == 0 {
		return false
	}

	// Search service source files for the entity definition and check whether it
	// declares any owner-like field.
	if idx != nil {
		lang := langForRoute(rt.Framework, rt.File)
		svcRoot := idx.serviceRootFor(rt)
		files := idx.filesForService(svcRoot, lang)
		foundDef := false
		for _, cand := range refCandidates {
			body, ok := idx.findEntityDefinitionBody(lang, files, cand)
			if !ok {
				continue
			}
			foundDef = true
			if entityBodyHasOwnerField(body) {
				return false
			}
		}
		if foundDef {
			return true
		}
	}

	// No entity class/struct found in the service: fall back to checking whether
	// the handler or callee body itself references any owner-like field.
	combined := stripAuditFieldWrites(stripLogCalls(handlerBody + "\n" + calleeBody))
	if entityBodyHasOwnerField(combined) {
		return false
	}
	return true
}

func extractLoadedEntityNames(rt Route, handlerBody, calleeBody string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		clean := entitySuffixStripRe.ReplaceAllString(raw, "")
		if clean == "" {
			clean = raw
		}
		norm := normalizeHint(clean)
		if norm == "" || norm == "db" || norm == "repo" || norm == "repository" || norm == "service" || norm == "void" || norm == "object" || norm == "string" || norm == "error" || norm == "httpresponse" {
			return
		}
		if seen[norm] {
			return
		}
		seen[norm] = true
		out = append(out, clean)
	}

	// Prefer the body that directly performs the store access (callee if 1-hop, else handler).
	primary := calleeBody
	if strings.TrimSpace(primary) == "" {
		primary = handlerBody
	}
	for _, src := range []string{primary, handlerBody} {
		if strings.TrimSpace(src) == "" {
			continue
		}
		for _, m := range prismaModelEntityRe.FindAllStringSubmatch(src, -1) {
			add(m[1])
		}
		for _, m := range repoVarEntityRe.FindAllStringSubmatch(src, -1) {
			add(m[1])
		}
		for _, m := range pyQueryModelRe.FindAllStringSubmatch(src, -1) {
			add(m[1])
		}
		for _, m := range goModelTypeRe.FindAllStringSubmatch(src, -1) {
			if m[1] != "" {
				add(m[1])
			} else {
				add(m[2])
			}
		}
		for _, m := range rustQueryAsModelRe.FindAllStringSubmatch(src, -1) {
			add(m[1])
		}
		for _, m := range sqlTableNameRe.FindAllStringSubmatch(src, -1) {
			add(m[1])
		}
		for _, m := range javaReturnEntityRe.FindAllStringSubmatch(src, -1) {
			add(m[1])
		}
	}

	// If code signals did not name an entity, inspect the path segment directly
	// preceding the first `{param}` (so `/api/risk-categories/{id}` yields
	// `risk-categories`, while `/api/orders/{orderId}/status` yields `orders`).
	if len(out) == 0 {
		segs := strings.Split(strings.Trim(rt.Path, "/"), "/")
		for i, seg := range segs {
			if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") && i > 0 {
				add(segs[i-1])
				break
			}
		}
	}
	return out
}

func (idx *calleeIndex) findEntityDefinitionBody(lang string, files []string, entityName string) (string, bool) {
	targetNorm := normalizeHint(entityName)
	singularNorm := strings.TrimSuffix(targetNorm, "s")
	if strings.HasSuffix(targetNorm, "ies") && len(targetNorm) > 3 {
		singularNorm = targetNorm[:len(targetNorm)-3] + "y"
	}

	var typeDeclRe *regexp.Regexp
	switch lang {
	case "java":
		typeDeclRe = regexp.MustCompile(`(?m)\b(?:class|record|interface)\s+([A-Za-z_][A-Za-z0-9_]*)\b`)
	case "go":
		typeDeclRe = regexp.MustCompile(`(?m)\btype\s+([A-Za-z_][A-Za-z0-9_]*)\s+struct\b`)
	case "js":
		typeDeclRe = regexp.MustCompile(`(?m)\b(?:class|interface|type)\s+([A-Za-z_][A-Za-z0-9_]*)\b`)
	case "python":
		typeDeclRe = regexp.MustCompile(`(?m)^class\s+([A-Za-z_][A-Za-z0-9_]*)\b`)
	case "rust":
		typeDeclRe = regexp.MustCompile(`(?m)\bstruct\s+([A-Za-z_][A-Za-z0-9_]*)\b`)
	default:
		return "", false
	}

	for _, rel := range files {
		src, ok := idx.readFile(rel)
		if !ok {
			continue
		}
		// Skip controllers/services/repositories when looking for the entity model.
		baseLower := strings.ToLower(filepath.Base(rel))
		if strings.Contains(baseLower, "controller") || strings.Contains(baseLower, "service") || strings.Contains(baseLower, "repository") {
			continue
		}
		for _, m := range typeDeclRe.FindAllSubmatchIndex(src, -1) {
			name := string(src[m[2]:m[3]])
			norm := normalizeHint(name)
			if norm != targetNorm && norm != singularNorm {
				continue
			}
			if lang == "python" {
				startLine := lineNumberAt(src, m[0])
				if body, _, ok := extractPythonDefFromLine(src, startLine); ok {
					return body, true
				}
				continue
			}
			if body, _, ok := extractBalancedBlock(src, m[0], m[0]); ok {
				return body, true
			}
		}
	}
	return "", false
}

var lineCommentRe = regexp.MustCompile(`(?m)(?://|#).*$`)
var blockCommentRe = regexp.MustCompile(`(?s)/\*.*?\*/`)

func entityBodyHasOwnerField(body string) bool {
	s := blockCommentRe.ReplaceAllString(body, " ")
	s = lineCommentRe.ReplaceAllString(s, " ")
	// Strip the opening header (`class Foo {` or `type Foo struct {`) so only fields/members are checked.
	if brace := strings.IndexByte(s, '{'); brace >= 0 {
		s = s[brace+1:]
	}
	return wordsContainAny(splitIdentifierWords(s), ownerFieldWords)
}
