package endpoints

import (
	"regexp"
	"strings"
)

// gateMatcher matches middleware, decorator, dependency, and extractor names
// against the built-in auth gate rules plus any literal names configured in
// endpoints.authGates (SPEC §7).
type gateMatcher struct {
	custom *regexp.Regexp
}

// defaultGates is shared and immutable.
var defaultGates = &gateMatcher{}

// authGateWords are whole-word tokens (after splitting camelCase, snake_case,
// kebab-case, dots, and `::`) that unambiguously identify authentication or
// authorization gates. Matching whole tokens prevents substrings like "sso"
// from matching inside "imageProcessor", "RequestProcessor", or "compressor".
var authGateWords = map[string]bool{
	"auth": true, "auth2": true, "authn": true, "authz": true,
	"authenticate": true, "authenticated": true, "authentication": true, "authenticator": true,
	"authorize": true, "authorized": true, "authorization": true, "authorizer": true,
	"oauth": true, "oauth2": true, "oidc": true, "sso": true, "mfa": true, "totp": true, "webauthn": true,
	"jwt": true, "bearer": true,
	"login": true, "loggedin": true, "signin": true, "signedin": true,
	"protect": true, "protected": true, "protector": true,
	"guard": true, "guarded": true,
	"permission": true, "permissions": true, "rbac": true, "acl": true,
	"role": true, "roles": true, "admin": true, "adminonly": true, "principal": true,
}

// nonAuthGateWords reject middleware names carrying a non-authentication
// meaning even when combined with words like "verify", "require", "guard", or
// "token" (e.g. csrfToken, verifyCsrfToken, verifyCaptcha, rateLimiter).
// User-configured endpoints.authGates entries bypass this filter.
var nonAuthGateWords = map[string]bool{
	"csrf": true, "xsrf": true, "captcha": true, "recaptcha": true, "turnstile": true,
	"throttle": true, "throttler": true, "throttling": true,
}

var strictGateVerbs = map[string]bool{
	"require": true, "ensure": true, "enforce": true,
}

var broadGateVerbs = map[string]bool{
	"require": true, "ensure": true, "enforce": true,
	"check": true, "verify": true, "validate": true, "assert": true, "has": true, "is": true,
}

// authSubjectWords match when paired with a gate verb or strict verification
// suffix at the head of a middleware name.
var authSubjectWords = map[string]bool{
	"token": true, "session": true,
	"perm": true, "perms": true,
	"cred": true, "creds": true, "credential": true, "credentials": true,
	"identity": true, "scope": true, "scopes": true,
	"staff": true, "member": true, "membership": true,
	"access": true,
	"basic":  true, "bearer": true, "digest": true, "apikey": true,
}

// authStrictCheckSuffixes turn an auth subject word (such as "token" or
// "session") into an auth check even without a leading verb (e.g.
// sessionRequired, tokenValidator, tokenVerifier), while keeping plain storage
// middleware names like sessionMiddleware and cookieSession unmatched.
var authStrictCheckSuffixes = map[string]bool{
	"required": true, "verified": true, "valid": true, "validity": true,
	"validator": true, "verifier": true, "check": true, "checker": true,
	"guard": true, "gate": true, "extractor": true,
}

// authTrailingSuffixes may follow a head auth subject without changing its
// meaning into an unrelated input validator or context hydrator (so
// requireUserMiddleware and EnsureTokenValidity match, while checkUserAgent,
// validateUserInput, validateAccountNumberFormat, and EnsureUserContext do not).
var authTrailingSuffixes = map[string]bool{
	"required": true, "verified": true, "valid": true, "validity": true,
	"validator": true, "verifier": true, "check": true, "checker": true,
	"guard": true, "gate": true, "auth": true,
	"middleware": true, "filter": true, "handler": true, "interceptor": true,
	"decorator": true, "extractor": true, "dep": true, "dependency": true,
	"only": true, "owner": true, "ownership": true, "control": true,
	"policy": true,
}

var tokenGateVerbs = map[string]bool{
	"ensure": true, "require": true, "enforce": true,
	"verify": true, "validate": true, "check": true,
}

var authNegationWords = map[string]bool{
	"no": true, "skip": true, "bypass": true, "disable": true, "without": true,
}

func newGateMatcher(names []string) *gateMatcher {
	var parts []string
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" {
			continue // an empty alternative would match every middleware
		}
		parts = append(parts, regexp.QuoteMeta(name))
	}
	if len(parts) == 0 {
		return defaultGates
	}
	return &gateMatcher{
		custom: regexp.MustCompile(strings.Join(parts, "|")),
	}
}

// Matches reports whether name is an authentication or authorization gate.
// User-configured authGates entries always take precedence over built-in
// non-auth exclusions.
func (g *gateMatcher) Matches(name string) bool {
	if g == nil {
		return false
	}
	if g.custom != nil && g.custom.MatchString(name) {
		return true
	}
	words := splitGateWords(name)
	if len(words) == 0 || isNonAuthGateWords(words) {
		return false
	}
	return matchesDefaultGateWords(words)
}

// splitGateWords tokenizes an identifier or dotted/scoped callable name into
// lowercase words on separators and camelCase/acronym transitions.
func splitGateWords(name string) []string {
	var out []string
	n := len(name)
	i := 0
	for i < n {
		for i < n && !isASCIIAlnum(name[i]) {
			i++
		}
		if i >= n {
			break
		}
		start := i
		i++
		for i < n && isASCIIAlnum(name[i]) {
			prev := name[i-1]
			cur := name[i]
			nextLower := i+1 < n && isASCIILower(name[i+1])
			// Split on lower/digit -> Upper (requireAuth, oauth2Bearer) or
			// acronym -> TitleCase (SSOFilter -> sso, filter).
			if (isASCIILower(prev) || isASCIIDigit(prev)) && isASCIIUpper(cur) {
				break
			}
			if isASCIIUpper(prev) && isASCIIUpper(cur) && nextLower {
				break
			}
			i++
		}
		out = append(out, strings.ToLower(name[start:i]))
	}
	return out
}

func isASCIIUpper(b byte) bool { return b >= 'A' && b <= 'Z' }
func isASCIILower(b byte) bool { return b >= 'a' && b <= 'z' }
func isASCIIDigit(b byte) bool { return b >= '0' && b <= '9' }
func isASCIIAlnum(b byte) bool { return isASCIIUpper(b) || isASCIILower(b) || isASCIIDigit(b) }

func isNonAuthGateWords(words []string) bool {
	for i, w := range words {
		if nonAuthGateWords[w] {
			return true
		}
		if i+1 < len(words) {
			next := words[i+1]
			if w == "token" && next == "bucket" {
				return true
			}
			if w == "rate" && (next == "limit" || next == "limiter" || next == "limiting") {
				return true
			}
			if authNegationWords[w] && (next == "auth" || next == "authentication" || next == "authorization") {
				return true
			}
			if w == "allow" && (next == "anonymous" || next == "unauthenticated") {
				return true
			}
		}
	}
	return false
}

func allWordsIn(words []string, allowed map[string]bool) bool {
	for _, w := range words {
		if !allowed[w] {
			return false
		}
	}
	return true
}

func hasPrecedingVerb(words []string, idx int, verbs map[string]bool) bool {
	for k := idx - 1; k >= 0 && k >= idx-2; k-- {
		if verbs[words[k]] {
			return true
		}
	}
	return false
}

func matchesDefaultGateWords(words []string) bool {
	for i, w := range words {
		// 1. Unambiguous whole-word auth/authz tokens and *auth/*jwt compounds
		// (e.g. basicauth, jwtauth, isauthenticated), excluding noauth/unauth.
		if authGateWords[w] {
			return true
		}
		if strings.HasSuffix(w, "auth") && w != "noauth" && w != "unauth" {
			return true
		}
		if strings.HasSuffix(w, "jwt") {
			return true
		}
		if strings.HasSuffix(w, "authenticated") && w != "unauthenticated" {
			return true
		}

		// 2. Explicit multi-word auth phrases.
		if i+1 < len(words) {
			next := words[i+1]
			if (w == "logged" || w == "signed") && next == "in" {
				return true
			}
			// A gate verb immediately followed by "token" matches regardless of
			// trailing domain qualifiers (e.g. EnsureTokenPartnerValidity,
			// EnsureTokenBackOfficeValidity); non-auth tokens (csrf, rateLimit)
			// are already rejected by isNonAuthGateWords.
			if tokenGateVerbs[w] && next == "token" {
				return true
			}
			if (w == "current" || w == "active") && next == "user" && allWordsIn(words[i+2:], authTrailingSuffixes) {
				return true
			}
			if (w == "access" || w == "id" || w == "api" || w == "staff" || w == "refresh" || w == "bearer" || w == "session" || w == "auth") &&
				next == "token" && allWordsIn(words[i+2:], authTrailingSuffixes) {
				return true
			}
			if w == "api" && next == "key" && allWordsIn(words[i+2:], authTrailingSuffixes) {
				if hasPrecedingVerb(words, i, broadGateVerbs) || (i+2 < len(words) && authTrailingSuffixes[words[i+2]]) {
					return true
				}
			}
		}
		if w == "apikey" && allWordsIn(words[i+1:], authTrailingSuffixes) {
			if hasPrecedingVerb(words, i, broadGateVerbs) || (i+1 < len(words) && authTrailingSuffixes[words[i+1]]) {
				return true
			}
		}

		// 3. Gate-verb + head-noun auth subjects. Requiring the remaining
		// tokens to be trailing auth/middleware suffixes ensures non-auth
		// validators like checkUserAgent, validateUserInput, and
		// validateAccountNumberFormat never match.
		if !allWordsIn(words[i+1:], authTrailingSuffixes) {
			continue
		}
		if authSubjectWords[w] {
			if hasPrecedingVerb(words, i, broadGateVerbs) {
				return true
			}
			if i+1 < len(words) && authStrictCheckSuffixes[words[i+1]] {
				return true
			}
		}
		// "user" and "account" are common in input/payload validation; require
		// a strict gate verb (require/ensure/enforce) and head-noun position.
		if w == "user" || w == "account" {
			if hasPrecedingVerb(words, i, strictGateVerbs) {
				return true
			}
		}
	}
	return false
}

// callableName returns the name a middleware expression calls, without its
// argument list. Gate matching must look at this and never at argument values:
// cors.Config{AllowHeaders: []string{"Authorization"}} is configuration, not
// authentication.
func callableName(expr string) string {
	expr = strings.TrimSpace(expr)
	if i := strings.Index(expr, "("); i >= 0 {
		return strings.TrimSpace(expr[:i])
	}
	return expr
}
