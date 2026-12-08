package endpoints

import (
	"regexp"
	"strings"
)

// defaultGateRegex is the built-in authentication/authorization gate list.
// Broad standalone words such as "require", "verify", "token", and "session"
// are intentionally scoped to authentication/authorization compounds so
// unrelated middlewares (requireJSON, verifySchema, csrfToken,
// sessionMiddleware, cookieSession, tokenBucket) do not falsely classify a
// public route as authenticated.
const defaultGateRegex = `(?i)(` +
	`auth|jwt|bearer|protect|guard|login|logged[-_]?in|signed[-_]?in|` +
	`permission|rbac|acl|role|admin|principal|oauth|oidc|sso|mfa|current[-_]?user|` +
	`(?:require|ensure|check|validate|enforce|verify)[-_.]?(?:[a-z0-9_]*[-_.]?)?(?:auth|user|login|logged|session|token|jwt|bearer|role|perm|admin|principal|identity|member|staff|account|cred|access|scope|api[-_]?key)|` +
	`(?:user|login|auth|session|token|jwt|bearer|role|perm|admin|staff|api[-_]?key)[-_.]?(?:required|verified|check|validat|guard|gate|auth)|` +
	`(?:access|id|api|staff|refresh|bearer)[-_.]?token|` +
	`token[-_.]?(?:valid|validator|middleware|verifier|extractor)` +
	`)`

// nonAuthGateRe rejects middleware names that carry a non-authentication
// meaning even when paired with words like "verify", "require", or "token"
// (e.g. csrfToken, verifyCsrfToken, tokenBucket, verifyCaptcha).
// Explicitly configured endpoints.authGates entries bypass this filter.
var nonAuthGateRe = regexp.MustCompile(`(?i)(?:csrf|xsrf|captcha|recaptcha|turnstile|token[-_]?bucket|rate[-_]?limit|throttl)`)

// gateMatcher matches names against the default gate list plus the literal
// names configured in endpoints.authGates (SPEC §7).
type gateMatcher struct {
	re     *regexp.Regexp
	custom *regexp.Regexp
}

// defaultGates is shared: the compiled regex is immutable.
var defaultGates = &gateMatcher{re: regexp.MustCompile(defaultGateRegex)}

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
	customExpr := strings.Join(parts, "|")
	return &gateMatcher{
		re:     regexp.MustCompile(defaultGateRegex + "|" + customExpr),
		custom: regexp.MustCompile(customExpr),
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
	if nonAuthGateRe.MatchString(name) {
		return false
	}
	return g.re.MatchString(name)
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
